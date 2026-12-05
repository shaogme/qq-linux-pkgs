use std::{
    collections::{BTreeSet, HashSet},
    net::IpAddr,
    time::Duration,
};

use getrandom::fill;
use hex::encode;
use qq_release_core::{
    PC_CONFIG_HOST, PROBE_PROFILE_MAX_ALTERNATE_HOSTS, PROBE_PROFILE_ROUTE_HOST_SEEDS,
    ProbeAddressFamily, ProbeBatch, ProbeDiagnostic, ProbeDnsView, ProbeErrorKind, ProbeFailure,
    ProbeObservation, ProbeRoute, ProbeRouteInput, ProbeScope, ProbeStopReason,
    ProgressEventFactory, ProgressEventKind, ProgressFailureKind, ProgressHandle,
    ProgressOperation, ProgressPhase,
};
use reqwest::Url;
use tokio::{
    pin, select,
    sync::mpsc,
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval_at, sleep_until},
};

use crate::{
    SourceError,
    doh::{DohDiscoveryOptions, DohResolution, DohResolver},
    matrix::{ProbeEvent, ProbeMatrix, ProbeResourceBudget, ProbeRunOptions},
};

const MAX_ROUTE_IPS: usize = 16;
const MAX_CONNECTION_ROUTES: usize = 32;
const MAX_LOGICAL_REQUESTS: usize = 288;
const PROBE_DEADLINE: Duration = Duration::from_secs(5 * 60);

pub(super) struct EdgeConfigDiscovery {
    doh: DohResolver,
    pc_config_url: Url,
    allow_non_global_addresses: bool,
}

struct ConnectionRoute {
    route_host: String,
    ip: IpAddr,
    nonce: String,
}

struct ProbeRunEvidence {
    scope: ProbeScope,
    inputs: Vec<ProbeRouteInput>,
    views: Vec<ProbeDnsView>,
    routes: Vec<ProbeRoute>,
    failures: Vec<ProbeFailure>,
    diagnostics: Vec<ProbeDiagnostic>,
    stop_reason: Option<ProbeStopReason>,
}

impl EdgeConfigDiscovery {
    pub(super) fn new(
        doh: DohResolver,
        pc_config_url: Url,
        allow_non_global_addresses: bool,
    ) -> Result<Self, SourceError> {
        if pc_config_url.host_str().is_none()
            || (!allow_non_global_addresses && pc_config_url.host_str() != Some(PC_CONFIG_HOST))
            || (pc_config_url.scheme() != "https"
                && !(allow_non_global_addresses && pc_config_url.scheme() == "http"))
            || !pc_config_url.username().is_empty()
            || pc_config_url.password().is_some()
            || pc_config_url.fragment().is_some()
            || pc_config_url
                .query_pairs()
                .any(|(key, _)| key == "pcconfig_probe")
        {
            return Err(SourceError::ClientInitialization);
        }
        Ok(Self {
            doh,
            pc_config_url,
            allow_non_global_addresses,
        })
    }

    pub(super) async fn probe(
        &self,
        configured_hosts: &[String],
        address_family: ProbeAddressFamily,
        reporter: &ProgressHandle,
    ) -> Result<ProbeBatch, SourceError> {
        let hostname = if self.allow_non_global_addresses {
            "pcconfig.test".to_owned()
        } else {
            self.pc_config_url
                .host_str()
                .and_then(DohResolver::canonical_hostname)
                .ok_or(SourceError::ClientInitialization)?
        };
        Self::validate_configured_hosts(configured_hosts, &hostname)?;
        let deadline = Instant::now() + PROBE_DEADLINE;
        let discovery = self
            .doh
            .fresh_probe()
            .discover(DohDiscoveryOptions {
                official_host: &hostname,
                raw_route_hosts: configured_hosts,
                address_family,
                deadline,
                allow_non_global_addresses: self.allow_non_global_addresses,
                reporter,
            })
            .await
            .map_err(|_| SourceError::InvalidProbeConfiguration)?;
        let evidence = ProbeRunEvidence::from_discovery(discovery);
        let dns_batch = evidence.batch(Vec::new(), None);
        if !dns_batch.dns_is_complete() {
            let mut skipped =
                ProgressEventFactory::event(ProgressEventKind::MatrixSkippedDnsIncomplete);
            skipped.phase = Some(ProgressPhase::Probe);
            skipped.complete = Some(false);
            skipped.failure_count = Some(dns_batch.failures().len() as u64);
            skipped.stop_reason = dns_batch.stop_reason();
            reporter.report(skipped);
            return Ok(dns_batch);
        }
        let unique_ips = evidence
            .routes
            .iter()
            .flat_map(|route| route.addresses().iter().copied())
            .collect::<BTreeSet<_>>();
        let connection_count = evidence
            .routes
            .iter()
            .map(|route| route.addresses().len())
            .sum::<usize>();
        if unique_ips.len() > MAX_ROUTE_IPS {
            let mut summary = ProgressEventFactory::event(ProgressEventKind::MatrixSummary);
            summary.operation = Some(ProgressOperation::HttpProbe);
            summary.complete = Some(false);
            summary.completed_connection_routes = Some(0);
            summary.total_connection_routes = Some(connection_count as u64);
            summary.observation_count = Some(0);
            summary.failure_count = Some(evidence.failures.len() as u64);
            summary.stop_reason = Some(ProbeStopReason::IpBudget);
            reporter.report(summary);
            return Ok(evidence.batch(Vec::new(), Some(ProbeStopReason::IpBudget)));
        }
        if connection_count > MAX_CONNECTION_ROUTES {
            let mut summary = ProgressEventFactory::event(ProgressEventKind::MatrixSummary);
            summary.operation = Some(ProgressOperation::HttpProbe);
            summary.complete = Some(false);
            summary.completed_connection_routes = Some(0);
            summary.total_connection_routes = Some(connection_count as u64);
            summary.observation_count = Some(0);
            summary.failure_count = Some(evidence.failures.len() as u64);
            summary.stop_reason = Some(ProbeStopReason::ConnectionRouteBudget);
            reporter.report(summary);
            return Ok(evidence.batch(Vec::new(), Some(ProbeStopReason::ConnectionRouteBudget)));
        }
        if connection_count.saturating_mul(9) > MAX_LOGICAL_REQUESTS {
            let mut summary = ProgressEventFactory::event(ProgressEventKind::MatrixSummary);
            summary.operation = Some(ProgressOperation::HttpProbe);
            summary.complete = Some(false);
            summary.completed_connection_routes = Some(0);
            summary.total_connection_routes = Some(connection_count as u64);
            summary.observation_count = Some(0);
            summary.failure_count = Some(evidence.failures.len() as u64);
            summary.stop_reason = Some(ProbeStopReason::LogicalRequestBudget);
            reporter.report(summary);
            return Ok(evidence.batch(Vec::new(), Some(ProbeStopReason::LogicalRequestBudget)));
        }
        let connections = match Self::connection_routes(&evidence.routes) {
            Ok(connections) => connections,
            Err(()) => {
                let mut summary = ProgressEventFactory::event(ProgressEventKind::MatrixSummary);
                summary.operation = Some(ProgressOperation::HttpProbe);
                summary.complete = Some(false);
                summary.completed_connection_routes = Some(0);
                summary.total_connection_routes = Some(connection_count as u64);
                summary.observation_count = Some(0);
                summary.failure_count = Some(evidence.failures.len() as u64);
                summary.stop_reason = Some(ProbeStopReason::RandomGeneration);
                reporter.report(summary);
                return Ok(evidence.batch(Vec::new(), Some(ProbeStopReason::RandomGeneration)));
            }
        };
        let budget = ProbeResourceBudget::new();
        let mut matrix_started = ProgressEventFactory::event(ProgressEventKind::MatrixStarted);
        matrix_started.operation = Some(ProgressOperation::HttpProbe);
        matrix_started.total_connection_routes = Some(connection_count as u64);
        reporter.report(matrix_started);
        let (event_sender, mut event_receiver) = mpsc::unbounded_channel();
        let mut tasks = JoinSet::new();
        for connection in connections {
            let event_sender = event_sender.clone();
            let finished_sender = event_sender.clone();
            let resource_budget = budget.clone();
            let endpoint = self.pc_config_url.clone();
            let route_reporter = reporter.clone();
            tasks.spawn(async move {
                ProbeMatrix::run(ProbeRunOptions {
                    endpoint,
                    route_host: connection.route_host,
                    ip: connection.ip,
                    nonce: connection.nonce,
                    budget: resource_budget,
                    events: event_sender,
                    deadline,
                    reporter: route_reporter,
                })
                .await;
                let _ = finished_sender.send(ProbeEvent::RouteFinished);
            });
        }
        drop(event_sender);

        let mut observations = Vec::new();
        let mut failures = evidence.failures.clone();
        let mut stop_reason = evidence.stop_reason;
        let mut completed_routes = 0;
        let mut next_route_threshold = (connection_count as u64).div_ceil(4).max(1);
        let mut ticker = interval_at(
            Instant::now() + Duration::from_secs(10),
            Duration::from_secs(10),
        );
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let deadline_timer = sleep_until(deadline);
        pin!(deadline_timer);
        while completed_routes < connection_count {
            let incoming = select! {
                event = event_receiver.recv() => Some(event),
                _ = ticker.tick() => {
                    Self::report_matrix_progress(
                        reporter,
                        completed_routes,
                        connection_count,
                        observations.len(),
                        failures.len(),
                    );
                    continue;
                }
                _ = &mut deadline_timer => {
                    stop_reason = Some(ProbeStopReason::Deadline);
                    break;
                }
            };
            match incoming {
                Some(Some(ProbeEvent::Observation(observation))) => observations.push(*observation),
                Some(Some(ProbeEvent::Failure(failure))) => {
                    Self::report_route_failure(reporter, &failure);
                    failures.push(failure);
                }
                Some(Some(ProbeEvent::RouteFinished)) => {
                    completed_routes += 1;
                    if completed_routes as u64 >= next_route_threshold {
                        Self::report_matrix_progress(
                            reporter,
                            completed_routes,
                            connection_count,
                            observations.len(),
                            failures.len(),
                        );
                        next_route_threshold = next_route_threshold
                            .saturating_add((connection_count as u64).div_ceil(4).max(1));
                    }
                }
                Some(None) => break,
                None => unreachable!(),
            }
            if let Some(reason) = budget.stop_reason().await {
                stop_reason = Some(reason);
                break;
            }
        }
        if !tasks.is_empty() {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
        while let Ok(event) = event_receiver.try_recv() {
            match event {
                ProbeEvent::Observation(observation) => observations.push(*observation),
                ProbeEvent::Failure(failure) => {
                    Self::report_route_failure(reporter, &failure);
                    failures.push(failure);
                }
                ProbeEvent::RouteFinished => completed_routes += 1,
            }
        }
        if stop_reason.is_none() {
            stop_reason = budget.stop_reason().await;
        }
        let mut matrix_summary = ProgressEventFactory::event(ProgressEventKind::MatrixSummary);
        matrix_summary.operation = Some(ProgressOperation::HttpProbe);
        matrix_summary.complete = Some(
            completed_routes == connection_count && stop_reason.is_none() && failures.is_empty(),
        );
        matrix_summary.completed_connection_routes = Some(completed_routes as u64);
        matrix_summary.total_connection_routes = Some(connection_count as u64);
        matrix_summary.observation_count = Some(observations.len() as u64);
        matrix_summary.failure_count = Some(failures.len() as u64);
        matrix_summary.stop_reason = stop_reason;
        reporter.report(matrix_summary);
        observations.sort_by(|left, right| left.observation_id().cmp(right.observation_id()));
        Ok(evidence.batch_with_failures(observations, failures, stop_reason))
    }

    fn report_matrix_progress(
        reporter: &ProgressHandle,
        completed_routes: usize,
        total_routes: usize,
        observations: usize,
        failures: usize,
    ) {
        let mut progress = ProgressEventFactory::event(ProgressEventKind::MatrixProgress);
        progress.operation = Some(ProgressOperation::HttpProbe);
        progress.completed_connection_routes = Some(completed_routes as u64);
        progress.total_connection_routes = Some(total_routes as u64);
        progress.observation_count = Some(observations as u64);
        progress.failure_count = Some(failures as u64);
        reporter.report(progress);
    }

    fn report_route_failure(reporter: &ProgressHandle, failure: &ProbeFailure) {
        let mut event = ProgressEventFactory::event(ProgressEventKind::MatrixRouteFailed);
        event.operation = Some(ProgressOperation::HttpProbe);
        event.route_sequence = failure.matrix_sequence();
        event.attempt = Some(u32::from(failure.attempts()));
        event.http_status = failure.final_status();
        event.failure_kind = Some(match failure.error_kind() {
            ProbeErrorKind::HttpStatus => ProgressFailureKind::RemoteState,
            ProbeErrorKind::RequestFailed => ProgressFailureKind::Network,
            _ => ProgressFailureKind::Validation,
        });
        reporter.report(event);
    }

    pub(super) fn validate_configured_hosts(
        hosts: &[String],
        official_host: &str,
    ) -> Result<Vec<String>, SourceError> {
        let mut canonical = BTreeSet::new();
        for value in hosts {
            let host = DohResolver::canonical_hostname(value)
                .ok_or(SourceError::InvalidProbeConfiguration)?;
            if host.parse::<IpAddr>().is_ok() {
                return Err(SourceError::InvalidProbeConfiguration);
            }
            canonical.insert(host);
        }
        let mut alternate_hosts = BTreeSet::from(PROBE_PROFILE_ROUTE_HOST_SEEDS.map(str::to_owned));
        alternate_hosts.extend(
            canonical
                .iter()
                .filter(|host| host.as_str() != official_host)
                .cloned(),
        );
        if alternate_hosts.len() > PROBE_PROFILE_MAX_ALTERNATE_HOSTS {
            return Err(SourceError::InvalidProbeConfiguration);
        }
        Ok(canonical.into_iter().collect())
    }

    fn connection_routes(routes: &[ProbeRoute]) -> Result<Vec<ConnectionRoute>, ()> {
        let mut connections = Vec::new();
        let mut nonces = HashSet::new();
        for route in routes {
            for ip in route.addresses() {
                let nonce = loop {
                    let mut bytes = [0_u8; 16];
                    fill(&mut bytes).map_err(|_| ())?;
                    let nonce = encode(bytes);
                    if nonces.insert(nonce.clone()) {
                        break nonce;
                    }
                };
                connections.push(ConnectionRoute {
                    route_host: route.route_host().to_owned(),
                    ip: *ip,
                    nonce,
                });
            }
        }
        Ok(connections)
    }
}

impl ProbeRunEvidence {
    fn from_discovery(discovery: DohResolution) -> Self {
        Self {
            scope: discovery.scope,
            inputs: discovery.inputs,
            views: discovery.views,
            routes: discovery.routes,
            failures: discovery.failures,
            diagnostics: discovery.diagnostics,
            stop_reason: discovery.stop_reason,
        }
    }

    fn batch(
        &self,
        observations: Vec<ProbeObservation>,
        stop_reason: Option<ProbeStopReason>,
    ) -> ProbeBatch {
        self.batch_with_failures(observations, self.failures.clone(), stop_reason)
    }

    fn batch_with_failures(
        &self,
        observations: Vec<ProbeObservation>,
        failures: Vec<ProbeFailure>,
        stop_reason: Option<ProbeStopReason>,
    ) -> ProbeBatch {
        let mut batch = ProbeBatch::new(
            self.routes.clone(),
            observations,
            failures,
            stop_reason.or(self.stop_reason),
        );
        batch = batch.with_dns_evidence(
            self.scope.clone(),
            self.inputs.clone(),
            self.views.clone(),
            self.diagnostics.clone(),
        );
        batch
    }
}
