use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    time::Duration,
};

use getrandom::fill;
use hex::encode;
use qq_release_core::{
    PC_CONFIG_HOST, PROBE_MAX_IPS, PROBE_MAX_LOGICAL_HTTP_REQUESTS, PROBE_MAX_ROUTE_ASSOCIATIONS,
    PROBE_NONCE_VARIANTS_PER_ASSOCIATION, PROBE_PROFILE_MAX_ALTERNATE_HOSTS,
    PROBE_PROFILE_ROUTE_HOST_SEEDS, PROBE_SHARED_MATRIX_VARIANTS, ProbeAddressFamily, ProbeBatch,
    ProbeDiagnostic, ProbeDnsView, ProbeErrorKind, ProbeFailure, ProbeObservation, ProbeRoute,
    ProbeRouteInput, ProbeScope, ProbeStopReason, ProgressEventFactory, ProgressEventKind,
    ProgressFailureKind, ProgressHandle, ProgressOperation, ProgressPhase,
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
    matrix::{ProbeEvent, ProbeMatrix, ProbeResourceBudget, ProbeRunOptions, ProbeWorkKind},
};

const PROBE_DEADLINE: Duration = Duration::from_secs(5 * 60);

pub(super) struct EdgeConfigDiscovery {
    doh: DohResolver,
    pc_config_url: Url,
    allow_non_global_addresses: bool,
}

struct IpProbeTarget {
    ip: IpAddr,
    route_hosts: Vec<String>,
}

struct AssociationProbeTarget {
    route_host: String,
    ip: IpAddr,
    nonce: String,
}

struct ProbePlan {
    ip_targets: Vec<IpProbeTarget>,
    associations: Vec<AssociationProbeTarget>,
    logical_request_count: usize,
}

struct MatrixProgress {
    completed_ip_targets: usize,
    total_ip_targets: usize,
    completed_associations: usize,
    total_associations: usize,
    planned_logical_requests: usize,
    logical_requests: u64,
    http_attempts: u64,
    observations: usize,
    failures: usize,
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
        let plan = match Self::request_plan(&evidence.routes) {
            Ok(plan) => plan,
            Err(reason) => {
                let total_ip_targets = Self::unique_ip_count(&evidence.routes);
                let total_associations = Self::route_association_count(&evidence.routes);
                Self::report_matrix_summary(
                    reporter,
                    MatrixProgress {
                        completed_ip_targets: 0,
                        total_ip_targets,
                        completed_associations: 0,
                        total_associations,
                        planned_logical_requests: total_ip_targets
                            .saturating_mul(PROBE_SHARED_MATRIX_VARIANTS)
                            .saturating_add(
                                total_associations
                                    .saturating_mul(PROBE_NONCE_VARIANTS_PER_ASSOCIATION),
                            ),
                        logical_requests: 0,
                        http_attempts: 0,
                        observations: 0,
                        failures: evidence.failures.len(),
                    },
                    Some(reason),
                );
                return Ok(evidence.batch(Vec::new(), Some(reason)));
            }
        };
        let budget = ProbeResourceBudget::new();
        let mut matrix_started = ProgressEventFactory::event(ProgressEventKind::MatrixStarted);
        matrix_started.operation = Some(ProgressOperation::HttpProbe);
        matrix_started.total_ip_targets = Some(plan.ip_targets.len() as u64);
        matrix_started.total_route_associations = Some(plan.associations.len() as u64);
        matrix_started.planned_logical_request_count = Some(plan.logical_request_count as u64);
        reporter.report(matrix_started);
        let (event_sender, mut event_receiver) = mpsc::unbounded_channel();
        let mut tasks = JoinSet::new();
        for target in &plan.ip_targets {
            let event_sender = event_sender.clone();
            let finished_sender = event_sender.clone();
            let resource_budget = budget.clone();
            let endpoint = self.pc_config_url.clone();
            let route_reporter = reporter.clone();
            let ip = target.ip;
            let route_hosts = target.route_hosts.clone();
            tasks.spawn(async move {
                ProbeMatrix::run(ProbeRunOptions {
                    endpoint,
                    route_hosts,
                    ip,
                    nonce: None,
                    sequences: (1..=PROBE_SHARED_MATRIX_VARIANTS as u8).collect(),
                    budget: resource_budget,
                    events: event_sender,
                    deadline,
                    reporter: route_reporter,
                })
                .await;
                let _ = finished_sender.send(ProbeEvent::WorkFinished(ProbeWorkKind::IpTarget));
            });
        }
        for association in &plan.associations {
            let event_sender = event_sender.clone();
            let finished_sender = event_sender.clone();
            let resource_budget = budget.clone();
            let endpoint = self.pc_config_url.clone();
            let route_reporter = reporter.clone();
            let ip = association.ip;
            let route_hosts = vec![association.route_host.clone()];
            let nonce = association.nonce.clone();
            tasks.spawn(async move {
                ProbeMatrix::run(ProbeRunOptions {
                    endpoint,
                    route_hosts,
                    ip,
                    nonce: Some(nonce),
                    sequences: vec![9],
                    budget: resource_budget,
                    events: event_sender,
                    deadline,
                    reporter: route_reporter,
                })
                .await;
                let _ =
                    finished_sender.send(ProbeEvent::WorkFinished(ProbeWorkKind::RouteAssociation));
            });
        }
        drop(event_sender);

        let mut observations = Vec::new();
        let mut failures = evidence.failures.clone();
        let mut stop_reason = evidence.stop_reason;
        let mut completed_ip_targets = 0;
        let mut completed_associations = 0;
        let total_work = plan
            .ip_targets
            .len()
            .saturating_add(plan.associations.len());
        let mut completed_work = 0;
        let mut next_work_threshold = (total_work as u64).div_ceil(4).max(1);
        let mut ticker = interval_at(
            Instant::now() + Duration::from_secs(10),
            Duration::from_secs(10),
        );
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let deadline_timer = sleep_until(deadline);
        pin!(deadline_timer);
        while completed_work < total_work {
            let incoming = select! {
                event = event_receiver.recv() => Some(event),
                _ = ticker.tick() => {
                    Self::report_matrix_progress(
                        reporter,
                        MatrixProgress {
                            completed_ip_targets,
                            total_ip_targets: plan.ip_targets.len(),
                            completed_associations,
                            total_associations: plan.associations.len(),
                            planned_logical_requests: plan.logical_request_count,
                            logical_requests: budget.logical_request_count(),
                            http_attempts: budget.http_attempt_count(),
                            observations: observations.len(),
                            failures: failures.len(),
                        },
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
                Some(Some(ProbeEvent::WorkFinished(kind))) => {
                    match kind {
                        ProbeWorkKind::IpTarget => completed_ip_targets += 1,
                        ProbeWorkKind::RouteAssociation => completed_associations += 1,
                    }
                    completed_work += 1;
                    if completed_work as u64 >= next_work_threshold {
                        Self::report_matrix_progress(
                            reporter,
                            MatrixProgress {
                                completed_ip_targets,
                                total_ip_targets: plan.ip_targets.len(),
                                completed_associations,
                                total_associations: plan.associations.len(),
                                planned_logical_requests: plan.logical_request_count,
                                logical_requests: budget.logical_request_count(),
                                http_attempts: budget.http_attempt_count(),
                                observations: observations.len(),
                                failures: failures.len(),
                            },
                        );
                        next_work_threshold = next_work_threshold
                            .saturating_add((total_work as u64).div_ceil(4).max(1));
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
                ProbeEvent::WorkFinished(kind) => match kind {
                    ProbeWorkKind::IpTarget => completed_ip_targets += 1,
                    ProbeWorkKind::RouteAssociation => completed_associations += 1,
                },
            }
        }
        if stop_reason.is_none() {
            stop_reason = budget.stop_reason().await;
        }
        Self::report_matrix_summary(
            reporter,
            MatrixProgress {
                completed_ip_targets,
                total_ip_targets: plan.ip_targets.len(),
                completed_associations,
                total_associations: plan.associations.len(),
                planned_logical_requests: plan.logical_request_count,
                logical_requests: budget.logical_request_count(),
                http_attempts: budget.http_attempt_count(),
                observations: observations.len(),
                failures: failures.len(),
            },
            stop_reason,
        );
        observations.sort_by(|left, right| left.observation_id().cmp(right.observation_id()));
        Ok(evidence.batch_with_failures(observations, failures, stop_reason))
    }

    fn report_matrix_progress(reporter: &ProgressHandle, metrics: MatrixProgress) {
        let mut progress = ProgressEventFactory::event(ProgressEventKind::MatrixProgress);
        progress.operation = Some(ProgressOperation::HttpProbe);
        progress.completed_ip_targets = Some(metrics.completed_ip_targets as u64);
        progress.total_ip_targets = Some(metrics.total_ip_targets as u64);
        progress.completed_route_associations = Some(metrics.completed_associations as u64);
        progress.total_route_associations = Some(metrics.total_associations as u64);
        progress.planned_logical_request_count = Some(metrics.planned_logical_requests as u64);
        progress.logical_request_count = Some(metrics.logical_requests);
        progress.http_attempt_count = Some(metrics.http_attempts);
        progress.observation_count = Some(metrics.observations as u64);
        progress.failure_count = Some(metrics.failures as u64);
        reporter.report(progress);
    }

    fn report_matrix_summary(
        reporter: &ProgressHandle,
        metrics: MatrixProgress,
        stop_reason: Option<ProbeStopReason>,
    ) {
        let mut summary = ProgressEventFactory::event(ProgressEventKind::MatrixSummary);
        summary.operation = Some(ProgressOperation::HttpProbe);
        summary.complete = Some(
            metrics.completed_ip_targets == metrics.total_ip_targets
                && metrics.completed_associations == metrics.total_associations
                && stop_reason.is_none()
                && metrics.failures == 0,
        );
        summary.completed_ip_targets = Some(metrics.completed_ip_targets as u64);
        summary.total_ip_targets = Some(metrics.total_ip_targets as u64);
        summary.completed_route_associations = Some(metrics.completed_associations as u64);
        summary.total_route_associations = Some(metrics.total_associations as u64);
        summary.planned_logical_request_count = Some(metrics.planned_logical_requests as u64);
        summary.logical_request_count = Some(metrics.logical_requests);
        summary.http_attempt_count = Some(metrics.http_attempts);
        summary.observation_count = Some(metrics.observations as u64);
        summary.failure_count = Some(metrics.failures as u64);
        summary.stop_reason = stop_reason;
        reporter.report(summary);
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

    fn request_plan(routes: &[ProbeRoute]) -> Result<ProbePlan, ProbeStopReason> {
        let route_association_count = routes
            .iter()
            .try_fold(0_usize, |total, route| {
                total.checked_add(route.addresses().len())
            })
            .ok_or(ProbeStopReason::RouteAssociationBudget)?;
        let mut route_hosts_by_ip = BTreeMap::<IpAddr, BTreeSet<String>>::new();
        for route in routes {
            for ip in route.addresses() {
                route_hosts_by_ip
                    .entry(*ip)
                    .or_default()
                    .insert(route.route_host().to_owned());
            }
        }
        if route_hosts_by_ip.len() > PROBE_MAX_IPS {
            return Err(ProbeStopReason::IpBudget);
        }
        if route_association_count > PROBE_MAX_ROUTE_ASSOCIATIONS {
            return Err(ProbeStopReason::RouteAssociationBudget);
        }
        let shared_requests = route_hosts_by_ip
            .len()
            .checked_mul(PROBE_SHARED_MATRIX_VARIANTS)
            .ok_or(ProbeStopReason::LogicalRequestBudget)?;
        let nonce_requests = route_association_count
            .checked_mul(PROBE_NONCE_VARIANTS_PER_ASSOCIATION)
            .ok_or(ProbeStopReason::LogicalRequestBudget)?;
        let logical_request_count = shared_requests
            .checked_add(nonce_requests)
            .ok_or(ProbeStopReason::LogicalRequestBudget)?;
        if logical_request_count > PROBE_MAX_LOGICAL_HTTP_REQUESTS {
            return Err(ProbeStopReason::LogicalRequestBudget);
        }

        let ip_targets = route_hosts_by_ip
            .iter()
            .map(|(ip, hosts)| IpProbeTarget {
                ip: *ip,
                route_hosts: hosts.iter().cloned().collect(),
            })
            .collect::<Vec<_>>();
        let mut associations = Vec::with_capacity(route_association_count);
        let mut nonces = BTreeSet::new();
        for route in routes {
            for ip in route.addresses() {
                let nonce = loop {
                    let mut bytes = [0_u8; 16];
                    fill(&mut bytes).map_err(|_| ProbeStopReason::RandomGeneration)?;
                    let nonce = encode(bytes);
                    if nonces.insert(nonce.clone()) {
                        break nonce;
                    }
                };
                associations.push(AssociationProbeTarget {
                    route_host: route.route_host().to_owned(),
                    ip: *ip,
                    nonce,
                });
            }
        }
        Ok(ProbePlan {
            ip_targets,
            associations,
            logical_request_count,
        })
    }

    fn unique_ip_count(routes: &[ProbeRoute]) -> usize {
        routes
            .iter()
            .flat_map(|route| route.addresses().iter().copied())
            .collect::<BTreeSet<_>>()
            .len()
    }

    fn route_association_count(routes: &[ProbeRoute]) -> usize {
        routes.iter().fold(0_usize, |total, route| {
            total.saturating_add(route.addresses().len())
        })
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
        batch.with_dns_stop_reason(self.stop_reason)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeSet,
        net::{IpAddr, Ipv4Addr},
    };

    use qq_release_core::{ProbeRoute, ProbeStopReason};

    use super::EdgeConfigDiscovery;

    fn address(index: usize) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(8, 8, 1, index as u8))
    }

    #[test]
    fn maximum_ip_and_association_plan_has_four_hundred_logical_requests() {
        let addresses = (1..=16).map(address).collect::<Vec<_>>();
        let routes = (0..17)
            .map(|index| {
                ProbeRoute::new(format!("route-{index}.test"), addresses.clone(), Vec::new())
            })
            .collect::<Vec<_>>();

        let plan = EdgeConfigDiscovery::request_plan(&routes).expect("maximum plan is valid");

        assert_eq!(plan.ip_targets.len(), 16);
        assert_eq!(plan.associations.len(), 272);
        assert_eq!(plan.logical_request_count, 400);
        let nonces = plan
            .associations
            .iter()
            .map(|association| association.nonce.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(nonces.len(), 272);
        assert!(nonces.iter().all(|nonce| {
            nonce.len() == 32
                && nonce
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }));
    }

    #[test]
    fn fifty_six_associations_with_sixteen_ips_plan_one_hundred_eighty_four_requests() {
        let routes = (0..16)
            .map(|route_index| {
                let address_count = if route_index < 8 { 4 } else { 3 };
                let addresses = (0..address_count)
                    .map(|offset| address((route_index * 3 + offset) % 16 + 1))
                    .collect();
                ProbeRoute::new(format!("route-{route_index}.test"), addresses, Vec::new())
            })
            .collect::<Vec<_>>();

        let plan = EdgeConfigDiscovery::request_plan(&routes).expect("regression plan is valid");

        assert_eq!(plan.ip_targets.len(), 16);
        assert_eq!(plan.associations.len(), 56);
        assert_eq!(plan.logical_request_count, 184);
    }

    #[test]
    fn request_plan_rejects_budget_overages_before_work_is_created() {
        let too_many_ips = vec![ProbeRoute::new(
            "route.test".to_owned(),
            (1..=17).map(address).collect(),
            Vec::new(),
        )];
        assert_eq!(
            EdgeConfigDiscovery::request_plan(&too_many_ips).err(),
            Some(ProbeStopReason::IpBudget)
        );

        let addresses = (1..=16).map(address).collect::<Vec<_>>();
        let too_many_associations = (0..18)
            .map(|index| {
                ProbeRoute::new(format!("route-{index}.test"), addresses.clone(), Vec::new())
            })
            .collect::<Vec<_>>();
        assert_eq!(
            EdgeConfigDiscovery::request_plan(&too_many_associations).err(),
            Some(ProbeStopReason::RouteAssociationBudget)
        );
    }
}
