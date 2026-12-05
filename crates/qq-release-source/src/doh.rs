mod budget;
mod evidence;
mod provider;
mod routes;
mod wire;

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::Arc,
    time::Duration,
};

use hex::encode;
use qq_release_core::{
    PROBE_PROFILE_ID, PROBE_PROFILE_MAX_ALTERNATE_HOSTS, PROBE_PROFILE_MAX_CANDIDATE_HOSTS,
    PROBE_PROFILE_ROUTE_HOST_SEEDS, PROBE_PROFILE_VERSION, ProbeAddressFamily, ProbeDiagnostic,
    ProbeDiagnosticSeverity, ProbeDnsAttempt, ProbeDnsQueryKey, ProbeDnsResult, ProbeDnsView,
    ProbeFailure, ProbeProviderProfile, ProbeRecordType, ProbeRoute, ProbeRouteInput,
    ProbeRouteSource, ProbeScope, ProbeStopReason,
};
use reqwest::{
    Client, Error as RequestError, Response, StatusCode, Url,
    header::{ACCEPT, CONTENT_TYPE, HeaderMap},
    redirect::Policy,
};
use sha2::{Digest, Sha256};
use tokio::{
    sync::{Mutex, OnceCell, Semaphore},
    time::{Instant, sleep, timeout_at},
};

use self::{
    budget::DohBudget,
    evidence::DohEvidence,
    provider::DohProvider,
    routes::DohRoutes,
    wire::{DnsWire, WireError, WireMessage},
};

#[cfg(test)]
use {
    std::net::{Ipv4Addr, Ipv6Addr},
    wiremock::{Request, Respond, ResponseTemplate},
};

const MAX_DOH_ATTEMPTS: u8 = 3;
const MAX_DOH_RESPONSE_BYTES: usize = 65_535;
const MAX_DOH_CONCURRENCY: usize = 8;
const DOH_TIMEOUT: Duration = Duration::from_secs(30);
const DOH_RETRY_DELAY: Duration = Duration::from_millis(250);

type QueryCache = Arc<Mutex<BTreeMap<ProbeDnsQueryKey, Arc<OnceCell<ProbeDnsView>>>>>;

#[derive(Debug, Default, PartialEq, Eq, thiserror::Error)]
#[error("DoH discovery could not be initialized or its inputs were invalid")]
pub(super) struct DohError;

#[derive(Clone)]
struct ProviderClient {
    profile: DohProvider,
    request_endpoint: Url,
    client: Client,
}

#[derive(Clone)]
pub(super) struct DohResolver {
    providers: Vec<ProviderClient>,
    cache: QueryCache,
    budget: DohBudget,
    semaphore: Arc<Semaphore>,
}

pub(super) struct DohDiscoveryOptions<'a> {
    pub(super) official_host: &'a str,
    pub(super) raw_route_hosts: &'a [String],
    pub(super) address_family: ProbeAddressFamily,
    pub(super) deadline: Instant,
    pub(super) allow_non_global_addresses: bool,
}

struct DohFailedDiscovery {
    address_family: ProbeAddressFamily,
    official_host: String,
    inputs: Vec<ProbeRouteInput>,
    candidates: Vec<String>,
    stop_reason: Option<ProbeStopReason>,
}

#[derive(Clone, Copy)]
enum BodyFailure {
    TooLarge,
    Transport,
    Budget,
    Deadline,
}

struct AttemptBody {
    bytes: Vec<u8>,
    received: u64,
    digest: Option<String>,
    failure: Option<BodyFailure>,
}

struct ConsumedAttempt {
    attempt: ProbeDnsAttempt,
    message: Option<WireMessage>,
    retry: bool,
}

struct DohQueryContext<'a> {
    attempt_number: u8,
    hostname: &'a str,
    record_type: ProbeRecordType,
    deadline: Instant,
}

#[derive(Clone)]
pub(super) struct DohResolution {
    pub(super) scope: ProbeScope,
    pub(super) inputs: Vec<ProbeRouteInput>,
    pub(super) views: Vec<ProbeDnsView>,
    pub(super) routes: Vec<ProbeRoute>,
    pub(super) failures: Vec<ProbeFailure>,
    pub(super) diagnostics: Vec<ProbeDiagnostic>,
    pub(super) stop_reason: Option<ProbeStopReason>,
}

impl DohResolver {
    pub(super) fn new() -> Result<Self, DohError> {
        let providers = DohProvider::defaults()
            .iter()
            .copied()
            .map(|profile| {
                let endpoint = Url::parse(profile.endpoint()).map_err(|_| DohError)?;
                Self::provider_client(profile, endpoint)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_providers(providers)
    }

    #[cfg(test)]
    pub(super) fn new_for_test(endpoint: Url) -> Result<Self, DohError> {
        let providers = DohProvider::defaults()
            .iter()
            .copied()
            .map(|profile| Self::provider_client(profile, endpoint.clone()))
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_providers(providers)
    }

    fn provider_client(profile: DohProvider, endpoint: Url) -> Result<ProviderClient, DohError> {
        if endpoint.host_str().is_none()
            || (endpoint.scheme() != "https" && !cfg!(test))
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.path().is_empty()
        {
            return Err(DohError);
        }
        let client = Client::builder()
            .no_proxy()
            .connect_timeout(DOH_TIMEOUT)
            .timeout(DOH_TIMEOUT)
            .redirect(Policy::none())
            .build()
            .map_err(|_| DohError)?;
        Ok(ProviderClient {
            profile,
            request_endpoint: endpoint,
            client,
        })
    }

    fn from_providers(providers: Vec<ProviderClient>) -> Result<Self, DohError> {
        if providers.len() != DohProvider::defaults().len()
            || !providers
                .iter()
                .map(|provider| provider.profile.provider())
                .eq(DohProvider::defaults()
                    .iter()
                    .map(|provider| provider.provider()))
        {
            return Err(DohError);
        }
        Ok(Self {
            providers,
            cache: Arc::new(Mutex::new(BTreeMap::new())),
            budget: DohBudget::new(),
            semaphore: Arc::new(Semaphore::new(MAX_DOH_CONCURRENCY)),
        })
    }

    pub(super) fn fresh_probe(&self) -> Self {
        Self {
            providers: self.providers.clone(),
            cache: Arc::new(Mutex::new(BTreeMap::new())),
            budget: DohBudget::new(),
            semaphore: Arc::new(Semaphore::new(MAX_DOH_CONCURRENCY)),
        }
    }

    pub(super) fn canonical_hostname(value: &str) -> Option<String> {
        DohRoutes::canonical_hostname(value)
    }

    pub(super) async fn discover(
        &self,
        options: DohDiscoveryOptions<'_>,
    ) -> Result<DohResolution, DohError> {
        let official_host = DohRoutes::canonical_hostname(options.official_host).ok_or(DohError)?;
        let inputs = Self::validate_inputs(options.raw_route_hosts, &official_host)?;
        let mut candidates = BTreeSet::from([official_host.clone()]);
        candidates.extend(PROBE_PROFILE_ROUTE_HOST_SEEDS.map(str::to_owned));
        candidates.extend(inputs.iter().map(|input| input.canonical_name.clone()));
        if candidates.len() > PROBE_PROFILE_MAX_CANDIDATE_HOSTS {
            return Ok(Self::failed_discovery(DohFailedDiscovery {
                address_family: options.address_family,
                official_host,
                inputs,
                candidates: candidates.into_iter().collect(),
                stop_reason: Some(ProbeStopReason::RouteBudget),
            }));
        }

        let mut visited = BTreeSet::new();
        let mut views = Vec::new();
        let mut failures = Vec::new();
        let mut diagnostics = Vec::new();
        let mut route_sources = BTreeMap::<String, BTreeMap<IpAddr, Vec<ProbeRouteSource>>>::new();
        let mut stop_reason = None;

        while let Some(hostname) = candidates
            .iter()
            .find(|host| !visited.contains(*host))
            .cloned()
        {
            visited.insert(hostname.clone());
            for provider in &self.providers {
                for query_spec in provider.profile.query_plan(options.address_family) {
                    let record_type = query_spec.record_type();
                    let view = self
                        .query(provider, &hostname, record_type, options.deadline)
                        .await;
                    let view_failed = view.result == ProbeDnsResult::Failed;
                    if view_failed {
                        if query_spec.required() {
                            failures.push(DohEvidence::dns_failure(
                                &hostname,
                                view.attempts.last().map_or(1, |attempt| attempt.attempt),
                            ));
                        } else {
                            diagnostics.push(DohEvidence::diagnostic(
                                ProbeDiagnosticSeverity::NonBlocking,
                                provider.profile.provider(),
                                &hostname,
                                record_type,
                                view.attempts.last().map_or(1, |attempt| attempt.attempt),
                            ));
                        }
                    }
                    if !view_failed
                        && query_spec.expands_candidates()
                        && let Some(chain) = DohRoutes::cname_chain(&hostname, &view)
                    {
                        for target in chain.targets {
                            if candidates.insert(target)
                                && candidates.len() > PROBE_PROFILE_MAX_CANDIDATE_HOSTS
                            {
                                stop_reason = Some(ProbeStopReason::RouteBudget);
                            }
                        }
                    } else if !view_failed
                        && query_spec.expands_candidates()
                        && DohRoutes::has_answer_cname(&view)
                    {
                        if provider.profile.required() {
                            failures.push(DohEvidence::dns_failure(&hostname, 1));
                        } else {
                            diagnostics.push(DohEvidence::diagnostic(
                                ProbeDiagnosticSeverity::NonBlocking,
                                provider.profile.provider(),
                                &hostname,
                                record_type,
                                1,
                            ));
                        }
                    }
                    if !view_failed && query_spec.selected_address() {
                        match DohRoutes::route_sources(
                            &hostname,
                            &view,
                            options.allow_non_global_addresses,
                        ) {
                            Ok(sources) => {
                                for source in sources {
                                    route_sources
                                        .entry(hostname.clone())
                                        .or_default()
                                        .entry(source.address)
                                        .or_default()
                                        .push(source);
                                }
                            }
                            Err(unsafe_addresses) => {
                                if provider.profile.required() {
                                    failures.push(DohEvidence::dns_failure(&hostname, 1));
                                } else {
                                    diagnostics.push(DohEvidence::diagnostic(
                                        ProbeDiagnosticSeverity::NonBlocking,
                                        provider.profile.provider(),
                                        &hostname,
                                        record_type,
                                        1,
                                    ));
                                }
                                let _ = unsafe_addresses;
                            }
                        }
                    }
                    let view_hit_deadline = view.error_kind.as_deref() == Some("deadline");
                    views.push(view);
                    if candidates.len() > PROBE_PROFILE_MAX_CANDIDATE_HOSTS {
                        break;
                    }
                    if view_hit_deadline {
                        stop_reason = Some(ProbeStopReason::Deadline);
                        break;
                    }
                    if let Some(reason) = self.budget.stop_reason().await {
                        stop_reason = Some(DohEvidence::budget_stop_reason(reason));
                        break;
                    }
                }
                if candidates.len() > PROBE_PROFILE_MAX_CANDIDATE_HOSTS || stop_reason.is_some() {
                    break;
                }
            }
            if candidates.len() > PROBE_PROFILE_MAX_CANDIDATE_HOSTS || stop_reason.is_some() {
                break;
            }
        }

        let routes = route_sources
            .into_iter()
            .map(|(route_host, addresses)| {
                let mut addresses = addresses.into_iter().collect::<Vec<_>>();
                addresses.sort_by_key(|(address, _)| *address);
                let route_addresses = addresses
                    .iter()
                    .map(|(address, _)| *address)
                    .collect::<Vec<_>>();
                let sources = addresses
                    .into_iter()
                    .flat_map(|(_, mut sources)| {
                        sources.sort_by(|left, right| {
                            left.provider
                                .cmp(&right.provider)
                                .then_with(|| left.address_view_id.cmp(&right.address_view_id))
                                .then_with(|| left.address_record_id.cmp(&right.address_record_id))
                        });
                        sources
                    })
                    .collect();
                ProbeRoute::new(route_host, route_addresses, sources)
            })
            .collect();
        views.sort_by(|left, right| {
            left.provider
                .cmp(&right.provider)
                .then_with(|| left.query_name.cmp(&right.query_name))
                .then_with(|| left.record_type.cmp(&right.record_type))
        });
        let scope = Self::scope(
            options.address_family,
            &official_host,
            options.raw_route_hosts.len(),
            &candidates,
        );
        Ok(DohResolution {
            scope,
            inputs,
            views,
            routes,
            failures,
            diagnostics,
            stop_reason,
        })
    }

    async fn query(
        &self,
        provider: &ProviderClient,
        hostname: &str,
        record_type: ProbeRecordType,
        deadline: Instant,
    ) -> ProbeDnsView {
        let key = ProbeDnsQueryKey {
            provider: provider.profile.provider(),
            query_name: hostname.to_owned(),
            record_type,
        };
        let cell = {
            let mut cache = self.cache.lock().await;
            Arc::clone(
                cache
                    .entry(key)
                    .or_insert_with(|| Arc::new(OnceCell::new())),
            )
        };
        cell.get_or_init(|| self.query_uncached(provider, hostname, record_type, deadline))
            .await
            .clone()
    }

    async fn query_uncached(
        &self,
        provider: &ProviderClient,
        hostname: &str,
        record_type: ProbeRecordType,
        deadline: Instant,
    ) -> ProbeDnsView {
        let provider_id = provider.profile.provider();
        let mut view = DohEvidence::empty_view(provider.profile, hostname, record_type);
        if !self
            .budget
            .register_query(provider_id, hostname, record_type)
            .await
        {
            return view;
        }
        let request_body = match DnsWire::query(hostname, record_type) {
            Ok(body) => body,
            Err(error) => {
                view.error_kind = Some(DohEvidence::wire_error_name(error).to_owned());
                return view;
            }
        };
        let _permit = match timeout_at(deadline, self.semaphore.acquire()).await {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => {
                view.error_kind = Some("concurrency_limit".to_owned());
                return view;
            }
            Err(_) => {
                view.error_kind = Some("deadline".to_owned());
                view.attempts.push(Self::deadline_attempt(1));
                return view;
            }
        };
        let mut attempts = Vec::new();
        for attempt_number in 1..=MAX_DOH_ATTEMPTS {
            let send = provider
                .client
                .post(provider.request_endpoint.clone())
                .header(CONTENT_TYPE, "application/dns-message")
                .header(ACCEPT, "application/dns-message")
                .body(request_body.clone())
                .send();
            let response = match timeout_at(deadline, send).await {
                Ok(response) => response,
                Err(_) => {
                    attempts.push(Self::deadline_attempt(attempt_number));
                    view.error_kind = Some("deadline".to_owned());
                    break;
                }
            };
            let consumed = match response {
                Ok(response) => {
                    self.consume_response(
                        response,
                        DohQueryContext {
                            attempt_number,
                            hostname,
                            record_type,
                            deadline,
                        },
                    )
                    .await
                }
                Err(error) => ConsumedAttempt {
                    attempt: Self::transport_attempt(attempt_number, &error),
                    message: None,
                    retry: Self::is_retryable_transport(&error),
                },
            };
            let attempt_error = consumed.attempt.error_kind.clone();
            attempts.push(consumed.attempt);
            if let Some(message) = consumed.message {
                view.id = DohEvidence::view_id(provider_id, hostname, record_type);
                view.result = if message.rcode == 3 {
                    ProbeDnsResult::NameError
                } else if DohEvidence::has_matching_answer(&message, record_type) {
                    ProbeDnsResult::Positive
                } else {
                    ProbeDnsResult::NoData
                };
                view.dns_id = Some(message.id);
                view.flags = Some(message.flags);
                view.rcode = Some(message.rcode);
                view.attempts = attempts;
                view.records = message
                    .records
                    .into_iter()
                    .map(DohEvidence::core_record)
                    .collect();
                view.error_kind = None;
                view.response_sha256 = view
                    .attempts
                    .last()
                    .and_then(|result| result.response_sha256.clone());
                return view;
            }
            view.error_kind = attempt_error;
            if !consumed.retry || attempt_number == MAX_DOH_ATTEMPTS {
                break;
            }
            let delay = DOH_RETRY_DELAY * 2_u32.pow(u32::from(attempt_number - 1));
            if timeout_at(deadline, sleep(delay)).await.is_err() {
                view.error_kind = Some("deadline".to_owned());
                break;
            }
        }
        view.attempts = attempts;
        view
    }

    async fn consume_response(
        &self,
        response: Response,
        context: DohQueryContext<'_>,
    ) -> ConsumedAttempt {
        let DohQueryContext {
            attempt_number,
            hostname,
            record_type,
            deadline,
        } = context;
        let status = response.status();
        let content_type = Self::single_header(response.headers(), "content-type");
        let content_type_is_valid = content_type
            .as_ref()
            .is_ok_and(|value| value.as_deref().is_some_and(Self::is_dns_content_type));
        let content_encoding = Self::single_header(response.headers(), "content-encoding");
        let content_encoding_is_valid = content_encoding.as_ref().is_ok_and(|value| {
            value
                .as_deref()
                .is_none_or(|value| value.eq_ignore_ascii_case("identity"))
        });
        let declared_length = Self::declared_content_length(response.headers());
        if declared_length
            .as_ref()
            .is_ok_and(|length| length.is_some_and(|length| length > MAX_DOH_RESPONSE_BYTES as u64))
        {
            return ConsumedAttempt {
                attempt: ProbeDnsAttempt {
                    attempt: attempt_number,
                    http_status: Some(status.as_u16()),
                    received_bytes: 0,
                    response_sha256: None,
                    error_kind: Some("response_too_large".to_owned()),
                },
                message: None,
                retry: false,
            };
        }
        let body = self.read_response_body(response, deadline).await;
        let failure_name = body.failure.map(Self::body_failure_name);
        let mut attempt = ProbeDnsAttempt {
            attempt: attempt_number,
            http_status: Some(status.as_u16()),
            received_bytes: body.received,
            response_sha256: body.digest,
            error_kind: failure_name.map(str::to_owned),
        };
        if let Some(failure) = body.failure {
            return ConsumedAttempt {
                attempt,
                message: None,
                retry: matches!(failure, BodyFailure::Transport),
            };
        }
        if status != StatusCode::OK {
            attempt.error_kind = Some("http_status".to_owned());
            return ConsumedAttempt {
                attempt,
                message: None,
                retry: Self::is_retryable_status(status),
            };
        }
        if !content_type_is_valid || !content_encoding_is_valid {
            attempt.error_kind = Some(
                if content_type_is_valid {
                    "content_encoding"
                } else {
                    "content_type"
                }
                .to_owned(),
            );
            return ConsumedAttempt {
                attempt,
                message: None,
                retry: false,
            };
        }
        if declared_length.is_err()
            || declared_length
                .as_ref()
                .is_ok_and(|length| length.is_some_and(|length| length != body.received))
        {
            attempt.error_kind = Some("content_length".to_owned());
            return ConsumedAttempt {
                attempt,
                message: None,
                retry: false,
            };
        }
        match DnsWire::response(&body.bytes, hostname, record_type) {
            Ok(message) => ConsumedAttempt {
                attempt,
                message: Some(message),
                retry: false,
            },
            Err(error) => {
                attempt.error_kind = Some(DohEvidence::wire_error_name(error).to_owned());
                ConsumedAttempt {
                    attempt,
                    message: None,
                    retry: error == WireError::ServerFailure,
                }
            }
        }
    }

    async fn read_response_body(&self, mut response: Response, deadline: Instant) -> AttemptBody {
        let mut bytes = Vec::new();
        let mut received = 0_u64;
        loop {
            match timeout_at(deadline, response.chunk()).await {
                Ok(Ok(Some(chunk))) => {
                    received = received.saturating_add(chunk.len() as u64);
                    if !self.budget.add_response_bytes(chunk.len()).await {
                        return AttemptBody {
                            bytes,
                            received,
                            digest: None,
                            failure: Some(BodyFailure::Budget),
                        };
                    }
                    if received > MAX_DOH_RESPONSE_BYTES as u64 {
                        return AttemptBody {
                            bytes,
                            received,
                            digest: None,
                            failure: Some(BodyFailure::TooLarge),
                        };
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(Ok(None)) => {
                    let digest = (!bytes.is_empty()).then(|| encode(Sha256::digest(&bytes)));
                    return AttemptBody {
                        bytes,
                        received,
                        digest,
                        failure: None,
                    };
                }
                Ok(Err(_)) => {
                    let digest = (!bytes.is_empty()).then(|| encode(Sha256::digest(&bytes)));
                    return AttemptBody {
                        bytes,
                        received,
                        digest,
                        failure: Some(BodyFailure::Transport),
                    };
                }
                Err(_) => {
                    let digest = (!bytes.is_empty()).then(|| encode(Sha256::digest(&bytes)));
                    return AttemptBody {
                        bytes,
                        received,
                        digest,
                        failure: Some(BodyFailure::Deadline),
                    };
                }
            }
        }
    }

    fn validate_inputs(
        raw_values: &[String],
        official_host: &str,
    ) -> Result<Vec<ProbeRouteInput>, DohError> {
        let mut first_index = BTreeMap::new();
        let inputs = raw_values
            .iter()
            .enumerate()
            .map(|(index, raw_value)| {
                let canonical_name = Self::canonical_hostname(raw_value).ok_or(DohError)?;
                let duplicate_of = first_index.get(&canonical_name).copied();
                first_index.entry(canonical_name.clone()).or_insert(index);
                Ok(ProbeRouteInput {
                    raw_value: raw_value.clone(),
                    canonical_name,
                    duplicate_of,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut alternate_hosts = first_index
            .keys()
            .filter(|hostname| hostname.as_str() != official_host)
            .cloned()
            .collect::<BTreeSet<_>>();
        alternate_hosts.extend(PROBE_PROFILE_ROUTE_HOST_SEEDS.map(str::to_owned));
        if alternate_hosts.len() > PROBE_PROFILE_MAX_ALTERNATE_HOSTS {
            return Err(DohError);
        }
        Ok(inputs)
    }

    fn scope(
        address_family: ProbeAddressFamily,
        official_host: &str,
        route_host_input_count: usize,
        candidates: &BTreeSet<String>,
    ) -> ProbeScope {
        let mut expected_queries = Vec::new();
        for provider in DohProvider::defaults() {
            for query_name in candidates {
                for query in provider.query_plan(address_family) {
                    expected_queries.push(ProbeDnsQueryKey {
                        provider: provider.provider(),
                        query_name: query_name.clone(),
                        record_type: query.record_type(),
                    });
                }
            }
        }
        ProbeScope {
            provider_profile: ProbeProviderProfile {
                id: PROBE_PROFILE_ID.to_owned(),
                version: PROBE_PROFILE_VERSION,
            },
            address_family,
            budget_version: 1,
            official_host: official_host.to_owned(),
            route_host_input_count,
            candidate_hosts: candidates.iter().cloned().collect(),
            expected_queries,
        }
    }

    fn failed_discovery(data: DohFailedDiscovery) -> DohResolution {
        let candidates = data.candidates.into_iter().collect::<BTreeSet<_>>();
        DohResolution {
            scope: Self::scope(
                data.address_family,
                &data.official_host,
                data.inputs.len(),
                &candidates,
            ),
            inputs: data.inputs,
            views: Vec::new(),
            routes: Vec::new(),
            failures: Vec::new(),
            diagnostics: Vec::new(),
            stop_reason: data.stop_reason,
        }
    }

    fn is_dns_content_type(value: &str) -> bool {
        value.split(';').next().is_some_and(|media_type| {
            media_type
                .trim()
                .eq_ignore_ascii_case("application/dns-message")
        })
    }

    fn single_header(headers: &HeaderMap, name: &'static str) -> Result<Option<String>, ()> {
        let values = headers.get_all(name).iter().collect::<Vec<_>>();
        match values.as_slice() {
            [] => Ok(None),
            [value] => value
                .to_str()
                .map(|value| Some(value.to_owned()))
                .map_err(|_| ()),
            _ => Err(()),
        }
    }

    fn declared_content_length(headers: &HeaderMap) -> Result<Option<u64>, ()> {
        Self::single_header(headers, "content-length")?
            .map(|value| value.parse::<u64>().map_err(|_| ()))
            .transpose()
    }

    fn deadline_attempt(attempt: u8) -> ProbeDnsAttempt {
        ProbeDnsAttempt {
            attempt,
            http_status: None,
            received_bytes: 0,
            response_sha256: None,
            error_kind: Some("deadline".to_owned()),
        }
    }

    fn transport_attempt(attempt: u8, error: &RequestError) -> ProbeDnsAttempt {
        ProbeDnsAttempt {
            attempt,
            http_status: None,
            received_bytes: 0,
            response_sha256: None,
            error_kind: Some(if Self::is_retryable_transport(error) {
                "transport".to_owned()
            } else {
                "request_failed".to_owned()
            }),
        }
    }

    fn is_retryable_transport(error: &RequestError) -> bool {
        error.is_timeout() || error.is_connect()
    }

    fn is_retryable_status(status: StatusCode) -> bool {
        status.is_server_error() || matches!(status.as_u16(), 408 | 425 | 429)
    }

    fn body_failure_name(failure: BodyFailure) -> &'static str {
        match failure {
            BodyFailure::TooLarge => "response_too_large",
            BodyFailure::Transport => "response_read_failed",
            BodyFailure::Budget => "response_budget",
            BodyFailure::Deadline => "deadline",
        }
    }
}

#[cfg(test)]
pub(super) struct TestDohResponder {
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
}

#[cfg(test)]
impl TestDohResponder {
    pub(super) fn with_addresses(ipv4: Option<Ipv4Addr>, ipv6: Option<Ipv6Addr>) -> Self {
        Self { ipv4, ipv6 }
    }
}

#[cfg(test)]
impl Respond for TestDohResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let Some(body) = DnsWire::test_reply(
            &request.body,
            self.ipv4,
            self.ipv6,
            &PROBE_PROFILE_ROUTE_HOST_SEEDS,
        ) else {
            return ResponseTemplate::new(400);
        };
        ResponseTemplate::new(200)
            .insert_header(CONTENT_TYPE.as_str(), "application/dns-message")
            .set_body_bytes(body)
    }
}
