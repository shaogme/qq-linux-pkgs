mod observation;
mod validation;

pub use observation::{ProbeObservation, ProbeObservationData};

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use crate::{
    PROBE_MAX_IPS, PROBE_MAX_LOGICAL_HTTP_REQUESTS, PROBE_MAX_ROUTE_ASSOCIATIONS,
    PROBE_NONCE_VARIANTS_PER_ASSOCIATION, PROBE_PROFILE_MAX_CANDIDATE_HOSTS,
    PROBE_SHARED_MATRIX_VARIANTS, ReleaseVersion, SourceSnapshot,
};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeProvider {
    Cloudflare,
    Google,
    AdGuard,
    DnsPod,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeRecordType {
    A,
    Aaaa,
    Cname,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeAddressFamily {
    Ipv4,
    Ipv6,
    Dual,
}

impl ProbeAddressFamily {
    pub fn is_global_unicast_address(address: IpAddr) -> bool {
        validation::ProbeEvidenceValidator::is_global_unicast(address)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeProviderProfile {
    pub id: String,
    pub version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeDnsQueryKey {
    pub provider: ProbeProvider,
    pub query_name: String,
    pub record_type: ProbeRecordType,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeDnsRecord {
    pub id: String,
    pub owner: String,
    pub section: String,
    pub record_type: u16,
    pub class: u16,
    pub data: String,
    pub ttl: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeDnsResult {
    Positive,
    NoData,
    NameError,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeDnsAttempt {
    pub attempt: u8,
    pub http_status: Option<u16>,
    pub received_bytes: u64,
    pub response_sha256: Option<String>,
    pub error_kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeDnsView {
    pub id: String,
    pub provider: ProbeProvider,
    pub endpoint: String,
    pub query_name: String,
    pub record_type: ProbeRecordType,
    pub result: ProbeDnsResult,
    pub dns_id: Option<u16>,
    pub flags: Option<u16>,
    pub rcode: Option<u8>,
    pub attempts: Vec<ProbeDnsAttempt>,
    pub records: Vec<ProbeDnsRecord>,
    pub response_sha256: Option<String>,
    pub error_kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeDnsSourceLink {
    pub view_id: String,
    pub record_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeRouteSource {
    pub provider: ProbeProvider,
    pub route_host: String,
    pub address: IpAddr,
    pub record_type: ProbeRecordType,
    pub address_view_id: String,
    pub address_record_id: String,
    pub cname_links: Vec<ProbeDnsSourceLink>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeScope {
    pub provider_profile: ProbeProviderProfile,
    pub address_family: ProbeAddressFamily,
    pub budget_version: u32,
    pub official_host: String,
    pub route_host_input_count: usize,
    pub candidate_hosts: Vec<String>,
    pub expected_queries: Vec<ProbeDnsQueryKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeRouteInput {
    pub raw_value: String,
    pub canonical_name: String,
    pub duplicate_of: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeRoute {
    route_host: String,
    addresses: Vec<IpAddr>,
    sources: Vec<ProbeRouteSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeCacheMode {
    Default,
    NoCache,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStage {
    Dns,
    Http,
    Decode,
    Validate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeErrorKind {
    ResolutionFailed,
    RequestFailed,
    HttpStatus,
    InvalidEncoding,
    ResponseTooLarge,
    InvalidJson,
    InvalidPcConfig,
    UnsafeAddress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeDiagnosticSeverity {
    Blocking,
    NonBlocking,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeDiagnostic {
    pub severity: ProbeDiagnosticSeverity,
    pub provider: Option<ProbeProvider>,
    pub query_name: Option<String>,
    pub record_type: Option<ProbeRecordType>,
    pub error_kind: ProbeErrorKind,
    pub attempts: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeFailure {
    severity: ProbeDiagnosticSeverity,
    route_hosts: Vec<String>,
    connected_ip: Option<IpAddr>,
    matrix_sequence: Option<u8>,
    stage: ProbeStage,
    error_kind: ProbeErrorKind,
    final_status: Option<u16>,
    attempts: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeFailureData {
    pub route_hosts: Vec<String>,
    pub connected_ip: Option<IpAddr>,
    pub matrix_sequence: Option<u8>,
    pub stage: ProbeStage,
    pub error_kind: ProbeErrorKind,
    pub final_status: Option<u16>,
    pub attempts: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeConflict {
    version: ReleaseVersion,
    first_observation_id: String,
    second_observation_id: String,
    first_route_hosts: Vec<String>,
    first_connected_ip: IpAddr,
    second_route_hosts: Vec<String>,
    second_connected_ip: IpAddr,
    first_sha256: String,
    second_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStopReason {
    DnsQueryBudget,
    DnsResponseByteBudget,
    RouteBudget,
    IpBudget,
    RouteAssociationBudget,
    LogicalRequestBudget,
    CompressedBatchBudget,
    DecompressedBatchBudget,
    Deadline,
    RandomGeneration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeBatch {
    scope: Option<ProbeScope>,
    #[serde(skip)]
    dns_stop_reason: Option<ProbeStopReason>,
    inputs: Vec<ProbeRouteInput>,
    dns_views: Vec<ProbeDnsView>,
    routes: Vec<ProbeRoute>,
    observations: Vec<ProbeObservation>,
    failures: Vec<ProbeFailure>,
    diagnostics: Vec<ProbeDiagnostic>,
    conflicts: Vec<ProbeConflict>,
    stop_reason: Option<ProbeStopReason>,
}

impl ProbeRoute {
    pub fn new(route_host: String, addresses: Vec<IpAddr>, sources: Vec<ProbeRouteSource>) -> Self {
        Self {
            route_host,
            addresses,
            sources,
        }
    }

    pub fn route_host(&self) -> &str {
        &self.route_host
    }

    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    pub fn sources(&self) -> &[ProbeRouteSource] {
        &self.sources
    }
}

impl ProbeFailure {
    pub fn new(data: ProbeFailureData) -> Self {
        Self {
            severity: ProbeDiagnosticSeverity::Blocking,
            route_hosts: data.route_hosts,
            connected_ip: data.connected_ip,
            matrix_sequence: data.matrix_sequence,
            stage: data.stage,
            error_kind: data.error_kind,
            final_status: data.final_status,
            attempts: data.attempts,
        }
    }

    pub fn route_hosts(&self) -> &[String] {
        &self.route_hosts
    }

    pub fn severity(&self) -> ProbeDiagnosticSeverity {
        self.severity
    }

    pub fn connected_ip(&self) -> Option<IpAddr> {
        self.connected_ip
    }

    pub fn matrix_sequence(&self) -> Option<u8> {
        self.matrix_sequence
    }

    pub fn stage(&self) -> &ProbeStage {
        &self.stage
    }

    pub fn error_kind(&self) -> &ProbeErrorKind {
        &self.error_kind
    }

    pub fn final_status(&self) -> Option<u16> {
        self.final_status
    }

    pub fn attempts(&self) -> u8 {
        self.attempts
    }
}

impl ProbeConflict {
    pub fn version(&self) -> &ReleaseVersion {
        &self.version
    }

    pub fn first_observation_id(&self) -> &str {
        &self.first_observation_id
    }

    pub fn second_observation_id(&self) -> &str {
        &self.second_observation_id
    }

    pub fn first_route_hosts(&self) -> &[String] {
        &self.first_route_hosts
    }

    pub fn second_route_hosts(&self) -> &[String] {
        &self.second_route_hosts
    }

    pub fn first_sha256(&self) -> &str {
        &self.first_sha256
    }

    pub fn second_sha256(&self) -> &str {
        &self.second_sha256
    }
}

impl ProbeBatch {
    pub fn new(
        routes: Vec<ProbeRoute>,
        observations: Vec<ProbeObservation>,
        failures: Vec<ProbeFailure>,
        stop_reason: Option<ProbeStopReason>,
    ) -> Self {
        let conflicts = Self::find_conflicts(&observations);
        Self {
            scope: None,
            dns_stop_reason: None,
            inputs: Vec::new(),
            dns_views: Vec::new(),
            routes,
            observations,
            failures,
            diagnostics: Vec::new(),
            conflicts,
            stop_reason,
        }
    }

    pub fn with_dns_evidence(
        mut self,
        scope: ProbeScope,
        inputs: Vec<ProbeRouteInput>,
        dns_views: Vec<ProbeDnsView>,
        diagnostics: Vec<ProbeDiagnostic>,
    ) -> Self {
        self.scope = Some(scope);
        self.inputs = inputs;
        self.dns_views = dns_views;
        self.diagnostics = diagnostics;
        self
    }

    pub fn with_dns_stop_reason(mut self, stop_reason: Option<ProbeStopReason>) -> Self {
        self.dns_stop_reason = stop_reason;
        self
    }

    pub fn scope(&self) -> Option<&ProbeScope> {
        self.scope.as_ref()
    }

    pub fn inputs(&self) -> &[ProbeRouteInput] {
        &self.inputs
    }

    pub fn dns_views(&self) -> &[ProbeDnsView] {
        &self.dns_views
    }

    pub fn diagnostics(&self) -> &[ProbeDiagnostic] {
        &self.diagnostics
    }

    pub fn routes(&self) -> &[ProbeRoute] {
        &self.routes
    }

    pub fn observations(&self) -> &[ProbeObservation] {
        &self.observations
    }

    pub fn failures(&self) -> &[ProbeFailure] {
        &self.failures
    }

    pub fn conflicts(&self) -> &[ProbeConflict] {
        &self.conflicts
    }

    pub fn stop_reason(&self) -> Option<ProbeStopReason> {
        self.stop_reason
    }

    pub fn is_complete(&self) -> bool {
        let Some(scope) = self.scope.as_ref() else {
            return false;
        };
        if self.routes.is_empty()
            || self
                .failures
                .iter()
                .any(|failure| failure.severity == ProbeDiagnosticSeverity::Blocking)
            || !self.conflicts.is_empty()
            || self.stop_reason.is_some()
            || self
                .routes
                .iter()
                .any(|route| route.addresses.is_empty() || route.sources.is_empty())
            || self
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.severity == ProbeDiagnosticSeverity::Blocking)
        {
            return false;
        }
        let unique_ips = self
            .routes
            .iter()
            .flat_map(|route| route.addresses.iter().copied())
            .collect::<BTreeSet<_>>();
        let route_association_count = self.routes.iter().try_fold(0_usize, |total, route| {
            total.checked_add(route.addresses.len())
        });
        let Some(route_association_count) = route_association_count else {
            return false;
        };
        let Some(expected) = unique_ips
            .len()
            .checked_mul(PROBE_SHARED_MATRIX_VARIANTS)
            .and_then(|shared| {
                route_association_count
                    .checked_mul(PROBE_NONCE_VARIANTS_PER_ASSOCIATION)
                    .and_then(|nonce| shared.checked_add(nonce))
            })
        else {
            return false;
        };
        if self.routes.len() > PROBE_PROFILE_MAX_CANDIDATE_HOSTS
            || unique_ips.len() > PROBE_MAX_IPS
            || route_association_count > PROBE_MAX_ROUTE_ASSOCIATIONS
            || expected > PROBE_MAX_LOGICAL_HTTP_REQUESTS
        {
            return false;
        }
        if !validation::ProbeEvidenceValidator::validate(
            scope,
            &self.inputs,
            &self.dns_views,
            &self.routes,
            &self.diagnostics,
        ) {
            return false;
        }
        if expected != self.observations.len()
            || self
                .observations
                .iter()
                .map(ProbeObservation::observation_id)
                .collect::<BTreeSet<_>>()
                .len()
                != expected
        {
            return false;
        }
        let compressed_total = self
            .observations
            .iter()
            .map(ProbeObservation::compressed_bytes)
            .fold(0_u64, u64::saturating_add);
        let decompressed_total = self
            .observations
            .iter()
            .map(ProbeObservation::decompressed_bytes)
            .fold(0_u64, u64::saturating_add);
        if compressed_total > 64 * 1024 * 1024 || decompressed_total > 64 * 1024 * 1024 {
            return false;
        }
        let mut nonces = BTreeSet::new();
        if !self.observations.iter().all(|observation| {
            observation.matrix_metadata_is_valid()
                && observation
                    .nonce()
                    .is_none_or(|nonce| nonces.insert(nonce.to_owned()))
        }) {
            return false;
        }
        unique_ips.iter().all(|address| {
            let expected_hosts = self
                .routes
                .iter()
                .filter(|route| route.addresses.contains(address))
                .map(|route| route.route_host.clone())
                .collect::<Vec<_>>();
            (1..=PROBE_SHARED_MATRIX_VARIANTS as u8).all(|sequence| {
                self.observations
                    .iter()
                    .filter(|observation| {
                        observation.connected_ip() == *address
                            && observation.matrix_sequence() == sequence
                            && observation.route_hosts() == expected_hosts
                    })
                    .count()
                    == 1
            })
        }) && self.routes.iter().all(|route| {
            route.addresses.iter().all(|address| {
                let expected_hosts = vec![route.route_host.clone()];
                (PROBE_SHARED_MATRIX_VARIANTS as u8 + 1..=9).all(|sequence| {
                    self.observations
                        .iter()
                        .filter(|observation| {
                            observation.route_hosts() == expected_hosts
                                && observation.connected_ip() == *address
                                && observation.matrix_sequence() == sequence
                        })
                        .count()
                        == 1
                })
            })
        })
    }

    pub fn dns_is_complete(&self) -> bool {
        self.scope.as_ref().is_some_and(|scope| {
            !self.routes.is_empty()
                && !self.failures.iter().any(|failure| {
                    failure.severity == ProbeDiagnosticSeverity::Blocking
                        && failure.stage == ProbeStage::Dns
                })
                && self.dns_stop_reason.is_none()
                && !self
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.severity == ProbeDiagnosticSeverity::Blocking)
                && validation::ProbeEvidenceValidator::validate(
                    scope,
                    &self.inputs,
                    &self.dns_views,
                    &self.routes,
                    &self.diagnostics,
                )
        })
    }

    pub fn snapshots(&self) -> Vec<SourceSnapshot> {
        let mut snapshots = BTreeMap::new();
        for observation in &self.observations {
            snapshots
                .entry(observation.version().clone())
                .or_insert_with(|| observation.snapshot().clone());
        }
        snapshots.into_values().collect()
    }

    fn find_conflicts(observations: &[ProbeObservation]) -> Vec<ProbeConflict> {
        let mut first_by_version: BTreeMap<ReleaseVersion, &ProbeObservation> = BTreeMap::new();
        let mut conflicts = Vec::new();
        for observation in observations {
            match first_by_version.get(observation.version()) {
                Some(first)
                    if first.raw_json() != observation.raw_json()
                        || first.snapshot() != observation.snapshot() =>
                {
                    conflicts.push(ProbeConflict {
                        version: observation.version().clone(),
                        first_observation_id: first.observation_id().to_owned(),
                        second_observation_id: observation.observation_id().to_owned(),
                        first_route_hosts: first.route_hosts().to_vec(),
                        first_connected_ip: first.connected_ip(),
                        second_route_hosts: observation.route_hosts().to_vec(),
                        second_connected_ip: observation.connected_ip(),
                        first_sha256: first.sha256().to_owned(),
                        second_sha256: observation.sha256().to_owned(),
                    });
                }
                Some(_) => {}
                None => {
                    first_by_version.insert(observation.version().clone(), observation);
                }
            }
        }
        conflicts
    }
}

impl ProbeProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::Google => "google",
            Self::AdGuard => "adguard",
            Self::DnsPod => "dnspod",
        }
    }
}

impl ProbeRecordType {
    pub fn number(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Cname => 5,
            Self::Aaaa => 28,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::Aaaa => "aaaa",
            Self::Cname => "cname",
        }
    }
}
