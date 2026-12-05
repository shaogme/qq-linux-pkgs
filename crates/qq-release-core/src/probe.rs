mod validation;

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use serde::Serialize;
use serde_json::{Value, from_slice};
use sha2::{Digest, Sha256};

use crate::{PC_CONFIG_URL, ReleaseVersion, SourceSnapshot};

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

struct ProbeMatrixVariant {
    sequence: u8,
    accept_encoding: &'static str,
    cache_mode: ProbeCacheMode,
    nonce_required: bool,
}

impl ProbeMatrixVariant {
    const fn new(
        sequence: u8,
        accept_encoding: &'static str,
        cache_mode: ProbeCacheMode,
        nonce_required: bool,
    ) -> Self {
        Self {
            sequence,
            accept_encoding,
            cache_mode,
            nonce_required,
        }
    }
}

const PROBE_MATRIX: [ProbeMatrixVariant; 9] = [
    ProbeMatrixVariant::new(1, "identity", ProbeCacheMode::Default, false),
    ProbeMatrixVariant::new(2, "identity", ProbeCacheMode::NoCache, false),
    ProbeMatrixVariant::new(3, "gzip", ProbeCacheMode::Default, false),
    ProbeMatrixVariant::new(4, "gzip", ProbeCacheMode::NoCache, false),
    ProbeMatrixVariant::new(5, "br", ProbeCacheMode::Default, false),
    ProbeMatrixVariant::new(6, "br", ProbeCacheMode::NoCache, false),
    ProbeMatrixVariant::new(7, "gzip, deflate, br", ProbeCacheMode::Default, false),
    ProbeMatrixVariant::new(8, "gzip, deflate, br", ProbeCacheMode::NoCache, false),
    ProbeMatrixVariant::new(9, "identity", ProbeCacheMode::NoCache, true),
];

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
    route_host: String,
    connected_ip: Option<IpAddr>,
    matrix_sequence: Option<u8>,
    stage: ProbeStage,
    error_kind: ProbeErrorKind,
    final_status: Option<u16>,
    attempts: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeFailureData {
    pub route_host: String,
    pub connected_ip: Option<IpAddr>,
    pub matrix_sequence: Option<u8>,
    pub stage: ProbeStage,
    pub error_kind: ProbeErrorKind,
    pub final_status: Option<u16>,
    pub attempts: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeObservation {
    observation_id: String,
    route_host: String,
    connected_ip: IpAddr,
    matrix_sequence: u8,
    accept_encoding: String,
    cache_mode: ProbeCacheMode,
    nonce: Option<String>,
    http_status: u16,
    content_encoding: Option<String>,
    compressed_bytes: u64,
    decompressed_bytes: u64,
    version: ReleaseVersion,
    update_date: String,
    sha256: String,
    snapshot: SourceSnapshot,
    #[serde(skip_serializing)]
    raw_json: Value,
    #[serde(skip_serializing)]
    raw_bytes: Vec<u8>,
    response_headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeObservationData {
    pub observation_id: String,
    pub route_host: String,
    pub connected_ip: IpAddr,
    pub matrix_sequence: u8,
    pub accept_encoding: String,
    pub cache_mode: ProbeCacheMode,
    pub nonce: Option<String>,
    pub http_status: u16,
    pub content_encoding: Option<String>,
    pub compressed_bytes: u64,
    pub decompressed_bytes: u64,
    pub sha256: String,
    pub snapshot: SourceSnapshot,
    pub raw_json: Value,
    pub raw_bytes: Vec<u8>,
    pub response_headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeConflict {
    version: ReleaseVersion,
    first_observation_id: String,
    second_observation_id: String,
    first_route_host: String,
    first_connected_ip: IpAddr,
    second_route_host: String,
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
    ConnectionRouteBudget,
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
            route_host: data.route_host,
            connected_ip: data.connected_ip,
            matrix_sequence: data.matrix_sequence,
            stage: data.stage,
            error_kind: data.error_kind,
            final_status: data.final_status,
            attempts: data.attempts,
        }
    }

    pub fn route_host(&self) -> &str {
        &self.route_host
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

impl ProbeObservation {
    pub fn stable_id(route_host: &str, connected_ip: IpAddr, matrix_sequence: u8) -> String {
        let canonical_host = route_host
            .strip_suffix('.')
            .unwrap_or(route_host)
            .to_ascii_lowercase();
        let canonical_ip = match connected_ip {
            IpAddr::V4(address) => IpAddr::V4(address),
            IpAddr::V6(address) => address
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(address)),
        };
        let identity = format!("{canonical_host}\n{canonical_ip}\n{matrix_sequence}");
        format!("{:x}", Sha256::digest(identity.as_bytes()))
    }

    pub fn new(data: ProbeObservationData) -> Self {
        let version = data.snapshot.source_config.version.clone();
        let update_date = data.snapshot.source_config.update_date.clone();
        Self {
            observation_id: data.observation_id,
            route_host: data.route_host,
            connected_ip: data.connected_ip,
            matrix_sequence: data.matrix_sequence,
            accept_encoding: data.accept_encoding,
            cache_mode: data.cache_mode,
            nonce: data.nonce,
            http_status: data.http_status,
            content_encoding: data.content_encoding,
            compressed_bytes: data.compressed_bytes,
            decompressed_bytes: data.decompressed_bytes,
            version,
            update_date,
            sha256: data.sha256,
            snapshot: data.snapshot,
            raw_json: data.raw_json,
            raw_bytes: data.raw_bytes,
            response_headers: data.response_headers,
        }
    }

    fn matrix_metadata_is_valid(&self) -> bool {
        let Some(variant) = PROBE_MATRIX
            .iter()
            .find(|variant| variant.sequence == self.matrix_sequence)
        else {
            return false;
        };
        let nonce_is_valid = match (variant.nonce_required, self.nonce.as_deref()) {
            (false, None) => true,
            (true, Some(value)) => {
                value.len() == 32
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            }
            _ => false,
        };
        let encoding_is_supported = self.content_encoding.as_deref().is_none_or(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "identity" | "gzip" | "deflate" | "br"
            )
        });
        let allowed_headers = [
            "content-type",
            "content-length",
            "age",
            "cache-control",
            "expires",
            "etag",
            "last-modified",
            "vary",
            "via",
            "x-cache",
            "cf-cache-status",
        ];
        let raw_json_matches =
            from_slice::<Value>(&self.raw_bytes).is_ok_and(|value| value == self.raw_json);
        let raw_digest = format!("{:x}", Sha256::digest(&self.raw_bytes));
        self.http_status == 200
            && self.observation_id
                == Self::stable_id(&self.route_host, self.connected_ip, self.matrix_sequence)
            && validation::ProbeEvidenceValidator::is_canonical_hostname(&self.route_host)
            && self.accept_encoding == variant.accept_encoding
            && self.cache_mode == variant.cache_mode
            && nonce_is_valid
            && encoding_is_supported
            && self.decompressed_bytes == self.raw_bytes.len() as u64
            && self.compressed_bytes <= 2 * 1024 * 1024
            && self.decompressed_bytes <= 2 * 1024 * 1024
            && self.compressed_bytes > 0
            && self.decompressed_bytes > 0
            && self.sha256 == raw_digest
            && raw_json_matches
            && self.snapshot.source_config.url == PC_CONFIG_URL
            && self.version == self.snapshot.source_config.version
            && self.update_date == self.snapshot.source_config.update_date
            && self.response_headers.iter().all(|(name, value)| {
                name == &name.to_ascii_lowercase()
                    && allowed_headers.contains(&name.as_str())
                    && value.len() <= 1024
            })
    }

    pub fn observation_id(&self) -> &str {
        &self.observation_id
    }

    pub fn route_host(&self) -> &str {
        &self.route_host
    }

    pub fn connected_ip(&self) -> IpAddr {
        self.connected_ip
    }

    pub fn matrix_sequence(&self) -> u8 {
        self.matrix_sequence
    }

    pub fn accept_encoding(&self) -> &str {
        &self.accept_encoding
    }

    pub fn cache_mode(&self) -> ProbeCacheMode {
        self.cache_mode
    }

    pub fn nonce(&self) -> Option<&str> {
        self.nonce.as_deref()
    }

    pub fn http_status(&self) -> u16 {
        self.http_status
    }

    pub fn content_encoding(&self) -> Option<&str> {
        self.content_encoding.as_deref()
    }

    pub fn compressed_bytes(&self) -> u64 {
        self.compressed_bytes
    }

    pub fn decompressed_bytes(&self) -> u64 {
        self.decompressed_bytes
    }

    pub fn version(&self) -> &ReleaseVersion {
        &self.version
    }

    pub fn update_date(&self) -> &str {
        &self.update_date
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn snapshot(&self) -> &SourceSnapshot {
        &self.snapshot
    }

    pub fn raw_json(&self) -> &Value {
        &self.raw_json
    }

    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw_bytes
    }

    pub fn response_headers(&self) -> &BTreeMap<String, String> {
        &self.response_headers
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
        let connection_routes = self
            .routes
            .iter()
            .map(|route| route.addresses.len())
            .sum::<usize>();
        if self.routes.len() > 17
            || unique_ips.len() > 16
            || connection_routes > 32
            || connection_routes.saturating_mul(9) > 288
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
        let expected = self
            .routes
            .iter()
            .map(|route| route.addresses.len() * 9)
            .sum::<usize>();
        if expected != self.observations.len()
            || self
                .observations
                .iter()
                .map(|observation| observation.observation_id.as_str())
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
                    .nonce
                    .as_ref()
                    .is_none_or(|nonce| nonces.insert(nonce.clone()))
        }) {
            return false;
        }
        self.routes.iter().all(|route| {
            route.addresses.iter().all(|address| {
                (1..=9).all(|sequence| {
                    let expected_id =
                        ProbeObservation::stable_id(route.route_host(), *address, sequence);
                    self.observations
                        .iter()
                        .filter(|observation| {
                            observation.route_host == route.route_host
                                && observation.connected_ip == *address
                                && observation.matrix_sequence == sequence
                                && observation.http_status == 200
                                && observation.observation_id == expected_id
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
                && !self
                    .failures
                    .iter()
                    .any(|failure| failure.severity == ProbeDiagnosticSeverity::Blocking)
                && self.stop_reason.is_none()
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
                .entry(observation.version.clone())
                .or_insert_with(|| observation.snapshot.clone());
        }
        snapshots.into_values().collect()
    }

    fn find_conflicts(observations: &[ProbeObservation]) -> Vec<ProbeConflict> {
        let mut first_by_version: BTreeMap<ReleaseVersion, &ProbeObservation> = BTreeMap::new();
        let mut conflicts = Vec::new();
        for observation in observations {
            match first_by_version.get(&observation.version) {
                Some(first)
                    if first.raw_json != observation.raw_json
                        || first.snapshot != observation.snapshot =>
                {
                    conflicts.push(ProbeConflict {
                        version: observation.version.clone(),
                        first_observation_id: first.observation_id.clone(),
                        second_observation_id: observation.observation_id.clone(),
                        first_route_host: first.route_host.clone(),
                        first_connected_ip: first.connected_ip,
                        second_route_host: observation.route_host.clone(),
                        second_connected_ip: observation.connected_ip,
                        first_sha256: first.sha256.clone(),
                        second_sha256: observation.sha256.clone(),
                    });
                }
                Some(_) => {}
                None => {
                    first_by_version.insert(observation.version.clone(), observation);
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
