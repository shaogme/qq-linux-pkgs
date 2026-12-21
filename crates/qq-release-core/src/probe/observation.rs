use std::{collections::BTreeMap, net::IpAddr};

use serde::Serialize;
use serde_json::{Value, from_slice};
use sha2::{Digest, Sha256};

use crate::{
    PC_CONFIG_URL, PROBE_SHARED_MATRIX_VARIANTS, ProbeCacheMode, ReleaseVersion, SourceSnapshot,
    probe::validation::ProbeEvidenceValidator,
};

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
#[serde(deny_unknown_fields)]
pub struct ProbeObservation {
    observation_id: String,
    route_hosts: Vec<String>,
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
    pub route_hosts: Vec<String>,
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

impl ProbeObservation {
    pub fn stable_id(route_hosts: &[String], connected_ip: IpAddr, matrix_sequence: u8) -> String {
        let canonical_ip = match connected_ip {
            IpAddr::V4(address) => IpAddr::V4(address),
            IpAddr::V6(address) => address
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(address)),
        };
        let mut digest = Sha256::new();
        let identity_kind = if matrix_sequence <= PROBE_SHARED_MATRIX_VARIANTS as u8 {
            b"ip".as_slice()
        } else {
            b"route_ip".as_slice()
        };
        digest.update((identity_kind.len() as u64).to_be_bytes());
        digest.update(identity_kind);
        let ip_text = canonical_ip.to_string();
        digest.update((ip_text.len() as u64).to_be_bytes());
        digest.update(ip_text.as_bytes());
        digest.update([matrix_sequence]);
        if matrix_sequence > PROBE_SHARED_MATRIX_VARIANTS as u8 {
            digest.update((route_hosts.len() as u64).to_be_bytes());
            for route_host in route_hosts {
                let canonical_host = route_host
                    .strip_suffix('.')
                    .unwrap_or(route_host)
                    .to_ascii_lowercase();
                digest.update((canonical_host.len() as u64).to_be_bytes());
                digest.update(canonical_host.as_bytes());
            }
        }
        format!("{:x}", digest.finalize())
    }

    pub fn new(data: ProbeObservationData) -> Self {
        let version = data.snapshot.source_config.version.clone();
        let update_date = data.snapshot.source_config.update_date.clone();
        Self {
            observation_id: data.observation_id,
            route_hosts: data.route_hosts,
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

    pub(super) fn matrix_metadata_is_valid(&self) -> bool {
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
        let routes_are_canonical = !self.route_hosts.is_empty()
            && self.route_hosts.windows(2).all(|pair| pair[0] < pair[1])
            && self
                .route_hosts
                .iter()
                .all(|host| ProbeEvidenceValidator::is_canonical_hostname(host))
            && (self.matrix_sequence != 9 || self.route_hosts.len() == 1);
        self.http_status == 200
            && self.observation_id
                == Self::stable_id(&self.route_hosts, self.connected_ip, self.matrix_sequence)
            && routes_are_canonical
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

    pub fn route_hosts(&self) -> &[String] {
        &self.route_hosts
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
