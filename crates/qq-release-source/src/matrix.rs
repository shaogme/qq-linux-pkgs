use std::{
    collections::BTreeMap,
    io::{Cursor, Read},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use brotli::Decompressor;
use flate2::read::{GzDecoder, ZlibDecoder};
use hex::encode;
use reqwest::{
    Client, Response, StatusCode, Url,
    header::{ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, HeaderMap},
    redirect::Policy,
};
use serde_json::{Value, from_slice};
use sha2::{Digest, Sha256};
use tokio::{
    sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc},
    time::{Instant, sleep, timeout_at},
};

use qq_release_core::{
    ProbeCacheMode, ProbeErrorKind, ProbeFailure, ProbeFailureData, ProbeObservation,
    ProbeObservationData, ProbeStage, ProbeStopReason, ProgressEventFactory, ProgressEventKind,
    ProgressFailureKind, ProgressHandle, ProgressOperation,
};

use crate::{SourceError, discovery::PcConfigParser, duplicate_json::DuplicateKeyGuard};

#[cfg(test)]
use {
    brotli::CompressorWriter,
    flate2::{
        Compression,
        write::{GzEncoder, ZlibEncoder},
    },
    reqwest::{Certificate, header::HeaderValue},
    std::io::Write,
};

const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_BATCH_BYTES: u64 = 64 * 1024 * 1024;
const MAX_JSON_NODES: usize = 100_000;
const MAX_JSON_DEPTH: usize = 64;
const MAX_ATTEMPTS: u8 = 3;
const MAX_ROUTE_CONCURRENCY: usize = 8;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RETRY_DELAY: Duration = Duration::from_millis(250);

#[derive(Clone, Copy)]
pub(super) enum ProbeWorkKind {
    IpTarget,
    RouteAssociation,
}

pub(super) enum ProbeEvent {
    Observation(Box<ProbeObservation>),
    Failure(ProbeFailure),
    WorkFinished(ProbeWorkKind),
}

#[derive(Clone)]
pub(super) struct ProbeResourceBudget {
    compressed: Arc<AtomicU64>,
    decompressed: Arc<AtomicU64>,
    logical_requests: Arc<AtomicU64>,
    http_attempts: Arc<AtomicU64>,
    stop_reason: Arc<Mutex<Option<ProbeStopReason>>>,
    routes: Arc<Semaphore>,
}

pub(super) struct ProbeRunOptions {
    pub(super) endpoint: Url,
    pub(super) route_hosts: Vec<String>,
    pub(super) ip: IpAddr,
    pub(super) nonce: Option<String>,
    pub(super) sequences: Vec<u8>,
    pub(super) budget: ProbeResourceBudget,
    pub(super) events: mpsc::UnboundedSender<ProbeEvent>,
    pub(super) deadline: Instant,
    pub(super) reporter: ProgressHandle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RequestVariant {
    sequence: u8,
    accept_encoding: &'static str,
    cache_mode: ProbeCacheMode,
    use_nonce: bool,
}

struct CompressedBody {
    bytes: Vec<u8>,
}

struct ResponseMetadata {
    raw_encoding: Option<String>,
    compressed_size: u64,
    headers: BTreeMap<String, String>,
}

enum BodyFailure {
    Transport(bool),
    ResponseTooLarge,
    BatchLimit(ProbeStopReason),
}

struct RequestFailure {
    stage: ProbeStage,
    error_kind: ProbeErrorKind,
    final_status: Option<u16>,
    attempts: u8,
}

pub(super) struct ProbeMatrix;

const MAX_DECOMPRESSED_BYTES: usize = MAX_RESPONSE_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecodeError {
    Unsupported,
    Malformed,
    TooLarge,
}

struct ContentDecoder;

impl ContentDecoder {
    fn decode(encoding: Option<&str>, compressed: &[u8]) -> Result<Vec<u8>, DecodeError> {
        match encoding
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("identity") => Self::identity(compressed),
            Some("gzip") => Self::read_decoder(GzDecoder::new(Cursor::new(compressed))),
            Some("deflate") => Self::read_decoder(ZlibDecoder::new(Cursor::new(compressed))),
            Some("br") => Self::read_decoder(Decompressor::new(Cursor::new(compressed), 4096)),
            Some(_) => Err(DecodeError::Unsupported),
        }
    }

    fn identity(bytes: &[u8]) -> Result<Vec<u8>, DecodeError> {
        if bytes.len() > MAX_DECOMPRESSED_BYTES {
            return Err(DecodeError::TooLarge);
        }
        Ok(bytes.to_vec())
    }

    fn read_decoder<R: Read>(decoder: R) -> Result<Vec<u8>, DecodeError> {
        let mut output = Vec::new();
        let mut bounded = decoder.take((MAX_DECOMPRESSED_BYTES + 1) as u64);
        bounded
            .read_to_end(&mut output)
            .map_err(|_| DecodeError::Malformed)?;
        if output.len() > MAX_DECOMPRESSED_BYTES {
            return Err(DecodeError::TooLarge);
        }
        Ok(output)
    }
}

impl ProbeResourceBudget {
    pub(super) fn new() -> Self {
        Self {
            compressed: Arc::new(AtomicU64::new(0)),
            decompressed: Arc::new(AtomicU64::new(0)),
            logical_requests: Arc::new(AtomicU64::new(0)),
            http_attempts: Arc::new(AtomicU64::new(0)),
            stop_reason: Arc::new(Mutex::new(None)),
            routes: Arc::new(Semaphore::new(MAX_ROUTE_CONCURRENCY)),
        }
    }

    pub(super) async fn stop_reason(&self) -> Option<ProbeStopReason> {
        *self.stop_reason.lock().await
    }

    pub(super) fn logical_request_count(&self) -> u64 {
        self.logical_requests.load(Ordering::Relaxed)
    }

    pub(super) fn http_attempt_count(&self) -> u64 {
        self.http_attempts.load(Ordering::Relaxed)
    }

    fn record_logical_request(&self) {
        self.logical_requests.fetch_add(1, Ordering::Relaxed);
    }

    fn record_http_attempt(&self) {
        self.http_attempts.fetch_add(1, Ordering::Relaxed);
    }

    async fn set_stop_reason(&self, reason: ProbeStopReason) {
        let mut current = self.stop_reason.lock().await;
        if current.is_none() {
            *current = Some(reason);
        }
    }

    async fn reserve_bytes(&self, size: usize, compressed: bool) -> Result<(), ProbeStopReason> {
        let counter = if compressed {
            &self.compressed
        } else {
            &self.decompressed
        };
        let amount = u64::try_from(size).map_err(|_| {
            if compressed {
                ProbeStopReason::CompressedBatchBudget
            } else {
                ProbeStopReason::DecompressedBatchBudget
            }
        })?;
        let reason = if compressed {
            ProbeStopReason::CompressedBatchBudget
        } else {
            ProbeStopReason::DecompressedBatchBudget
        };
        loop {
            let current = counter.load(Ordering::Relaxed);
            let Some(next) = current
                .checked_add(amount)
                .filter(|next| *next <= MAX_BATCH_BYTES)
            else {
                self.set_stop_reason(reason).await;
                return Err(reason);
            };
            if counter
                .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Ok(());
            }
        }
    }
}

impl ProbeMatrix {
    pub(super) async fn run(options: ProbeRunOptions) {
        let permit = timeout_at(
            options.deadline,
            Arc::clone(&options.budget.routes).acquire_owned(),
        )
        .await;
        let _permit: OwnedSemaphorePermit = match permit {
            Ok(Ok(permit)) => permit,
            _ => {
                Self::send_failure(
                    &options,
                    RequestFailure {
                        stage: ProbeStage::Http,
                        error_kind: ProbeErrorKind::RequestFailed,
                        final_status: None,
                        attempts: 0,
                    },
                    None,
                );
                return;
            }
        };
        let client = match Self::build_client(&options.endpoint, options.ip) {
            Ok(client) => client,
            Err(_) => {
                Self::send_failure(
                    &options,
                    RequestFailure {
                        stage: ProbeStage::Http,
                        error_kind: ProbeErrorKind::RequestFailed,
                        final_status: None,
                        attempts: 0,
                    },
                    None,
                );
                return;
            }
        };
        for variant in Self::variants() {
            if !options.sequences.contains(&variant.sequence) {
                continue;
            }
            if options.budget.stop_reason().await.is_some() || Instant::now() >= options.deadline {
                return;
            }
            options.budget.record_logical_request();
            match Self::request_variant(&client, &options, variant).await {
                Ok(observation) => {
                    let _ = options
                        .events
                        .send(ProbeEvent::Observation(Box::new(observation)));
                }
                Err(failure) => {
                    let attempts = failure.attempts;
                    Self::send_failure(&options, failure, Some(variant.sequence));
                    if options.budget.stop_reason().await.is_some() {
                        return;
                    }
                    if attempts == 0 {
                        return;
                    }
                }
            }
        }
    }

    fn build_client(endpoint: &Url, address: IpAddr) -> Result<Client, SourceError> {
        let host = endpoint
            .host_str()
            .ok_or(SourceError::ClientInitialization)?
            .to_owned();
        let port = endpoint
            .port_or_known_default()
            .ok_or(SourceError::ClientInitialization)?;
        let builder = Client::builder()
            .no_proxy()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(Policy::none());
        let builder = if host.parse::<IpAddr>().is_ok() {
            builder
        } else {
            builder.resolve_to_addrs(&host, &[SocketAddr::new(address, port)])
        };
        #[cfg(test)]
        let builder = builder.add_root_certificate(
            Certificate::from_der(include_bytes!("../test-assets/pcconfig-test-root.der"))
                .expect("valid test root certificate"),
        );
        builder
            .build()
            .map_err(|_| SourceError::ClientInitialization)
    }

    async fn request_variant(
        client: &Client,
        options: &ProbeRunOptions,
        variant: RequestVariant,
    ) -> Result<ProbeObservation, RequestFailure> {
        let mut last_failure = RequestFailure {
            stage: ProbeStage::Http,
            error_kind: ProbeErrorKind::RequestFailed,
            final_status: None,
            attempts: MAX_ATTEMPTS,
        };
        for attempt in 1..=MAX_ATTEMPTS {
            if Instant::now() >= options.deadline || options.budget.stop_reason().await.is_some() {
                return Err(RequestFailure {
                    attempts: 0,
                    ..last_failure
                });
            }
            let mut url = options.endpoint.clone();
            if variant.use_nonce {
                url.query_pairs_mut().append_pair(
                    "pcconfig_probe",
                    options.nonce.as_deref().unwrap_or_default(),
                );
            }
            let mut request = client
                .get(url)
                .header(ACCEPT_ENCODING, variant.accept_encoding);
            if variant.cache_mode == ProbeCacheMode::NoCache {
                request = request.header(CACHE_CONTROL, "no-cache");
            }
            options.budget.record_http_attempt();
            match request.send().await {
                Ok(response) if response.status() == StatusCode::OK => {
                    match Self::decode_response(response, options, variant).await {
                        Ok(observation) => return Ok(observation),
                        Err((failure, true)) if attempt < MAX_ATTEMPTS => {
                            last_failure = RequestFailure {
                                attempts: attempt,
                                ..failure
                            };
                        }
                        Err((failure, _)) => {
                            return Err(RequestFailure {
                                attempts: attempt,
                                ..failure
                            });
                        }
                    }
                }
                Ok(response) => {
                    let status = response.status();
                    let retryable = Self::retryable_status(status);
                    last_failure = RequestFailure {
                        stage: ProbeStage::Http,
                        error_kind: ProbeErrorKind::HttpStatus,
                        final_status: Some(status.as_u16()),
                        attempts: attempt,
                    };
                    if !retryable || attempt == MAX_ATTEMPTS {
                        return Err(last_failure);
                    }
                }
                Err(error) => {
                    let retryable = error.is_timeout() || error.is_connect();
                    last_failure = RequestFailure {
                        stage: ProbeStage::Http,
                        error_kind: ProbeErrorKind::RequestFailed,
                        final_status: None,
                        attempts: attempt,
                    };
                    if !retryable || attempt == MAX_ATTEMPTS {
                        return Err(last_failure);
                    }
                }
            }
            let delay = RETRY_DELAY * 2_u32.pow(u32::from(attempt - 1));
            let mut retry = ProgressEventFactory::event(ProgressEventKind::RetryBackoffStarted);
            retry.operation = Some(ProgressOperation::HttpProbe);
            retry.attempt = Some(u32::from(attempt));
            retry.next_attempt = Some(u32::from(attempt) + 1);
            retry.max_attempts = Some(u32::from(MAX_ATTEMPTS));
            retry.retry_delay_ms = Some(delay.as_millis() as u64);
            retry.http_status = last_failure.final_status;
            retry.route_sequence = Some(variant.sequence);
            retry.failure_kind = Some(
                if matches!(&last_failure.error_kind, ProbeErrorKind::HttpStatus) {
                    ProgressFailureKind::RemoteState
                } else {
                    ProgressFailureKind::Network
                },
            );
            options.reporter.report(retry);
            sleep(delay).await;
        }
        Err(last_failure)
    }

    async fn decode_response(
        response: Response,
        options: &ProbeRunOptions,
        variant: RequestVariant,
    ) -> Result<ProbeObservation, (RequestFailure, bool)> {
        let headers = response.headers().clone();
        let body =
            Self::read_body(response, &options.budget)
                .await
                .map_err(|failure| match failure {
                    BodyFailure::Transport(retryable) => (
                        RequestFailure {
                            stage: ProbeStage::Http,
                            error_kind: ProbeErrorKind::RequestFailed,
                            final_status: None,
                            attempts: 1,
                        },
                        retryable,
                    ),
                    BodyFailure::ResponseTooLarge => (
                        RequestFailure {
                            stage: ProbeStage::Decode,
                            error_kind: ProbeErrorKind::ResponseTooLarge,
                            final_status: None,
                            attempts: 1,
                        },
                        false,
                    ),
                    BodyFailure::BatchLimit(reason) => {
                        let _ = reason;
                        (
                            RequestFailure {
                                stage: ProbeStage::Decode,
                                error_kind: ProbeErrorKind::ResponseTooLarge,
                                final_status: None,
                                attempts: 1,
                            },
                            false,
                        )
                    }
                })?;
        if !Self::content_length_matches(&headers, body.bytes.len()) {
            return Err((
                RequestFailure {
                    stage: ProbeStage::Validate,
                    error_kind: ProbeErrorKind::InvalidPcConfig,
                    final_status: None,
                    attempts: 1,
                },
                false,
            ));
        }
        let raw_encoding = Self::content_encoding(&headers).map_err(|_| {
            (
                RequestFailure {
                    stage: ProbeStage::Decode,
                    error_kind: ProbeErrorKind::InvalidEncoding,
                    final_status: None,
                    attempts: 1,
                },
                false,
            )
        })?;
        let decoded =
            ContentDecoder::decode(raw_encoding.as_deref(), &body.bytes).map_err(|error| {
                (
                    RequestFailure {
                        stage: ProbeStage::Decode,
                        error_kind: match error {
                            DecodeError::TooLarge => ProbeErrorKind::ResponseTooLarge,
                            DecodeError::Unsupported | DecodeError::Malformed => {
                                ProbeErrorKind::InvalidEncoding
                            }
                        },
                        final_status: None,
                        attempts: 1,
                    },
                    false,
                )
            })?;
        DuplicateKeyGuard::validate(&decoded).map_err(|_| {
            (
                RequestFailure {
                    stage: ProbeStage::Validate,
                    error_kind: ProbeErrorKind::InvalidJson,
                    final_status: None,
                    attempts: 1,
                },
                false,
            )
        })?;
        let raw_json: Value = from_slice(&decoded).map_err(|_| {
            (
                RequestFailure {
                    stage: ProbeStage::Validate,
                    error_kind: ProbeErrorKind::InvalidJson,
                    final_status: None,
                    attempts: 1,
                },
                false,
            )
        })?;
        Self::validate_json_budget(&raw_json).map_err(|_| {
            (
                RequestFailure {
                    stage: ProbeStage::Validate,
                    error_kind: ProbeErrorKind::InvalidJson,
                    final_status: None,
                    attempts: 1,
                },
                false,
            )
        })?;
        let snapshot = PcConfigParser::parse(&decoded).map_err(|_| {
            (
                RequestFailure {
                    stage: ProbeStage::Validate,
                    error_kind: ProbeErrorKind::InvalidPcConfig,
                    final_status: None,
                    attempts: 1,
                },
                false,
            )
        })?;
        options
            .budget
            .reserve_bytes(decoded.len(), false)
            .await
            .map_err(|_| {
                (
                    RequestFailure {
                        stage: ProbeStage::Decode,
                        error_kind: ProbeErrorKind::ResponseTooLarge,
                        final_status: None,
                        attempts: 1,
                    },
                    false,
                )
            })?;
        let response_metadata = ResponseMetadata {
            raw_encoding,
            compressed_size: body.bytes.len() as u64,
            headers: Self::filtered_headers(&headers),
        };
        let observation_id =
            ProbeObservation::stable_id(&options.route_hosts, options.ip, variant.sequence);
        Ok(ProbeObservation::new(ProbeObservationData {
            observation_id,
            route_hosts: options.route_hosts.clone(),
            connected_ip: options.ip,
            matrix_sequence: variant.sequence,
            accept_encoding: variant.accept_encoding.to_owned(),
            cache_mode: variant.cache_mode,
            nonce: if variant.use_nonce {
                options.nonce.clone()
            } else {
                None
            },
            http_status: 200,
            content_encoding: response_metadata.raw_encoding,
            compressed_bytes: response_metadata.compressed_size,
            decompressed_bytes: decoded.len() as u64,
            sha256: encode(Sha256::digest(&decoded)),
            snapshot,
            raw_json,
            raw_bytes: decoded,
            response_headers: response_metadata.headers,
        }))
    }

    async fn read_body(
        mut response: Response,
        budget: &ProbeResourceBudget,
    ) -> Result<CompressedBody, BodyFailure> {
        if response
            .content_length()
            .is_some_and(|size| size > MAX_RESPONSE_BYTES as u64)
        {
            return Err(BodyFailure::ResponseTooLarge);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| BodyFailure::Transport(error.is_timeout() || error.is_connect()))?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(BodyFailure::ResponseTooLarge);
            }
            budget
                .reserve_bytes(chunk.len(), true)
                .await
                .map_err(BodyFailure::BatchLimit)?;
            bytes.extend_from_slice(&chunk);
        }
        Ok(CompressedBody { bytes })
    }

    fn content_encoding(headers: &HeaderMap) -> Result<Option<String>, ()> {
        let values = headers.get_all(CONTENT_ENCODING).iter().collect::<Vec<_>>();
        if values.len() > 1 {
            return Err(());
        }
        values
            .first()
            .map(|value| value.to_str().map(str::to_owned).map_err(|_| ()))
            .transpose()
    }

    fn content_length_matches(headers: &HeaderMap, actual_size: usize) -> bool {
        let values = headers.get_all(CONTENT_LENGTH).iter().collect::<Vec<_>>();
        match values.as_slice() {
            [] => true,
            [declared] => {
                declared
                    .to_str()
                    .ok()
                    .and_then(|value| value.parse::<u64>().ok())
                    == u64::try_from(actual_size).ok()
            }
            _ => false,
        }
    }

    fn filtered_headers(headers: &HeaderMap) -> BTreeMap<String, String> {
        const HEADER_NAMES: [&str; 11] = [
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
        HEADER_NAMES
            .iter()
            .filter_map(|name| {
                let value = headers.get(*name)?.to_str().ok()?;
                (value.len() <= 1024).then(|| ((*name).to_owned(), value.to_owned()))
            })
            .collect()
    }

    fn validate_json_budget(value: &Value) -> Result<(), ()> {
        let mut pending = vec![(value, 0_usize)];
        let mut nodes = 0_usize;
        while let Some((node, depth)) = pending.pop() {
            nodes += 1;
            if nodes > MAX_JSON_NODES || depth > MAX_JSON_DEPTH {
                return Err(());
            }
            match node {
                Value::Array(items) => pending.extend(items.iter().map(|item| (item, depth + 1))),
                Value::Object(items) => {
                    pending.extend(items.values().map(|item| (item, depth + 1)))
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn send_failure(
        options: &ProbeRunOptions,
        failure: RequestFailure,
        matrix_sequence: Option<u8>,
    ) {
        let _ = options
            .events
            .send(ProbeEvent::Failure(ProbeFailure::new(ProbeFailureData {
                route_hosts: options.route_hosts.clone(),
                connected_ip: Some(options.ip),
                matrix_sequence,
                stage: failure.stage,
                error_kind: failure.error_kind,
                final_status: failure.final_status,
                attempts: failure.attempts,
            })));
    }

    fn variants() -> [RequestVariant; 9] {
        [
            RequestVariant {
                sequence: 1,
                accept_encoding: "identity",
                cache_mode: ProbeCacheMode::Default,
                use_nonce: false,
            },
            RequestVariant {
                sequence: 2,
                accept_encoding: "identity",
                cache_mode: ProbeCacheMode::NoCache,
                use_nonce: false,
            },
            RequestVariant {
                sequence: 3,
                accept_encoding: "gzip",
                cache_mode: ProbeCacheMode::Default,
                use_nonce: false,
            },
            RequestVariant {
                sequence: 4,
                accept_encoding: "gzip",
                cache_mode: ProbeCacheMode::NoCache,
                use_nonce: false,
            },
            RequestVariant {
                sequence: 5,
                accept_encoding: "br",
                cache_mode: ProbeCacheMode::Default,
                use_nonce: false,
            },
            RequestVariant {
                sequence: 6,
                accept_encoding: "br",
                cache_mode: ProbeCacheMode::NoCache,
                use_nonce: false,
            },
            RequestVariant {
                sequence: 7,
                accept_encoding: "gzip, deflate, br",
                cache_mode: ProbeCacheMode::Default,
                use_nonce: false,
            },
            RequestVariant {
                sequence: 8,
                accept_encoding: "gzip, deflate, br",
                cache_mode: ProbeCacheMode::NoCache,
                use_nonce: false,
            },
            RequestVariant {
                sequence: 9,
                accept_encoding: "identity",
                cache_mode: ProbeCacheMode::NoCache,
                use_nonce: true,
            },
        ]
    }

    fn retryable_status(status: StatusCode) -> bool {
        status.is_server_error() || matches!(status.as_u16(), 408 | 425 | 429)
    }
}

#[cfg(test)]
fn compressed_gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).expect("gzip input");
    encoder.finish().expect("gzip stream")
}

#[cfg(test)]
fn compressed_deflate(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).expect("deflate input");
    encoder.finish().expect("deflate stream")
}

#[cfg(test)]
fn compressed_brotli(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = CompressorWriter::new(Vec::new(), 4096, 5, 22);
    encoder.write_all(bytes).expect("brotli input");
    encoder.into_inner()
}

#[cfg(test)]
#[test]
fn matrix_declares_the_nine_required_ordered_variants() {
    let variants = ProbeMatrix::variants();
    assert_eq!(
        variants,
        [
            RequestVariant {
                sequence: 1,
                accept_encoding: "identity",
                cache_mode: ProbeCacheMode::Default,
                use_nonce: false
            },
            RequestVariant {
                sequence: 2,
                accept_encoding: "identity",
                cache_mode: ProbeCacheMode::NoCache,
                use_nonce: false
            },
            RequestVariant {
                sequence: 3,
                accept_encoding: "gzip",
                cache_mode: ProbeCacheMode::Default,
                use_nonce: false
            },
            RequestVariant {
                sequence: 4,
                accept_encoding: "gzip",
                cache_mode: ProbeCacheMode::NoCache,
                use_nonce: false
            },
            RequestVariant {
                sequence: 5,
                accept_encoding: "br",
                cache_mode: ProbeCacheMode::Default,
                use_nonce: false
            },
            RequestVariant {
                sequence: 6,
                accept_encoding: "br",
                cache_mode: ProbeCacheMode::NoCache,
                use_nonce: false
            },
            RequestVariant {
                sequence: 7,
                accept_encoding: "gzip, deflate, br",
                cache_mode: ProbeCacheMode::Default,
                use_nonce: false
            },
            RequestVariant {
                sequence: 8,
                accept_encoding: "gzip, deflate, br",
                cache_mode: ProbeCacheMode::NoCache,
                use_nonce: false
            },
            RequestVariant {
                sequence: 9,
                accept_encoding: "identity",
                cache_mode: ProbeCacheMode::NoCache,
                use_nonce: true
            },
        ]
    );
}

#[cfg(test)]
#[test]
fn decoder_handles_identity_gzip_deflate_and_brotli() {
    let body = br#"{"Linux":{"version":"3.2.36"}}"#;
    assert_eq!(ContentDecoder::decode(None, body).expect("identity"), body);
    assert_eq!(
        ContentDecoder::decode(Some("gzip"), &compressed_gzip(body)).expect("gzip"),
        body
    );
    assert_eq!(
        ContentDecoder::decode(Some("deflate"), &compressed_deflate(body)).expect("deflate"),
        body
    );
    assert_eq!(
        ContentDecoder::decode(Some("br"), &compressed_brotli(body)).expect("brotli"),
        body
    );
}

#[cfg(test)]
#[test]
fn decoder_rejects_unknown_multilayer_malformed_and_oversized_encodings() {
    assert_eq!(
        ContentDecoder::decode(Some("zstd"), b"x"),
        Err(DecodeError::Unsupported)
    );
    assert_eq!(
        ContentDecoder::decode(Some("gzip, br"), b"x"),
        Err(DecodeError::Unsupported)
    );
    assert_eq!(
        ContentDecoder::decode(Some(""), b"x"),
        Err(DecodeError::Unsupported)
    );
    assert_eq!(
        ContentDecoder::decode(Some("gzip"), b"not gzip"),
        Err(DecodeError::Malformed)
    );
    let expanded = vec![b'x'; MAX_DECOMPRESSED_BYTES + 1];
    assert_eq!(
        ContentDecoder::decode(None, &expanded),
        Err(DecodeError::TooLarge)
    );
    assert_eq!(
        ContentDecoder::decode(Some("gzip"), &compressed_gzip(&expanded)),
        Err(DecodeError::TooLarge)
    );
}

#[cfg(test)]
#[test]
fn content_length_must_match_the_received_compressed_entity() {
    let mut headers = HeaderMap::new();
    assert!(ProbeMatrix::content_length_matches(&headers, 7));

    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("7"));
    assert!(ProbeMatrix::content_length_matches(&headers, 7));
    assert!(!ProbeMatrix::content_length_matches(&headers, 8));

    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("invalid"));
    assert!(!ProbeMatrix::content_length_matches(&headers, 7));

    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("7"));
    headers.append(CONTENT_LENGTH, HeaderValue::from_static("7"));
    assert!(!ProbeMatrix::content_length_matches(&headers, 7));
}

#[cfg(test)]
#[test]
fn json_budget_enforces_node_and_depth_limits() {
    let within_depth = (0..MAX_JSON_DEPTH).fold(Value::Null, |value, _| Value::Array(vec![value]));
    assert!(ProbeMatrix::validate_json_budget(&within_depth).is_ok());

    let too_deep = (0..=MAX_JSON_DEPTH).fold(Value::Null, |value, _| Value::Array(vec![value]));
    assert!(ProbeMatrix::validate_json_budget(&too_deep).is_err());

    let within_nodes = Value::Array(vec![Value::Null; MAX_JSON_NODES - 1]);
    assert!(ProbeMatrix::validate_json_budget(&within_nodes).is_ok());

    let too_many_nodes = Value::Array(vec![Value::Null; MAX_JSON_NODES]);
    assert!(ProbeMatrix::validate_json_budget(&too_many_nodes).is_err());
}

#[cfg(test)]
#[tokio::test]
async fn batch_byte_budgets_stop_at_the_limit() {
    let compressed = ProbeResourceBudget::new();
    assert_eq!(
        compressed
            .reserve_bytes(MAX_BATCH_BYTES as usize, true)
            .await,
        Ok(())
    );
    assert_eq!(
        compressed.reserve_bytes(1, true).await,
        Err(ProbeStopReason::CompressedBatchBudget)
    );
    assert_eq!(
        compressed.stop_reason().await,
        Some(ProbeStopReason::CompressedBatchBudget)
    );

    let decompressed = ProbeResourceBudget::new();
    assert_eq!(
        decompressed
            .reserve_bytes(MAX_BATCH_BYTES as usize, false)
            .await,
        Ok(())
    );
    assert_eq!(
        decompressed.reserve_bytes(1, false).await,
        Err(ProbeStopReason::DecompressedBatchBudget)
    );
    assert_eq!(
        decompressed.stop_reason().await,
        Some(ProbeStopReason::DecompressedBatchBudget)
    );
}
