use std::{
    io,
    path::{Path, PathBuf},
    process::id,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use hex::encode;
use reqwest::{Client, RequestBuilder, Response, StatusCode, redirect::Policy};
use serde::Deserialize;
use serde_json::{from_slice, json};
use sha2::{Digest, Sha256};
use thiserror::Error as ThisError;
use tokio::{
    fs::{File, OpenOptions, hard_link, remove_file, try_exists},
    io::AsyncWriteExt,
    time::sleep,
};
use tracing::debug;
use url::Url;

use qq_release_core::{
    DiscoveredArtifact, DownloadedArtifact, PACKAGE_DOWNLOAD_HOST, PC_CONFIG_HOST, PC_CONFIG_URL,
    ProbeAddressFamily, ProbeBatch, REQUIRED_ARTIFACTS, SIGNING_URL, UpstreamSource,
};

use crate::{doh::DohResolver, edge::EdgeConfigDiscovery, packages::PackageValidator};

const MAX_REQUEST_ATTEMPTS: u32 = 3;
const MAX_DOWNLOAD_ATTEMPTS: u32 = 3;
const MAX_SIGNING_RESPONSE_BYTES: usize = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RETRY_DELAY_MILLIS: u64 = 250;
const SIGNING_HEADER_NAME: &str = "x-oidb";
const SIGNING_HEADER_VALUE: &str = r#"{"uint32_command":"0x9b8e","uint32_service_type":1}"#;

static NEXT_TEMP_FILE_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, ThisError)]
pub enum SourceError {
    #[error("failed to initialize the Tencent source client")]
    ClientInitialization,
    #[error("Tencent pcConfig response is invalid")]
    InvalidPcConfig,
    #[error("Cloudflare DoH pcConfig discovery failed")]
    EdgeDiscoveryFailed,
    #[error("Cloudflare DoH pcConfig views conflict for one version")]
    PcConfigConflict,
    #[error("pcConfig route-host configuration is invalid")]
    InvalidProbeConfiguration,
    #[error("secure nonce generation failed")]
    ProbeRandomness,
    #[error("source URL is outside the Tencent download allowlist")]
    UntrustedUrl,
    #[error("source request failed during {stage}")]
    RequestFailed { stage: &'static str },
    #[error("source returned HTTP {status} during {stage}")]
    HttpStatus { stage: &'static str, status: u16 },
    #[error("Tencent signing response is invalid")]
    InvalidSigningResponse,
    #[error("package download was incomplete")]
    IncompleteDownload,
    #[error("downloaded package is invalid: {reason}")]
    InvalidPackage { reason: &'static str },
    #[error("local package file operation failed")]
    FileOperation(#[source] io::Error),
}

#[derive(Clone)]
struct TrustedOrigin {
    scheme: String,
    host: String,
    port: Option<u16>,
}

pub(super) struct SourceEndpoints {
    #[cfg(test)]
    test_doh_url: Option<Url>,
    pc_config_url: Url,
    signing_url: Url,
    signing_origin: TrustedOrigin,
    package_origin: TrustedOrigin,
    allow_test_endpoints: bool,
}

#[derive(Deserialize)]
struct SigningData {
    url: String,
}

#[derive(Deserialize)]
struct SigningResponse {
    retcode: i64,
    data: Option<SigningData>,
}

#[derive(Debug)]
enum AttemptFailure {
    Retryable(SourceError),
    Fatal(SourceError),
}

pub struct TencentSource {
    endpoints: SourceEndpoints,
    config_discovery: EdgeConfigDiscovery,
    signing_client: Client,
    download_client: Client,
}

impl TrustedOrigin {
    fn from_url(value: &str) -> Result<Self, SourceError> {
        let url = Url::parse(value).map_err(|_| SourceError::ClientInitialization)?;
        let host = url
            .host_str()
            .ok_or(SourceError::ClientInitialization)?
            .to_owned();
        Ok(Self {
            scheme: url.scheme().to_owned(),
            host,
            port: url.port(),
        })
    }

    fn allows(&self, url: &Url) -> bool {
        url.scheme() == self.scheme
            && url
                .host_str()
                .is_some_and(|host| host.eq_ignore_ascii_case(&self.host))
            && url.port() == self.port
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
    }
}

impl SourceEndpoints {
    fn official() -> Result<Self, SourceError> {
        let pc_config_url =
            Url::parse(PC_CONFIG_URL).map_err(|_| SourceError::ClientInitialization)?;
        let signing_url = Url::parse(SIGNING_URL).map_err(|_| SourceError::ClientInitialization)?;
        let signing_origin = TrustedOrigin::from_url(SIGNING_URL)?;
        let package_origin = TrustedOrigin::from_url(&format!("https://{PACKAGE_DOWNLOAD_HOST}/"))?;
        Ok(Self {
            #[cfg(test)]
            test_doh_url: None,
            pc_config_url,
            signing_url,
            signing_origin,
            package_origin,
            allow_test_endpoints: false,
        })
    }

    #[cfg(test)]
    pub(super) fn for_test(base_url: &str) -> Result<Self, SourceError> {
        let base_url = Url::parse(base_url).map_err(|_| SourceError::ClientInitialization)?;
        let pc_config_url = base_url
            .join("pc-config")
            .map_err(|_| SourceError::ClientInitialization)?;
        let signing_url = base_url
            .join("sign")
            .map_err(|_| SourceError::ClientInitialization)?;
        let origin = TrustedOrigin::from_url(base_url.as_str())?;
        let test_doh_url = base_url
            .join("dns-query")
            .map_err(|_| SourceError::ClientInitialization)?;
        Ok(Self {
            test_doh_url: Some(test_doh_url),
            pc_config_url,
            signing_url,
            signing_origin: origin.clone(),
            package_origin: origin,
            allow_test_endpoints: true,
        })
    }
}

impl AttemptFailure {
    fn fatal(error: SourceError) -> Self {
        Self::Fatal(error)
    }

    fn remote(error: SourceError) -> Self {
        match error {
            SourceError::RequestFailed { .. } => Self::Retryable(error),
            SourceError::HttpStatus { status, .. }
                if status >= 500 || matches!(status, 408 | 425 | 429) =>
            {
                Self::Retryable(error)
            }
            _ => Self::Fatal(error),
        }
    }
}

impl From<SourceError> for AttemptFailure {
    fn from(error: SourceError) -> Self {
        Self::Fatal(error)
    }
}

impl TencentSource {
    pub fn new() -> Result<Self, SourceError> {
        Self::from_endpoints(SourceEndpoints::official()?)
    }

    pub fn validate_route_hosts(route_hosts: &[String]) -> Result<(), SourceError> {
        EdgeConfigDiscovery::validate_configured_hosts(route_hosts, PC_CONFIG_HOST).map(|_| ())
    }

    pub(super) fn from_endpoints(endpoints: SourceEndpoints) -> Result<Self, SourceError> {
        let doh = Self::create_doh_resolver(&endpoints)?;
        let config_discovery = EdgeConfigDiscovery::new(
            doh,
            endpoints.pc_config_url.clone(),
            endpoints.allow_test_endpoints,
        )?;
        let signing_client = Self::build_client(endpoints.signing_origin.clone(), REQUEST_TIMEOUT)?;
        let download_client =
            Self::build_client(endpoints.package_origin.clone(), DOWNLOAD_TIMEOUT)?;
        Ok(Self {
            endpoints,
            config_discovery,
            signing_client,
            download_client,
        })
    }

    #[cfg(test)]
    fn create_doh_resolver(endpoints: &SourceEndpoints) -> Result<DohResolver, SourceError> {
        if let Some(endpoint) = endpoints.test_doh_url.as_ref() {
            DohResolver::new_for_test(endpoint.clone())
        } else {
            DohResolver::new()
        }
        .map_err(|_| SourceError::ClientInitialization)
    }

    #[cfg(not(test))]
    fn create_doh_resolver(_endpoints: &SourceEndpoints) -> Result<DohResolver, SourceError> {
        DohResolver::new().map_err(|_| SourceError::ClientInitialization)
    }

    fn build_client(origin: TrustedOrigin, timeout: Duration) -> Result<Client, SourceError> {
        let redirect_origin = origin;
        Client::builder()
            .no_proxy()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(timeout)
            .redirect(Policy::custom(move |attempt| {
                if redirect_origin.allows(attempt.url()) {
                    attempt.follow()
                } else {
                    attempt.error("Tencent source redirect target rejected")
                }
            }))
            .build()
            .map_err(|_| SourceError::ClientInitialization)
    }

    async fn send_with_retry<F>(
        &self,
        mut request: F,
        stage: &'static str,
    ) -> Result<Response, SourceError>
    where
        F: FnMut() -> RequestBuilder,
    {
        for attempt in 0..MAX_REQUEST_ATTEMPTS {
            match request().send().await {
                Ok(response) if response.status() == StatusCode::OK => return Ok(response),
                Ok(response) => {
                    let status = response.status();
                    if (status.is_server_error() || matches!(status.as_u16(), 408 | 425 | 429))
                        && attempt + 1 < MAX_REQUEST_ATTEMPTS
                    {
                        Self::retry_pause(attempt).await;
                        continue;
                    }
                    return Err(SourceError::HttpStatus {
                        stage,
                        status: status.as_u16(),
                    });
                }
                Err(error) if error.is_redirect() => return Err(SourceError::UntrustedUrl),
                Err(error) if error.is_timeout() || error.is_connect() => {
                    if attempt + 1 < MAX_REQUEST_ATTEMPTS {
                        Self::retry_pause(attempt).await;
                        continue;
                    }
                    return Err(SourceError::RequestFailed { stage });
                }
                Err(_) => return Err(SourceError::RequestFailed { stage }),
            }
        }
        Err(SourceError::RequestFailed { stage })
    }

    async fn retry_pause(attempt: u32) {
        let delay = RETRY_DELAY_MILLIS * 2_u64.pow(attempt);
        sleep(Duration::from_millis(delay)).await;
    }

    fn oversized_response_error(stage: &'static str) -> SourceError {
        match stage {
            "pcConfig" => SourceError::InvalidPcConfig,
            "signing" => SourceError::InvalidSigningResponse,
            _ => SourceError::RequestFailed { stage },
        }
    }

    async fn read_bounded_response(
        mut response: Response,
        max_bytes: usize,
        stage: &'static str,
    ) -> Result<Vec<u8>, SourceError> {
        if response
            .content_length()
            .is_some_and(|length| length > max_bytes as u64)
        {
            return Err(Self::oversized_response_error(stage));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| SourceError::RequestFailed { stage })?
        {
            let next_size = bytes
                .len()
                .checked_add(chunk.len())
                .filter(|size| *size <= max_bytes)
                .ok_or_else(|| Self::oversized_response_error(stage))?;
            bytes.reserve(next_size - bytes.len());
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    fn validate_discovered_artifact(
        &self,
        artifact: &DiscoveredArtifact,
    ) -> Result<Url, SourceError> {
        if !REQUIRED_ARTIFACTS.contains(&artifact.key)
            || !artifact
                .key
                .matches_upstream_filename(&artifact.upstream_filename, &artifact.declared_version)
        {
            return Err(SourceError::InvalidPcConfig);
        }
        let source_url = Url::parse(&artifact.source_url).map_err(|_| SourceError::UntrustedUrl)?;
        if source_url.scheme() != "https"
            || source_url.host_str() != Some(PACKAGE_DOWNLOAD_HOST)
            || source_url.port().is_some()
            || !source_url.username().is_empty()
            || source_url.password().is_some()
            || source_url.query().is_some()
            || source_url.fragment().is_some()
            || source_url.as_str() != artifact.source_url
            || source_url
                .path_segments()
                .and_then(|mut segments| segments.next_back())
                .is_none_or(|filename| filename != artifact.upstream_filename)
        {
            return Err(SourceError::UntrustedUrl);
        }
        Ok(source_url)
    }

    async fn signed_url(
        &self,
        artifact: &DiscoveredArtifact,
        source_url: &Url,
    ) -> Result<Url, SourceError> {
        let request = || {
            self.signing_client
                .post(self.endpoints.signing_url.clone())
                .header("content-type", "application/json")
                .header(SIGNING_HEADER_NAME, SIGNING_HEADER_VALUE)
                .json(&json!({ "url": source_url.as_str() }))
        };
        let response = self.send_with_retry(request, "signing").await?;
        let body =
            Self::read_bounded_response(response, MAX_SIGNING_RESPONSE_BYTES, "signing").await?;
        let signing: SigningResponse =
            from_slice(&body).map_err(|_| SourceError::InvalidSigningResponse)?;
        if signing.retcode != 0 {
            return Err(SourceError::InvalidSigningResponse);
        }
        let signing_url = signing
            .data
            .map(|data| data.url)
            .ok_or(SourceError::InvalidSigningResponse)?;
        let signed_url = Url::parse(&signing_url).map_err(|_| SourceError::UntrustedUrl)?;
        if !self.endpoints.package_origin.allows(&signed_url)
            || signed_url
                .path_segments()
                .and_then(|mut segments| segments.next_back())
                .is_none_or(|filename| filename != artifact.upstream_filename)
        {
            return Err(SourceError::UntrustedUrl);
        }
        Ok(signed_url)
    }

    async fn download_once(
        &self,
        artifact: &DiscoveredArtifact,
        destination: &Path,
    ) -> Result<DownloadedArtifact, AttemptFailure> {
        let source_url = self
            .validate_discovered_artifact(artifact)
            .map_err(AttemptFailure::fatal)?;
        let signed_url = self
            .signed_url(artifact, &source_url)
            .await
            .map_err(AttemptFailure::remote)?;
        let response = self
            .send_with_retry(|| self.download_client.get(signed_url.clone()), "download")
            .await
            .map_err(AttemptFailure::remote)?;
        let expected_size = response.content_length();
        let (temporary_path, mut file) = Self::create_temporary_file(destination)
            .await
            .map_err(AttemptFailure::fatal)?;
        let result = Self::stream_package(response, &mut file, expected_size).await;
        if let Err(failure) = result {
            drop(file);
            let _ = remove_file(&temporary_path).await;
            return Err(failure);
        }
        let (size, sha256) = result.expect("checked successful stream result");
        if let Err(error) = file.sync_all().await {
            drop(file);
            let _ = remove_file(&temporary_path).await;
            return Err(AttemptFailure::fatal(SourceError::FileOperation(error)));
        }
        drop(file);

        if let Err(error) = PackageValidator::validate(&temporary_path, artifact) {
            let _ = remove_file(&temporary_path).await;
            return Err(AttemptFailure::fatal(error));
        }
        if let Err(error) = hard_link(&temporary_path, destination).await {
            let _ = remove_file(&temporary_path).await;
            return Err(AttemptFailure::fatal(SourceError::FileOperation(error)));
        }
        if let Err(error) = remove_file(&temporary_path).await {
            return Err(AttemptFailure::fatal(SourceError::FileOperation(error)));
        }

        Ok(DownloadedArtifact {
            key: artifact.key,
            upstream_filename: artifact.upstream_filename.clone(),
            source_url: artifact.source_url.clone(),
            path: destination.to_owned(),
            size,
            sha256,
        })
    }

    async fn create_temporary_file(destination: &Path) -> Result<(PathBuf, File), SourceError> {
        if try_exists(destination)
            .await
            .map_err(SourceError::FileOperation)?
        {
            return Err(SourceError::FileOperation(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "destination already exists",
            )));
        }
        let parent = destination.parent().unwrap_or_else(|| Path::new("."));
        let filename = destination
            .file_name()
            .ok_or_else(|| {
                SourceError::FileOperation(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "destination has no filename",
                ))
            })?
            .to_string_lossy();
        for _ in 0..16 {
            let file_id = NEXT_TEMP_FILE_ID.fetch_add(1, Ordering::Relaxed);
            let temporary_path = parent.join(format!(".{filename}.{}.{}.part", id(), file_id));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary_path)
                .await
            {
                Ok(file) => return Ok((temporary_path, file)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(SourceError::FileOperation(error)),
            }
        }
        Err(SourceError::FileOperation(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique temporary file",
        )))
    }

    async fn stream_package(
        mut response: Response,
        file: &mut File,
        expected_size: Option<u64>,
    ) -> Result<(u64, String), AttemptFailure> {
        let mut size = 0_u64;
        let mut digest = Sha256::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| AttemptFailure::Retryable(SourceError::IncompleteDownload))?
        {
            let chunk_size = u64::try_from(chunk.len())
                .map_err(|_| AttemptFailure::fatal(SourceError::IncompleteDownload))?;
            size = size
                .checked_add(chunk_size)
                .ok_or_else(|| AttemptFailure::fatal(SourceError::IncompleteDownload))?;
            digest.update(&chunk);
            file.write_all(&chunk)
                .await
                .map_err(|error| AttemptFailure::fatal(SourceError::FileOperation(error)))?;
        }
        if size == 0 || expected_size.is_some_and(|expected| expected != size) {
            return Err(AttemptFailure::Retryable(SourceError::IncompleteDownload));
        }
        file.flush()
            .await
            .map_err(|error| AttemptFailure::fatal(SourceError::FileOperation(error)))?;
        Ok((size, encode(digest.finalize())))
    }
}

impl UpstreamSource for TencentSource {
    type Error = SourceError;

    async fn probe_configs(
        &self,
        route_hosts: &[String],
        address_family: ProbeAddressFamily,
    ) -> Result<ProbeBatch, Self::Error> {
        self.config_discovery
            .probe(route_hosts, address_family)
            .await
    }

    async fn download_verified(
        &self,
        artifact: &DiscoveredArtifact,
        destination: &Path,
    ) -> Result<DownloadedArtifact, Self::Error> {
        if try_exists(destination)
            .await
            .map_err(SourceError::FileOperation)?
        {
            return Err(SourceError::FileOperation(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "destination already exists",
            )));
        }
        for attempt in 0..MAX_DOWNLOAD_ATTEMPTS {
            match self.download_once(artifact, destination).await {
                Ok(downloaded) => {
                    debug!(
                        asset = %downloaded.upstream_filename,
                        size = downloaded.size,
                        "downloaded and validated Tencent package"
                    );
                    return Ok(downloaded);
                }
                Err(AttemptFailure::Retryable(_error)) if attempt + 1 < MAX_DOWNLOAD_ATTEMPTS => {
                    Self::retry_pause(attempt).await;
                }
                Err(AttemptFailure::Retryable(error) | AttemptFailure::Fatal(error)) => {
                    return Err(error);
                }
            }
        }
        Err(SourceError::IncompleteDownload)
    }
}

impl From<io::Error> for SourceError {
    fn from(error: io::Error) -> Self {
        Self::FileOperation(error)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeSet,
        env::temp_dir,
        fs::remove_file,
        io::ErrorKind,
        io::Write,
        net::Ipv4Addr,
        path::PathBuf,
        process::id,
        sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    };

    use brotli::CompressorWriter;
    use flate2::{
        Compression,
        write::{GzEncoder, ZlibEncoder},
    };
    use hex::encode;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use tokio::fs::{read, write};
    use wiremock::{
        Mock, MockServer, Request, Respond, ResponseTemplate,
        matchers::{body_json, header, method, path},
    };

    use qq_release_core::{
        DiscoveredArtifact, PROBE_PROFILE_ROUTE_HOST_SEEDS, PackageFormat, ProbeAddressFamily,
        REQUIRED_ARTIFACTS, UpstreamSource,
    };

    use super::{SourceEndpoints, SourceError, TencentSource};
    use crate::{discovery::PcConfigParser, doh::TestDohResponder};

    const TEST_MAX_CONFIG_BYTES: usize = 2 * 1024 * 1024;
    const TEST_MAX_SIGNING_RESPONSE_BYTES: usize = 64 * 1024;

    const CAPTURED_CONFIG: &str = include_str!("../test-assets/pcconfig.json");

    static NEXT_TEST_PATH: AtomicU64 = AtomicU64::new(0);

    fn test_destination() -> PathBuf {
        temp_dir().join(format!(
            "qq-release-source-download-{}-{}.deb",
            id(),
            NEXT_TEST_PATH.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn valid_deb() -> Vec<u8> {
        let mut archive = b"!<arch>\n".to_vec();
        append_ar_member("debian-binary", b"2.0\n", &mut archive);
        append_ar_member("control.tar.xz", b"control", &mut archive);
        append_ar_member("data.tar.xz", b"data", &mut archive);
        archive
    }

    fn append_ar_member(name: &str, content: &[u8], output: &mut Vec<u8>) {
        let header = format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            format!("{name}/"),
            0,
            0,
            0,
            0o100644,
            content.len()
        );
        output.extend_from_slice(header.as_bytes());
        output.extend_from_slice(content);
        if content.len() % 2 == 1 {
            output.push(b'\n');
        }
    }

    fn x86_deb() -> DiscoveredArtifact {
        PcConfigParser::parse(CAPTURED_CONFIG.as_bytes())
            .expect("captured config")
            .artifacts
            .into_iter()
            .find(|artifact| artifact.key.format() == PackageFormat::Deb)
            .expect("x86_64 deb")
    }

    fn source_for(server: &MockServer) -> TencentSource {
        TencentSource::from_endpoints(
            SourceEndpoints::for_test(&server.uri()).expect("test endpoints"),
        )
        .expect("test source")
    }

    struct NonceRetryResponder {
        failures: AtomicUsize,
    }

    impl Respond for NonceRetryResponder {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let uses_nonce = request
                .url
                .query_pairs()
                .any(|(key, _)| key == "pcconfig_probe");
            if uses_nonce && self.failures.fetch_add(1, Ordering::Relaxed) == 0 {
                return ResponseTemplate::new(503);
            }
            ResponseTemplate::new(200).set_body_raw(CAPTURED_CONFIG.as_bytes(), "application/json")
        }
    }

    #[tokio::test]
    async fn creating_the_source_client_does_not_send_network_requests() {
        let server = MockServer::start().await;

        let _source = source_for(&server);

        assert!(
            server
                .received_requests()
                .await
                .expect("request history")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn dns_answers_are_reused_within_a_probe_but_queried_again_for_the_next_probe() {
        let server = MockServer::start().await;
        mount_local_doh(&server).await;
        Mock::given(method("GET"))
            .and(path("/pc-config"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(CAPTURED_CONFIG, "application/json"),
            )
            .mount(&server)
            .await;
        let source = source_for(&server);

        let first = source
            .probe_configs(&[], ProbeAddressFamily::Ipv4)
            .await
            .expect("first probe");
        let second = source
            .probe_configs(&[], ProbeAddressFamily::Ipv4)
            .await
            .expect("second probe");

        assert!(first.is_complete());
        assert!(second.is_complete());
        assert!(first.scope().is_some_and(|scope| {
            scope
                .candidate_hosts
                .contains(&PROBE_PROFILE_ROUTE_HOST_SEEDS[0].to_owned())
        }));
        let requests = server.received_requests().await.expect("request history");
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.url.path() == "/dns-query")
                .count(),
            48
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.url.path() == "/pc-config")
                .count(),
            18
        );
    }

    async fn mount_local_doh(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path("/dns-query"))
            .respond_with(TestDohResponder::with_addresses(
                Some(Ipv4Addr::new(8, 8, 8, 8)),
                None,
            ))
            .mount(server)
            .await;
    }

    fn compressed_config(encoding: &str) -> Vec<u8> {
        match encoding {
            "gzip" => {
                let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
                encoder
                    .write_all(CAPTURED_CONFIG.as_bytes())
                    .expect("gzip input");
                encoder.finish().expect("gzip output")
            }
            "deflate" => {
                let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
                encoder
                    .write_all(CAPTURED_CONFIG.as_bytes())
                    .expect("deflate input");
                encoder.finish().expect("deflate output")
            }
            "br" => {
                let mut encoder = CompressorWriter::new(Vec::new(), 4096, 5, 22);
                encoder
                    .write_all(CAPTURED_CONFIG.as_bytes())
                    .expect("brotli input");
                encoder.into_inner()
            }
            _ => CAPTURED_CONFIG.as_bytes().to_vec(),
        }
    }

    fn compression_response(request: &Request) -> ResponseTemplate {
        let accept = request
            .headers
            .get("accept-encoding")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("identity");
        let (encoding, body) = match accept {
            "gzip" => (Some("gzip"), compressed_config("gzip")),
            "br" => (Some("br"), compressed_config("br")),
            "gzip, deflate, br" => (Some("deflate"), compressed_config("deflate")),
            _ => (None, compressed_config("identity")),
        };
        let response = ResponseTemplate::new(200).set_body_raw(body, "application/json");
        if let Some(encoding) = encoding {
            response.insert_header("Content-Encoding", encoding)
        } else {
            response
        }
    }

    async fn mount_signing(server: &MockServer, artifact: &DiscoveredArtifact) {
        let signed_url = format!(
            "{}/{}?signature=temporary",
            server.uri(),
            artifact.upstream_filename
        );
        Mock::given(method("POST"))
            .and(path("/sign"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "retcode": 0,
                "data": { "url": signed_url }
            })))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn probe_configs_runs_the_complete_matrix_and_retries_temporary_http_errors() {
        let server = MockServer::start().await;
        mount_local_doh(&server).await;
        Mock::given(method("GET"))
            .and(path("/pc-config"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/pc-config"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Age", "12")
                    .insert_header("X-Cache", "HIT")
                    .insert_header("Set-Cookie", "session=do-not-save")
                    .insert_header("Location", "https://redirect.test/secret")
                    .insert_header("Authorization", "Bearer do-not-save")
                    .set_body_raw(CAPTURED_CONFIG, "application/json"),
            )
            .mount(&server)
            .await;
        let source = source_for(&server);

        let batch = source
            .probe_configs(&[], ProbeAddressFamily::Ipv4)
            .await
            .expect("successful probe");
        assert!(batch.is_complete());
        assert_eq!(batch.observations().len(), 9);
        let snapshot = batch.observations()[0].snapshot();
        assert_eq!(snapshot.artifacts.len(), REQUIRED_ARTIFACTS.len());
        assert_eq!(snapshot.source_config.version.to_string(), "3.2.36");
        let requests = server
            .received_requests()
            .await
            .expect("request history")
            .into_iter()
            .filter(|request| request.url.path() == "/pc-config")
            .collect::<Vec<_>>();
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.url.path() == "/pc-config")
                .count(),
            10
        );
        let expected = [
            ("identity", None),
            ("identity", None),
            ("identity", Some("no-cache")),
            ("gzip", None),
            ("gzip", Some("no-cache")),
            ("br", None),
            ("br", Some("no-cache")),
            ("gzip, deflate, br", None),
            ("gzip, deflate, br", Some("no-cache")),
            ("identity", Some("no-cache")),
        ];
        for (request, (accept_encoding, cache_control)) in requests.iter().zip(expected) {
            assert_eq!(
                request.headers.get("accept-encoding").unwrap(),
                accept_encoding
            );
            assert_eq!(
                request
                    .headers
                    .get("cache-control")
                    .and_then(|value| value.to_str().ok()),
                cache_control
            );
        }
        assert!(
            requests[..9]
                .iter()
                .all(|request| request.url.query().is_none())
        );
        let nonce_parameters = requests[9].url.query_pairs().collect::<Vec<_>>();
        assert_eq!(nonce_parameters.len(), 1);
        assert_eq!(nonce_parameters[0].0, "pcconfig_probe");
        assert_eq!(nonce_parameters[0].1.len(), 32);
        assert!(
            nonce_parameters[0]
                .1
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        assert!(batch.observations().iter().all(|observation| {
            const ALLOWED_HEADERS: [&str; 11] = [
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
            observation
                .response_headers()
                .keys()
                .all(|name| ALLOWED_HEADERS.contains(&name.as_str()))
                && !observation.response_headers().contains_key("set-cookie")
                && !observation.response_headers().contains_key("location")
                && !observation.response_headers().contains_key("authorization")
                && observation
                    .response_headers()
                    .get("age")
                    .is_some_and(|age| age == "12")
                && observation
                    .response_headers()
                    .get("x-cache")
                    .is_some_and(|value| value == "HIT")
                && observation.raw_bytes() == CAPTURED_CONFIG.as_bytes()
                && observation.sha256().len() == 64
        }));
    }

    #[tokio::test]
    async fn nonce_request_retries_with_the_same_cache_key() {
        let server = MockServer::start().await;
        mount_local_doh(&server).await;
        Mock::given(method("GET"))
            .and(path("/pc-config"))
            .respond_with(NonceRetryResponder {
                failures: AtomicUsize::new(0),
            })
            .mount(&server)
            .await;
        let source = source_for(&server);

        let batch = source
            .probe_configs(&[], ProbeAddressFamily::Ipv4)
            .await
            .expect("probe batch");

        assert!(batch.is_complete());
        let requests = server.received_requests().await.expect("request history");
        let nonce_values = requests
            .iter()
            .flat_map(|request| request.url.query_pairs())
            .filter(|(key, _)| key == "pcconfig_probe")
            .map(|(_, value)| value.into_owned())
            .collect::<Vec<_>>();
        assert_eq!(nonce_values.len(), 2);
        assert_eq!(nonce_values[0], nonce_values[1]);
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.url.path() == "/pc-config")
                .count(),
            10
        );
    }

    #[tokio::test]
    async fn probe_records_and_decodes_identity_gzip_brotli_and_zlib_deflate_responses() {
        let server = MockServer::start().await;
        mount_local_doh(&server).await;
        Mock::given(method("GET"))
            .and(path("/pc-config"))
            .respond_with(compression_response)
            .mount(&server)
            .await;
        let source = source_for(&server);

        let batch = source
            .probe_configs(&[], ProbeAddressFamily::Ipv4)
            .await
            .expect("probe succeeds");

        assert!(batch.is_complete());
        assert_eq!(batch.observations().len(), 9);
        for observation in batch.observations() {
            let expected = match observation.accept_encoding() {
                "identity" => None,
                "gzip" => Some("gzip"),
                "br" => Some("br"),
                _ => Some("deflate"),
            };
            assert_eq!(observation.content_encoding(), expected);
            assert_eq!(observation.raw_bytes(), CAPTURED_CONFIG.as_bytes());
            assert_eq!(observation.version().to_string(), "3.2.36");
            if expected.is_some() {
                assert!(observation.compressed_bytes() < observation.decompressed_bytes());
            }
        }
    }

    #[tokio::test]
    async fn probe_keeps_successful_variants_when_one_matrix_item_fails() {
        let server = MockServer::start().await;
        mount_local_doh(&server).await;
        Mock::given(method("GET"))
            .and(path("/pc-config"))
            .and(header("accept-encoding", "br"))
            .and(header("cache-control", "no-cache"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/pc-config"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(CAPTURED_CONFIG, "application/json"),
            )
            .mount(&server)
            .await;
        let source = source_for(&server);

        let batch = source
            .probe_configs(&[], ProbeAddressFamily::Ipv4)
            .await
            .expect("partial batch is returned");

        assert!(!batch.is_complete());
        assert_eq!(batch.observations().len(), 8);
        assert_eq!(batch.failures().len(), 1);
        assert_eq!(batch.failures()[0].matrix_sequence(), Some(6));
        assert_eq!(batch.failures()[0].final_status(), Some(404));
    }

    #[tokio::test]
    async fn invalid_route_configuration_fails_before_any_dns_request() {
        let server = MockServer::start().await;
        let source = source_for(&server);

        assert!(matches!(
            source
                .probe_configs(&["https://edge.test".to_owned()], ProbeAddressFamily::Ipv4)
                .await,
            Err(SourceError::InvalidProbeConfiguration)
        ));
        assert!(
            server
                .received_requests()
                .await
                .expect("history")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn alternate_route_hosts_are_normalized_deduplicated_and_receive_unique_nonces() {
        let server = MockServer::start().await;
        mount_local_doh(&server).await;
        Mock::given(method("GET"))
            .and(path("/pc-config"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(CAPTURED_CONFIG, "application/json"),
            )
            .mount(&server)
            .await;
        let source = source_for(&server);

        let batch = source
            .probe_configs(
                &["EDGE.TEST.".to_owned(), "edge.test".to_owned()],
                ProbeAddressFamily::Ipv4,
            )
            .await
            .expect("aliases are normalized and deduplicated");

        assert!(batch.is_complete());
        assert_eq!(batch.routes().len(), 2);
        assert_eq!(batch.observations().len(), 18);
        assert_eq!(batch.routes()[0].route_host(), "edge.test");
        let nonces = batch
            .observations()
            .iter()
            .filter_map(|observation| observation.nonce())
            .collect::<BTreeSet<_>>();
        assert_eq!(nonces.len(), 2);
        assert!(nonces.iter().all(|nonce| nonce.len() == 32));
    }

    #[tokio::test]
    async fn probe_configs_records_redirects_as_incomplete_observations() {
        let server = MockServer::start().await;
        mount_local_doh(&server).await;
        let untrusted = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pc-config"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/moved", untrusted.uri())),
            )
            .mount(&server)
            .await;
        let source = source_for(&server);

        let batch = source
            .probe_configs(&[], ProbeAddressFamily::Ipv4)
            .await
            .expect("probe batch is returned");
        assert!(!batch.is_complete());
        assert_eq!(batch.failures().len(), 9);
        assert!(
            untrusted
                .received_requests()
                .await
                .expect("history")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn probe_configs_disallows_same_origin_redirects_and_bounds_config_body_size() {
        let server = MockServer::start().await;
        mount_local_doh(&server).await;
        Mock::given(method("GET"))
            .and(path("/pc-config"))
            .respond_with(
                ResponseTemplate::new(302).insert_header("Location", "/pc-config-current"),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/pc-config-current"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(CAPTURED_CONFIG, "application/json"),
            )
            .mount(&server)
            .await;
        let source = source_for(&server);

        let batch = source
            .probe_configs(&[], ProbeAddressFamily::Ipv4)
            .await
            .expect("probe batch is returned");
        assert!(!batch.is_complete());
        let requests = server.received_requests().await.expect("history");
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.url.path() == "/pc-config")
                .count(),
            9
        );
        assert!(
            requests
                .iter()
                .all(|request| request.url.path() != "/pc-config-current")
        );

        let oversized_server = MockServer::start().await;
        mount_local_doh(&oversized_server).await;
        Mock::given(method("GET"))
            .and(path("/pc-config"))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(vec![b' '; TEST_MAX_CONFIG_BYTES + 1]),
            )
            .mount(&oversized_server)
            .await;
        let oversized_source = source_for(&oversized_server);

        let oversized_batch = oversized_source
            .probe_configs(&[], ProbeAddressFamily::Ipv4)
            .await
            .expect("oversized responses are represented in the batch");
        assert!(!oversized_batch.is_complete());
        assert_eq!(oversized_batch.failures().len(), 9);
    }

    #[tokio::test]
    async fn download_signs_checks_package_and_reports_content_fingerprint() {
        let server = MockServer::start().await;
        let artifact = x86_deb();
        let signed_url = format!(
            "{}/{}?signature=temporary",
            server.uri(),
            artifact.upstream_filename
        );
        Mock::given(method("POST"))
            .and(path("/sign"))
            .and(body_json(json!({ "url": artifact.source_url.clone() })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "retcode": 0,
                "data": { "url": signed_url }
            })))
            .mount(&server)
            .await;
        let package = valid_deb();
        Mock::given(method("GET"))
            .and(path(format!("/{}", artifact.upstream_filename)))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(package.clone(), "application/octet-stream"),
            )
            .mount(&server)
            .await;
        let source = source_for(&server);
        let destination = test_destination();

        let downloaded = source
            .download_verified(&artifact, &destination)
            .await
            .expect("package downloads and validates");
        let digest = encode(Sha256::digest(&package));
        assert_eq!(downloaded.size, package.len() as u64);
        assert_eq!(downloaded.sha256, digest);
        assert_eq!(downloaded.source_url, artifact.source_url);
        assert_eq!(read(&destination).await.expect("file exists"), package);
        let requests = server
            .received_requests()
            .await
            .expect("signing request was recorded");
        assert_eq!(
            requests[0]
                .headers
                .get("x-oidb")
                .expect("signing command header")
                .to_str()
                .expect("header is valid UTF-8"),
            r#"{"uint32_command":"0x9b8e","uint32_service_type":1}"#
        );
        remove_file(destination).expect("remove downloaded package");
    }

    #[tokio::test]
    async fn download_retries_temporary_statuses_and_stops_on_permanent_statuses() {
        let retry_server = MockServer::start().await;
        let artifact = x86_deb();
        mount_signing(&retry_server, &artifact).await;
        let package = valid_deb();
        Mock::given(method("GET"))
            .and(path(format!("/{}", artifact.upstream_filename)))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .mount(&retry_server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{}", artifact.upstream_filename)))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(package, "application/octet-stream"),
            )
            .mount(&retry_server)
            .await;
        let source = source_for(&retry_server);
        let destination = test_destination();
        source
            .download_verified(&artifact, &destination)
            .await
            .expect("temporary server failure is retried");
        assert_eq!(
            retry_server
                .received_requests()
                .await
                .expect("requests were recorded")
                .len(),
            3
        );
        remove_file(destination).expect("remove downloaded package");

        let permanent_server = MockServer::start().await;
        mount_signing(&permanent_server, &artifact).await;
        Mock::given(method("GET"))
            .and(path(format!("/{}", artifact.upstream_filename)))
            .respond_with(ResponseTemplate::new(404))
            .mount(&permanent_server)
            .await;
        let source = source_for(&permanent_server);
        let destination = test_destination();
        assert!(matches!(
            source.download_verified(&artifact, &destination).await,
            Err(SourceError::HttpStatus {
                stage: "download",
                status: 404
            })
        ));
        assert_eq!(
            permanent_server
                .received_requests()
                .await
                .expect("requests were recorded")
                .len(),
            2
        );
        assert!(!destination.exists());
    }

    #[tokio::test]
    async fn rejects_oversized_signing_responses_and_preserves_existing_destinations() {
        let server = MockServer::start().await;
        let artifact = x86_deb();
        Mock::given(method("POST"))
            .and(path("/sign"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![
                b' ';
                TEST_MAX_SIGNING_RESPONSE_BYTES
                    + 1
            ]))
            .mount(&server)
            .await;
        let source = source_for(&server);
        let destination = test_destination();
        assert!(matches!(
            source.download_verified(&artifact, &destination).await,
            Err(SourceError::InvalidSigningResponse)
        ));
        assert!(!destination.exists());

        let existing_destination = test_destination();
        let original = b"keep existing package";
        write(&existing_destination, original)
            .await
            .expect("write existing destination");
        assert!(matches!(
            source
                .download_verified(&artifact, &existing_destination)
                .await,
            Err(SourceError::FileOperation(error))
                if error.kind() == ErrorKind::AlreadyExists
        ));
        assert_eq!(
            read(&existing_destination)
                .await
                .expect("existing file remains"),
            original
        );
        remove_file(existing_destination).expect("remove existing test file");
    }

    #[tokio::test]
    async fn download_rejects_untrusted_signed_urls_without_exposing_them() {
        let server = MockServer::start().await;
        let untrusted = MockServer::start().await;
        let artifact = x86_deb();
        let untrusted_url = format!(
            "{}/{}?token=secret",
            untrusted.uri(),
            artifact.upstream_filename
        );
        Mock::given(method("POST"))
            .and(path("/sign"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "retcode": 0,
                "data": { "url": untrusted_url }
            })))
            .mount(&server)
            .await;
        let source = source_for(&server);
        let destination = test_destination();

        let error = source
            .download_verified(&artifact, &destination)
            .await
            .expect_err("untrusted signed URL is rejected");
        assert!(matches!(error, SourceError::UntrustedUrl));
        assert!(!error.to_string().contains("token"));
        assert!(!destination.exists());
    }

    #[tokio::test]
    async fn download_rejects_redirects_to_another_origin() {
        let server = MockServer::start().await;
        let redirected = MockServer::start().await;
        let artifact = x86_deb();
        let redirected_url = format!(
            "{}/{}?signature=temporary",
            server.uri(),
            artifact.upstream_filename
        );
        Mock::given(method("POST"))
            .and(path("/sign"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "retcode": 0,
                "data": { "url": redirected_url }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{}", artifact.upstream_filename)))
            .respond_with(ResponseTemplate::new(302).insert_header(
                "Location",
                format!("{}/{}", redirected.uri(), artifact.upstream_filename),
            ))
            .mount(&server)
            .await;
        let source = source_for(&server);
        let destination = test_destination();
        let redirect_error = source
            .download_verified(&artifact, &destination)
            .await
            .expect_err("untrusted redirect is rejected");
        assert!(matches!(redirect_error, SourceError::UntrustedUrl));
        assert!(!destination.exists());
        assert_eq!(
            server
                .received_requests()
                .await
                .expect("source server received requests")
                .len(),
            2
        );
    }
}
