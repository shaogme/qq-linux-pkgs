use std::{io, time::Duration};

use reqwest::{Client, Error as RequestError, Response, StatusCode, Url, header::ACCEPT};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Error as JsonError, from_slice};
use thiserror::Error;
use tokio::time::sleep;

use qq_release_core::{
    ArtifactKey, CoreError, ProgressAsset, ProgressEventFactory, ProgressEventKind,
    ProgressFailureKind, ProgressHandle, ProgressOperation, REQUIRED_ARTIFACTS, ReleaseStoreError,
    ReleaseVersion,
};

const MAX_GET_ATTEMPTS: u32 = 3;
pub(super) const API_VERSION: &str = "2022-11-28";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestFailureKind {
    Timeout,
    Connect,
    Body,
    Decode,
    Builder,
    Redirect,
    HttpStatus,
    Other,
    MissingResponse,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct ApiAsset {
    pub(super) id: u64,
    pub(super) name: String,
    pub(super) state: Option<String>,
    pub(super) size: u64,
    pub(super) browser_download_url: String,
    pub(super) digest: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct ApiRelease {
    pub(super) id: u64,
    pub(super) tag_name: String,
    pub(super) draft: bool,
    #[serde(default)]
    pub(super) assets: Vec<ApiAsset>,
}

#[derive(Serialize)]
pub(super) struct CreateReleaseRequest<'a> {
    pub(super) tag_name: &'a str,
    pub(super) name: String,
    pub(super) body: String,
    pub(super) draft: bool,
    pub(super) prerelease: bool,
}

pub(super) struct RetryProgress<'a> {
    pub(super) operation: ProgressOperation,
    pub(super) failed_attempt: u32,
    pub(super) http_status: Option<u16>,
    pub(super) max_attempts: u32,
    pub(super) reporter: &'a ProgressHandle,
}

pub(super) struct GetRequest<'a> {
    pub(super) url: String,
    pub(super) accept: &'static str,
    pub(super) authenticated: bool,
    pub(super) operation: ProgressOperation,
    pub(super) reporter: &'a ProgressHandle,
}

#[derive(Debug, Error)]
pub enum GitHubError {
    #[error("GITHUB_TOKEN is not set")]
    MissingToken,
    #[error("invalid GitHub repository configuration")]
    InvalidConfiguration,
    #[error("invalid release tag")]
    InvalidTag,
    #[error("GitHub request failed during {operation}: {kind:?}, HTTP status {status_code:?}")]
    Request {
        operation: &'static str,
        kind: RequestFailureKind,
        status_code: Option<u16>,
    },
    #[error("GitHub response JSON is invalid")]
    Json(#[from] JsonError),
    #[error("GitHub API returned HTTP {status} while {operation}")]
    HttpStatus {
        operation: &'static str,
        status: StatusCode,
    },
    #[error("GitHub tag {tag} exists without a Release")]
    TagWithoutRelease { tag: String },
    #[error("GitHub Release {tag} exists but its tag is missing")]
    ReleaseTagMissing { tag: String },
    #[error("GitHub Release {tag} already exists")]
    ReleaseAlreadyExists { tag: String },
    #[error("GitHub Release {tag} was not found")]
    ReleaseNotFound { tag: String },
    #[error("GitHub Release {tag} is already published and immutable")]
    ReleaseIsPublished { tag: String },
    #[error("asset {name} was not found in GitHub Release {tag}")]
    AssetNotFound { tag: String, name: String },
    #[error("asset {name} conflicts with an existing GitHub Release asset")]
    AssetConflict { name: String },
    #[error("asset {name} has an unexpected size")]
    SizeMismatch { name: String },
    #[error("asset {name} has an unexpected SHA-256 digest")]
    DigestMismatch { name: String },
    #[error("GitHub returned an invalid API response: {0}")]
    InvalidApiResponse(&'static str),
    #[error("GitHub asset download redirected to an untrusted destination")]
    UntrustedRedirect,
    #[error("GitHub asset download exceeded the redirect limit")]
    TooManyRedirects,
    #[error("local asset I/O failed")]
    Io(#[source] io::Error),
    #[error(transparent)]
    Core(#[from] CoreError),
}

impl GitHubError {
    pub(super) fn from_request(operation: &'static str, error: &RequestError) -> Self {
        let kind = if error.is_timeout() {
            RequestFailureKind::Timeout
        } else if error.is_connect() {
            RequestFailureKind::Connect
        } else if error.is_body() {
            RequestFailureKind::Body
        } else if error.is_decode() {
            RequestFailureKind::Decode
        } else if error.is_builder() {
            RequestFailureKind::Builder
        } else if error.is_redirect() {
            RequestFailureKind::Redirect
        } else if error.status().is_some() {
            RequestFailureKind::HttpStatus
        } else {
            RequestFailureKind::Other
        };
        Self::Request {
            operation,
            kind,
            status_code: error.status().map(|status| status.as_u16()),
        }
    }

    pub(super) fn missing_response(operation: &'static str) -> Self {
        Self::Request {
            operation,
            kind: RequestFailureKind::MissingResponse,
            status_code: None,
        }
    }
}

impl ReleaseStoreError for GitHubError {
    fn failure_kind(&self) -> ProgressFailureKind {
        match self {
            Self::MissingToken | Self::InvalidConfiguration => ProgressFailureKind::Configuration,
            Self::Request {
                kind:
                    RequestFailureKind::Timeout
                    | RequestFailureKind::Connect
                    | RequestFailureKind::Body
                    | RequestFailureKind::Other,
                ..
            } => ProgressFailureKind::Network,
            Self::Request {
                kind: RequestFailureKind::HttpStatus,
                status_code,
                ..
            } => status_code
                .and_then(|code| StatusCode::from_u16(code).ok())
                .filter(|status| GitHubProtocol::is_transient_status(*status))
                .map_or(ProgressFailureKind::RemoteState, |_| {
                    ProgressFailureKind::Network
                }),
            Self::Request {
                kind: RequestFailureKind::Decode,
                ..
            }
            | Self::Json(_) => ProgressFailureKind::RemoteState,
            Self::Request {
                kind: RequestFailureKind::Builder,
                ..
            } => ProgressFailureKind::Configuration,
            Self::Request {
                kind: RequestFailureKind::Redirect | RequestFailureKind::MissingResponse,
                ..
            } => ProgressFailureKind::Internal,
            Self::HttpStatus { status, .. } => {
                if GitHubProtocol::is_transient_status(*status) {
                    ProgressFailureKind::Network
                } else {
                    ProgressFailureKind::RemoteState
                }
            }
            Self::TagWithoutRelease { .. }
            | Self::ReleaseTagMissing { .. }
            | Self::ReleaseNotFound { .. }
            | Self::ReleaseAlreadyExists { .. }
            | Self::ReleaseIsPublished { .. }
            | Self::AssetNotFound { .. }
            | Self::AssetConflict { .. } => ProgressFailureKind::RemoteState,
            Self::SizeMismatch { .. }
            | Self::DigestMismatch { .. }
            | Self::InvalidTag
            | Self::InvalidApiResponse(_)
            | Self::UntrustedRedirect
            | Self::TooManyRedirects
            | Self::Core(_) => ProgressFailureKind::Validation,
            Self::Io(_) => ProgressFailureKind::Filesystem,
        }
    }

    fn diagnostic(&self) -> String {
        self.to_string()
    }

    fn http_status(&self) -> Option<u16> {
        match self {
            Self::Request { status_code, .. } => *status_code,
            Self::HttpStatus { status, .. } => Some(status.as_u16()),
            _ => None,
        }
    }

    fn request_error(&self) -> Option<String> {
        matches!(self, Self::Request { .. }).then(|| self.to_string())
    }
}

pub struct GitHubProtocol;

impl GitHubProtocol {
    pub(super) async fn get_with_retry(
        client: &Client,
        token: &str,
        request_options: GetRequest<'_>,
    ) -> Result<Response, GitHubError> {
        let GetRequest {
            url,
            accept,
            authenticated,
            operation,
            reporter,
        } = request_options;
        for attempt in 0..MAX_GET_ATTEMPTS {
            let mut request = client.get(&url).header(ACCEPT, accept);
            if authenticated {
                request = request
                    .bearer_auth(token)
                    .header("X-GitHub-Api-Version", API_VERSION);
            }
            match request.send().await {
                Ok(response)
                    if Self::is_transient_status(response.status())
                        && attempt + 1 < MAX_GET_ATTEMPTS =>
                {
                    Self::report_retry(RetryProgress {
                        operation,
                        failed_attempt: attempt,
                        http_status: Some(response.status().as_u16()),
                        max_attempts: MAX_GET_ATTEMPTS,
                        reporter,
                    });
                    sleep(Self::retry_delay(attempt)).await;
                }
                Ok(response) => return Ok(response),
                Err(error)
                    if Self::is_transient_request_error(&error)
                        && attempt + 1 < MAX_GET_ATTEMPTS =>
                {
                    Self::report_retry(RetryProgress {
                        operation,
                        failed_attempt: attempt,
                        http_status: None,
                        max_attempts: MAX_GET_ATTEMPTS,
                        reporter,
                    });
                    sleep(Self::retry_delay(attempt)).await;
                }
                Err(error) => {
                    return Err(GitHubError::from_request(
                        Self::request_operation_name(operation),
                        &error,
                    ));
                }
            }
        }
        Err(GitHubError::missing_response(Self::request_operation_name(
            operation,
        )))
    }

    fn request_operation_name(operation: ProgressOperation) -> &'static str {
        match operation {
            ProgressOperation::GitHubReleaseRead => "reading a GitHub Release",
            ProgressOperation::GitHubAssetRead => "reading a GitHub Release asset",
            ProgressOperation::AssetUpload => "uploading a GitHub Release asset",
            ProgressOperation::DnsQuery => "querying DNS",
            ProgressOperation::HttpProbe => "probing an HTTP endpoint",
            ProgressOperation::SigningRequest => "requesting a package download URL",
            ProgressOperation::PackageDownloadRequest => "requesting a package download",
            ProgressOperation::PackageDownload => "downloading a package",
        }
    }

    pub(super) fn report_retry(retry: RetryProgress<'_>) {
        let RetryProgress {
            operation,
            failed_attempt,
            http_status,
            max_attempts,
            reporter,
        } = retry;
        let mut event = ProgressEventFactory::event(ProgressEventKind::RetryBackoffStarted);
        event.operation = Some(operation);
        event.attempt = Some(failed_attempt + 1);
        event.request_attempt = Some(failed_attempt + 1);
        event.next_attempt = Some(failed_attempt + 2);
        event.max_attempts = Some(max_attempts);
        event.retry_delay_ms = Some(Self::retry_delay(failed_attempt).as_millis() as u64);
        event.http_status = http_status;
        event.failure_kind = Some(if http_status.is_some() {
            ProgressFailureKind::RemoteState
        } else {
            ProgressFailureKind::Network
        });
        reporter.report(event);
    }

    pub(super) async fn decode_json<T: DeserializeOwned>(
        response: Response,
    ) -> Result<T, GitHubError> {
        let bytes = response
            .bytes()
            .await
            .map_err(|error| GitHubError::from_request("reading a GitHub response body", &error))?;
        from_slice(&bytes).map_err(GitHubError::Json)
    }

    pub(super) fn asset_identity(name: &str, version: &ReleaseVersion) -> ProgressAsset {
        if name == "manifest.json" {
            return ProgressAsset::ReleaseManifest;
        }
        REQUIRED_ARTIFACTS
            .iter()
            .copied()
            .find(|key: &ArtifactKey| key.canonical_filename(version) == name)
            .map(ProgressAsset::Package)
            .unwrap_or(ProgressAsset::Other)
    }

    pub(super) fn require_success(
        response: Response,
        operation: &'static str,
    ) -> Result<Response, GitHubError> {
        if response.status().is_success() {
            Ok(response)
        } else {
            Err(GitHubError::HttpStatus {
                operation,
                status: response.status(),
            })
        }
    }

    pub(super) fn retry_delay(attempt: u32) -> Duration {
        Duration::from_millis(250 * 2_u64.pow(attempt))
    }

    pub(super) fn is_transient_status(status: StatusCode) -> bool {
        matches!(
            status,
            StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_EARLY | StatusCode::TOO_MANY_REQUESTS
        ) || status.is_server_error()
    }

    pub(super) fn is_transient_request_error(error: &RequestError) -> bool {
        error.is_timeout() || error.is_connect()
    }

    pub(super) fn is_repository_component(value: &str) -> bool {
        !value.is_empty()
            && value != "."
            && value != ".."
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    }

    pub(super) fn version_from_tag(tag: &str) -> Result<ReleaseVersion, GitHubError> {
        let version = tag.strip_prefix("qq-v").ok_or(GitHubError::InvalidTag)?;
        let parsed = ReleaseVersion::parse(version).map_err(|_| GitHubError::InvalidTag)?;
        if format!("qq-v{parsed}") != tag {
            return Err(GitHubError::InvalidTag);
        }
        Ok(parsed)
    }

    pub(super) fn parse_api_digest(digest: Option<&str>) -> Result<Option<String>, GitHubError> {
        let Some(digest) = digest else {
            return Ok(None);
        };
        let Some((algorithm, value)) = digest.split_once(':') else {
            return Err(GitHubError::InvalidApiResponse(
                "asset digest did not include an algorithm",
            ));
        };
        if algorithm != "sha256" {
            return Ok(None);
        }
        if value.len() != 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(GitHubError::InvalidApiResponse(
                "asset SHA-256 digest was malformed",
            ));
        }
        Ok(Some(value.to_owned()))
    }

    pub(super) fn is_redirect(status: StatusCode) -> bool {
        matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        )
    }

    pub(super) fn trusted_asset_redirect(location: &str) -> Result<Url, GitHubError> {
        let url = Url::parse(location).map_err(|_| GitHubError::UntrustedRedirect)?;
        if url.scheme() != "https"
            || url.port_or_known_default() != Some(443)
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || !matches!(
                url.host_str(),
                Some("release-assets.githubusercontent.com" | "objects.githubusercontent.com")
            )
        {
            return Err(GitHubError::UntrustedRedirect);
        }
        Ok(url)
    }
}
