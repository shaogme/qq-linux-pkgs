use std::{io, time::Duration};

use reqwest::{Error as RequestError, Response, StatusCode, Url};
use serde_json::Error as JsonError;
use thiserror::Error;

use qq_release_core::{CoreError, ReleaseVersion};

#[derive(Debug, Error)]
pub enum GitHubError {
    #[error("GITHUB_TOKEN is not set")]
    MissingToken,
    #[error("invalid GitHub repository configuration")]
    InvalidConfiguration,
    #[error("invalid release tag")]
    InvalidTag,
    #[error("GitHub API request failed")]
    Request,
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

pub struct GitHubProtocol;

impl GitHubProtocol {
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
