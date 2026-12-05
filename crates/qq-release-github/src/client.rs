use std::{env, io, path::Path, time::Duration};

use hex::encode;
use reqwest::{
    Body, Client, Error as RequestError, Method, Response, StatusCode, Url,
    header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, LOCATION},
    redirect::Policy,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Error as JsonError, from_slice, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::{
    fs::{self, File},
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom},
    time::sleep,
};
use tokio_util::io::ReaderStream;
use tracing::debug;

use qq_release_core::{
    CoreError, ReleaseStore, ReleaseVersion, RemoteAsset, RemoteRelease, RemoteReleaseState,
};

const API_BASE_URL: &str = "https://api.github.com";
const UPLOAD_BASE_URL: &str = "https://uploads.github.com";
const API_VERSION: &str = "2022-11-28";
const USER_AGENT: &str = "qq-release-github";
const MAX_ASSET_REDIRECTS: usize = 3;
const MAX_GET_ATTEMPTS: u32 = 3;
const RELEASE_LIST_PAGE_SIZE: usize = 100;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30 * 60);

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

pub struct GitHubReleaseStore {
    owner: String,
    repository: String,
    token: String,
    api_base_url: String,
    upload_base_url: String,
    client: Client,
}

#[derive(Debug, Clone, Deserialize)]
struct ApiAsset {
    id: u64,
    name: String,
    size: u64,
    browser_download_url: String,
    digest: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ApiRelease {
    id: u64,
    tag_name: String,
    draft: bool,
    #[serde(default)]
    assets: Vec<ApiAsset>,
}

#[derive(Serialize)]
struct CreateReleaseRequest<'a> {
    tag_name: &'a str,
    name: String,
    body: String,
    draft: bool,
    prerelease: bool,
}

struct AssetDigest {
    size: u64,
    sha256: String,
}

impl GitHubReleaseStore {
    pub fn new(
        owner: impl Into<String>,
        repository: impl Into<String>,
        token: impl Into<String>,
    ) -> Result<Self, GitHubError> {
        Self::build(
            owner.into(),
            repository.into(),
            token.into(),
            API_BASE_URL.to_owned(),
            UPLOAD_BASE_URL.to_owned(),
        )
    }

    pub fn from_env(
        owner: impl Into<String>,
        repository: impl Into<String>,
    ) -> Result<Self, GitHubError> {
        let token = env::var("GITHUB_TOKEN").map_err(|_| GitHubError::MissingToken)?;
        Self::new(owner, repository, token)
    }

    fn build(
        owner: String,
        repository: String,
        token: String,
        api_base_url: String,
        upload_base_url: String,
    ) -> Result<Self, GitHubError> {
        if !is_repository_component(&owner)
            || !is_repository_component(&repository)
            || token.trim().is_empty()
        {
            return Err(GitHubError::InvalidConfiguration);
        }
        let client = Client::builder()
            .no_proxy()
            .user_agent(USER_AGENT)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(Policy::none())
            .build()
            .map_err(|_| GitHubError::Request)?;
        Ok(Self {
            owner,
            repository,
            token,
            api_base_url: api_base_url.trim_end_matches('/').to_owned(),
            upload_base_url: upload_base_url.trim_end_matches('/').to_owned(),
            client,
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        owner: String,
        repository: String,
        token: String,
        base_url: String,
    ) -> Result<Self, GitHubError> {
        Self::build(owner, repository, token, base_url.clone(), base_url)
    }

    fn api_url(&self, path: &str) -> String {
        format!(
            "{}/repos/{}/{}/{}",
            self.api_base_url, self.owner, self.repository, path
        )
    }

    fn upload_url(&self, release_id: u64) -> String {
        format!(
            "{}/repos/{}/{}/releases/{release_id}/assets",
            self.upload_base_url, self.owner, self.repository
        )
    }

    async fn api_request(&self, method: Method, url: String) -> Result<Response, GitHubError> {
        let response = if method == Method::GET {
            self.get_with_retry(url, "application/vnd.github+json", true)
                .await?
        } else {
            self.client
                .request(method, url)
                .bearer_auth(&self.token)
                .header(ACCEPT, "application/vnd.github+json")
                .header("X-GitHub-Api-Version", API_VERSION)
                .send()
                .await
                .map_err(|_| GitHubError::Request)?
        };
        debug!(status = %response.status(), "GitHub API request completed");
        Ok(response)
    }

    async fn get_with_retry(
        &self,
        url: String,
        accept: &'static str,
        authenticated: bool,
    ) -> Result<Response, GitHubError> {
        for attempt in 0..MAX_GET_ATTEMPTS {
            let mut request = self.client.get(&url).header(ACCEPT, accept);
            if authenticated {
                request = request
                    .bearer_auth(&self.token)
                    .header("X-GitHub-Api-Version", API_VERSION);
            }
            match request.send().await {
                Ok(response)
                    if is_transient_status(response.status()) && attempt + 1 < MAX_GET_ATTEMPTS =>
                {
                    sleep(retry_delay(attempt)).await;
                }
                Ok(response) => return Ok(response),
                Err(error)
                    if is_transient_request_error(&error) && attempt + 1 < MAX_GET_ATTEMPTS =>
                {
                    sleep(retry_delay(attempt)).await;
                }
                Err(_) => return Err(GitHubError::Request),
            }
        }
        Err(GitHubError::Request)
    }

    async fn release_by_tag(&self, tag: &str) -> Result<Option<ApiRelease>, GitHubError> {
        let response = self
            .api_request(Method::GET, self.api_url(&format!("releases/tags/{tag}")))
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return self.release_in_listing_by_tag(tag).await;
        }
        let response = require_success(response, "reading a Release")?;
        decode_json(response).await.map(Some)
    }

    async fn release_in_listing_by_tag(
        &self,
        tag: &str,
    ) -> Result<Option<ApiRelease>, GitHubError> {
        let mut page = 1_u32;
        loop {
            let url = self.api_url(&format!(
                "releases?per_page={RELEASE_LIST_PAGE_SIZE}&page={page}"
            ));
            let response = self.api_request(Method::GET, url).await?;
            let response = require_success(response, "listing Releases")?;
            let releases: Vec<ApiRelease> = decode_json(response).await?;
            let page_is_full = releases.len() == RELEASE_LIST_PAGE_SIZE;
            if let Some(release) = releases.into_iter().find(|release| release.tag_name == tag) {
                return Ok(Some(release));
            }
            if !page_is_full {
                return Ok(None);
            }
            page = page.checked_add(1).ok_or(GitHubError::InvalidApiResponse(
                "release listing page number overflowed",
            ))?;
        }
    }

    async fn tag_exists(&self, tag: &str) -> Result<bool, GitHubError> {
        let response = self
            .api_request(Method::GET, self.api_url(&format!("git/ref/tags/{tag}")))
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(false);
        }
        require_success(response, "checking a Git tag")?;
        Ok(true)
    }

    async fn release_for_tag(&self, tag: &str) -> Result<ApiRelease, GitHubError> {
        let release =
            self.release_by_tag(tag)
                .await?
                .ok_or_else(|| GitHubError::ReleaseNotFound {
                    tag: tag.to_owned(),
                })?;
        if !self.tag_exists(tag).await? {
            return Err(GitHubError::ReleaseTagMissing {
                tag: tag.to_owned(),
            });
        }
        self.remote_release(release.clone(), tag)?;
        Ok(release)
    }

    fn remote_release(
        &self,
        release: ApiRelease,
        expected_tag: &str,
    ) -> Result<RemoteRelease, GitHubError> {
        if release.tag_name != expected_tag {
            return Err(GitHubError::InvalidApiResponse(
                "Release tag did not match the requested tag",
            ));
        }
        if release.id == 0 {
            return Err(GitHubError::InvalidApiResponse(
                "Release ID must be greater than zero",
            ));
        }
        let version = version_from_tag(&release.tag_name)?;
        let state = if release.draft {
            RemoteReleaseState::Draft
        } else {
            RemoteReleaseState::Published
        };
        let assets = release
            .assets
            .iter()
            .map(|asset| self.remote_asset(asset, expected_tag, None))
            .collect::<Result<Vec<_>, _>>()?;
        RemoteRelease::new(version, release.tag_name, state, assets).map_err(GitHubError::Core)
    }

    fn remote_asset(
        &self,
        asset: &ApiAsset,
        expected_tag: &str,
        verified_sha256: Option<String>,
    ) -> Result<RemoteAsset, GitHubError> {
        if asset.id == 0 {
            return Err(GitHubError::InvalidApiResponse(
                "asset ID must be greater than zero",
            ));
        }
        let digest = parse_api_digest(asset.digest.as_deref())?;
        let sha256 = verified_sha256.or(digest);
        let remote = RemoteAsset::new(
            asset.name.clone(),
            asset.size,
            sha256,
            asset.browser_download_url.clone(),
        )?;
        if !self.asset_location_matches(&remote, expected_tag) {
            return Err(GitHubError::InvalidApiResponse(
                "asset download URL did not match its configured repository and release",
            ));
        }
        Ok(remote)
    }

    fn asset_location_matches(&self, asset: &RemoteAsset, tag: &str) -> bool {
        let Some(remainder) = asset.download_url().strip_prefix("https://github.com/") else {
            return false;
        };
        let segments = remainder.split('/').collect::<Vec<_>>();
        segments.len() == 6
            && segments[0].eq_ignore_ascii_case(&self.owner)
            && segments[1].eq_ignore_ascii_case(&self.repository)
            && segments[2] == "releases"
            && segments[3] == "download"
            && segments[4] == tag
            && segments[5] == asset.name()
    }

    async fn hash_path(&self, path: &Path) -> Result<(File, AssetDigest), GitHubError> {
        let mut file = File::open(path).await.map_err(GitHubError::Io)?;
        let digest = hash_file(&mut file).await?;
        file.seek(SeekFrom::Start(0))
            .await
            .map_err(GitHubError::Io)?;
        if digest.size == 0 {
            return Err(GitHubError::InvalidApiResponse(
                "empty assets cannot be uploaded",
            ));
        }
        Ok((file, digest))
    }

    async fn transfer_asset(
        &self,
        asset: &ApiAsset,
        destination: Option<&Path>,
    ) -> Result<AssetDigest, GitHubError> {
        let response = self.asset_content_response(asset.id).await?;
        let response = require_success(response, "downloading a Release asset")?;
        if let Some(length) = response.headers().get(CONTENT_LENGTH) {
            let length = length
                .to_str()
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or(GitHubError::InvalidApiResponse(
                    "asset Content-Length was invalid",
                ))?;
            if length != asset.size {
                return Err(GitHubError::SizeMismatch {
                    name: asset.name.clone(),
                });
            }
        }
        stream_asset(response, asset, destination).await
    }

    async fn asset_content_response(&self, asset_id: u64) -> Result<Response, GitHubError> {
        let response = self
            .get_with_retry(
                self.api_url(&format!("releases/assets/{asset_id}")),
                "application/octet-stream",
                true,
            )
            .await?;
        self.follow_asset_redirects(response).await
    }

    async fn follow_asset_redirects(
        &self,
        mut response: Response,
    ) -> Result<Response, GitHubError> {
        let mut redirects = 0;
        while is_redirect(response.status()) {
            if redirects == MAX_ASSET_REDIRECTS {
                return Err(GitHubError::TooManyRedirects);
            }
            let location = response
                .headers()
                .get(LOCATION)
                .and_then(|value| value.to_str().ok())
                .ok_or(GitHubError::InvalidApiResponse(
                    "asset redirect did not include a Location header",
                ))?;
            let target = trusted_asset_redirect(location)?;
            response = self
                .get_with_retry(target.to_string(), "application/octet-stream", false)
                .await?;
            redirects += 1;
        }
        Ok(response)
    }

    async fn upload_file(
        &self,
        release_id: u64,
        name: &str,
        file: File,
        digest: &AssetDigest,
    ) -> Result<ApiAsset, GitHubError> {
        let response = self
            .client
            .post(self.upload_url(release_id))
            .query(&[("name", name)])
            .bearer_auth(&self.token)
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", API_VERSION)
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(CONTENT_LENGTH, digest.size.to_string())
            .body(Body::wrap_stream(ReaderStream::new(file)))
            .send()
            .await
            .map_err(|_| GitHubError::Request)?;
        let response = require_success(response, "uploading a Release asset")?;
        decode_json(response).await
    }
}

impl ReleaseStore for GitHubReleaseStore {
    type Error = GitHubError;

    async fn inspect(
        &self,
        version: &ReleaseVersion,
    ) -> Result<Option<RemoteRelease>, Self::Error> {
        let tag = format!("qq-v{version}");
        match self.release_by_tag(&tag).await? {
            Some(release) if self.tag_exists(&tag).await? => {
                self.remote_release(release, &tag).map(Some)
            }
            Some(_) => Err(GitHubError::ReleaseTagMissing { tag }),
            None if self.tag_exists(&tag).await? => Err(GitHubError::TagWithoutRelease { tag }),
            None => Ok(None),
        }
    }

    async fn create_draft(&self, version: &ReleaseVersion) -> Result<RemoteRelease, Self::Error> {
        let tag = format!("qq-v{version}");
        if self.release_by_tag(&tag).await?.is_some() {
            return Err(GitHubError::ReleaseAlreadyExists {
                tag: tag.to_owned(),
            });
        }
        if self.tag_exists(&tag).await? {
            return Err(GitHubError::TagWithoutRelease {
                tag: tag.to_owned(),
            });
        }
        let request = CreateReleaseRequest {
            tag_name: &tag,
            name: format!("QQ Linux {version}"),
            body: format!("QQ Linux {version}. Asset metadata and checksums are in manifest.json."),
            draft: true,
            prerelease: false,
        };
        let response = self
            .client
            .post(self.api_url("releases"))
            .bearer_auth(&self.token)
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", API_VERSION)
            .json(&request)
            .send()
            .await
            .map_err(|_| GitHubError::Request)?;
        let response = require_success(response, "creating a draft Release")?;
        let api_release: ApiRelease = decode_json(response).await?;
        if !api_release.draft {
            return Err(GitHubError::InvalidApiResponse(
                "new Release was not returned as a draft",
            ));
        }
        self.remote_release(api_release, &tag)
    }

    async fn upload_asset(
        &self,
        tag: &str,
        name: &str,
        path: &Path,
    ) -> Result<RemoteAsset, Self::Error> {
        version_from_tag(tag)?;
        let release = self.release_for_tag(tag).await?;
        if !release.draft {
            return Err(GitHubError::ReleaseIsPublished {
                tag: tag.to_owned(),
            });
        }
        let (file, local_digest) = self.hash_path(path).await?;
        let download_url = format!(
            "https://github.com/{}/{}/releases/download/{tag}/{name}",
            self.owner, self.repository
        );
        RemoteAsset::new(
            name.to_owned(),
            local_digest.size,
            Some(local_digest.sha256.clone()),
            download_url,
        )?;
        if let Some(existing) = release.assets.iter().find(|asset| asset.name == name) {
            let remote_digest = self.transfer_asset(existing, None).await?;
            if remote_digest.size != local_digest.size {
                return Err(GitHubError::SizeMismatch {
                    name: name.to_owned(),
                });
            }
            if remote_digest.sha256 != local_digest.sha256 {
                return Err(GitHubError::AssetConflict {
                    name: name.to_owned(),
                });
            }
            return self.remote_asset(existing, tag, Some(remote_digest.sha256));
        }
        let uploaded = self
            .upload_file(release.id, name, file, &local_digest)
            .await?;
        if uploaded.name != name {
            return Err(GitHubError::InvalidApiResponse(
                "uploaded asset name did not match the requested name",
            ));
        }
        if uploaded.id == 0 {
            return Err(GitHubError::InvalidApiResponse(
                "uploaded asset ID must be greater than zero",
            ));
        }
        if uploaded.size != local_digest.size {
            return Err(GitHubError::SizeMismatch {
                name: name.to_owned(),
            });
        }
        let remote_digest = self.transfer_asset(&uploaded, None).await?;
        if remote_digest.size != local_digest.size {
            return Err(GitHubError::SizeMismatch {
                name: name.to_owned(),
            });
        }
        if remote_digest.sha256 != local_digest.sha256 {
            return Err(GitHubError::DigestMismatch {
                name: name.to_owned(),
            });
        }
        self.remote_asset(&uploaded, tag, Some(remote_digest.sha256))
    }

    async fn download_asset(
        &self,
        tag: &str,
        name: &str,
        destination: &Path,
    ) -> Result<RemoteAsset, Self::Error> {
        version_from_tag(tag)?;
        let release = self.release_for_tag(tag).await?;
        let asset = release
            .assets
            .iter()
            .find(|asset| asset.name == name)
            .ok_or_else(|| GitHubError::AssetNotFound {
                tag: tag.to_owned(),
                name: name.to_owned(),
            })?;
        let digest = self.transfer_asset(asset, Some(destination)).await?;
        self.remote_asset(asset, tag, Some(digest.sha256))
    }

    async fn publish(&self, tag: &str) -> Result<RemoteRelease, Self::Error> {
        version_from_tag(tag)?;
        let release = self.release_for_tag(tag).await?;
        if !release.draft {
            return self.remote_release(release, tag);
        }
        let release_id = release.id;
        let publish_candidate = ApiRelease {
            id: release.id,
            tag_name: release.tag_name.clone(),
            draft: false,
            assets: release.assets.clone(),
        };
        self.remote_release(publish_candidate, tag)?;
        let response = self
            .client
            .patch(self.api_url(&format!("releases/{release_id}")))
            .bearer_auth(&self.token)
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", API_VERSION)
            .json(&json!({ "draft": false }))
            .send()
            .await
            .map_err(|_| GitHubError::Request)?;
        let response = require_success(response, "publishing a Release")?;
        let published: ApiRelease = decode_json(response).await?;
        if published.draft {
            return Err(GitHubError::InvalidApiResponse(
                "published Release was still marked as a draft",
            ));
        }
        self.remote_release(published, tag)
    }
}

async fn decode_json<T: DeserializeOwned>(response: Response) -> Result<T, GitHubError> {
    let bytes = response.bytes().await.map_err(|_| GitHubError::Request)?;
    from_slice(&bytes).map_err(GitHubError::Json)
}

async fn stream_asset(
    response: Response,
    asset: &ApiAsset,
    destination: Option<&Path>,
) -> Result<AssetDigest, GitHubError> {
    let mut file = match destination {
        Some(path) => Some(File::create(path).await.map_err(GitHubError::Io)?),
        None => None,
    };
    let result = async {
        let mut response = response;
        let mut hasher = Sha256::new();
        let mut size = 0_u64;
        while let Some(chunk) = response.chunk().await.map_err(|_| GitHubError::Request)? {
            size = size.saturating_add(chunk.len() as u64);
            if size > asset.size {
                return Err(GitHubError::SizeMismatch {
                    name: asset.name.clone(),
                });
            }
            hasher.update(&chunk);
            if let Some(output) = file.as_mut() {
                output.write_all(&chunk).await.map_err(GitHubError::Io)?;
            }
        }
        if let Some(output) = file.as_mut() {
            output.flush().await.map_err(GitHubError::Io)?;
        }
        if size != asset.size {
            return Err(GitHubError::SizeMismatch {
                name: asset.name.clone(),
            });
        }
        let sha256 = encode(hasher.finalize());
        if parse_api_digest(asset.digest.as_deref())?.is_some_and(|expected| expected != sha256) {
            return Err(GitHubError::DigestMismatch {
                name: asset.name.clone(),
            });
        }
        Ok(AssetDigest { size, sha256 })
    }
    .await;
    if result.is_err()
        && let Some(destination) = destination
    {
        let _ = fs::remove_file(destination).await;
    }
    result
}

fn require_success(response: Response, operation: &'static str) -> Result<Response, GitHubError> {
    if response.status().is_success() {
        Ok(response)
    } else {
        Err(GitHubError::HttpStatus {
            operation,
            status: response.status(),
        })
    }
}

async fn hash_file(file: &mut File) -> Result<AssetDigest, GitHubError> {
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).await.map_err(GitHubError::Io)?;
        if read == 0 {
            break;
        }
        size = size.saturating_add(read as u64);
        hasher.update(&buffer[..read]);
    }
    Ok(AssetDigest {
        size,
        sha256: encode(hasher.finalize()),
    })
}

fn retry_delay(attempt: u32) -> Duration {
    Duration::from_millis(250 * 2_u64.pow(attempt))
}

fn is_transient_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_EARLY | StatusCode::TOO_MANY_REQUESTS
    ) || status.is_server_error()
}

fn is_transient_request_error(error: &RequestError) -> bool {
    error.is_timeout() || error.is_connect()
}

fn is_repository_component(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn version_from_tag(tag: &str) -> Result<ReleaseVersion, GitHubError> {
    let version = tag.strip_prefix("qq-v").ok_or(GitHubError::InvalidTag)?;
    let parsed = ReleaseVersion::parse(version).map_err(|_| GitHubError::InvalidTag)?;
    if format!("qq-v{parsed}") != tag {
        return Err(GitHubError::InvalidTag);
    }
    Ok(parsed)
}

fn parse_api_digest(digest: Option<&str>) -> Result<Option<String>, GitHubError> {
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

fn is_redirect(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn trusted_asset_redirect(location: &str) -> Result<Url, GitHubError> {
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

#[cfg(test)]
#[test]
fn transient_statuses_match_the_retry_policy() {
    assert!(is_transient_status(StatusCode::REQUEST_TIMEOUT));
    assert!(is_transient_status(StatusCode::TOO_EARLY));
    assert!(is_transient_status(StatusCode::TOO_MANY_REQUESTS));
    assert!(is_transient_status(StatusCode::BAD_GATEWAY));
    assert!(is_transient_status(StatusCode::SERVICE_UNAVAILABLE));
    assert!(is_transient_status(StatusCode::GATEWAY_TIMEOUT));
    assert!(!is_transient_status(StatusCode::BAD_REQUEST));
    assert!(!is_transient_status(StatusCode::FORBIDDEN));
}

#[cfg(test)]
#[test]
fn trusted_asset_redirects_require_an_exact_https_host() {
    for location in [
        "https://release-assets.githubusercontent.com/file?token=secret",
        "https://objects.githubusercontent.com/file?token=secret",
        "https://release-assets.githubusercontent.com:443/file?token=secret",
    ] {
        assert!(trusted_asset_redirect(location).is_ok());
    }
    for location in [
        "http://release-assets.githubusercontent.com/file",
        "https://release-assets.githubusercontent.com.evil.test/file",
        "https://github.com/file",
        "https://release-assets.githubusercontent.com:444/file",
        "https://user@release-assets.githubusercontent.com/file",
        "https://release-assets.githubusercontent.com/file#fragment",
    ] {
        assert!(matches!(
            trusted_asset_redirect(location),
            Err(GitHubError::UntrustedRedirect)
        ));
    }
}
