mod protocol;
mod transfer;

pub use protocol::{GitHubError, RequestFailureKind};

use std::{collections::BTreeMap, env, path::Path, time::Duration};

use reqwest::{Client, Method, Response, StatusCode, header::ACCEPT, redirect::Policy};
use serde_json::json;
use tokio::{sync::Mutex, time::sleep};

use qq_release_core::{
    ProgressAsset, ProgressEventFactory, ProgressEventKind, ProgressHandle, ProgressOperation,
    ReleaseStore, ReleaseVersion, RemoteAsset, RemoteRelease, RemoteReleaseState,
};

use protocol::{
    API_VERSION, ApiAsset, ApiRelease, CreateReleaseRequest, GetRequest, GitHubProtocol,
    RetryProgress,
};
use transfer::{AssetDigest, AssetTransfer, AssetTransferRequest, UploadError, UploadFileRequest};

const API_BASE_URL: &str = "https://api.github.com";
const UPLOAD_BASE_URL: &str = "https://uploads.github.com";
const USER_AGENT: &str = "qq-release-github";
const MAX_UPLOAD_ATTEMPTS: u32 = 3;
const RELEASE_LIST_PAGE_SIZE: usize = 100;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30 * 60);

pub struct GitHubReleaseStore {
    owner: String,
    repository: String,
    token: String,
    api_base_url: String,
    upload_base_url: String,
    client: Client,
    created_drafts: Mutex<BTreeMap<String, ApiRelease>>,
}

struct ExistingUploadRequest<'a> {
    tag: &'a str,
    name: &'a str,
    progress_asset: ProgressAsset,
    version: &'a ReleaseVersion,
    local_digest: &'a AssetDigest,
    reporter: &'a ProgressHandle,
}

enum UploadRecovery {
    NoAsset,
    IncompleteAssetRemoved,
    Verified(RemoteAsset),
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
        if !GitHubProtocol::is_repository_component(&owner)
            || !GitHubProtocol::is_repository_component(&repository)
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
            .map_err(|error| {
                GitHubError::from_request("building the GitHub HTTP client", &error)
            })?;
        Ok(Self {
            owner,
            repository,
            token,
            api_base_url: api_base_url.trim_end_matches('/').to_owned(),
            upload_base_url: upload_base_url.trim_end_matches('/').to_owned(),
            client,
            created_drafts: Mutex::new(BTreeMap::new()),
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

    async fn created_draft(&self, tag: &str) -> Option<ApiRelease> {
        self.created_drafts.lock().await.get(tag).cloned()
    }

    async fn api_request(
        &self,
        method: Method,
        url: String,
        reporter: &ProgressHandle,
    ) -> Result<Response, GitHubError> {
        let response = if method == Method::GET {
            GitHubProtocol::get_with_retry(
                &self.client,
                &self.token,
                GetRequest {
                    url,
                    accept: "application/vnd.github+json",
                    authenticated: true,
                    operation: ProgressOperation::GitHubReleaseRead,
                    reporter,
                },
            )
            .await?
        } else {
            self.client
                .request(method, url)
                .bearer_auth(&self.token)
                .header(ACCEPT, "application/vnd.github+json")
                .header("X-GitHub-Api-Version", API_VERSION)
                .send()
                .await
                .map_err(|error| {
                    GitHubError::from_request("sending a GitHub API request", &error)
                })?
        };
        Ok(response)
    }

    async fn release_by_tag(
        &self,
        tag: &str,
        reporter: &ProgressHandle,
    ) -> Result<Option<ApiRelease>, GitHubError> {
        let response = self
            .api_request(
                Method::GET,
                self.api_url(&format!("releases/tags/{tag}")),
                reporter,
            )
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return self.release_in_listing_by_tag(tag, reporter).await;
        }
        let response = GitHubProtocol::require_success(response, "reading a Release")?;
        GitHubProtocol::decode_json(response).await.map(Some)
    }

    async fn release_in_listing_by_tag(
        &self,
        tag: &str,
        reporter: &ProgressHandle,
    ) -> Result<Option<ApiRelease>, GitHubError> {
        let mut page = 1_u32;
        loop {
            let url = self.api_url(&format!(
                "releases?per_page={RELEASE_LIST_PAGE_SIZE}&page={page}"
            ));
            let response = self.api_request(Method::GET, url, reporter).await?;
            let response = GitHubProtocol::require_success(response, "listing Releases")?;
            let releases: Vec<ApiRelease> = GitHubProtocol::decode_json(response).await?;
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

    async fn tag_exists(&self, tag: &str, reporter: &ProgressHandle) -> Result<bool, GitHubError> {
        let response = self
            .api_request(
                Method::GET,
                self.api_url(&format!("git/ref/tags/{tag}")),
                reporter,
            )
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(false);
        }
        GitHubProtocol::require_success(response, "checking a Git tag")?;
        Ok(true)
    }

    async fn release_for_tag(
        &self,
        tag: &str,
        reporter: &ProgressHandle,
    ) -> Result<ApiRelease, GitHubError> {
        let release = self.release_by_tag(tag, reporter).await?.ok_or_else(|| {
            GitHubError::ReleaseNotFound {
                tag: tag.to_owned(),
            }
        })?;
        let tag_exists = self.tag_exists(tag, reporter).await?;
        if !release.draft && !tag_exists {
            return Err(GitHubError::ReleaseTagMissing {
                tag: tag.to_owned(),
            });
        }
        self.remote_release(release.clone(), tag)?;
        Ok(release)
    }

    async fn find_existing_upload(
        &self,
        request: ExistingUploadRequest<'_>,
    ) -> Result<UploadRecovery, GitHubError> {
        let release = self.release_for_tag(request.tag, request.reporter).await?;
        if !release.draft {
            return Err(GitHubError::ReleaseIsPublished {
                tag: request.tag.to_owned(),
            });
        }
        let Some(asset) = release
            .assets
            .iter()
            .find(|asset| asset.name == request.name)
            .cloned()
        else {
            return Ok(UploadRecovery::NoAsset);
        };
        if self.delete_incomplete_asset(&asset).await? {
            return Ok(UploadRecovery::IncompleteAssetRemoved);
        }
        self.verify_existing_upload(&asset, request)
            .await
            .map(UploadRecovery::Verified)
    }

    async fn delete_incomplete_asset(&self, asset: &ApiAsset) -> Result<bool, GitHubError> {
        if asset.state.as_deref() != Some("starter") {
            return Ok(false);
        }
        let response = self
            .client
            .delete(self.api_url(&format!("releases/assets/{}", asset.id)))
            .bearer_auth(&self.token)
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", API_VERSION)
            .send()
            .await
            .map_err(|error| {
                GitHubError::from_request("deleting an incomplete Release asset", &error)
            })?;
        GitHubProtocol::require_success(response, "deleting an incomplete Release asset")?;
        Ok(true)
    }

    async fn verify_existing_upload(
        &self,
        asset: &ApiAsset,
        request: ExistingUploadRequest<'_>,
    ) -> Result<RemoteAsset, GitHubError> {
        let remote_digest = AssetTransfer::transfer_asset(AssetTransferRequest {
            asset,
            destination: None,
            progress_asset: request.progress_asset,
            version: request.version,
            reporter: request.reporter,
            client: &self.client,
            api_base_url: &self.api_base_url,
            owner: &self.owner,
            repository: &self.repository,
            token: &self.token,
        })
        .await?;
        if remote_digest.size != request.local_digest.size {
            return Err(GitHubError::SizeMismatch {
                name: request.name.to_owned(),
            });
        }
        if remote_digest.sha256 != request.local_digest.sha256 {
            return Err(GitHubError::AssetConflict {
                name: request.name.to_owned(),
            });
        }
        let mut reused = ProgressEventFactory::event(ProgressEventKind::AssetReusedVerified);
        reused.asset = Some(request.progress_asset);
        reused.version = Some(request.version.clone());
        reused.bytes_transferred = Some(remote_digest.size);
        request.reporter.report(reused);
        self.remote_asset(asset, request.tag, Some(remote_digest.sha256), true)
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
        let version = GitHubProtocol::version_from_tag(&release.tag_name)?;
        let state = if release.draft {
            RemoteReleaseState::Draft
        } else {
            RemoteReleaseState::Published
        };
        let assets = release
            .assets
            .iter()
            .filter(|asset| asset.state.as_deref() != Some("starter"))
            .map(|asset| self.remote_asset(asset, expected_tag, None, release.draft))
            .collect::<Result<Vec<_>, _>>()?;
        RemoteRelease::new(version, release.tag_name, state, assets).map_err(GitHubError::Core)
    }

    fn remote_asset(
        &self,
        asset: &ApiAsset,
        expected_tag: &str,
        verified_sha256: Option<String>,
        allow_untagged_reference: bool,
    ) -> Result<RemoteAsset, GitHubError> {
        if asset.id == 0 {
            return Err(GitHubError::InvalidApiResponse(
                "asset ID must be greater than zero",
            ));
        }
        let digest = GitHubProtocol::parse_api_digest(asset.digest.as_deref())?;
        let sha256 = verified_sha256.or(digest);
        if !self.asset_location_matches(asset, expected_tag, allow_untagged_reference) {
            return Err(GitHubError::InvalidApiResponse(
                "asset download URL did not match its configured repository and release",
            ));
        }
        let remote = RemoteAsset::new(
            asset.name.clone(),
            asset.size,
            sha256,
            self.canonical_asset_url(expected_tag, &asset.name),
        )?;
        Ok(remote)
    }

    fn canonical_asset_url(&self, tag: &str, name: &str) -> String {
        format!(
            "https://github.com/{}/{}/releases/download/{tag}/{name}",
            self.owner, self.repository
        )
    }

    fn asset_location_matches(
        &self,
        asset: &ApiAsset,
        tag: &str,
        allow_untagged_reference: bool,
    ) -> bool {
        let Some(remainder) = asset
            .browser_download_url
            .strip_prefix("https://github.com/")
        else {
            return false;
        };
        let segments = remainder.split('/').collect::<Vec<_>>();
        segments.len() == 6
            && segments[0].eq_ignore_ascii_case(&self.owner)
            && segments[1].eq_ignore_ascii_case(&self.repository)
            && segments[2] == "releases"
            && segments[3] == "download"
            && (segments[4] == tag
                || (allow_untagged_reference && is_untagged_reference(segments[4])))
            && segments[5] == asset.name
    }
}

fn is_untagged_reference(value: &str) -> bool {
    value.strip_prefix("untagged-").is_some_and(|hash| {
        hash.len() == 20
            && hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

impl ReleaseStore for GitHubReleaseStore {
    type Error = GitHubError;

    async fn inspect(
        &self,
        version: &ReleaseVersion,
        reporter: &ProgressHandle,
    ) -> Result<Option<RemoteRelease>, Self::Error> {
        let tag = format!("qq-v{version}");
        match self.release_by_tag(&tag, reporter).await? {
            Some(release) => {
                let tag_exists = self.tag_exists(&tag, reporter).await?;
                if !release.draft && !tag_exists {
                    return Err(GitHubError::ReleaseTagMissing { tag });
                }
                self.remote_release(release, &tag).map(Some)
            }
            None if self.tag_exists(&tag, reporter).await? => {
                Err(GitHubError::TagWithoutRelease { tag })
            }
            None => Ok(None),
        }
    }

    async fn create_draft(
        &self,
        version: &ReleaseVersion,
        reporter: &ProgressHandle,
    ) -> Result<RemoteRelease, Self::Error> {
        let tag = format!("qq-v{version}");
        if self.release_by_tag(&tag, reporter).await?.is_some() {
            return Err(GitHubError::ReleaseAlreadyExists {
                tag: tag.to_owned(),
            });
        }
        if self.tag_exists(&tag, reporter).await? {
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
            .map_err(|error| GitHubError::from_request("creating a draft Release", &error))?;
        let response = GitHubProtocol::require_success(response, "creating a draft Release")?;
        let api_release: ApiRelease = GitHubProtocol::decode_json(response).await?;
        if !api_release.draft {
            return Err(GitHubError::InvalidApiResponse(
                "new Release was not returned as a draft",
            ));
        }
        let remote = self.remote_release(api_release.clone(), &tag)?;
        self.created_drafts.lock().await.insert(tag, api_release);
        Ok(remote)
    }

    async fn upload_asset(
        &self,
        tag: &str,
        name: &str,
        path: &Path,
        reporter: &ProgressHandle,
    ) -> Result<RemoteAsset, Self::Error> {
        let version = GitHubProtocol::version_from_tag(tag)?;
        let progress_asset = GitHubProtocol::asset_identity(name, &version);
        let release = match self.created_draft(tag).await {
            Some(release) => release,
            None => self.release_for_tag(tag, reporter).await?,
        };
        if !release.draft {
            return Err(GitHubError::ReleaseIsPublished {
                tag: tag.to_owned(),
            });
        }
        let local_digest = AssetTransfer::hash_path(path).await?;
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
        if let Some(existing) = release.assets.iter().find(|asset| asset.name == name)
            && !self.delete_incomplete_asset(existing).await?
        {
            return self
                .verify_existing_upload(
                    existing,
                    ExistingUploadRequest {
                        tag,
                        name,
                        progress_asset,
                        version: &version,
                        local_digest: &local_digest,
                        reporter,
                    },
                )
                .await;
        }
        let mut upload_started = ProgressEventFactory::event(ProgressEventKind::AssetUploadStarted);
        upload_started.asset = Some(progress_asset);
        upload_started.version = Some(version.clone());
        upload_started.operation = Some(ProgressOperation::AssetUpload);
        upload_started.expected_bytes = Some(local_digest.size);
        reporter.report(upload_started);
        let mut response = None;
        for attempt in 0..MAX_UPLOAD_ATTEMPTS {
            let upload_result = AssetTransfer::upload_file(UploadFileRequest {
                client: &self.client,
                url: self.upload_url(release.id),
                api_version: API_VERSION,
                token: &self.token,
                name,
                path,
                digest: &local_digest,
                progress_asset,
                version: &version,
                reporter,
            })
            .await;
            let attempt_response = match upload_result {
                Ok(response) => response,
                Err(UploadError::GitHub(error)) => return Err(error),
                Err(UploadError::Request {
                    transient: false,
                    error,
                }) => {
                    return Err(error);
                }
                Err(UploadError::Request {
                    transient: true,
                    error,
                }) => {
                    match self
                        .find_existing_upload(ExistingUploadRequest {
                            tag,
                            name,
                            progress_asset,
                            version: &version,
                            local_digest: &local_digest,
                            reporter,
                        })
                        .await?
                    {
                        UploadRecovery::Verified(existing) => return Ok(existing),
                        UploadRecovery::NoAsset | UploadRecovery::IncompleteAssetRemoved => {}
                    }
                    if attempt + 1 == MAX_UPLOAD_ATTEMPTS {
                        return Err(error);
                    }
                    GitHubProtocol::report_retry(RetryProgress {
                        operation: ProgressOperation::AssetUpload,
                        failed_attempt: attempt,
                        http_status: None,
                        max_attempts: MAX_UPLOAD_ATTEMPTS,
                        reporter,
                    });
                    sleep(GitHubProtocol::retry_delay(attempt)).await;
                    continue;
                }
            };
            if attempt_response.status().is_success() {
                response = Some(attempt_response);
                break;
            }
            let status = attempt_response.status();
            let recovery = if GitHubProtocol::is_transient_status(status)
                || matches!(
                    status,
                    StatusCode::CONFLICT | StatusCode::UNPROCESSABLE_ENTITY
                ) {
                self.find_existing_upload(ExistingUploadRequest {
                    tag,
                    name,
                    progress_asset,
                    version: &version,
                    local_digest: &local_digest,
                    reporter,
                })
                .await?
            } else {
                UploadRecovery::NoAsset
            };
            let incomplete_asset_removed = match recovery {
                UploadRecovery::Verified(existing) => return Ok(existing),
                UploadRecovery::NoAsset => false,
                UploadRecovery::IncompleteAssetRemoved => true,
            };
            if (GitHubProtocol::is_transient_status(status) || incomplete_asset_removed)
                && attempt + 1 < MAX_UPLOAD_ATTEMPTS
            {
                GitHubProtocol::report_retry(RetryProgress {
                    operation: ProgressOperation::AssetUpload,
                    failed_attempt: attempt,
                    http_status: Some(status.as_u16()),
                    max_attempts: MAX_UPLOAD_ATTEMPTS,
                    reporter,
                });
                sleep(GitHubProtocol::retry_delay(attempt)).await;
                continue;
            }
            return Err(GitHubError::HttpStatus {
                operation: "uploading a Release asset",
                status,
            });
        }
        let response = response
            .ok_or_else(|| GitHubError::missing_response("uploading a GitHub Release asset"))?;
        let response = GitHubProtocol::require_success(response, "uploading a Release asset")?;
        let uploaded: ApiAsset = GitHubProtocol::decode_json(response).await?;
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
        let mut accepted = ProgressEventFactory::event(ProgressEventKind::AssetApiAccepted);
        accepted.asset = Some(progress_asset);
        accepted.version = Some(version.clone());
        accepted.expected_bytes = Some(local_digest.size);
        reporter.report(accepted);
        let remote_digest = AssetTransfer::transfer_asset(AssetTransferRequest {
            asset: &uploaded,
            destination: None,
            progress_asset,
            version: &version,
            reporter,
            client: &self.client,
            api_base_url: &self.api_base_url,
            owner: &self.owner,
            repository: &self.repository,
            token: &self.token,
        })
        .await?;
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
        let mut verified = ProgressEventFactory::event(ProgressEventKind::AssetVerified);
        verified.asset = Some(progress_asset);
        verified.version = Some(version);
        verified.bytes_transferred = Some(remote_digest.size);
        verified.expected_bytes = Some(local_digest.size);
        reporter.report(verified);
        self.remote_asset(&uploaded, tag, Some(remote_digest.sha256), true)
    }

    async fn download_asset(
        &self,
        tag: &str,
        name: &str,
        destination: &Path,
        reporter: &ProgressHandle,
    ) -> Result<RemoteAsset, Self::Error> {
        let version = GitHubProtocol::version_from_tag(tag)?;
        let progress_asset = GitHubProtocol::asset_identity(name, &version);
        let release = self.release_for_tag(tag, reporter).await?;
        let asset = release
            .assets
            .iter()
            .find(|asset| asset.name == name)
            .ok_or_else(|| GitHubError::AssetNotFound {
                tag: tag.to_owned(),
                name: name.to_owned(),
            })?;
        let digest = AssetTransfer::transfer_asset(AssetTransferRequest {
            asset,
            destination: Some(destination),
            progress_asset,
            version: &version,
            reporter,
            client: &self.client,
            api_base_url: &self.api_base_url,
            owner: &self.owner,
            repository: &self.repository,
            token: &self.token,
        })
        .await?;
        let mut verified = ProgressEventFactory::event(ProgressEventKind::AssetVerified);
        verified.asset = Some(progress_asset);
        verified.version = Some(version);
        verified.bytes_transferred = Some(digest.size);
        verified.expected_bytes = Some(asset.size);
        reporter.report(verified);
        self.remote_asset(asset, tag, Some(digest.sha256), release.draft)
    }

    async fn publish(
        &self,
        tag: &str,
        reporter: &ProgressHandle,
    ) -> Result<RemoteRelease, Self::Error> {
        GitHubProtocol::version_from_tag(tag)?;
        let release = self.release_for_tag(tag, reporter).await?;
        if !release.draft {
            return self.remote_release(release, tag);
        }
        let release_id = release.id;
        let draft_remote = self.remote_release(release, tag)?;
        RemoteRelease::new(
            draft_remote.version().clone(),
            draft_remote.tag().to_owned(),
            RemoteReleaseState::Published,
            draft_remote.assets().to_vec(),
        )?;
        let response = self
            .client
            .patch(self.api_url(&format!("releases/{release_id}")))
            .bearer_auth(&self.token)
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", API_VERSION)
            .json(&json!({ "draft": false }))
            .send()
            .await
            .map_err(|error| GitHubError::from_request("publishing a Release", &error))?;
        let response = GitHubProtocol::require_success(response, "publishing a Release")?;
        let published: ApiRelease = GitHubProtocol::decode_json(response).await?;
        if published.draft {
            return Err(GitHubError::InvalidApiResponse(
                "published Release was still marked as a draft",
            ));
        }
        self.remote_release(published, tag)
    }
}

#[cfg(test)]
#[test]
fn transient_statuses_match_the_retry_policy() {
    assert!(GitHubProtocol::is_transient_status(
        StatusCode::REQUEST_TIMEOUT
    ));
    assert!(GitHubProtocol::is_transient_status(StatusCode::TOO_EARLY));
    assert!(GitHubProtocol::is_transient_status(
        StatusCode::TOO_MANY_REQUESTS
    ));
    assert!(GitHubProtocol::is_transient_status(StatusCode::BAD_GATEWAY));
    assert!(GitHubProtocol::is_transient_status(
        StatusCode::SERVICE_UNAVAILABLE
    ));
    assert!(GitHubProtocol::is_transient_status(
        StatusCode::GATEWAY_TIMEOUT
    ));
    assert!(!GitHubProtocol::is_transient_status(
        StatusCode::BAD_REQUEST
    ));
    assert!(!GitHubProtocol::is_transient_status(StatusCode::FORBIDDEN));
}

#[cfg(test)]
#[test]
fn trusted_asset_redirects_require_an_exact_https_host() {
    for location in [
        "https://release-assets.githubusercontent.com/file?token=secret",
        "https://objects.githubusercontent.com/file?token=secret",
        "https://release-assets.githubusercontent.com:443/file?token=secret",
    ] {
        assert!(GitHubProtocol::trusted_asset_redirect(location).is_ok());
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
            GitHubProtocol::trusted_asset_redirect(location),
            Err(GitHubError::UntrustedRedirect)
        ));
    }
}
