use std::{collections::BTreeSet, error::Error, future::Future, path::Path};

use serde::{Deserialize, Deserializer, Serialize, de::Error as _};

use crate::{
    CoreError, DiscoveredArtifact, DownloadedArtifact, ProbeAddressFamily, ProbeBatch,
    ProgressFailureKind, ProgressHandle, REQUIRED_ARTIFACTS, ReleaseVersion,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteAsset {
    name: String,
    size: u64,
    sha256: Option<String>,
    download_url: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteAssetData {
    name: String,
    size: u64,
    sha256: Option<String>,
    download_url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteReleaseState {
    Draft,
    Published,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteRelease {
    version: ReleaseVersion,
    tag: String,
    state: RemoteReleaseState,
    assets: Vec<RemoteAsset>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteReleaseData {
    version: ReleaseVersion,
    tag: String,
    state: RemoteReleaseState,
    assets: Vec<RemoteAsset>,
}

impl RemoteAsset {
    pub fn new(
        name: String,
        size: u64,
        sha256: Option<String>,
        download_url: String,
    ) -> Result<Self, CoreError> {
        let asset = Self {
            name,
            size,
            sha256,
            download_url,
        };
        asset.validate()?;
        Ok(asset)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn sha256(&self) -> Option<&str> {
        self.sha256.as_deref()
    }

    pub fn download_url(&self) -> &str {
        &self.download_url
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        if self.name.is_empty()
            || self.name == "."
            || self.name == ".."
            || !self
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(CoreError::InvalidRemoteAsset(
                "asset name must be a plain filename".to_owned(),
            ));
        }
        if self.size == 0 {
            return Err(CoreError::InvalidRemoteAsset(
                "asset size must be greater than zero".to_owned(),
            ));
        }
        if self
            .sha256
            .as_deref()
            .is_some_and(|digest| !is_sha256(digest))
        {
            return Err(CoreError::InvalidRemoteAsset(
                "asset sha256 must be 64 lowercase hexadecimal characters".to_owned(),
            ));
        }
        if !is_valid_asset_url(&self.download_url, &self.name) {
            return Err(CoreError::InvalidRemoteAsset(
                "asset download URL must be an unsigned GitHub Releases URL for this filename"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    fn release_tag(&self) -> Option<&str> {
        release_asset_url_segments(&self.download_url).map(|segments| segments[4])
    }

    fn repository_path(&self) -> Option<String> {
        release_asset_url_segments(&self.download_url)
            .map(|segments| format!("{}/{}", segments[0], segments[1]))
    }
}

impl RemoteRelease {
    pub fn new(
        version: ReleaseVersion,
        tag: String,
        state: RemoteReleaseState,
        assets: Vec<RemoteAsset>,
    ) -> Result<Self, CoreError> {
        let release = Self {
            version,
            tag,
            state,
            assets,
        };
        release.validate()?;
        Ok(release)
    }

    pub fn version(&self) -> &ReleaseVersion {
        &self.version
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn state(&self) -> RemoteReleaseState {
        self.state
    }

    pub fn assets(&self) -> &[RemoteAsset] {
        &self.assets
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        if self.tag != format!("qq-v{}", self.version) {
            return Err(CoreError::InvalidRemoteRelease(
                "release tag does not match its version".to_owned(),
            ));
        }
        let mut names = BTreeSet::new();
        let mut repository_path = None;
        for asset in &self.assets {
            asset.validate()?;
            if !names.insert(asset.name()) {
                return Err(CoreError::InvalidRemoteRelease(
                    "release contains duplicate asset filenames".to_owned(),
                ));
            }
            if asset.release_tag() != Some(self.tag.as_str()) {
                return Err(CoreError::InvalidRemoteRelease(
                    "asset URL tag does not match the release tag".to_owned(),
                ));
            }
            let Some(asset_repository) = asset.repository_path() else {
                return Err(CoreError::InvalidRemoteRelease(
                    "asset URL does not identify a GitHub repository".to_owned(),
                ));
            };
            if repository_path
                .as_ref()
                .is_some_and(|expected| expected != &asset_repository)
            {
                return Err(CoreError::InvalidRemoteRelease(
                    "release assets must belong to one GitHub repository".to_owned(),
                ));
            }
            repository_path = Some(asset_repository);
        }
        if self.state == RemoteReleaseState::Published {
            let mut expected = REQUIRED_ARTIFACTS
                .iter()
                .map(|key| key.canonical_filename(&self.version))
                .collect::<BTreeSet<_>>();
            expected.insert("manifest.json".to_owned());
            let actual = names
                .into_iter()
                .map(str::to_owned)
                .collect::<BTreeSet<_>>();
            if actual != expected {
                return Err(CoreError::InvalidRemoteRelease(
                    "published release must contain exactly the required packages and manifest"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for RemoteAsset {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let data = RemoteAssetData::deserialize(deserializer)?;
        let asset = Self {
            name: data.name,
            size: data.size,
            sha256: data.sha256,
            download_url: data.download_url,
        };
        asset.validate().map_err(D::Error::custom)?;
        Ok(asset)
    }
}

impl<'de> Deserialize<'de> for RemoteRelease {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let data = RemoteReleaseData::deserialize(deserializer)?;
        Self::new(data.version, data.tag, data.state, data.assets).map_err(D::Error::custom)
    }
}

fn is_valid_asset_url(value: &str, name: &str) -> bool {
    release_asset_url_segments(value).is_some_and(|segments| {
        segments[5] == name
            && segments[0]
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            && segments[1]
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    })
}

fn release_asset_url_segments(value: &str) -> Option<Vec<&str>> {
    if !value.starts_with("https://github.com/")
        || value.contains(['?', '#', '\\'])
        || value
            .bytes()
            .any(|byte| !byte.is_ascii() || byte.is_ascii_control() || byte == b' ')
    {
        return None;
    }
    let segments = value
        .strip_prefix("https://github.com/")?
        .split('/')
        .collect::<Vec<_>>();
    (segments.len() == 6
        && !segments[0].is_empty()
        && segments[0] != "."
        && segments[0] != ".."
        && !segments[1].is_empty()
        && segments[1] != "."
        && segments[1] != ".."
        && segments[2] == "releases"
        && segments[3] == "download"
        && !segments[4].is_empty()
        && !segments[5].is_empty())
    .then_some(segments)
}

pub trait UpstreamSource {
    type Error: Error + Send + Sync + 'static;

    fn probe_configs<'a>(
        &'a self,
        route_hosts: &'a [String],
        address_family: ProbeAddressFamily,
        reporter: &'a ProgressHandle,
    ) -> impl Future<Output = Result<ProbeBatch, Self::Error>> + Send + 'a;

    fn download_verified<'a>(
        &'a self,
        artifact: &'a DiscoveredArtifact,
        destination: &'a Path,
        reporter: &'a ProgressHandle,
    ) -> impl Future<Output = Result<DownloadedArtifact, Self::Error>> + Send + 'a;
}

/// Provides safe diagnostics and failure categories for release-store operations.
pub trait ReleaseStoreError: Error + Send + Sync + 'static {
    fn failure_kind(&self) -> ProgressFailureKind;

    /// Returns a concise message with credentials, signed URLs, and response bodies removed.
    fn diagnostic(&self) -> String;

    fn http_status(&self) -> Option<u16> {
        None
    }

    fn request_error(&self) -> Option<String> {
        None
    }
}

pub trait ReleaseStore {
    type Error: ReleaseStoreError;

    fn inspect<'a>(
        &'a self,
        version: &'a ReleaseVersion,
        reporter: &'a ProgressHandle,
    ) -> impl Future<Output = Result<Option<RemoteRelease>, Self::Error>> + Send + 'a;

    fn create_draft<'a>(
        &'a self,
        version: &'a ReleaseVersion,
        reporter: &'a ProgressHandle,
    ) -> impl Future<Output = Result<RemoteRelease, Self::Error>> + Send + 'a;

    fn upload_asset<'a>(
        &'a self,
        tag: &'a str,
        name: &'a str,
        path: &'a Path,
        reporter: &'a ProgressHandle,
    ) -> impl Future<Output = Result<RemoteAsset, Self::Error>> + Send + 'a;

    fn download_asset<'a>(
        &'a self,
        tag: &'a str,
        name: &'a str,
        destination: &'a Path,
        reporter: &'a ProgressHandle,
    ) -> impl Future<Output = Result<RemoteAsset, Self::Error>> + Send + 'a;

    fn publish<'a>(
        &'a self,
        tag: &'a str,
        reporter: &'a ProgressHandle,
    ) -> impl Future<Output = Result<RemoteRelease, Self::Error>> + Send + 'a;
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
