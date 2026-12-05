use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use qq_release_core::{
    ArtifactKey, ProgressHandle, REQUIRED_ARTIFACTS, ReleaseManifest, ReleaseStore, ReleaseVersion,
    RemoteAsset, RemoteRelease, RemoteReleaseState, SourceSnapshot,
};
use serde_json::from_slice;
use tokio::fs::read;

use crate::AppError;

pub(crate) struct ReleaseAuditor;

pub(crate) struct DownloadAssetOptions<'a> {
    pub(crate) expected_asset: &'a RemoteAsset,
    pub(crate) expected_size: Option<u64>,
    pub(crate) expected_sha256: Option<&'a str>,
    pub(crate) directory: &'a Path,
    pub(crate) stage: &'static str,
}

pub(crate) struct VerifyPublishedOptions<'a> {
    pub(crate) expected: &'a ReleaseManifest,
    pub(crate) directory: &'a Path,
    pub(crate) verify_all_contents: bool,
    pub(crate) reporter: &'a ProgressHandle,
}

impl ReleaseAuditor {
    pub(crate) fn validate_draft(
        remote: &RemoteRelease,
        version: &ReleaseVersion,
    ) -> Result<(), AppError> {
        if remote.version() != version
            || remote.tag() != format!("qq-v{version}")
            || remote.state() != RemoteReleaseState::Draft
        {
            return Err(AppError::invariant(
                "draft",
                "remote draft does not match the observed version",
            ));
        }
        let mut allowed = expected_package_names(version);
        allowed.insert("manifest.json".to_owned());
        if remote
            .assets()
            .iter()
            .any(|asset| !allowed.contains(asset.name()))
        {
            return Err(AppError::invariant(
                "draft",
                "remote draft contains an unexpected asset",
            ));
        }
        Ok(())
    }

    pub(crate) fn validate_snapshot_manifest(
        snapshot: &SourceSnapshot,
        release: &ReleaseManifest,
    ) -> Result<(), AppError> {
        if release.version() != &snapshot.source_config.version
            || release.source_config() != &snapshot.source_config
            || release.artifacts().len() != snapshot.artifacts.len()
        {
            return Err(AppError::invariant(
                "recovery",
                "release manifest does not match the current official source metadata",
            ));
        }
        let discovered = snapshot
            .artifacts
            .iter()
            .map(|artifact| (artifact.key, artifact))
            .collect::<BTreeMap<ArtifactKey, _>>();
        for record in release.artifacts() {
            let key = ArtifactKey::new(record.architecture, record.format);
            let Some(source) = discovered.get(&key) else {
                return Err(AppError::invariant(
                    "recovery",
                    "release manifest contains an asset absent from the current source",
                ));
            };
            if record.upstream_filename != source.upstream_filename
                || record.source_url != source.source_url
            {
                return Err(AppError::invariant(
                    "recovery",
                    "release manifest source identity differs from the current source",
                ));
            }
        }
        Ok(())
    }

    pub(crate) async fn verify_published<R: ReleaseStore>(
        store: &R,
        remote: &RemoteRelease,
        options: VerifyPublishedOptions<'_>,
    ) -> Result<(), AppError> {
        let VerifyPublishedOptions {
            expected,
            directory,
            verify_all_contents,
            reporter,
        } = options;
        if remote.version() != expected.version()
            || remote.tag() != expected.tag()
            || remote.state() != RemoteReleaseState::Published
        {
            return Err(AppError::invariant(
                "release_audit",
                "published Release does not match the indexed version and tag",
            ));
        }
        let remote_assets = Self::index_remote_assets(remote, expected, "release_audit")?;
        let expected_names = expected_package_names(expected.version());
        let mut required_names = expected_names.clone();
        required_names.insert("manifest.json".to_owned());
        if remote_assets.keys().cloned().collect::<BTreeSet<_>>() != required_names {
            return Err(AppError::invariant(
                "release_audit",
                "published Release asset names differ from the indexed manifest",
            ));
        }

        for artifact in expected.artifacts() {
            let Some(remote_asset) = remote_assets.get(&artifact.name) else {
                return Err(AppError::invariant(
                    "release_audit",
                    "published Release is missing a required package",
                ));
            };
            if remote_asset.size() != artifact.size
                || remote_asset.download_url() != artifact.release_asset_url
                || remote_asset
                    .sha256()
                    .is_some_and(|digest| digest != artifact.sha256)
            {
                return Err(AppError::invariant(
                    "release_audit",
                    "published package metadata differs from the indexed manifest",
                ));
            }
            if verify_all_contents || remote_asset.sha256().is_none() {
                Self::download_and_check(
                    store,
                    remote,
                    DownloadAssetOptions {
                        expected_asset: remote_asset,
                        expected_size: Some(artifact.size),
                        expected_sha256: Some(&artifact.sha256),
                        directory,
                        stage: "release_audit",
                    },
                    reporter,
                )
                .await?;
            }
        }

        let remote_manifest = remote_assets.get("manifest.json").ok_or_else(|| {
            AppError::invariant(
                "release_audit",
                "published Release is missing its version manifest",
            )
        })?;
        let path = Self::download_and_check(
            store,
            remote,
            DownloadAssetOptions {
                expected_asset: remote_manifest,
                expected_size: None,
                expected_sha256: remote_manifest.sha256(),
                directory,
                stage: "release_audit",
            },
            reporter,
        )
        .await?;
        let bytes = read(path)
            .await
            .map_err(|error| AppError::failure("release_audit", error))?;
        let release_manifest: ReleaseManifest =
            from_slice(&bytes).map_err(|error| AppError::failure("release_audit", error))?;
        if &release_manifest != expected {
            return Err(AppError::invariant(
                "release_audit",
                "Release manifest differs from the repository manifest",
            ));
        }
        Ok(())
    }

    pub(crate) async fn read_draft_manifest<R: ReleaseStore>(
        store: &R,
        remote: &RemoteRelease,
        directory: &Path,
        reporter: &ProgressHandle,
    ) -> Result<Option<ReleaseManifest>, AppError> {
        let Some(asset) = remote
            .assets()
            .iter()
            .find(|asset| asset.name() == "manifest.json")
        else {
            return Ok(None);
        };
        let path = Self::download_and_check(
            store,
            remote,
            DownloadAssetOptions {
                expected_asset: asset,
                expected_size: Some(asset.size()),
                expected_sha256: asset.sha256(),
                directory,
                stage: "draft",
            },
            reporter,
        )
        .await?;
        let bytes = read(path)
            .await
            .map_err(|error| AppError::failure("draft", error))?;
        let manifest = from_slice(&bytes).map_err(|error| AppError::failure("draft", error))?;
        Ok(Some(manifest))
    }

    pub(crate) async fn download_and_check<R: ReleaseStore>(
        store: &R,
        remote: &RemoteRelease,
        options: DownloadAssetOptions<'_>,
        reporter: &ProgressHandle,
    ) -> Result<PathBuf, AppError> {
        let destination = options.directory.join(options.expected_asset.name());
        let downloaded = store
            .download_asset(
                remote.tag(),
                options.expected_asset.name(),
                &destination,
                reporter,
            )
            .await
            .map_err(|error| {
                if options.stage == "draft" {
                    AppError::network_failure(options.stage, error)
                } else {
                    AppError::failure(options.stage, error)
                }
            })?;
        if downloaded.name() != options.expected_asset.name()
            || downloaded.download_url() != options.expected_asset.download_url()
            || downloaded.size() != options.expected_asset.size()
            || options
                .expected_size
                .is_some_and(|size| downloaded.size() != size)
            || downloaded.sha256().is_none_or(|digest| {
                options
                    .expected_sha256
                    .is_some_and(|expected| digest != expected)
            })
        {
            return Err(AppError::invariant(
                options.stage,
                "downloaded Release asset metadata or digest did not match",
            ));
        }
        Ok(destination)
    }

    fn index_remote_assets(
        remote: &RemoteRelease,
        expected: &ReleaseManifest,
        stage: &'static str,
    ) -> Result<BTreeMap<String, RemoteAsset>, AppError> {
        let assets = remote
            .assets()
            .iter()
            .cloned()
            .map(|asset| (asset.name().to_owned(), asset))
            .collect::<BTreeMap<_, _>>();
        for artifact in expected.artifacts() {
            if !assets.contains_key(&artifact.name) {
                return Err(AppError::invariant(
                    stage,
                    "published Release does not contain every indexed package",
                ));
            }
        }
        Ok(assets)
    }
}

fn expected_package_names(version: &ReleaseVersion) -> BTreeSet<String> {
    REQUIRED_ARTIFACTS
        .iter()
        .map(|key| key.canonical_filename(version))
        .collect()
}
