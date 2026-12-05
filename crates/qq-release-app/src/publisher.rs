use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use qq_release_core::{
    ArtifactKey, ArtifactManifest, ArtifactRecord, DownloadedArtifact, ProbeBatch,
    REQUIRED_ARTIFACTS, ReleaseManifest, ReleaseManifestInput, ReleasePolicy, ReleaseStore,
    RemoteAsset, RemoteRelease, RemoteReleaseState, SourcePolicy, SourceSnapshot, UpstreamSource,
};
use serde_json::{from_slice, to_vec_pretty};
use tempfile::tempdir;
use tokio::{fs, io::AsyncWriteExt};
use tracing::info;

use crate::{
    AppError, PublicationOutcome, RunOptions,
    audit::{DownloadAssetOptions, ReleaseAuditor},
};

pub struct ReleasePublisher<Source, Store> {
    source: Source,
    store: Store,
    policy: ReleasePolicy,
}

struct CandidateRemote {
    snapshot: SourceSnapshot,
    remote: Option<RemoteRelease>,
}

impl<Source, Store> ReleasePublisher<Source, Store>
where
    Source: UpstreamSource,
    Store: ReleaseStore,
{
    pub fn new(source: Source, store: Store) -> Self {
        Self {
            source,
            store,
            policy: ReleasePolicy,
        }
    }

    pub async fn run(
        &self,
        manifest: &mut ArtifactManifest,
        batch: ProbeBatch,
        options: RunOptions,
    ) -> Result<PublicationOutcome, AppError> {
        manifest
            .validate()
            .map_err(|error| AppError::failure("manifest", error))?;
        let plan = self
            .policy
            .plan_batch(manifest, &batch)
            .map_err(|error| AppError::failure("discovery", error))?;
        let observed_versions = plan.observed_versions().to_vec();
        self.audit_indexed_release(manifest)
            .await
            .map_err(|error| error.with_progress(observed_versions.clone(), Vec::new(), None))?;

        if plan.candidates().is_empty() {
            let latest = manifest.latest_version().cloned().ok_or_else(|| {
                AppError::invariant("policy", "a non-empty manifest baseline is required")
            })?;
            return Ok(PublicationOutcome::NoNewVersion {
                observed_versions,
                latest_published_version: latest,
            });
        }

        let mut candidates = Vec::with_capacity(plan.candidates().len());
        for snapshot in plan.candidates() {
            let remote = self
                .store
                .inspect(&snapshot.source_config.version)
                .await
                .map_err(|error| {
                    AppError::failure("remote_inspection", error).with_progress(
                        observed_versions.clone(),
                        Vec::new(),
                        Some(snapshot.source_config.version.clone()),
                    )
                })?;
            if let Some(remote_release) = remote.as_ref() {
                match remote_release.state() {
                    RemoteReleaseState::Draft => {
                        ReleaseAuditor::validate_draft(
                            remote_release,
                            &snapshot.source_config.version,
                        )
                        .map_err(|error| {
                            error.with_progress(
                                observed_versions.clone(),
                                Vec::new(),
                                Some(snapshot.source_config.version.clone()),
                            )
                        })?;
                        let workspace = tempdir().map_err(|error| {
                            AppError::failure("workspace", error).with_progress(
                                observed_versions.clone(),
                                Vec::new(),
                                Some(snapshot.source_config.version.clone()),
                            )
                        })?;
                        if let Some(draft_manifest) = ReleaseAuditor::read_draft_manifest(
                            &self.store,
                            remote_release,
                            workspace.path(),
                        )
                        .await
                        .map_err(|error| {
                            error.with_progress(
                                observed_versions.clone(),
                                Vec::new(),
                                Some(snapshot.source_config.version.clone()),
                            )
                        })? {
                            ReleaseAuditor::validate_snapshot_manifest(snapshot, &draft_manifest)
                                .map_err(|error| {
                                error.with_progress(
                                    observed_versions.clone(),
                                    Vec::new(),
                                    Some(snapshot.source_config.version.clone()),
                                )
                            })?;
                        }
                    }
                    RemoteReleaseState::Published => {
                        if remote_release.version() != &snapshot.source_config.version {
                            return Err(AppError::invariant(
                                "remote_inspection",
                                "published Release version does not match the discovered version",
                            )
                            .with_progress(
                                observed_versions,
                                Vec::new(),
                                Some(snapshot.source_config.version.clone()),
                            ));
                        }
                    }
                }
            }
            candidates.push(CandidateRemote {
                snapshot: snapshot.clone(),
                remote,
            });
        }

        if !candidates.is_empty() && !is_utc_timestamp(options.published_at()) {
            return Err(AppError::invariant(
                "publication",
                "published_at must be an RFC 3339 UTC timestamp",
            )
            .with_progress(observed_versions, Vec::new(), None));
        }

        let mut published_versions = Vec::new();
        for candidate in candidates {
            let version = candidate.snapshot.source_config.version.clone();
            let result = match candidate.remote {
                Some(remote) if remote.state() == RemoteReleaseState::Published => {
                    self.recover_published_release(manifest, &candidate.snapshot, &remote)
                        .await
                }
                remote => {
                    self.publish_candidate(manifest, &candidate.snapshot, remote, &options)
                        .await
                }
            };
            result.map_err(|error| {
                error.with_progress(
                    observed_versions.clone(),
                    published_versions.clone(),
                    Some(version.clone()),
                )
            })?;
            published_versions.push(version);
        }

        let latest = manifest.latest_version().cloned().ok_or_else(|| {
            AppError::invariant("manifest", "published manifest has no latest version")
                .with_progress(observed_versions.clone(), published_versions.clone(), None)
        })?;
        if published_versions.is_empty() {
            return Ok(PublicationOutcome::NoNewVersion {
                observed_versions,
                latest_published_version: latest,
            });
        }
        Ok(PublicationOutcome::Published {
            observed_versions,
            published_versions,
            latest_published_version: latest,
        })
    }

    async fn publish_candidate(
        &self,
        manifest: &mut ArtifactManifest,
        snapshot: &SourceSnapshot,
        remote: Option<RemoteRelease>,
        options: &RunOptions,
    ) -> Result<(), AppError> {
        let observed_version = snapshot.source_config.version.clone();
        let tag = format!("qq-v{observed_version}");
        let workspace = tempdir().map_err(|error| AppError::failure("workspace", error))?;
        let draft_manifest = match remote.as_ref() {
            Some(remote_release) => {
                let saved = ReleaseAuditor::read_draft_manifest(
                    &self.store,
                    remote_release,
                    workspace.path(),
                )
                .await?;
                if let Some(saved_manifest) = saved.as_ref() {
                    ReleaseAuditor::validate_snapshot_manifest(snapshot, saved_manifest)?;
                }
                saved
            }
            None => None,
        };
        let downloaded = self
            .download_required_assets(snapshot, workspace.path())
            .await?;
        let draft = match remote {
            Some(remote_release) => remote_release,
            None => self
                .store
                .create_draft(&observed_version)
                .await
                .map_err(|error| AppError::failure("draft", error))?,
        };
        ReleaseAuditor::validate_draft(&draft, &observed_version)?;

        let uploaded = self.upload_packages(&draft, snapshot, &downloaded).await?;
        let release_manifest = self.build_release_manifest(
            snapshot,
            &downloaded,
            &uploaded,
            draft_manifest
                .as_ref()
                .map_or(options.published_at(), ReleaseManifest::published_at),
        )?;
        if draft_manifest
            .as_ref()
            .is_some_and(|saved| saved != &release_manifest)
        {
            return Err(AppError::invariant(
                "draft",
                "existing draft manifest differs from the verified package set",
            ));
        }

        let manifest_path = self
            .write_release_manifest(&release_manifest, workspace.path())
            .await?;
        self.upload_release_manifest(&draft, &manifest_path).await?;
        let published = self
            .store
            .publish(&tag)
            .await
            .map_err(|error| AppError::failure("publication", error))?;
        ReleaseAuditor::verify_published(
            &self.store,
            &published,
            &release_manifest,
            workspace.path(),
            false,
        )
        .await
        .map_err(|error| AppError::failure("publication", error))?;
        manifest
            .insert_release(release_manifest)
            .map_err(|error| AppError::failure("manifest", error))?;
        info!(version = %observed_version, "QQ Linux release published");
        Ok(())
    }

    async fn audit_indexed_release(&self, manifest: &ArtifactManifest) -> Result<(), AppError> {
        if manifest.releases().is_empty() {
            return Ok(());
        }
        let workspace = tempdir().map_err(|error| AppError::failure("workspace", error))?;
        for indexed in manifest.releases() {
            let remote = self
                .store
                .inspect(indexed.version())
                .await
                .map_err(|error| AppError::failure("release_audit", error))?
                .ok_or_else(|| {
                    AppError::invariant(
                        "release_audit",
                        "repository manifest points to a missing GitHub Release or tag",
                    )
                })?;
            ReleaseAuditor::verify_published(
                &self.store,
                &remote,
                indexed,
                workspace.path(),
                false,
            )
            .await?;
        }
        Ok(())
    }

    async fn recover_published_release(
        &self,
        manifest: &mut ArtifactManifest,
        snapshot: &SourceSnapshot,
        remote: &RemoteRelease,
    ) -> Result<(), AppError> {
        if remote.version() != &snapshot.source_config.version {
            return Err(AppError::invariant(
                "recovery",
                "published Release tag does not match the observed upstream version",
            ));
        }
        let workspace = tempdir().map_err(|error| AppError::failure("workspace", error))?;
        let manifest_asset = remote
            .assets()
            .iter()
            .find(|asset| asset.name() == "manifest.json")
            .ok_or_else(|| {
                AppError::invariant("recovery", "published Release has no manifest.json")
            })?;
        let remote_manifest_path = ReleaseAuditor::download_and_check(
            &self.store,
            remote,
            DownloadAssetOptions {
                expected_asset: manifest_asset,
                expected_size: None,
                expected_sha256: manifest_asset.sha256(),
                directory: workspace.path(),
                stage: "recovery",
            },
        )
        .await?;
        let bytes = fs::read(&remote_manifest_path)
            .await
            .map_err(|error| AppError::failure("recovery", error))?;
        let release_manifest: ReleaseManifest =
            from_slice(&bytes).map_err(|error| AppError::failure("recovery", error))?;
        ReleaseAuditor::validate_snapshot_manifest(snapshot, &release_manifest)?;
        ReleaseAuditor::verify_published(
            &self.store,
            remote,
            &release_manifest,
            workspace.path(),
            true,
        )
        .await?;
        manifest
            .insert_release(release_manifest)
            .map_err(|error| AppError::failure("recovery", error))?;
        info!(version = %snapshot.source_config.version, "recovered published QQ release index");
        Ok(())
    }

    async fn download_required_assets(
        &self,
        snapshot: &SourceSnapshot,
        directory: &Path,
    ) -> Result<BTreeMap<ArtifactKey, DownloadedArtifact>, AppError> {
        let mut downloaded = BTreeMap::new();
        for artifact in &snapshot.artifacts {
            let name = artifact
                .key
                .canonical_filename(&snapshot.source_config.version);
            let destination = directory.join(name);
            let package = self
                .source
                .download_verified(artifact, &destination)
                .await
                .map_err(|error| {
                    AppError::failure(
                        "download",
                        format!("{}: {error}", artifact.upstream_filename),
                    )
                })?;
            self.policy
                .validate_downloaded_artifact(artifact, &package)
                .map_err(|error| AppError::failure("validation", error))?;
            if package.path != destination {
                return Err(AppError::invariant(
                    "validation",
                    "source wrote a package outside the current temporary workspace",
                ));
            }
            let metadata = fs::metadata(&destination)
                .await
                .map_err(|error| AppError::failure("validation", error))?;
            if !metadata.is_file() || metadata.len() != package.size {
                return Err(AppError::invariant(
                    "validation",
                    "downloaded package size differs from its verified metadata",
                ));
            }
            downloaded.insert(artifact.key, package);
        }
        Ok(downloaded)
    }

    async fn upload_packages(
        &self,
        draft: &RemoteRelease,
        snapshot: &SourceSnapshot,
        downloaded: &BTreeMap<ArtifactKey, DownloadedArtifact>,
    ) -> Result<BTreeMap<ArtifactKey, RemoteAsset>, AppError> {
        let mut uploaded = BTreeMap::new();
        for artifact in &snapshot.artifacts {
            let package = downloaded.get(&artifact.key).ok_or_else(|| {
                AppError::invariant("upload", "a required verified package is missing")
            })?;
            let name = artifact
                .key
                .canonical_filename(&snapshot.source_config.version);
            let remote = self
                .store
                .upload_asset(draft.tag(), &name, &package.path)
                .await
                .map_err(|error| AppError::failure("upload", error))?;
            if remote.name() != name
                || remote.size() != package.size
                || remote.sha256() != Some(package.sha256.as_str())
            {
                return Err(AppError::invariant(
                    "upload",
                    "uploaded package size or SHA-256 differs from the verified download",
                ));
            }
            uploaded.insert(artifact.key, remote);
        }
        Ok(uploaded)
    }

    fn build_release_manifest(
        &self,
        snapshot: &SourceSnapshot,
        downloaded: &BTreeMap<ArtifactKey, DownloadedArtifact>,
        uploaded: &BTreeMap<ArtifactKey, RemoteAsset>,
        published_at: &str,
    ) -> Result<ReleaseManifest, AppError> {
        let mut artifacts = Vec::with_capacity(REQUIRED_ARTIFACTS.len());
        for key in REQUIRED_ARTIFACTS {
            let discovered = snapshot
                .artifacts
                .iter()
                .find(|artifact| artifact.key == key)
                .ok_or_else(|| {
                    AppError::invariant("manifest", "required source asset is missing")
                })?;
            let package = downloaded
                .get(&key)
                .ok_or_else(|| AppError::invariant("manifest", "verified package is missing"))?;
            let remote = uploaded
                .get(&key)
                .ok_or_else(|| AppError::invariant("manifest", "uploaded package is missing"))?;
            artifacts.push(ArtifactRecord {
                name: key.canonical_filename(&snapshot.source_config.version),
                upstream_filename: discovered.upstream_filename.clone(),
                architecture: key.architecture(),
                format: key.format(),
                size: package.size,
                sha256: package.sha256.clone(),
                source_url: discovered.source_url.clone(),
                release_asset_url: remote.download_url().to_owned(),
            });
        }
        let version = snapshot.source_config.version.clone();
        ReleaseManifest::new(ReleaseManifestInput {
            tag: format!("qq-v{version}"),
            version,
            published_at: published_at.to_owned(),
            source_policy: SourcePolicy::OfficialPcConfig,
            source_config: snapshot.source_config.clone(),
            artifacts,
        })
        .map_err(|error| AppError::failure("manifest", error))
    }

    async fn write_release_manifest(
        &self,
        release: &ReleaseManifest,
        directory: &Path,
    ) -> Result<PathBuf, AppError> {
        let mut bytes =
            to_vec_pretty(release).map_err(|error| AppError::failure("manifest", error))?;
        bytes.push(b'\n');
        let path = directory.join("manifest.json");
        let mut file = fs::File::create(&path)
            .await
            .map_err(|error| AppError::failure("manifest", error))?;
        file.write_all(&bytes)
            .await
            .map_err(|error| AppError::failure("manifest", error))?;
        file.flush()
            .await
            .map_err(|error| AppError::failure("manifest", error))?;
        Ok(path)
    }

    async fn upload_release_manifest(
        &self,
        draft: &RemoteRelease,
        path: &Path,
    ) -> Result<(), AppError> {
        let metadata = fs::metadata(path)
            .await
            .map_err(|error| AppError::failure("manifest", error))?;
        let uploaded = self
            .store
            .upload_asset(draft.tag(), "manifest.json", path)
            .await
            .map_err(|error| AppError::failure("upload", error))?;
        if uploaded.name() != "manifest.json" || uploaded.size() != metadata.len() {
            return Err(AppError::invariant(
                "upload",
                "uploaded Release manifest size or filename did not match",
            ));
        }
        Ok(())
    }
}

fn is_utc_timestamp(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
        || !bytes[11..13].iter().all(u8::is_ascii_digit)
        || !bytes[14..16].iter().all(u8::is_ascii_digit)
        || !bytes[17..19].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let year = decimal_value(&bytes[0..4]);
    let month = decimal_value(&bytes[5..7]);
    let day = decimal_value(&bytes[8..10]);
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => return false,
    };
    if year == 0
        || !(1..=month_days).contains(&day)
        || decimal_value(&bytes[11..13]) > 23
        || decimal_value(&bytes[14..16]) > 59
        || decimal_value(&bytes[17..19]) > 60
    {
        return false;
    }
    let remainder = &value[19..];
    if remainder == "Z" {
        return true;
    }
    remainder
        .strip_prefix('.')
        .and_then(|fraction| fraction.strip_suffix('Z'))
        .is_some_and(|fraction| {
            !fraction.is_empty() && fraction.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn decimal_value(digits: &[u8]) -> u32 {
    digits
        .iter()
        .fold(0, |value, digit| value * 10 + u32::from(digit - b'0'))
}
