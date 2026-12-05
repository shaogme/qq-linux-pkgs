use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use qq_release_core::{
    ArtifactKey, ArtifactManifest, ArtifactRecord, DownloadedArtifact, ProbeBatch, ProgressAsset,
    ProgressEventFactory, ProgressEventKind, ProgressHandle, ProgressOperation,
    ProgressRemoteState, REQUIRED_ARTIFACTS, ReleaseManifest, ReleaseManifestInput, ReleasePolicy,
    ReleaseStore, RemoteAsset, RemoteRelease, RemoteReleaseState, SourcePolicy, SourceSnapshot,
    UpstreamSource,
};
use serde_json::{from_slice, to_vec_pretty};
use tempfile::tempdir;
use tokio::{fs, io::AsyncWriteExt};

use crate::{
    AppError, PublicationOutcome, RunOptions,
    audit::{DownloadAssetOptions, ReleaseAuditor, VerifyPublishedOptions},
};

pub struct ReleasePublisher<Source, Store> {
    source: Source,
    store: Store,
    policy: ReleasePolicy,
}

struct CandidateRemote {
    snapshot: SourceSnapshot,
    remote: Option<RemoteRelease>,
    draft_manifest: Option<ReleaseManifest>,
}

struct CandidatePublication<'a> {
    manifest: &'a mut ArtifactManifest,
    snapshot: &'a SourceSnapshot,
    remote: Option<RemoteRelease>,
    draft_manifest: Option<ReleaseManifest>,
    options: &'a RunOptions,
    reporter: &'a ProgressHandle,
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
        reporter: &ProgressHandle,
    ) -> Result<PublicationOutcome, AppError> {
        manifest
            .validate()
            .map_err(|error| AppError::failure("manifest", error))?;
        let plan = self
            .policy
            .plan_batch(manifest, &batch)
            .map_err(|error| AppError::failure("discovery", error))?;
        let observed_versions = plan.observed_versions().to_vec();
        let mut planned = ProgressEventFactory::event(ProgressEventKind::PolicyPlanned);
        planned.completed = Some(plan.candidates().len() as u64);
        planned.observation_count = Some(observed_versions.len() as u64);
        planned.latest_version = manifest.latest_version().cloned();
        reporter.report(planned);
        self.audit_indexed_release(manifest, reporter)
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
        let mut preflight =
            ProgressEventFactory::event(ProgressEventKind::CandidatePreflightStarted);
        preflight.total = Some(plan.candidates().len() as u64);
        reporter.report(preflight);
        for snapshot in plan.candidates() {
            let mut preflight_item =
                ProgressEventFactory::event(ProgressEventKind::CandidatePreflightStarted);
            preflight_item.version = Some(snapshot.source_config.version.clone());
            reporter.report(preflight_item);
            let remote = self
                .store
                .inspect(&snapshot.source_config.version, reporter)
                .await
                .map_err(|error| {
                    AppError::store_failure("remote_inspection", &error).with_progress(
                        observed_versions.clone(),
                        Vec::new(),
                        Some(snapshot.source_config.version.clone()),
                    )
                })?;
            let mut draft_manifest = None;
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
                        draft_manifest = ReleaseAuditor::read_draft_manifest(
                            &self.store,
                            remote_release,
                            workspace.path(),
                            reporter,
                        )
                        .await
                        .map_err(|error| {
                            error.with_progress(
                                observed_versions.clone(),
                                Vec::new(),
                                Some(snapshot.source_config.version.clone()),
                            )
                        })?;
                        if let Some(saved_manifest) = draft_manifest.as_ref() {
                            let mut read =
                                ProgressEventFactory::event(ProgressEventKind::DraftManifestRead);
                            read.version = Some(snapshot.source_config.version.clone());
                            read.remote_state = Some(ProgressRemoteState::Draft);
                            reporter.report(read);
                            ReleaseAuditor::validate_snapshot_manifest(snapshot, saved_manifest)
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
                draft_manifest,
            });
        }
        let mut preflight_done =
            ProgressEventFactory::event(ProgressEventKind::CandidatePreflightCompleted);
        preflight_done.completed = Some(candidates.len() as u64);
        preflight_done.total = Some(candidates.len() as u64);
        reporter.report(preflight_done);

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
            let was_published = candidate
                .remote
                .as_ref()
                .is_some_and(|remote| remote.state() == RemoteReleaseState::Published);
            let progress_remote_state = Some(match candidate.remote.as_ref() {
                Some(remote) if remote.state() == RemoteReleaseState::Draft => {
                    ProgressRemoteState::Draft
                }
                Some(_) => ProgressRemoteState::Published,
                None => ProgressRemoteState::Missing,
            });
            let mut started = ProgressEventFactory::event(ProgressEventKind::CandidateStarted);
            started.version = Some(version.clone());
            started.total = Some(candidate.snapshot.artifacts.len() as u64);
            started.remote_state = progress_remote_state;
            reporter.report(started);
            let result = match candidate.remote {
                Some(remote) if remote.state() == RemoteReleaseState::Published => {
                    self.recover_published_release(manifest, &candidate.snapshot, &remote, reporter)
                        .await
                }
                remote => {
                    self.publish_candidate(CandidatePublication {
                        manifest,
                        snapshot: &candidate.snapshot,
                        remote,
                        draft_manifest: candidate.draft_manifest,
                        options: &options,
                        reporter,
                    })
                    .await
                }
            };
            if let Err(error) = result {
                let mut failed = ProgressEventFactory::event(ProgressEventKind::CandidateFailed);
                failed.version = Some(version.clone());
                failed.asset = error.failed_asset();
                failed.operation = error.failed_asset().map(|_| ProgressOperation::AssetUpload);
                failed.failure_kind = error.failure_kind();
                failed.http_status = error.http_status();
                failed.remote_state = was_published.then_some(ProgressRemoteState::Published);
                reporter.report(failed);
                return Err(error.with_progress(
                    observed_versions.clone(),
                    published_versions.clone(),
                    Some(version.clone()),
                ));
            }
            published_versions.push(version);
            let mut completed = ProgressEventFactory::event(if was_published {
                ProgressEventKind::CandidateRecovered
            } else {
                ProgressEventKind::CandidatePublished
            });
            completed.version = published_versions.last().cloned();
            completed.completed = Some(published_versions.len() as u64);
            completed.total = Some(plan.candidates().len() as u64);
            reporter.report(completed);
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

    async fn publish_candidate(&self, request: CandidatePublication<'_>) -> Result<(), AppError> {
        let CandidatePublication {
            manifest,
            snapshot,
            remote,
            draft_manifest,
            options,
            reporter,
        } = request;
        let observed_version = snapshot.source_config.version.clone();
        let tag = format!("qq-v{observed_version}");
        let workspace = tempdir().map_err(|error| AppError::failure("workspace", error))?;
        if let Some(saved_manifest) = draft_manifest.as_ref() {
            ReleaseAuditor::validate_snapshot_manifest(snapshot, saved_manifest)?;
        }
        let create_draft = remote.is_none();
        let downloaded = self
            .download_required_assets(snapshot, workspace.path(), reporter)
            .await?;
        let draft = match remote {
            Some(remote_release) => remote_release,
            None => self
                .store
                .create_draft(&observed_version, reporter)
                .await
                .map_err(|error| AppError::store_failure("draft", &error))?,
        };
        if create_draft {
            let mut created = ProgressEventFactory::event(ProgressEventKind::DraftCreated);
            created.version = Some(observed_version.clone());
            created.remote_state = Some(ProgressRemoteState::Draft);
            reporter.report(created);
        }
        ReleaseAuditor::validate_draft(&draft, &observed_version)?;

        let uploaded = self
            .upload_packages(&draft, snapshot, &downloaded, reporter)
            .await?;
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
        self.upload_release_manifest(&draft, &manifest_path, reporter)
            .await?;
        let published = self
            .store
            .publish(&tag, reporter)
            .await
            .map_err(|error| AppError::store_failure("publication", &error))?;
        if published.state() != RemoteReleaseState::Published
            || published.version() != &observed_version
            || published.tag() != tag
        {
            return Err(AppError::invariant(
                "publication",
                "remote Release did not confirm the requested published version",
            ));
        }
        let mut confirmed = ProgressEventFactory::event(ProgressEventKind::ReleasePublished);
        confirmed.version = Some(observed_version.clone());
        confirmed.remote_state = Some(ProgressRemoteState::Published);
        reporter.report(confirmed);
        ReleaseAuditor::verify_published(
            &self.store,
            &published,
            VerifyPublishedOptions {
                expected: &release_manifest,
                directory: workspace.path(),
                verify_all_contents: false,
                reporter,
            },
        )
        .await
        .map_err(|error| AppError::failure("publication", error))?;
        manifest
            .insert_release(release_manifest)
            .map_err(|error| AppError::failure("manifest", error))?;
        let mut indexed = ProgressEventFactory::event(ProgressEventKind::ManifestIndexed);
        indexed.version = Some(observed_version.clone());
        indexed.latest_version = manifest.latest_version().cloned();
        reporter.report(indexed);
        Ok(())
    }

    async fn audit_indexed_release(
        &self,
        manifest: &ArtifactManifest,
        reporter: &ProgressHandle,
    ) -> Result<(), AppError> {
        if manifest.releases().is_empty() {
            return Ok(());
        }
        let mut started =
            ProgressEventFactory::event(ProgressEventKind::IndexedReleaseAuditStarted);
        started.total = Some(manifest.releases().len() as u64);
        reporter.report(started);
        let workspace = tempdir().map_err(|error| AppError::failure("workspace", error))?;
        for indexed in manifest.releases() {
            let remote = self
                .store
                .inspect(indexed.version(), reporter)
                .await
                .map_err(|error| AppError::store_failure("release_audit", &error))?
                .ok_or_else(|| {
                    AppError::invariant(
                        "release_audit",
                        "repository manifest points to a missing GitHub Release or tag",
                    )
                })?;
            ReleaseAuditor::verify_published(
                &self.store,
                &remote,
                VerifyPublishedOptions {
                    expected: indexed,
                    directory: workspace.path(),
                    verify_all_contents: false,
                    reporter,
                },
            )
            .await?;
        }
        let mut completed =
            ProgressEventFactory::event(ProgressEventKind::IndexedReleaseAuditCompleted);
        completed.completed = Some(manifest.releases().len() as u64);
        completed.total = Some(manifest.releases().len() as u64);
        reporter.report(completed);
        Ok(())
    }

    async fn recover_published_release(
        &self,
        manifest: &mut ArtifactManifest,
        snapshot: &SourceSnapshot,
        remote: &RemoteRelease,
        reporter: &ProgressHandle,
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
            reporter,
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
            VerifyPublishedOptions {
                expected: &release_manifest,
                directory: workspace.path(),
                verify_all_contents: true,
                reporter,
            },
        )
        .await?;
        manifest
            .insert_release(release_manifest)
            .map_err(|error| AppError::failure("recovery", error))?;
        let mut indexed = ProgressEventFactory::event(ProgressEventKind::ManifestIndexed);
        indexed.version = Some(snapshot.source_config.version.clone());
        indexed.latest_version = manifest.latest_version().cloned();
        reporter.report(indexed);
        Ok(())
    }

    async fn download_required_assets(
        &self,
        snapshot: &SourceSnapshot,
        directory: &Path,
        reporter: &ProgressHandle,
    ) -> Result<BTreeMap<ArtifactKey, DownloadedArtifact>, AppError> {
        let mut downloaded = BTreeMap::new();
        for artifact in &snapshot.artifacts {
            let name = artifact
                .key
                .canonical_filename(&snapshot.source_config.version);
            let destination = directory.join(name);
            let mut started =
                ProgressEventFactory::event(ProgressEventKind::PackageDownloadStarted);
            started.version = Some(snapshot.source_config.version.clone());
            started.asset = Some(ProgressAsset::Package(artifact.key));
            started.operation = Some(ProgressOperation::PackageDownload);
            reporter.report(started);
            let package = self
                .source
                .download_verified(artifact, &destination, reporter)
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
            let mut validated = ProgressEventFactory::event(ProgressEventKind::PackageValidated);
            validated.version = Some(snapshot.source_config.version.clone());
            validated.asset = Some(ProgressAsset::Package(artifact.key));
            validated.bytes_transferred = Some(metadata.len());
            reporter.report(validated);
            downloaded.insert(artifact.key, package);
        }
        Ok(downloaded)
    }

    async fn upload_packages(
        &self,
        draft: &RemoteRelease,
        snapshot: &SourceSnapshot,
        downloaded: &BTreeMap<ArtifactKey, DownloadedArtifact>,
        reporter: &ProgressHandle,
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
                .upload_asset(draft.tag(), &name, &package.path, reporter)
                .await
                .map_err(|error| {
                    AppError::store_failure("upload", &error)
                        .with_failed_asset(ProgressAsset::Package(artifact.key))
                })?;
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
        reporter: &ProgressHandle,
    ) -> Result<(), AppError> {
        let metadata = fs::metadata(path)
            .await
            .map_err(|error| AppError::failure("manifest", error))?;
        let uploaded = self
            .store
            .upload_asset(draft.tag(), "manifest.json", path, reporter)
            .await
            .map_err(|error| {
                AppError::store_failure("upload", &error)
                    .with_failed_asset(ProgressAsset::ReleaseManifest)
            })?;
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
