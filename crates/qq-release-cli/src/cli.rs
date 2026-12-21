use std::{
    env::current_dir,
    fs::{File, canonicalize, symlink_metadata},
    io::ErrorKind,
    path::{Component, Path, PathBuf},
    process::ExitCode,
};

use clap::{Args, Parser, Subcommand, ValueEnum};
use qq_release_app::{PublicationOutcome, ReleasePublisher, RunOptions};
use qq_release_core::{
    ArtifactManifest, ProbeAddressFamily, ProbeBatch, ProbeConflict, ProbeDiagnostic, ProbeDnsView,
    ProbeFailure, ProbeObservation, ProbeRoute, ProbeRouteInput, ProbeScope, ProbeStopReason,
    ProgressEventFactory, ProgressEventKind, ProgressHandle, ProgressPublishStatus, ReleaseVersion,
    UpstreamSource,
};
use qq_release_github::GitHubReleaseStore;
use qq_release_source::TencentSource;
use serde::Serialize;
use serde_json::to_vec_pretty;
use tempfile::{Builder as TempDirectoryBuilder, TempDir};
use tokio::{fs, io::AsyncWriteExt};
use tracing_subscriber::{EnvFilter, fmt};

use crate::support::{
    CheckStateFactory, CliFailure, CliFailureEvent, JsonFile, RunMetadata, TracingProgressReporter,
};

const PROBE_REPORT_SCHEMA_VERSION: u32 = 2;

#[derive(Clone, Copy, ValueEnum)]
pub(super) enum AddressFamilyArg {
    Ipv4,
    Ipv6,
    Dual,
}

#[derive(Args)]
pub(super) struct PublishArgs {
    #[arg(long, default_value = "artifacts/manifest.json")]
    manifest: PathBuf,
    #[arg(long, default_value = "state/last-check.json")]
    state: PathBuf,
    #[arg(long, env = "GITHUB_REPOSITORY")]
    repository: Option<String>,
    #[arg(long)]
    probe_report: PathBuf,
    #[arg(long, value_enum)]
    address_family: AddressFamilyArg,
    #[arg(long = "route-host", action = clap::ArgAction::Append)]
    route_hosts: Vec<String>,
}

#[derive(Args)]
pub(super) struct ProbeArgs {
    #[arg(long)]
    output: PathBuf,
    #[arg(long, value_enum)]
    address_family: AddressFamilyArg,
    #[arg(long = "route-host", action = clap::ArgAction::Append)]
    route_hosts: Vec<String>,
}

#[derive(Subcommand)]
enum Command {
    Publish(PublishArgs),
    Probe(ProbeArgs),
}

#[derive(Parser)]
#[command(name = "qq-release", about = "Publish verified QQ Linux packages")]
pub(super) struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Serialize)]
struct ProbeReport<'a> {
    schema_version: u32,
    complete: bool,
    scope: Option<&'a ProbeScope>,
    inputs: &'a [ProbeRouteInput],
    dns_views: &'a [ProbeDnsView],
    routes: &'a [ProbeRoute],
    observations: &'a [ProbeObservation],
    failures: &'a [ProbeFailure],
    diagnostics: &'a [ProbeDiagnostic],
    conflicts: &'a [ProbeConflict],
    stop_reason: Option<ProbeStopReason>,
}

pub(super) struct PersistOutcome<'a> {
    pub(super) metadata: &'a RunMetadata,
    pub(super) manifest: &'a ArtifactManifest,
    pub(super) outcome: PublicationOutcome,
    pub(super) indexed_version: Option<ReleaseVersion>,
    pub(super) reporter: &'a ProgressHandle,
}

impl Cli {
    pub(super) async fn entry() -> ExitCode {
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
        let _ = fmt().with_env_filter(filter).try_init();
        let cli = Self::parse();
        let failure_event = match &cli.command {
            Command::Publish(_) => CliFailureEvent::Publish,
            Command::Probe(_) => CliFailureEvent::Probe,
        };
        let result = match cli.command {
            Command::Publish(arguments) => arguments.run().await,
            Command::Probe(arguments) => arguments.run().await,
        };
        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(failure) => {
                failure.log(failure_event);
                ExitCode::FAILURE
            }
        }
    }
}

impl From<AddressFamilyArg> for ProbeAddressFamily {
    fn from(value: AddressFamilyArg) -> Self {
        match value {
            AddressFamilyArg::Ipv4 => Self::Ipv4,
            AddressFamilyArg::Ipv6 => Self::Ipv6,
            AddressFamilyArg::Dual => Self::Dual,
        }
    }
}

impl PublishArgs {
    pub(super) async fn probe_with_report<Source>(
        source: &Source,
        route_hosts: &[String],
        address_family: ProbeAddressFamily,
        report_path: &Path,
        reporter: &ProgressHandle,
    ) -> Result<ProbeBatch, CliFailure>
    where
        Source: UpstreamSource,
    {
        let batch = source
            .probe_configs(route_hosts, address_family, reporter)
            .await
            .map_err(|_| {
                CliFailure::new("pcconfig_probe", "pcConfig probe did not produce a batch")
            })?;
        ProbeArgs::write_report_to_target(report_path, &batch).await?;
        let mut written = ProgressEventFactory::event(ProgressEventKind::ProbeReportWritten);
        written.complete = Some(batch.is_complete());
        written.observation_count = Some(batch.observations().len() as u64);
        written.failure_count =
            Some(batch.failures().len() as u64 + batch.conflicts().len() as u64);
        reporter.report(written);
        Self::report_probe_summary(reporter, &batch);
        if !batch.is_complete() {
            return Err(CliFailure::new(
                "pcconfig_probe",
                "pcConfig probe batch is incomplete or conflicting",
            ));
        }
        Ok(batch)
    }

    fn report_probe_summary(reporter: &ProgressHandle, batch: &ProbeBatch) {
        let mut summary = ProgressEventFactory::event(ProgressEventKind::ProbeSummary);
        summary.complete = Some(batch.is_complete());
        summary.observation_count = Some(batch.observations().len() as u64);
        summary.failure_count =
            Some(batch.failures().len() as u64 + batch.conflicts().len() as u64);
        summary.view_count = Some(batch.dns_views().len() as u64);
        summary.stop_reason = batch.stop_reason();
        reporter.report(summary);
    }

    async fn run(self) -> Result<(), CliFailure> {
        let address_family = self.address_family.into();
        let mut metadata = RunMetadata::capture()?.with_probe_context(address_family, false);
        let reporter = TracingProgressReporter::handle(metadata.checked_at().to_owned());
        if let Err(failure) = self.validate_file_paths() {
            return Err(self
                .persist_preflight_failure(metadata, failure, &reporter)
                .await);
        }
        if TencentSource::validate_route_hosts(&self.route_hosts).is_err() {
            let failure = CliFailure::new("configuration", "route-host input is invalid");
            return Err(self
                .persist_preflight_failure(metadata, failure, &reporter)
                .await);
        }
        metadata = metadata.with_probe_context(address_family, !self.route_hosts.is_empty());
        let mut started = ProgressEventFactory::event(ProgressEventKind::PublishStarted);
        started.address_family = Some(address_family);
        started.used_transient_route_host = Some(metadata.used_transient_route_host());
        reporter.report(started);
        let mut manifest = ArtifactManifest::new();
        let mut indexed_version = None;
        match self
            .execute(&metadata, &mut manifest, &mut indexed_version, &reporter)
            .await
        {
            Ok(outcome) => {
                self.persist_result(PersistOutcome {
                    metadata: &metadata,
                    manifest: &manifest,
                    outcome,
                    indexed_version,
                    reporter: &reporter,
                })
                .await
            }
            Err(failure) => {
                let mut failure = failure.with_run_id(metadata.checked_at().to_owned());
                let mut manifest_persisted = None;
                if !failure.published_versions().is_empty() {
                    match JsonFile::replace(&self.manifest, &manifest, "manifest_write").await {
                        Ok(()) => {
                            indexed_version = manifest.latest_version().cloned();
                            manifest_persisted = Some(true);
                            report_manifest_persisted(
                                &reporter,
                                manifest.latest_version().cloned(),
                            );
                        }
                        Err(_) => {
                            failure.record_secondary("manifest_write");
                            manifest_persisted = Some(false);
                        }
                    }
                }
                failure.set_persistence_results(manifest_persisted, None);
                match self
                    .persist_failure(&metadata, indexed_version, &failure, &reporter)
                    .await
                {
                    Ok(()) => failure.set_persistence_results(manifest_persisted, Some(true)),
                    Err(write_failure) => {
                        failure.record_secondary(write_failure.stage());
                        failure.set_persistence_results(manifest_persisted, Some(false));
                    }
                }
                Err(failure)
            }
        }
    }

    async fn persist_preflight_failure(
        &self,
        metadata: RunMetadata,
        failure: CliFailure,
        reporter: &ProgressHandle,
    ) -> CliFailure {
        let mut failure = failure.with_run_id(metadata.checked_at().to_owned());
        if self.failure_state_is_distinct() {
            match self
                .persist_failure(&metadata, None, &failure, reporter)
                .await
            {
                Ok(()) => failure.set_persistence_results(None, Some(true)),
                Err(write_failure) => {
                    failure.record_secondary(write_failure.stage());
                    failure.set_persistence_results(None, Some(false));
                }
            }
        }
        failure
    }

    async fn execute(
        &self,
        metadata: &RunMetadata,
        manifest: &mut ArtifactManifest,
        indexed_version: &mut Option<ReleaseVersion>,
        reporter: &ProgressHandle,
    ) -> Result<PublicationOutcome, CliFailure> {
        *manifest = match JsonFile::read::<ArtifactManifest>(&self.manifest, "manifest").await? {
            Some(manifest) => manifest,
            None => ArtifactManifest::new(),
        };
        manifest
            .validate()
            .map_err(|_| CliFailure::new("manifest", "artifact manifest violates its schema"))?;
        *indexed_version = manifest.latest_version().cloned();
        let mut loaded = ProgressEventFactory::event(ProgressEventKind::ManifestLoaded);
        loaded.latest_version = indexed_version.clone();
        loaded.indexed_versions = Some(manifest.releases().len() as u64);
        reporter.report(loaded);

        let source = TencentSource::new().map_err(|_| {
            CliFailure::new(
                "source_configuration",
                "could not initialize Tencent source",
            )
        })?;
        reporter.report(ProgressEventFactory::event(
            ProgressEventKind::SourceInitialized,
        ));
        let mut probe_started = ProgressEventFactory::event(ProgressEventKind::ProbeStarted);
        probe_started.address_family = Some(self.address_family.into());
        reporter.report(probe_started);
        let probe_batch = Self::probe_with_report(
            &source,
            &self.route_hosts,
            self.address_family.into(),
            &self.probe_report,
            reporter,
        )
        .await?;
        let (owner, repository) = self.repository_components()?;
        let store = GitHubReleaseStore::from_env(owner, repository).map_err(|_| {
            CliFailure::new(
                "github_configuration",
                "could not initialize GitHub Release access",
            )
        })?;
        reporter.report(ProgressEventFactory::event(
            ProgressEventKind::GitHubStoreInitialized,
        ));
        let publisher = ReleasePublisher::new(source, store);
        let options = RunOptions::new(metadata.checked_at());
        reporter.report(ProgressEventFactory::event(
            ProgressEventKind::PublisherStarted,
        ));
        publisher
            .run(manifest, probe_batch, options, reporter)
            .await
            .map_err(CliFailure::from_app)
    }

    async fn persist_result(&self, request: PersistOutcome<'_>) -> Result<(), CliFailure> {
        let PersistOutcome {
            metadata,
            manifest,
            outcome,
            indexed_version,
            reporter,
        } = request;
        let (observed_versions, published_versions) = match &outcome {
            PublicationOutcome::Published {
                observed_versions,
                published_versions,
                ..
            } => (observed_versions.clone(), published_versions.clone()),
            PublicationOutcome::NoNewVersion {
                observed_versions, ..
            } => (observed_versions.clone(), Vec::new()),
        };
        let mut manifest_persisted = None;
        if !published_versions.is_empty() {
            match JsonFile::replace(&self.manifest, manifest, "manifest_write").await {
                Ok(()) => {
                    manifest_persisted = Some(true);
                    report_manifest_persisted(reporter, manifest.latest_version().cloned());
                }
                Err(_) => {
                    let mut failure = CliFailure::new(
                        "manifest_write",
                        "could not persist completed release batch progress",
                    )
                    .with_progress(observed_versions, published_versions);
                    failure.set_persistence_results(Some(false), None);
                    match self
                        .persist_failure(metadata, indexed_version, &failure, reporter)
                        .await
                    {
                        Ok(()) => failure.set_persistence_results(Some(false), Some(true)),
                        Err(write_failure) => {
                            failure.record_secondary(write_failure.stage());
                            failure.set_persistence_results(Some(false), Some(false));
                        }
                    }
                    return Err(failure.with_run_id(metadata.checked_at().to_owned()));
                }
            }
        }
        let latest_published_version = if !published_versions.is_empty() {
            manifest.latest_version().cloned()
        } else {
            indexed_version
        };
        let state =
            match CheckStateFactory::from_outcome(metadata, &outcome, latest_published_version) {
                Ok(state) => state,
                Err(failure) => {
                    let mut failure = failure
                        .with_progress(observed_versions, published_versions)
                        .with_run_id(metadata.checked_at().to_owned());
                    failure.set_persistence_results(manifest_persisted, None);
                    return Err(failure);
                }
            };
        if let Err(mut failure) = JsonFile::replace(&self.state, &state, "state_write").await {
            failure = failure
                .with_progress(observed_versions, published_versions)
                .with_run_id(metadata.checked_at().to_owned());
            failure.set_persistence_results(manifest_persisted, Some(false));
            return Err(failure);
        }
        let mut persisted = ProgressEventFactory::event(ProgressEventKind::StatePersisted);
        persisted.status = Some(if published_versions.is_empty() {
            ProgressPublishStatus::NoNewVersion
        } else {
            ProgressPublishStatus::Published
        });
        persisted.state_persisted = Some(true);
        reporter.report(persisted);
        if published_versions.is_empty() {
            let mut no_update = ProgressEventFactory::event(ProgressEventKind::NoNewVersion);
            no_update.observation_count = Some(observed_versions.len() as u64);
            no_update.latest_version = state.latest_published_version().cloned();
            reporter.report(no_update);
        }
        let mut completed = ProgressEventFactory::event(ProgressEventKind::PublishCompleted);
        completed.status = Some(if published_versions.is_empty() {
            ProgressPublishStatus::NoNewVersion
        } else {
            ProgressPublishStatus::Published
        });
        completed.observation_count = Some(observed_versions.len() as u64);
        completed.completed_versions = Some(published_versions.len() as u64);
        completed.latest_version = state.latest_published_version().cloned();
        reporter.report(completed);
        Ok(())
    }

    async fn persist_failure(
        &self,
        metadata: &RunMetadata,
        indexed_version: Option<ReleaseVersion>,
        failure: &CliFailure,
        reporter: &ProgressHandle,
    ) -> Result<(), CliFailure> {
        let state = CheckStateFactory::failed(
            metadata,
            failure.observed_versions().to_vec(),
            failure.published_versions().to_vec(),
            indexed_version,
            failure,
        )?;
        JsonFile::replace(&self.state, &state, "state_write").await?;
        let mut persisted = ProgressEventFactory::event(ProgressEventKind::StatePersisted);
        persisted.status = Some(ProgressPublishStatus::Failed);
        persisted.state_persisted = Some(true);
        persisted.manifest_persisted = failure.manifest_persisted();
        reporter.report(persisted);
        Ok(())
    }

    pub(super) fn repository_components(&self) -> Result<(String, String), CliFailure> {
        let repository = self.repository.as_deref().ok_or_else(|| {
            CliFailure::new(
                "github_configuration",
                "GITHUB_REPOSITORY or --repository must identify owner/repository",
            )
        })?;
        let (owner, name) = repository.split_once('/').ok_or_else(|| {
            CliFailure::new(
                "github_configuration",
                "repository must use owner/repository format",
            )
        })?;
        if owner.is_empty()
            || name.is_empty()
            || name.contains('/')
            || !is_repository_component(owner)
            || !is_repository_component(name)
        {
            return Err(CliFailure::new(
                "github_configuration",
                "repository must use owner/repository format",
            ));
        }
        Ok((owner.to_owned(), name.to_owned()))
    }

    fn validate_file_paths(&self) -> Result<(), CliFailure> {
        let manifest = normalize_path(&self.manifest)?;
        let state = normalize_path(&self.state)?;
        let probe_report = normalize_path(&self.probe_report)?;
        if paths_overlap(&manifest, &state)
            || paths_overlap(&manifest, &probe_report)
            || paths_overlap(&state, &probe_report)
        {
            return Err(CliFailure::new(
                "configuration",
                "manifest, check status, and probe report paths must not overlap",
            ));
        }
        if path_entry_exists(&probe_report)? {
            return Err(CliFailure::new(
                "configuration",
                "probe report target must not exist",
            ));
        }
        let root = repository_root()?;
        if probe_report.starts_with(&root) || root.starts_with(&probe_report) {
            return Err(CliFailure::new(
                "configuration",
                "probe report target must be outside the repository worktree",
            ));
        }
        Ok(())
    }

    fn failure_state_is_distinct(&self) -> bool {
        let Ok(state) = normalize_path(&self.state) else {
            return false;
        };
        let Ok(manifest) = normalize_path(&self.manifest) else {
            return false;
        };
        if paths_overlap(&state, &manifest) {
            return false;
        }
        normalize_path(&self.probe_report).is_ok_and(|report| !paths_overlap(&state, &report))
    }
}

fn report_manifest_persisted(reporter: &ProgressHandle, latest_version: Option<ReleaseVersion>) {
    let mut event = ProgressEventFactory::event(ProgressEventKind::ManifestPersisted);
    event.manifest_persisted = Some(true);
    event.latest_version = latest_version;
    reporter.report(event);
}

impl ProbeArgs {
    async fn run(self) -> Result<(), CliFailure> {
        let output = normalize_path(&self.output)?;
        let address_family = self.address_family.into();
        let metadata = RunMetadata::capture()?;
        let reporter = TracingProgressReporter::handle(metadata.checked_at().to_owned());
        TencentSource::validate_route_hosts(&self.route_hosts)
            .map_err(|_| CliFailure::new("configuration", "route-host input is invalid"))?;
        if output.file_name().is_none() || path_entry_exists(&output)? {
            return Err(CliFailure::new(
                "probe_output",
                "probe output must name a directory that does not exist",
            ));
        }
        let parent = output.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .await
            .map_err(|_| CliFailure::new("probe_output", "could not prepare probe output"))?;
        if path_entry_exists(&output)? {
            return Err(CliFailure::new(
                "probe_output",
                "probe output must name a directory that does not exist",
            ));
        }
        let staging = TempDirectoryBuilder::new()
            .prefix(".qq-release-probe-")
            .tempdir_in(parent)
            .map_err(|_| CliFailure::new("probe_output", "could not prepare probe output"))?;
        let source = TencentSource::new().map_err(|_| {
            CliFailure::new(
                "source_configuration",
                "could not initialize Tencent source",
            )
        })?;
        reporter.report(ProgressEventFactory::event(
            ProgressEventKind::SourceInitialized,
        ));
        let mut started = ProgressEventFactory::event(ProgressEventKind::ProbeStarted);
        started.address_family = Some(address_family);
        reporter.report(started);
        let batch = source
            .probe_configs(&self.route_hosts, address_family, &reporter)
            .await
            .map_err(|_| {
                CliFailure::new("pcconfig_probe", "pcConfig probe did not produce a batch")
            })?;
        Self::write_report(staging, &output, &batch).await?;
        let mut written = ProgressEventFactory::event(ProgressEventKind::ProbeReportWritten);
        written.complete = Some(batch.is_complete());
        written.observation_count = Some(batch.observations().len() as u64);
        written.failure_count =
            Some(batch.failures().len() as u64 + batch.conflicts().len() as u64);
        reporter.report(written);
        PublishArgs::report_probe_summary(&reporter, &batch);
        if !batch.is_complete() {
            return Err(CliFailure::new(
                "pcconfig_probe",
                "probe report contains failures, conflicts, or resource limits",
            ));
        }
        Ok(())
    }

    async fn write_report(
        staging: TempDir,
        output: &Path,
        batch: &ProbeBatch,
    ) -> Result<(), CliFailure> {
        let responses = staging.path().join("responses");
        fs::create_dir(&responses)
            .await
            .map_err(|_| CliFailure::new("probe_output", "could not write probe evidence"))?;
        for observation in batch.observations() {
            let identifier = observation.observation_id();
            if !identifier
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            {
                return Err(CliFailure::new(
                    "probe_output",
                    "probe evidence identifier is invalid",
                ));
            }
            let path = responses.join(format!("{identifier}.json"));
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .await
                .map_err(|_| CliFailure::new("probe_output", "could not write probe evidence"))?;
            file.write_all(observation.raw_bytes())
                .await
                .map_err(|_| CliFailure::new("probe_output", "could not write probe evidence"))?;
            file.flush()
                .await
                .map_err(|_| CliFailure::new("probe_output", "could not write probe evidence"))?;
            file.sync_all()
                .await
                .map_err(|_| CliFailure::new("probe_output", "could not write probe evidence"))?;
        }
        let report = ProbeReport {
            schema_version: PROBE_REPORT_SCHEMA_VERSION,
            complete: batch.is_complete(),
            scope: batch.scope(),
            inputs: batch.inputs(),
            dns_views: batch.dns_views(),
            routes: batch.routes(),
            observations: batch.observations(),
            failures: batch.failures(),
            diagnostics: batch.diagnostics(),
            conflicts: batch.conflicts(),
            stop_reason: batch.stop_reason(),
        };
        let report_bytes = to_vec_pretty(&report)
            .map_err(|_| CliFailure::new("probe_output", "could not serialize probe report"))?;
        let report_path = staging.path().join("report.json");
        let mut report_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&report_path)
            .await
            .map_err(|_| CliFailure::new("probe_output", "could not write probe report"))?;
        report_file
            .write_all(&report_bytes)
            .await
            .map_err(|_| CliFailure::new("probe_output", "could not write probe report"))?;
        report_file
            .flush()
            .await
            .map_err(|_| CliFailure::new("probe_output", "could not write probe report"))?;
        report_file
            .sync_all()
            .await
            .map_err(|_| CliFailure::new("probe_output", "could not write probe report"))?;
        File::open(&responses)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| CliFailure::new("probe_output", "could not flush probe evidence"))?;
        File::open(staging.path())
            .and_then(|directory| directory.sync_all())
            .map_err(|_| CliFailure::new("probe_output", "could not flush probe report"))?;
        if path_entry_exists(output)? {
            return Err(CliFailure::new(
                "probe_output",
                "probe output was created while probing",
            ));
        }
        let staging_path = staging.keep();
        if fs::rename(&staging_path, output).await.is_err() {
            let _ = fs::remove_dir_all(&staging_path).await;
            return Err(CliFailure::new(
                "probe_output",
                "could not publish probe report",
            ));
        }
        if let Some(parent) = output.parent() {
            File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| CliFailure::new("probe_output", "could not flush probe output"))?;
        }
        Ok(())
    }

    async fn write_report_to_target(output: &Path, batch: &ProbeBatch) -> Result<(), CliFailure> {
        let output = normalize_path(output)?;
        if output.file_name().is_none() || path_entry_exists(&output)? {
            return Err(CliFailure::new(
                "probe_output",
                "probe output must name a directory that does not exist",
            ));
        }
        let parent = output.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .await
            .map_err(|_| CliFailure::new("probe_output", "could not prepare probe output"))?;
        let staging = TempDirectoryBuilder::new()
            .prefix(".qq-release-probe-")
            .tempdir_in(parent)
            .map_err(|_| CliFailure::new("probe_output", "could not prepare probe output"))?;
        Self::write_report(staging, &output, batch).await
    }
}

fn path_entry_exists(path: &Path) -> Result<bool, CliFailure> {
    match symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(CliFailure::new(
            "probe_output",
            "could not inspect probe output",
        )),
    }
}

fn normalize_path(path: &Path) -> Result<PathBuf, CliFailure> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        current_dir()
            .map_err(|_| CliFailure::new("configuration", "could not resolve output paths"))?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            component => {
                normalized.push(component.as_os_str());
                match canonicalize(&normalized) {
                    Ok(canonical) => normalized = canonical,
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(_) => {
                        return Err(CliFailure::new(
                            "configuration",
                            "could not resolve output paths",
                        ));
                    }
                }
            }
        }
    }
    Ok(normalized)
}

fn paths_overlap(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

fn repository_root() -> Result<PathBuf, CliFailure> {
    let directory = current_dir()
        .map_err(|_| CliFailure::new("configuration", "could not resolve repository paths"))?;
    let directory = canonicalize(&directory)
        .map_err(|_| CliFailure::new("configuration", "could not resolve repository paths"))?;
    Ok(directory
        .ancestors()
        .find(|ancestor| symlink_metadata(ancestor.join(".git")).is_ok())
        .unwrap_or(&directory)
        .to_path_buf())
}

fn is_repository_component(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        && value != "."
        && value != ".."
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        error::Error,
        fmt::{Display, Formatter, Result as FmtResult},
        fs::read,
        path::{Path, PathBuf},
        slice::from_ref,
        sync::{
            Arc, Mutex, OnceLock,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use qq_release_app::PublicationOutcome;
    use qq_release_core::{
        ArtifactManifest, CheckState, CheckStatus, DiscoveredArtifact, DownloadedArtifact,
        PC_CONFIG_URL, PROBE_BUDGET_VERSION, PROBE_PROFILE_ID, PROBE_PROFILE_ROUTE_HOST_SEEDS,
        PROBE_PROFILE_VERSION, ProbeAddressFamily, ProbeBatch, ProbeCacheMode, ProbeDnsAttempt,
        ProbeDnsQueryKey, ProbeDnsRecord, ProbeDnsResult, ProbeDnsView, ProbeObservation,
        ProbeObservationData, ProbeProvider, ProbeProviderProfile, ProbeRecordType, ProbeRoute,
        ProbeRouteInput, ProbeRouteSource, ProbeScope, ProgressEvent, ProgressEventKind,
        ProgressHandle, ProgressReporter, ReleaseVersion, SourceConfig, SourceSnapshot,
        UpstreamSource,
    };
    use serde_json::{Value, from_slice, json, to_vec};
    use sha2::{Digest, Sha256};
    use tempfile::tempdir;
    use tokio::fs::{self, create_dir};

    use crate::support::{JsonFile, RunMetadata};

    use super::{AddressFamilyArg, PersistOutcome, ProbeArgs, PublishArgs, TempDirectoryBuilder};

    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    struct QuietReporter;

    impl ProgressReporter for QuietReporter {
        fn report(&self, _event: ProgressEvent) {}
    }

    fn test_reporter() -> &'static ProgressHandle {
        static REPORTER: OnceLock<ProgressHandle> = OnceLock::new();
        REPORTER.get_or_init(|| Arc::new(QuietReporter))
    }

    #[derive(Default)]
    struct RecordingReporter(Mutex<Vec<ProgressEvent>>);

    impl ProgressReporter for RecordingReporter {
        fn report(&self, event: ProgressEvent) {
            self.0.lock().expect("progress events lock").push(event);
        }
    }

    #[derive(Debug)]
    struct ProbeTestError;

    impl Display for ProbeTestError {
        fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
            formatter.write_str("probe test failed")
        }
    }

    impl Error for ProbeTestError {}

    struct ProbeTestSource {
        batch: ProbeBatch,
        calls: AtomicUsize,
    }

    impl UpstreamSource for ProbeTestSource {
        type Error = ProbeTestError;

        async fn probe_configs(
            &self,
            _route_hosts: &[String],
            _address_family: ProbeAddressFamily,
            _reporter: &ProgressHandle,
        ) -> Result<ProbeBatch, Self::Error> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(self.batch.clone())
        }

        async fn download_verified(
            &self,
            _artifact: &DiscoveredArtifact,
            _destination: &Path,
            _reporter: &ProgressHandle,
        ) -> Result<DownloadedArtifact, Self::Error> {
            Err(ProbeTestError)
        }
    }

    fn complete_probe_batch() -> ProbeBatch {
        let address = "8.8.8.8".parse().expect("valid test IP");
        let version = ReleaseVersion::parse("3.2.36").expect("valid version");
        let snapshot = SourceSnapshot {
            source_config: SourceConfig {
                url: PC_CONFIG_URL.to_owned(),
                version,
                update_date: "2026-12-02".to_owned(),
            },
            artifacts: Vec::new(),
        };
        let raw_json = json!({"Linux": {"version": "3.2.36"}});
        let raw_bytes = to_vec(&raw_json).expect("probe JSON bytes");
        let sha256 = format!("{:x}", Sha256::digest(&raw_bytes));
        let route_hosts = vec!["probe.test".to_owned()];
        let observations = (1..=9)
            .map(|sequence| {
                let accept_encoding = match sequence {
                    1 | 2 | 9 => "identity",
                    3 | 4 => "gzip",
                    5 | 6 => "br",
                    _ => "gzip, deflate, br",
                };
                let cache_mode = if matches!(sequence, 2 | 4 | 6 | 8 | 9) {
                    ProbeCacheMode::NoCache
                } else {
                    ProbeCacheMode::Default
                };
                ProbeObservation::new(ProbeObservationData {
                    observation_id: ProbeObservation::stable_id(&route_hosts, address, sequence),
                    route_hosts: route_hosts.clone(),
                    connected_ip: address,
                    matrix_sequence: sequence,
                    accept_encoding: accept_encoding.to_owned(),
                    cache_mode,
                    nonce: (sequence == 9).then(|| "00".repeat(16)),
                    http_status: 200,
                    content_encoding: None,
                    compressed_bytes: raw_bytes.len() as u64,
                    decompressed_bytes: raw_bytes.len() as u64,
                    sha256: sha256.clone(),
                    snapshot: snapshot.clone(),
                    raw_json: raw_json.clone(),
                    raw_bytes: raw_bytes.clone(),
                    response_headers: Default::default(),
                })
            })
            .collect();
        with_dns_evidence(ProbeBatch::new(
            vec![ProbeRoute::new(
                "probe.test".to_owned(),
                vec![address],
                vec![ProbeRouteSource {
                    provider: ProbeProvider::Cloudflare,
                    route_host: "probe.test".to_owned(),
                    address,
                    record_type: ProbeRecordType::A,
                    address_view_id: "test-view".to_owned(),
                    address_record_id: "test-record".to_owned(),
                    cname_links: Vec::new(),
                }],
            )],
            observations,
            Vec::new(),
            None,
        ))
    }

    fn with_dns_evidence(batch: ProbeBatch) -> ProbeBatch {
        let mut candidate_hosts = vec!["probe.test".to_owned()];
        candidate_hosts.extend(PROBE_PROFILE_ROUTE_HOST_SEEDS.map(str::to_owned));
        candidate_hosts.sort();
        let providers = [
            ProbeProvider::Cloudflare,
            ProbeProvider::Google,
            ProbeProvider::AdGuard,
            ProbeProvider::DnsPod,
        ];
        let record_types = [
            ProbeRecordType::A,
            ProbeRecordType::Aaaa,
            ProbeRecordType::Cname,
        ];
        let mut records_by_query = BTreeMap::<ProbeDnsQueryKey, Vec<ProbeDnsRecord>>::new();
        let routes = batch
            .routes()
            .iter()
            .map(|route| {
                let sources = route
                    .sources()
                    .iter()
                    .map(|source| {
                        let key = ProbeDnsQueryKey {
                            provider: source.provider,
                            query_name: source.route_host.clone(),
                            record_type: source.record_type,
                        };
                        let address = source.address.to_string();
                        let record_id = dns_record_id(&key, &address);
                        records_by_query
                            .entry(key.clone())
                            .or_default()
                            .push(ProbeDnsRecord {
                                id: record_id.clone(),
                                owner: source.route_host.clone(),
                                section: "answer".to_owned(),
                                record_type: source.record_type.number(),
                                class: 1,
                                data: address,
                                ttl: 60,
                            });
                        ProbeRouteSource {
                            provider: source.provider,
                            route_host: source.route_host.clone(),
                            address: source.address,
                            record_type: source.record_type,
                            address_view_id: dns_view_id(&key),
                            address_record_id: record_id,
                            cname_links: source.cname_links.clone(),
                        }
                    })
                    .collect();
                ProbeRoute::new(
                    route.route_host().to_owned(),
                    route.addresses().to_vec(),
                    sources,
                )
            })
            .collect::<Vec<_>>();
        let expected_queries = providers
            .into_iter()
            .flat_map(|provider| {
                candidate_hosts.iter().flat_map(move |query_name| {
                    record_types
                        .into_iter()
                        .map(move |record_type| ProbeDnsQueryKey {
                            provider,
                            query_name: query_name.clone(),
                            record_type,
                        })
                })
            })
            .collect::<Vec<_>>();
        let response_sha256 = "c".repeat(64);
        let dns_views = expected_queries
            .iter()
            .map(|query| {
                let records = records_by_query.remove(query).unwrap_or_default();
                ProbeDnsView {
                    id: dns_view_id(query),
                    provider: query.provider,
                    endpoint: dns_endpoint(query.provider).to_owned(),
                    query_name: query.query_name.clone(),
                    record_type: query.record_type,
                    result: if records.is_empty() {
                        ProbeDnsResult::NoData
                    } else {
                        ProbeDnsResult::Positive
                    },
                    dns_id: Some(0),
                    flags: Some(0x8180),
                    rcode: Some(0),
                    attempts: vec![ProbeDnsAttempt {
                        attempt: 1,
                        http_status: Some(200),
                        received_bytes: 32,
                        response_sha256: Some(response_sha256.clone()),
                        error_kind: None,
                    }],
                    records,
                    response_sha256: Some(response_sha256.clone()),
                    error_kind: None,
                }
            })
            .collect();
        let scope = ProbeScope {
            provider_profile: ProbeProviderProfile {
                id: PROBE_PROFILE_ID.to_owned(),
                version: PROBE_PROFILE_VERSION,
            },
            address_family: ProbeAddressFamily::Ipv4,
            budget_version: PROBE_BUDGET_VERSION,
            official_host: "probe.test".to_owned(),
            route_host_input_count: 0,
            candidate_hosts,
            expected_queries,
        };
        ProbeBatch::new(
            routes,
            batch.observations().to_vec(),
            batch.failures().to_vec(),
            batch.stop_reason(),
        )
        .with_dns_evidence(scope, Vec::<ProbeRouteInput>::new(), dns_views, Vec::new())
    }

    fn dns_endpoint(provider: ProbeProvider) -> &'static str {
        match provider {
            ProbeProvider::Cloudflare => "https://cloudflare-dns.com/dns-query",
            ProbeProvider::Google => "https://dns.google/dns-query",
            ProbeProvider::AdGuard => "https://dns.adguard-dns.com/dns-query",
            ProbeProvider::DnsPod => "https://doh.pub/dns-query",
        }
    }

    fn dns_view_id(query: &ProbeDnsQueryKey) -> String {
        let identity = format!(
            "{}\n{}\n{}",
            query.provider.as_str(),
            query.query_name,
            query.record_type.as_str()
        );
        format!("{:x}", Sha256::digest(identity.as_bytes()))
    }

    fn dns_record_id(query: &ProbeDnsQueryKey, data: &str) -> String {
        let identity = format!(
            "{}\n{}\n{}\n{data}",
            query.provider.as_str(),
            query.query_name,
            query.record_type.as_str()
        );
        format!("{:x}", Sha256::digest(identity.as_bytes()))
    }

    fn arguments(repository: Option<&str>) -> PublishArgs {
        PublishArgs {
            manifest: PathBuf::from("artifacts/manifest.json"),
            state: PathBuf::from("state/last-check.json"),
            repository: repository.map(str::to_owned),
            route_hosts: Vec::new(),
            probe_report: PathBuf::from("/tmp/qq-release-test-report"),
            address_family: AddressFamilyArg::Ipv4,
        }
    }

    #[test]
    fn repository_configuration_requires_exactly_two_safe_components() {
        assert_eq!(
            arguments(Some("owner-name/qq_linux"))
                .repository_components()
                .expect("valid repository"),
            ("owner-name".to_owned(), "qq_linux".to_owned())
        );
        for invalid in [
            "",
            "owner",
            "/repository",
            "owner/",
            "owner/repo/extra",
            "../repo",
        ] {
            assert!(arguments(Some(invalid)).repository_components().is_err());
        }
        assert!(arguments(None).repository_components().is_err());
    }

    #[tokio::test]
    async fn invalid_manifest_writes_failed_status_without_replacing_manifest() {
        let directory = tempdir().expect("temporary directory");
        let manifest = directory.path().join("manifest.json");
        let state = directory.path().join("state/last-check.json");
        let original = b"{invalid json\n";
        fs::write(&manifest, original)
            .await
            .expect("invalid manifest fixture");
        let arguments = PublishArgs {
            manifest: manifest.clone(),
            state: state.clone(),
            repository: None,
            route_hosts: Vec::new(),
            probe_report: PathBuf::from("/tmp/qq-release-test-report"),
            address_family: AddressFamilyArg::Ipv4,
        };

        let error = arguments
            .run()
            .await
            .expect_err("invalid manifest fails closed");

        assert_eq!(error.stage(), "manifest");
        assert_eq!(
            read(&manifest).expect("manifest remains unchanged"),
            original
        );
        let saved_state = JsonFile::read::<CheckState>(&state, "state")
            .await
            .expect("read failed status")
            .expect("failed status exists");
        assert_eq!(saved_state.status(), CheckStatus::Failed);
        assert_eq!(saved_state.failed_stage(), Some("manifest"));
    }

    #[tokio::test]
    async fn incomplete_probe_writes_report_then_fails() {
        let directory = tempdir().expect("temporary directory");
        let source = ProbeTestSource {
            batch: ProbeBatch::new(Vec::new(), Vec::new(), Vec::new(), None),
            calls: AtomicUsize::new(0),
        };

        let report = directory.path().join("probe-report");
        let capture = Arc::new(RecordingReporter::default());
        let reporter: ProgressHandle = capture.clone();
        let failure = PublishArgs::probe_with_report(
            &source,
            &[],
            ProbeAddressFamily::Ipv4,
            &report,
            &reporter,
        )
        .await
        .expect_err("incomplete probe fails after preserving evidence");

        assert_eq!(failure.stage(), "pcconfig_probe");
        assert_eq!(source.calls.load(Ordering::Relaxed), 1);
        assert!(report.join("report.json").is_file());
        let events = capture.0.lock().expect("progress events lock");
        assert_eq!(
            events.iter().map(|event| event.kind).collect::<Vec<_>>(),
            [
                ProgressEventKind::ProbeReportWritten,
                ProgressEventKind::ProbeSummary,
            ]
        );
    }

    #[tokio::test]
    async fn probe_report_write_failure_emits_no_completion_event() {
        let directory = tempdir().expect("temporary directory");
        let report = directory.path().join("existing-report");
        create_dir(&report).await.expect("existing report path");
        let source = ProbeTestSource {
            batch: complete_probe_batch(),
            calls: AtomicUsize::new(0),
        };
        let capture = Arc::new(RecordingReporter::default());
        let reporter: ProgressHandle = capture.clone();

        let failure = PublishArgs::probe_with_report(
            &source,
            &[],
            ProbeAddressFamily::Ipv4,
            &report,
            &reporter,
        )
        .await
        .expect_err("an existing report path cannot be replaced");

        assert_eq!(failure.stage(), "probe_output");
        assert!(capture.0.lock().expect("progress events lock").is_empty());
    }

    #[tokio::test]
    async fn probe_output_existing_target_is_rejected_before_source_initialization() {
        let directory = tempdir().expect("temporary directory");
        let output = directory.path().join("evidence");
        create_dir(&output).await.expect("existing output");
        let error = ProbeArgs {
            output,
            route_hosts: Vec::new(),
            address_family: AddressFamilyArg::Ipv4,
        }
        .run()
        .await
        .expect_err("existing output is rejected");

        assert_eq!(error.stage(), "probe_output");
    }

    #[tokio::test]
    async fn incomplete_probe_evidence_is_written_atomically_with_a_versioned_report() {
        let directory = tempdir().expect("temporary directory");
        let output = directory.path().join("evidence");
        let staging = TempDirectoryBuilder::new()
            .prefix(".probe-test-")
            .tempdir_in(directory.path())
            .expect("staging directory");
        let batch = ProbeBatch::new(Vec::new(), Vec::new(), Vec::new(), None);

        ProbeArgs::write_report(staging, &output, &batch)
            .await
            .expect("partial evidence is persisted");

        let report: Value = from_slice(
            &fs::read(output.join("report.json"))
                .await
                .expect("report file"),
        )
        .expect("valid report JSON");
        assert_eq!(report["schema_version"], 2);
        assert_eq!(report["complete"], false);
        assert!(output.join("responses").is_dir());
    }

    #[tokio::test]
    async fn complete_probe_report_preserves_every_raw_response() {
        let directory = tempdir().expect("temporary directory");
        let output = directory.path().join("evidence");
        let staging = TempDirectoryBuilder::new()
            .prefix(".probe-test-")
            .tempdir_in(directory.path())
            .expect("staging directory");
        let batch = complete_probe_batch();

        ProbeArgs::write_report(staging, &output, &batch)
            .await
            .expect("complete report is persisted");

        let report: Value = from_slice(
            &fs::read(output.join("report.json"))
                .await
                .expect("report file"),
        )
        .expect("valid report JSON");
        assert_eq!(report["schema_version"], 2);
        assert_eq!(report["complete"], true);
        assert_eq!(report["observations"].as_array().unwrap().len(), 9);
        assert_eq!(
            report["observations"][0]["route_hosts"],
            json!(["probe.test"])
        );
        for observation in batch.observations() {
            assert_eq!(
                fs::read(
                    output
                        .join("responses")
                        .join(format!("{}.json", observation.observation_id()))
                )
                .await
                .expect("raw response file"),
                observation.raw_bytes()
            );
        }
    }

    #[tokio::test]
    async fn manifest_write_failure_records_failure_without_claiming_new_release() {
        let directory = tempdir().expect("temporary directory");
        let manifest = directory.path().join("manifest.json");
        let state = directory.path().join("state/last-check.json");
        create_dir(&manifest)
            .await
            .expect("block manifest replacement");
        let arguments = PublishArgs {
            manifest: manifest.clone(),
            state: state.clone(),
            repository: None,
            route_hosts: Vec::new(),
            probe_report: PathBuf::from("/tmp/qq-release-test-report"),
            address_family: AddressFamilyArg::Ipv4,
        };
        let metadata = RunMetadata::capture().expect("run metadata");
        let previous_version = ReleaseVersion::parse("3.2.35").expect("valid version");
        let new_version = ReleaseVersion::parse("3.2.36").expect("valid version");
        let manifest_value = ArtifactManifest::new();
        let result = PublicationOutcome::Published {
            observed_versions: vec![new_version.clone()],
            published_versions: vec![new_version.clone()],
            latest_published_version: new_version.clone(),
        };

        let failure = arguments
            .persist_result(PersistOutcome {
                metadata: &metadata,
                manifest: &manifest_value,
                outcome: result,
                indexed_version: Some(previous_version.clone()),
                reporter: test_reporter(),
            })
            .await
            .expect_err("manifest write failure is returned");

        assert_eq!(failure.stage(), "manifest_write");
        assert!(manifest.is_dir());
        let saved_state = JsonFile::read::<CheckState>(&state, "state")
            .await
            .expect("read failed status")
            .expect("failed status exists");
        assert_eq!(saved_state.status(), CheckStatus::Failed);
        assert_eq!(saved_state.observed_versions(), from_ref(&new_version));
        assert_eq!(saved_state.published_versions(), from_ref(&new_version));
        assert_eq!(
            saved_state.latest_published_version(),
            Some(&previous_version)
        );
    }

    #[tokio::test]
    async fn aliased_output_paths_fail_before_any_file_is_modified() {
        let directory = tempdir().expect("temporary directory");
        let manifest = directory.path().join("manifest.json");
        let state = directory.path().join("nested/../manifest.json");
        let original = b"preserve this file";
        fs::write(&manifest, original)
            .await
            .expect("write existing file");
        let arguments = PublishArgs {
            manifest: manifest.clone(),
            state,
            repository: None,
            route_hosts: Vec::new(),
            probe_report: PathBuf::from("/tmp/qq-release-test-report"),
            address_family: AddressFamilyArg::Ipv4,
        };

        let failure = arguments
            .run()
            .await
            .expect_err("path collision is invalid");

        assert_eq!(failure.stage(), "configuration");
        assert_eq!(read(&manifest).expect("original file survives"), original);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlinked_output_paths_are_rejected_as_aliases() {
        let directory = tempdir().expect("temporary directory");
        let actual_directory = directory.path().join("actual");
        let alias_directory = directory.path().join("alias");
        create_dir(&actual_directory)
            .await
            .expect("create actual directory");
        symlink(&actual_directory, &alias_directory).expect("create directory symlink");
        let manifest = actual_directory.join("manifest.json");
        let state = alias_directory.join("manifest.json");
        let original = b"preserve manifest";
        fs::write(&manifest, original)
            .await
            .expect("write existing manifest");
        let arguments = PublishArgs {
            manifest: manifest.clone(),
            state,
            repository: None,
            route_hosts: Vec::new(),
            probe_report: PathBuf::from("/tmp/qq-release-test-report"),
            address_family: AddressFamilyArg::Ipv4,
        };

        let failure = arguments
            .run()
            .await
            .expect_err("symlink aliases are invalid");

        assert_eq!(failure.stage(), "configuration");
        assert_eq!(read(&manifest).expect("manifest survives"), original);
    }
}
