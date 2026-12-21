use std::{
    env::var,
    io::{ErrorKind, Write as _},
    path::Path,
    sync::Arc,
};

use qq_release_app::{AppError, PublicationOutcome};
use qq_release_core::{
    CheckState, CheckStatus, ProbeAddressFamily, ProgressAsset, ProgressEvent, ProgressEventKind,
    ProgressFailureKind, ProgressHandle, ProgressOperation, ProgressPhase, ProgressReporter,
    ReleaseVersion,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{from_slice, to_vec_pretty};
use tempfile::NamedTempFile;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::fs;
use tracing::{error, info, warn};

#[derive(Debug)]
struct CliFailureDetails {
    summary: String,
    request_error: Option<String>,
    error_detail: Option<String>,
    asset_key: Option<String>,
    http_status: Option<u16>,
    observed_versions: Vec<ReleaseVersion>,
    published_versions: Vec<ReleaseVersion>,
    failed_version: Option<ReleaseVersion>,
    secondary_stages: Vec<&'static str>,
    manifest_persisted: Option<bool>,
    state_persisted: Option<bool>,
    run_id: Option<String>,
}

#[derive(Clone, Copy)]
pub(super) enum CliFailureEvent {
    Publish,
    Probe,
}

#[derive(Debug)]
pub(super) struct CliFailure {
    stage: &'static str,
    failure_kind: ProgressFailureKind,
    details: Box<CliFailureDetails>,
}

pub(super) struct JsonFile;

pub(super) struct RunMetadata {
    checked_at: String,
    workflow_run: Option<String>,
    address_family: ProbeAddressFamily,
    used_transient_route_host: bool,
}

pub(super) struct CheckStateFactory;

pub(super) struct TracingProgressReporter {
    run_id: String,
}

struct TraceFields {
    phase: Option<&'static str>,
    operation: Option<&'static str>,
    failure_kind: Option<&'static str>,
    asset_key: Option<String>,
    version: Option<String>,
    failed_version: Option<String>,
    latest_version: Option<String>,
}

impl CliFailure {
    pub(super) fn new(stage: &'static str, summary: impl Into<String>) -> Self {
        Self {
            stage,
            failure_kind: failure_kind_for_stage(stage),
            details: Box::new(CliFailureDetails {
                summary: safe_summary(summary.into()),
                request_error: None,
                error_detail: None,
                asset_key: None,
                http_status: None,
                observed_versions: Vec::new(),
                published_versions: Vec::new(),
                failed_version: None,
                secondary_stages: Vec::new(),
                manifest_persisted: None,
                state_persisted: None,
                run_id: None,
            }),
        }
    }

    pub(super) fn from_app(error: AppError) -> Self {
        Self {
            stage: error.stage(),
            failure_kind: error
                .failure_kind()
                .unwrap_or_else(|| failure_kind_for_stage(error.stage())),
            details: Box::new(CliFailureDetails {
                summary: safe_summary(error.summary().to_owned()),
                request_error: error.request_error().and_then(safe_request_error_summary),
                error_detail: Some(safe_summary(error.summary().to_owned())),
                asset_key: error.failed_asset().map(asset_name),
                http_status: error.http_status(),
                observed_versions: error.observed_versions().to_vec(),
                published_versions: error.published_versions().to_vec(),
                failed_version: error.failed_version().cloned(),
                secondary_stages: Vec::new(),
                manifest_persisted: None,
                state_persisted: None,
                run_id: None,
            }),
        }
    }

    pub(super) fn stage(&self) -> &'static str {
        self.stage
    }

    pub(super) fn observed_versions(&self) -> &[ReleaseVersion] {
        &self.details.observed_versions
    }

    pub(super) fn published_versions(&self) -> &[ReleaseVersion] {
        &self.details.published_versions
    }

    pub(super) fn failed_version(&self) -> Option<&ReleaseVersion> {
        self.details.failed_version.as_ref()
    }

    pub(super) fn phase(&self) -> ProgressPhase {
        phase_for_stage(self.stage)
    }

    pub(super) fn phase_label(&self) -> &'static str {
        phase_name(self.phase())
    }

    pub(super) fn failure_kind_label(&self) -> &'static str {
        failure_kind_name(self.failure_kind)
    }

    pub(super) fn log(&self, event: CliFailureEvent) {
        error!(
            event = event.name(),
            run_id = ?self.run_id(),
            stage = self.stage(),
            phase = self.phase_label(),
            failure_kind = self.failure_kind_label(),
            failed_version = ?self.failed_version(),
            observation_count = self.observed_versions().len(),
            completed_versions = self.published_versions().len(),
            manifest_persisted = ?self.manifest_persisted(),
            state_persisted = ?self.state_persisted(),
            request_error = ?self.details.request_error,
            error_detail = ?self.details.error_detail,
            asset_key = ?self.details.asset_key,
            http_status = ?self.details.http_status,
            secondary_stages = ?self.secondary_stages(),
            "QQ release check failed"
        );
    }

    pub(super) fn summary(&self) -> &str {
        &self.details.summary
    }

    pub(super) fn state_stage(&self) -> &'static str {
        self.details
            .secondary_stages
            .iter()
            .copied()
            .find(|stage| *stage == "manifest_write")
            .unwrap_or(self.stage)
    }

    pub(super) fn manifest_persisted(&self) -> Option<bool> {
        self.details.manifest_persisted
    }

    pub(super) fn state_persisted(&self) -> Option<bool> {
        self.details.state_persisted
    }

    pub(super) fn run_id(&self) -> Option<&str> {
        self.details.run_id.as_deref()
    }

    pub(super) fn secondary_stages(&self) -> &[&'static str] {
        &self.details.secondary_stages
    }

    pub(super) fn with_run_id(mut self, run_id: impl Into<String>) -> Self {
        self.details.run_id = Some(run_id.into());
        self
    }

    pub(super) fn record_secondary(&mut self, stage: &'static str) {
        self.details.secondary_stages.push(stage);
    }

    pub(super) fn set_persistence_results(
        &mut self,
        manifest_persisted: Option<bool>,
        state_persisted: Option<bool>,
    ) {
        self.details.manifest_persisted = manifest_persisted;
        self.details.state_persisted = state_persisted;
    }

    pub(super) fn with_progress(
        mut self,
        observed_versions: Vec<ReleaseVersion>,
        published_versions: Vec<ReleaseVersion>,
    ) -> Self {
        self.details.observed_versions = observed_versions;
        self.details.published_versions = published_versions;
        self
    }
}

impl CliFailureEvent {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Publish => "publish_failed",
            Self::Probe => "probe_failed",
        }
    }
}

impl TracingProgressReporter {
    pub(super) fn handle(run_id: impl Into<String>) -> ProgressHandle {
        Arc::new(Self {
            run_id: run_id.into(),
        })
    }
}

impl TraceFields {
    fn from_event(event: &ProgressEvent) -> Self {
        Self {
            phase: event.phase.map(phase_name),
            operation: event.operation.map(operation_name),
            failure_kind: event.failure_kind.map(failure_kind_name),
            asset_key: event.asset.map(asset_name),
            version: event.version.as_ref().map(ToString::to_string),
            failed_version: event.failed_version.as_ref().map(ToString::to_string),
            latest_version: event.latest_version.as_ref().map(ToString::to_string),
        }
    }
}

impl ProgressReporter for TracingProgressReporter {
    fn report(&self, event: ProgressEvent) {
        let event_name = event_name(event.kind);
        let fields = TraceFields::from_event(&event);
        if event.kind == ProgressEventKind::RetryBackoffStarted {
            warn!(
                event = event_name,
                run_id = %self.run_id,
                phase = fields.phase,
                operation = fields.operation,
                failure_kind = fields.failure_kind,
                asset_key = ?fields.asset_key,
                version = ?fields.version,
                failed_version = ?fields.failed_version,
                latest_version = ?fields.latest_version,
                attempt = ?event.attempt,
                package_attempt = ?event.package_attempt,
                request_attempt = ?event.request_attempt,
                next_attempt = ?event.next_attempt,
                max_attempts = ?event.max_attempts,
                retry_delay_ms = ?event.retry_delay_ms,
                http_status = ?event.http_status,
                route_sequence = ?event.route_sequence,
                "retry backoff started"
            );
        } else if event.kind == ProgressEventKind::PublishFailed {
            error!(
                event = event_name,
                run_id = %self.run_id,
                phase = fields.phase,
                operation = fields.operation,
                failure_kind = fields.failure_kind,
                asset_key = ?fields.asset_key,
                version = ?fields.version,
                failed_version = ?fields.failed_version,
                latest_version = ?fields.latest_version,
                completed_versions = ?event.completed_versions,
                manifest_persisted = ?event.manifest_persisted,
                state_persisted = ?event.state_persisted,
                "QQ release check failed"
            );
        } else {
            info!(
                event = event_name,
                run_id = %self.run_id,
                phase = fields.phase,
                operation = fields.operation,
                failure_kind = fields.failure_kind,
                asset_key = ?fields.asset_key,
                version = ?fields.version,
                failed_version = ?fields.failed_version,
                latest_version = ?fields.latest_version,
                remote_state = ?event.remote_state,
                status = ?event.status,
                address_family = ?event.address_family,
                provider = ?event.provider,
                record_type = ?event.record_type,
                complete = ?event.complete,
                used_transient_route_host = ?event.used_transient_route_host,
                attempt = ?event.attempt,
                package_attempt = ?event.package_attempt,
                request_attempt = ?event.request_attempt,
                next_attempt = ?event.next_attempt,
                max_attempts = ?event.max_attempts,
                retry_delay_ms = ?event.retry_delay_ms,
                completed = ?event.completed,
                total = ?event.total,
                known_candidates = ?event.known_candidates,
                completed_ip_targets = ?event.completed_ip_targets,
                total_ip_targets = ?event.total_ip_targets,
                completed_route_associations = ?event.completed_route_associations,
                total_route_associations = ?event.total_route_associations,
                planned_logical_request_count = ?event.planned_logical_request_count,
                logical_request_count = ?event.logical_request_count,
                http_attempt_count = ?event.http_attempt_count,
                bytes_transferred = ?event.bytes_transferred,
                expected_bytes = ?event.expected_bytes,
                elapsed_ms = ?event.elapsed_ms,
                observation_count = ?event.observation_count,
                failure_count = ?event.failure_count,
                diagnostic_count = ?event.diagnostic_count,
                indexed_versions = ?event.indexed_versions,
                completed_versions = ?event.completed_versions,
                http_status = ?event.http_status,
                route_sequence = ?event.route_sequence,
                view_count = ?event.view_count,
                stop_reason = ?event.stop_reason,
                manifest_persisted = ?event.manifest_persisted,
                state_persisted = ?event.state_persisted,
                "QQ release progress"
            );
        }
    }
}

fn event_name(kind: ProgressEventKind) -> &'static str {
    match kind {
        ProgressEventKind::PublishStarted => "publish_started",
        ProgressEventKind::ManifestLoaded => "manifest_loaded",
        ProgressEventKind::SourceInitialized => "source_initialized",
        ProgressEventKind::ProbeStarted => "probe_started",
        ProgressEventKind::ProbeReportWritten => "probe_report_written",
        ProgressEventKind::ProbeSummary => "probe_summary",
        ProgressEventKind::GitHubStoreInitialized => "github_store_initialized",
        ProgressEventKind::PublisherStarted => "publisher_started",
        ProgressEventKind::ManifestPersisted => "manifest_persisted",
        ProgressEventKind::StatePersisted => "state_persisted",
        ProgressEventKind::PublishCompleted => "publish_completed",
        ProgressEventKind::NoNewVersion => "no_new_version",
        ProgressEventKind::PublishFailed => "publish_failed",
        ProgressEventKind::PolicyPlanned => "policy_planned",
        ProgressEventKind::IndexedReleaseAuditStarted => "indexed_release_audit_started",
        ProgressEventKind::IndexedReleaseAuditCompleted => "indexed_release_audit_completed",
        ProgressEventKind::CandidatePreflightStarted => "candidate_preflight_started",
        ProgressEventKind::CandidatePreflightCompleted => "candidate_preflight_completed",
        ProgressEventKind::CandidateStarted => "candidate_started",
        ProgressEventKind::CandidateFailed => "candidate_failed",
        ProgressEventKind::CandidateRecovered => "candidate_recovered",
        ProgressEventKind::CandidatePublished => "candidate_published",
        ProgressEventKind::DraftManifestRead => "draft_manifest_read",
        ProgressEventKind::PackageDownloadStarted => "package_download_started",
        ProgressEventKind::PackageValidated => "package_validated",
        ProgressEventKind::DraftCreated => "draft_created",
        ProgressEventKind::ReleasePublished => "release_published",
        ProgressEventKind::ManifestIndexed => "manifest_indexed",
        ProgressEventKind::DnsProgress => "dns_progress",
        ProgressEventKind::DnsSummary => "dns_summary",
        ProgressEventKind::MatrixSkippedDnsIncomplete => "matrix_skipped_dns_incomplete",
        ProgressEventKind::MatrixStarted => "matrix_started",
        ProgressEventKind::MatrixProgress => "matrix_progress",
        ProgressEventKind::MatrixRouteFailed => "matrix_route_failed",
        ProgressEventKind::MatrixSummary => "matrix_summary",
        ProgressEventKind::RetryBackoffStarted => "retry_backoff_started",
        ProgressEventKind::SigningRequestStarted => "signing_request_started",
        ProgressEventKind::SigningRequestSucceeded => "signing_request_succeeded",
        ProgressEventKind::DownloadRequestStarted => "download_request_started",
        ProgressEventKind::PackageStreamStarted => "package_stream_started",
        ProgressEventKind::PackageStreamProgress => "package_stream_progress",
        ProgressEventKind::PackageStreamCompleted => "package_stream_completed",
        ProgressEventKind::SourceFormatValidated => "source_format_validated",
        ProgressEventKind::AssetUploadStarted => "asset_upload_started",
        ProgressEventKind::AssetUploadProgress => "asset_upload_progress",
        ProgressEventKind::AssetApiAccepted => "asset_api_accepted",
        ProgressEventKind::AssetStreamStarted => "asset_stream_started",
        ProgressEventKind::AssetStreamProgress => "asset_stream_progress",
        ProgressEventKind::AssetStreamCompleted => "asset_stream_completed",
        ProgressEventKind::AssetVerified => "asset_verified",
        ProgressEventKind::AssetReusedVerified => "asset_reused_verified",
    }
}

fn phase_name(phase: ProgressPhase) -> &'static str {
    match phase {
        ProgressPhase::Configuration => "configuration",
        ProgressPhase::Manifest => "manifest",
        ProgressPhase::SourceInitialization => "source_initialization",
        ProgressPhase::Probe => "probe",
        ProgressPhase::ProbeReport => "probe_report",
        ProgressPhase::GitHubConfiguration => "github_configuration",
        ProgressPhase::Discovery => "discovery",
        ProgressPhase::ReleaseAudit => "release_audit",
        ProgressPhase::RemoteInspection => "remote_inspection",
        ProgressPhase::Download => "download",
        ProgressPhase::Validation => "validation",
        ProgressPhase::Draft => "draft",
        ProgressPhase::Upload => "upload",
        ProgressPhase::Publication => "publication",
        ProgressPhase::Recovery => "recovery",
        ProgressPhase::State => "state",
        ProgressPhase::Filesystem => "filesystem",
        ProgressPhase::Clock => "clock",
        ProgressPhase::Internal => "internal",
    }
}

fn operation_name(operation: ProgressOperation) -> &'static str {
    match operation {
        ProgressOperation::DnsQuery => "dns_query",
        ProgressOperation::HttpProbe => "http_probe",
        ProgressOperation::SigningRequest => "signing_request",
        ProgressOperation::PackageDownloadRequest => "package_download_request",
        ProgressOperation::PackageDownload => "package_download",
        ProgressOperation::GitHubReleaseRead => "github_release_read",
        ProgressOperation::GitHubAssetRead => "github_asset_read",
        ProgressOperation::AssetUpload => "asset_upload",
    }
}

fn failure_kind_name(kind: ProgressFailureKind) -> &'static str {
    match kind {
        ProgressFailureKind::Configuration => "configuration",
        ProgressFailureKind::Filesystem => "filesystem",
        ProgressFailureKind::Probe => "probe",
        ProgressFailureKind::Network => "network",
        ProgressFailureKind::RemoteState => "remote_state",
        ProgressFailureKind::Validation => "validation",
        ProgressFailureKind::Serialization => "serialization",
        ProgressFailureKind::Internal => "internal",
    }
}

fn asset_name(asset: ProgressAsset) -> String {
    match asset {
        ProgressAsset::Package(key) => {
            format!("{}_{}", key.architecture().as_str(), key.format().as_str())
        }
        ProgressAsset::ReleaseManifest => "manifest_json".to_owned(),
        ProgressAsset::Other => "other".to_owned(),
    }
}

fn failure_kind_for_stage(stage: &'static str) -> ProgressFailureKind {
    match stage {
        "configuration" | "source_configuration" | "github_configuration" => {
            ProgressFailureKind::Configuration
        }
        "probe_output" | "manifest_write" | "state_write" | "workspace" => {
            ProgressFailureKind::Filesystem
        }
        "pcconfig_probe" => ProgressFailureKind::Probe,
        "download" => ProgressFailureKind::Network,
        "remote_inspection" | "release_audit" | "publication" => ProgressFailureKind::RemoteState,
        "validation" | "manifest" | "discovery" | "policy" | "draft" | "recovery" | "upload" => {
            ProgressFailureKind::Validation
        }
        "state" => ProgressFailureKind::Serialization,
        "clock" => ProgressFailureKind::Internal,
        _ => ProgressFailureKind::Internal,
    }
}

fn phase_for_stage(stage: &'static str) -> ProgressPhase {
    match stage {
        "configuration" => ProgressPhase::Configuration,
        "manifest" | "manifest_write" => ProgressPhase::Manifest,
        "source_configuration" => ProgressPhase::SourceInitialization,
        "pcconfig_probe" => ProgressPhase::Probe,
        "probe_output" => ProgressPhase::ProbeReport,
        "github_configuration" => ProgressPhase::GitHubConfiguration,
        "discovery" => ProgressPhase::Discovery,
        "release_audit" => ProgressPhase::ReleaseAudit,
        "remote_inspection" => ProgressPhase::RemoteInspection,
        "download" => ProgressPhase::Download,
        "validation" => ProgressPhase::Validation,
        "draft" => ProgressPhase::Draft,
        "upload" => ProgressPhase::Upload,
        "publication" => ProgressPhase::Publication,
        "recovery" => ProgressPhase::Recovery,
        "state" | "state_write" => ProgressPhase::State,
        "workspace" => ProgressPhase::Filesystem,
        "clock" => ProgressPhase::Clock,
        _ => ProgressPhase::Internal,
    }
}

impl JsonFile {
    pub(super) async fn read<T: DeserializeOwned>(
        path: &Path,
        stage: &'static str,
    ) -> Result<Option<T>, CliFailure> {
        let bytes = match fs::read(path).await {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(CliFailure::new(stage, "could not read JSON file")),
        };
        from_slice(&bytes)
            .map(Some)
            .map_err(|_| CliFailure::new(stage, "JSON file is invalid"))
    }

    pub(super) async fn replace<T: Serialize>(
        path: &Path,
        value: &T,
        stage: &'static str,
    ) -> Result<(), CliFailure> {
        let mut bytes = to_vec_pretty(value)
            .map_err(|_| CliFailure::new(stage, "could not serialize JSON file"))?;
        bytes.push(b'\n');
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .await
            .map_err(|_| CliFailure::new(stage, "could not prepare JSON destination"))?;
        let mut temporary = NamedTempFile::new_in(parent)
            .map_err(|_| CliFailure::new(stage, "could not create temporary JSON file"))?;
        temporary
            .write_all(&bytes)
            .map_err(|_| CliFailure::new(stage, "could not write temporary JSON file"))?;
        temporary
            .as_file()
            .sync_all()
            .map_err(|_| CliFailure::new(stage, "could not flush temporary JSON file"))?;
        temporary
            .persist(path)
            .map_err(|_| CliFailure::new(stage, "could not atomically replace JSON file"))?;
        Ok(())
    }
}

impl RunMetadata {
    pub(super) fn capture() -> Result<Self, CliFailure> {
        let checked_at = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .map_err(|_| CliFailure::new("clock", "could not format the UTC check time"))?;
        let workflow_run = var("GITHUB_RUN_ID").ok().filter(|value| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
        Ok(Self {
            checked_at,
            workflow_run,
            address_family: ProbeAddressFamily::Ipv4,
            used_transient_route_host: false,
        })
    }

    pub(super) fn with_probe_context(
        mut self,
        address_family: ProbeAddressFamily,
        used_transient_route_host: bool,
    ) -> Self {
        self.address_family = address_family;
        self.used_transient_route_host = used_transient_route_host;
        self
    }

    pub(super) fn checked_at(&self) -> &str {
        &self.checked_at
    }

    pub(super) fn address_family(&self) -> ProbeAddressFamily {
        self.address_family
    }

    pub(super) fn used_transient_route_host(&self) -> bool {
        self.used_transient_route_host
    }
}

impl CheckStateFactory {
    pub(super) fn from_outcome(
        metadata: &RunMetadata,
        outcome: &PublicationOutcome,
        latest_published_version: Option<ReleaseVersion>,
    ) -> Result<CheckState, CliFailure> {
        let state = match outcome {
            PublicationOutcome::Published {
                observed_versions,
                published_versions,
                ..
            } => CheckState::new(metadata.checked_at.clone(), CheckStatus::Published)
                .with_observed_versions(observed_versions.clone())
                .with_published_versions(published_versions.clone())
                .with_latest_published_version(latest_published_version),
            PublicationOutcome::NoNewVersion {
                observed_versions, ..
            } => CheckState::new(metadata.checked_at.clone(), CheckStatus::NoNewVersion)
                .with_observed_versions(observed_versions.clone())
                .with_latest_published_version(latest_published_version),
        };
        let state = state.with_probe_context(
            metadata.address_family(),
            metadata.used_transient_route_host(),
        );
        let state = match metadata.workflow_run.as_ref() {
            Some(workflow_run) => state.with_workflow_run(workflow_run.clone()),
            None => state,
        };
        state
            .validate()
            .map_err(|_| CliFailure::new("state", "check status violates its schema"))?;
        Ok(state)
    }

    pub(super) fn failed(
        metadata: &RunMetadata,
        observed_versions: Vec<ReleaseVersion>,
        published_versions: Vec<ReleaseVersion>,
        latest_published_version: Option<ReleaseVersion>,
        failure: &CliFailure,
    ) -> Result<CheckState, CliFailure> {
        let mut state = CheckState::new(metadata.checked_at.clone(), CheckStatus::Failed)
            .with_probe_context(
                metadata.address_family(),
                metadata.used_transient_route_host(),
            )
            .with_observed_versions(observed_versions)
            .with_published_versions(published_versions)
            .with_latest_published_version(latest_published_version);
        if let Some(workflow_run) = metadata.workflow_run.as_ref() {
            state = state.with_workflow_run(workflow_run.clone());
        }
        state
            .with_failure(
                failure.state_stage().to_owned(),
                failure.summary().to_owned(),
            )
            .map_err(|_| CliFailure::new("state", "could not construct failed check status"))
    }
}

fn safe_summary(summary: String) -> String {
    let normalized = summary.to_ascii_lowercase();
    let unsafe_content = summary.contains(['\n', '\r', '?'])
        || normalized.contains("http://")
        || normalized.contains("https://")
        || normalized.contains("token")
        || normalized.contains("authorization")
        || normalized.contains("bearer ");
    if unsafe_content {
        return "operation failed; details withheld".to_owned();
    }
    let mut safe = summary;
    if safe.len() > 512 {
        let mut end = 512;
        while !safe.is_char_boundary(end) {
            end -= 1;
        }
        safe.truncate(end);
    }
    safe
}

fn safe_request_error_summary(summary: &str) -> Option<String> {
    summary
        .starts_with("GitHub request failed during ")
        .then(|| safe_summary(summary.to_owned()))
}

#[cfg(test)]
#[test]
fn request_error_diagnostics_are_specific_and_redacted() {
    let diagnostic = "GitHub request failed during uploading an asset: Timeout, HTTP status None";
    assert_eq!(
        safe_request_error_summary(diagnostic),
        Some(diagnostic.to_owned())
    );
    assert_eq!(
        safe_request_error_summary(
            "GitHub request failed during upload: https://example.invalid?token=secret"
        ),
        Some("operation failed; details withheld".to_owned())
    );
    assert_eq!(
        safe_request_error_summary("application operation failed"),
        None
    );
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{read, read_dir},
        io::{self, Write},
        process::id,
        sync::{
            Arc, Mutex,
            atomic::{AtomicU64, Ordering},
        },
    };

    use qq_release_app::PublicationOutcome;
    use qq_release_core::{
        CheckState, CheckStatus, ProbeAddressFamily, ProgressEvent, ProgressEventKind,
        ProgressFailureKind, ProgressOperation, ProgressPhase, ProgressReporter, ReleaseVersion,
    };
    use serde_json::from_slice;
    use tempfile::tempdir;
    use tracing::subscriber::with_default;
    use tracing_subscriber::{fmt, fmt::MakeWriter};

    use super::{
        CheckStateFactory, CliFailure, CliFailureEvent, JsonFile, RunMetadata,
        TracingProgressReporter,
    };

    #[derive(Clone, Default)]
    struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

    impl CapturedLogs {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().expect("captured log lock").clone())
                .expect("captured logs are UTF-8")
        }
    }

    impl<'writer> MakeWriter<'writer> for CapturedLogs {
        type Writer = Self;

        fn make_writer(&'writer self) -> Self::Writer {
            self.clone()
        }
    }

    impl Write for CapturedLogs {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .map_err(|_| io::Error::other("captured log lock poisoned"))?
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    static NEXT_FILE_ID: AtomicU64 = AtomicU64::new(0);

    fn metadata() -> RunMetadata {
        RunMetadata {
            checked_at: "2026-12-04T03:17:00Z".to_owned(),
            workflow_run: Some("123456789".to_owned()),
            address_family: ProbeAddressFamily::Ipv4,
            used_transient_route_host: false,
        }
    }

    fn version(value: &str) -> ReleaseVersion {
        ReleaseVersion::parse(value).expect("valid version")
    }

    #[test]
    fn business_stages_map_to_validation_failures() {
        assert_eq!(
            CliFailure::new("discovery", "source plan failed").failure_kind_label(),
            "validation"
        );
        assert_eq!(
            CliFailure::new("policy", "policy rejected the batch").failure_kind_label(),
            "validation"
        );
        assert_eq!(
            CliFailure::new("draft", "draft does not match the candidate").failure_kind_label(),
            "validation"
        );
        assert_eq!(
            CliFailure::new("upload", "asset metadata did not match").failure_kind_label(),
            "validation"
        );
    }

    #[test]
    fn cli_failure_events_distinguish_publish_and_probe() {
        assert_eq!(CliFailureEvent::Publish.name(), "publish_failed");
        assert_eq!(CliFailureEvent::Probe.name(), "probe_failed");
    }

    #[test]
    fn tracing_logs_use_only_allowlisted_fields_and_omit_sensitive_summaries() {
        const ALLOWED_FIELDS: &[&str] = &[
            "event",
            "run_id",
            "phase",
            "operation",
            "failure_kind",
            "asset_key",
            "http_status",
            "version",
            "failed_version",
            "latest_version",
            "completed_versions",
            "manifest_persisted",
            "state_persisted",
            "attempt",
            "package_attempt",
            "request_attempt",
            "next_attempt",
            "max_attempts",
            "retry_delay_ms",
            "route_sequence",
            "remote_state",
            "status",
            "address_family",
            "provider",
            "record_type",
            "complete",
            "used_transient_route_host",
            "completed",
            "total",
            "known_candidates",
            "completed_ip_targets",
            "total_ip_targets",
            "completed_route_associations",
            "total_route_associations",
            "planned_logical_request_count",
            "logical_request_count",
            "http_attempt_count",
            "bytes_transferred",
            "expected_bytes",
            "elapsed_ms",
            "observation_count",
            "failure_count",
            "diagnostic_count",
            "indexed_versions",
            "view_count",
            "stop_reason",
            "stage",
            "secondary_stages",
            "request_error",
            "error_detail",
        ];
        const REDACTED_VALUES: &[&str] = &[
            "route-host-secret.invalid",
            "canonical-host-secret.invalid",
            "192.0.2.99",
            "nonce-secret-value",
            "https://qqdl.gtimg.cn/download?signature=signed-secret",
            "ghp_secret-token",
            "Authorization: Bearer auth-secret",
            "/tmp/qq-release-sensitive-path",
            "error-display-secret",
            "raw-response-secret",
        ];

        let logs = CapturedLogs::default();
        let subscriber = fmt()
            .without_time()
            .with_target(false)
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish();
        let reporter = TracingProgressReporter::handle("2026-12-05T03:17:00Z");
        with_default(subscriber, || {
            let summary = ProgressEvent {
                kind: ProgressEventKind::ProbeSummary,
                phase: Some(ProgressPhase::Probe),
                complete: Some(false),
                failure_count: Some(2),
                ..ProgressEvent::default()
            };
            ProgressReporter::report(reporter.as_ref(), summary);

            let retry = ProgressEvent {
                kind: ProgressEventKind::RetryBackoffStarted,
                phase: Some(ProgressPhase::Probe),
                operation: Some(ProgressOperation::DnsQuery),
                failure_kind: Some(ProgressFailureKind::Network),
                attempt: Some(1),
                next_attempt: Some(2),
                max_attempts: Some(3),
                retry_delay_ms: Some(250),
                ..ProgressEvent::default()
            };
            ProgressReporter::report(reporter.as_ref(), retry);

            let failure = CliFailure::new("pcconfig_probe", REDACTED_VALUES.join(" "))
                .with_run_id("2026-12-05T03:17:00Z");
            failure.log(CliFailureEvent::Probe);
        });

        let captured = logs.text();
        assert!(captured.contains("event=\"probe_summary\""));
        assert!(captured.contains("event=\"retry_backoff_started\""));
        assert!(captured.contains("event=\"probe_failed\""));
        for value in REDACTED_VALUES {
            assert!(!captured.contains(value), "log leaked {value}");
        }
        for line in captured.lines() {
            for token in line.split_whitespace() {
                if let Some((field, _)) = token.split_once('=') {
                    assert!(ALLOWED_FIELDS.contains(&field), "unexpected field {field}");
                }
            }
        }
    }

    #[test]
    fn check_state_factory_maps_each_publish_outcome() {
        let metadata = metadata();
        let observed_versions = vec![version("3.2.35"), version("3.2.37")];
        let published_versions = vec![version("3.2.35"), version("3.2.36")];
        let published = CheckStateFactory::from_outcome(
            &metadata,
            &PublicationOutcome::Published {
                observed_versions: observed_versions.clone(),
                published_versions: published_versions.clone(),
                latest_published_version: version("3.2.36"),
            },
            Some(version("3.2.36")),
        )
        .expect("published status");
        assert_eq!(published.status(), CheckStatus::Published);
        assert_eq!(published.observed_versions(), observed_versions);

        let no_update = CheckStateFactory::from_outcome(
            &metadata,
            &PublicationOutcome::NoNewVersion {
                observed_versions: vec![version("3.2.36")],
                latest_published_version: version("3.2.36"),
            },
            Some(version("3.2.36")),
        )
        .expect("no update status");
        assert_eq!(no_update.status(), CheckStatus::NoNewVersion);

        let failure = CliFailure::new("pcconfig", "official feed is unavailable");
        let failed = CheckStateFactory::failed(
            &metadata,
            vec![version("3.2.37")],
            vec![version("3.2.35")],
            Some(version("3.2.35")),
            &failure,
        )
        .expect("failed status");
        assert_eq!(failed.status(), CheckStatus::Failed);
        assert_eq!(failed.failed_stage(), Some("pcconfig"));
        assert_eq!(failed.observed_versions(), &[version("3.2.37")]);
    }

    #[tokio::test]
    async fn json_file_replacement_is_complete_and_ends_with_a_newline() {
        let directory = tempdir().expect("temporary directory");
        let path = directory.path().join(format!(
            "state-{}-{}.json",
            id(),
            NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let first = CheckStateFactory::from_outcome(
            &metadata(),
            &PublicationOutcome::NoNewVersion {
                observed_versions: vec![version("3.2.36")],
                latest_published_version: version("3.2.36"),
            },
            Some(version("3.2.36")),
        )
        .expect("initial state");
        JsonFile::replace(&path, &first, "state_write")
            .await
            .expect("write state");
        let second = CheckStateFactory::failed(
            &metadata(),
            Vec::new(),
            Vec::new(),
            None,
            &CliFailure::new("pcconfig", "feed unavailable"),
        )
        .expect("failed state");
        JsonFile::replace(&path, &second, "state_write")
            .await
            .expect("replace state");

        let bytes = read(&path).expect("read state");
        assert_eq!(bytes.last(), Some(&b'\n'));
        let decoded = from_slice::<CheckState>(&bytes).expect("valid JSON");
        assert_eq!(decoded.status(), CheckStatus::Failed);
        let siblings = read_dir(directory.path()).expect("list files").count();
        assert_eq!(siblings, 1);
    }

    #[test]
    fn failed_state_summaries_are_redacted_and_bounded() {
        let metadata = metadata();
        for unsafe_summary in [
            "https://qqdl.gtimg.cn/download?signature=secret",
            "authorization: Bearer secret",
            &"x".repeat(600),
        ] {
            let failure = CliFailure::new("github", unsafe_summary);
            let state =
                CheckStateFactory::failed(&metadata, Vec::new(), Vec::new(), None, &failure)
                    .expect("safe failed status");
            assert!(state.error_summary().expect("summary").len() <= 512);
            assert!(!state.error_summary().expect("summary").contains("secret"));
        }
    }

    #[test]
    fn persistence_failures_keep_the_primary_context_and_choose_a_safe_state_stage() {
        let mut failure = CliFailure::new("publication", "release publish failed")
            .with_run_id("2026-12-05T03:17:00Z")
            .with_progress(vec![version("3.2.36")], vec![version("3.2.35")]);
        failure.record_secondary("manifest_write");
        failure.record_secondary("state_write");
        failure.set_persistence_results(Some(false), Some(false));

        assert_eq!(failure.stage(), "publication");
        assert_eq!(failure.state_stage(), "manifest_write");
        assert_eq!(
            failure.secondary_stages(),
            &["manifest_write", "state_write"]
        );
        assert_eq!(failure.manifest_persisted(), Some(false));
        assert_eq!(failure.state_persisted(), Some(false));
        assert_eq!(failure.failed_version(), None);
    }
}
