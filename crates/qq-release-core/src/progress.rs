use std::sync::Arc;

use crate::{
    ArtifactKey, ProbeAddressFamily, ProbeProvider, ProbeRecordType, ProbeStopReason,
    ReleaseVersion,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProgressEventKind {
    #[default]
    PublishStarted,
    ManifestLoaded,
    SourceInitialized,
    ProbeStarted,
    ProbeReportWritten,
    ProbeSummary,
    GitHubStoreInitialized,
    PublisherStarted,
    ManifestPersisted,
    StatePersisted,
    PublishCompleted,
    NoNewVersion,
    PublishFailed,
    PolicyPlanned,
    IndexedReleaseAuditStarted,
    IndexedReleaseAuditCompleted,
    CandidatePreflightStarted,
    CandidatePreflightCompleted,
    CandidateStarted,
    CandidateFailed,
    CandidateRecovered,
    CandidatePublished,
    DraftManifestRead,
    PackageDownloadStarted,
    PackageValidated,
    DraftCreated,
    ReleasePublished,
    ManifestIndexed,
    DnsProgress,
    DnsSummary,
    MatrixSkippedDnsIncomplete,
    MatrixStarted,
    MatrixProgress,
    MatrixRouteFailed,
    MatrixSummary,
    RetryBackoffStarted,
    SigningRequestStarted,
    SigningRequestSucceeded,
    DownloadRequestStarted,
    PackageStreamStarted,
    PackageStreamProgress,
    PackageStreamCompleted,
    SourceFormatValidated,
    AssetUploadStarted,
    AssetUploadProgress,
    AssetApiAccepted,
    AssetStreamStarted,
    AssetStreamProgress,
    AssetStreamCompleted,
    AssetVerified,
    AssetReusedVerified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressPhase {
    Configuration,
    Manifest,
    SourceInitialization,
    Probe,
    ProbeReport,
    GitHubConfiguration,
    Discovery,
    ReleaseAudit,
    RemoteInspection,
    Download,
    Validation,
    Draft,
    Upload,
    Publication,
    Recovery,
    State,
    Filesystem,
    Clock,
    Internal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressFailureKind {
    Configuration,
    Filesystem,
    Probe,
    Network,
    RemoteState,
    Validation,
    Serialization,
    Internal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressOperation {
    DnsQuery,
    HttpProbe,
    SigningRequest,
    PackageDownloadRequest,
    PackageDownload,
    GitHubReleaseRead,
    GitHubAssetRead,
    AssetUpload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressAsset {
    Package(ArtifactKey),
    ReleaseManifest,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressPublishStatus {
    Published,
    NoNewVersion,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressRemoteState {
    Missing,
    Draft,
    Published,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProgressEvent {
    pub kind: ProgressEventKind,
    pub phase: Option<ProgressPhase>,
    pub failure_kind: Option<ProgressFailureKind>,
    pub operation: Option<ProgressOperation>,
    pub asset: Option<ProgressAsset>,
    pub provider: Option<ProbeProvider>,
    pub record_type: Option<ProbeRecordType>,
    pub address_family: Option<ProbeAddressFamily>,
    pub remote_state: Option<ProgressRemoteState>,
    pub status: Option<ProgressPublishStatus>,
    pub version: Option<ReleaseVersion>,
    pub failed_version: Option<ReleaseVersion>,
    pub latest_version: Option<ReleaseVersion>,
    pub complete: Option<bool>,
    pub used_transient_route_host: Option<bool>,
    pub manifest_persisted: Option<bool>,
    pub state_persisted: Option<bool>,
    pub attempt: Option<u32>,
    pub package_attempt: Option<u32>,
    pub request_attempt: Option<u32>,
    pub next_attempt: Option<u32>,
    pub max_attempts: Option<u32>,
    pub retry_delay_ms: Option<u64>,
    pub completed: Option<u64>,
    pub total: Option<u64>,
    pub known_candidates: Option<u64>,
    pub completed_ip_targets: Option<u64>,
    pub total_ip_targets: Option<u64>,
    pub completed_route_associations: Option<u64>,
    pub total_route_associations: Option<u64>,
    pub planned_logical_request_count: Option<u64>,
    pub logical_request_count: Option<u64>,
    pub http_attempt_count: Option<u64>,
    pub bytes_transferred: Option<u64>,
    pub expected_bytes: Option<u64>,
    pub elapsed_ms: Option<u64>,
    pub observation_count: Option<u64>,
    pub failure_count: Option<u64>,
    pub diagnostic_count: Option<u64>,
    pub indexed_versions: Option<u64>,
    pub completed_versions: Option<u64>,
    pub http_status: Option<u16>,
    pub route_sequence: Option<u8>,
    pub view_count: Option<u64>,
    pub stop_reason: Option<ProbeStopReason>,
}

pub trait ProgressReporter: Send + Sync {
    fn report(&self, event: ProgressEvent);
}

pub type ProgressHandle = Arc<dyn ProgressReporter>;

pub struct ProgressEventFactory;

impl ProgressEventFactory {
    pub fn event(kind: ProgressEventKind) -> ProgressEvent {
        ProgressEvent {
            kind,
            ..ProgressEvent::default()
        }
    }
}
