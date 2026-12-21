#[cfg(test)]
mod tests;

mod domain;
mod manifest;
mod policy;
mod ports;
mod probe;
mod progress;
mod state;
mod version;

pub use domain::{
    APPLICATION_NAME, ARTIFACT_MANIFEST_SCHEMA_VERSION, Architecture, ArtifactKey, ArtifactRecord,
    CHECK_STATE_SCHEMA_VERSION, DiscoveredArtifact, DownloadedArtifact, PACKAGE_DOWNLOAD_HOST,
    PC_CONFIG_HOST, PC_CONFIG_URL, PROBE_BUDGET_VERSION, PROBE_MAX_IPS,
    PROBE_MAX_LOGICAL_HTTP_REQUESTS, PROBE_MAX_ROUTE_ASSOCIATIONS,
    PROBE_NONCE_VARIANTS_PER_ASSOCIATION, PROBE_PROFILE_ID, PROBE_PROFILE_MAX_ALTERNATE_HOSTS,
    PROBE_PROFILE_MAX_CANDIDATE_HOSTS, PROBE_PROFILE_ROUTE_HOST_SEEDS, PROBE_PROFILE_VERSION,
    PROBE_SHARED_MATRIX_VARIANTS, PackageFormat, REQUIRED_ARTIFACTS, ReleaseManifestInput,
    SIGNING_HOST, SIGNING_URL, SourceConfig, SourcePolicy, SourceSnapshot,
};
pub use manifest::{ArtifactManifest, ReleaseManifest};
pub use policy::{ReleaseBatchPlan, ReleasePolicy};
pub use ports::{
    ReleaseStore, ReleaseStoreError, RemoteAsset, RemoteRelease, RemoteReleaseState, UpstreamSource,
};
pub use probe::{
    ProbeAddressFamily, ProbeBatch, ProbeCacheMode, ProbeConflict, ProbeDiagnostic,
    ProbeDiagnosticSeverity, ProbeDnsAttempt, ProbeDnsQueryKey, ProbeDnsRecord, ProbeDnsResult,
    ProbeDnsSourceLink, ProbeDnsView, ProbeErrorKind, ProbeFailure, ProbeFailureData,
    ProbeObservation, ProbeObservationData, ProbeProvider, ProbeProviderProfile, ProbeRecordType,
    ProbeRoute, ProbeRouteInput, ProbeRouteSource, ProbeScope, ProbeStage, ProbeStopReason,
};
pub use progress::{
    ProgressAsset, ProgressEvent, ProgressEventFactory, ProgressEventKind, ProgressFailureKind,
    ProgressHandle, ProgressOperation, ProgressPhase, ProgressPublishStatus, ProgressRemoteState,
    ProgressReporter,
};
pub use state::{CheckState, CheckStatus};
pub use version::{
    CoreError, MINIMUM_FIRST_RELEASE_VERSION, REQUIRED_SEED_RELEASE_VERSION, ReleaseVersion,
};
