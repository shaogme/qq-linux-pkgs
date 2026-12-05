use std::{
    env::var,
    io::{ErrorKind, Write as _},
    path::Path,
};

use qq_release_app::{AppError, PublicationOutcome};
use qq_release_core::{CheckState, CheckStatus, ProbeAddressFamily, ReleaseVersion};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{from_slice, to_vec_pretty};
use tempfile::NamedTempFile;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::fs;

#[derive(Debug)]
pub(super) struct CliFailure {
    stage: &'static str,
    summary: String,
    observed_versions: Vec<ReleaseVersion>,
    published_versions: Vec<ReleaseVersion>,
}

pub(super) struct JsonFile;

pub(super) struct RunMetadata {
    checked_at: String,
    workflow_run: Option<String>,
    address_family: ProbeAddressFamily,
    used_transient_route_host: bool,
}

pub(super) struct CheckStateFactory;

impl CliFailure {
    pub(super) fn new(stage: &'static str, summary: impl Into<String>) -> Self {
        Self {
            stage,
            summary: safe_summary(summary.into()),
            observed_versions: Vec::new(),
            published_versions: Vec::new(),
        }
    }

    pub(super) fn from_app(error: AppError) -> Self {
        Self {
            stage: error.stage(),
            summary: safe_summary(error.summary().to_owned()),
            observed_versions: error.observed_versions().to_vec(),
            published_versions: error.published_versions().to_vec(),
        }
    }

    pub(super) fn stage(&self) -> &'static str {
        self.stage
    }

    pub(super) fn summary(&self) -> &str {
        &self.summary
    }

    pub(super) fn observed_versions(&self) -> &[ReleaseVersion] {
        &self.observed_versions
    }

    pub(super) fn published_versions(&self) -> &[ReleaseVersion] {
        &self.published_versions
    }

    pub(super) fn with_progress(
        mut self,
        observed_versions: Vec<ReleaseVersion>,
        published_versions: Vec<ReleaseVersion>,
    ) -> Self {
        self.observed_versions = observed_versions;
        self.published_versions = published_versions;
        self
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
            .with_failure(failure.stage.to_owned(), failure.summary.clone())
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

#[cfg(test)]
mod tests {
    use std::{
        fs::{read, read_dir},
        process::id,
        sync::atomic::{AtomicU64, Ordering},
    };

    use qq_release_app::PublicationOutcome;
    use qq_release_core::{CheckState, CheckStatus, ProbeAddressFamily, ReleaseVersion};
    use serde_json::from_slice;
    use tempfile::tempdir;

    use super::{CheckStateFactory, CliFailure, JsonFile, RunMetadata};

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
}
