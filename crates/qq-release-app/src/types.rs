use std::fmt::Display;

use thiserror::Error;

use qq_release_core::{ProgressAsset, ProgressFailureKind, ReleaseStoreError, ReleaseVersion};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicationOutcome {
    Published {
        observed_versions: Vec<ReleaseVersion>,
        published_versions: Vec<ReleaseVersion>,
        latest_published_version: ReleaseVersion,
    },
    NoNewVersion {
        observed_versions: Vec<ReleaseVersion>,
        latest_published_version: ReleaseVersion,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOptions {
    published_at: String,
}

#[derive(Debug)]
struct AppProgress {
    observed_versions: Vec<ReleaseVersion>,
    published_versions: Vec<ReleaseVersion>,
    failed_version: Option<ReleaseVersion>,
    failed_asset: Option<ProgressAsset>,
    request_error: Option<String>,
    http_status: Option<u16>,
}

#[derive(Debug, Error)]
#[error("{stage}: {summary}")]
pub struct AppError {
    stage: &'static str,
    summary: String,
    failure_kind: Option<ProgressFailureKind>,
    progress: Box<AppProgress>,
}

impl RunOptions {
    pub fn new(published_at: impl Into<String>) -> Self {
        Self {
            published_at: published_at.into(),
        }
    }

    pub fn published_at(&self) -> &str {
        &self.published_at
    }
}

impl AppError {
    pub(crate) fn failure(stage: &'static str, error: impl Display) -> Self {
        Self {
            stage,
            summary: safe_diagnostic(stage, error.to_string()),
            failure_kind: None,
            progress: Box::new(AppProgress {
                observed_versions: Vec::new(),
                published_versions: Vec::new(),
                failed_version: None,
                failed_asset: None,
                request_error: None,
                http_status: None,
            }),
        }
    }

    pub(crate) fn store_failure(stage: &'static str, error: &impl ReleaseStoreError) -> Self {
        let mut failure = Self::failure(stage, error.diagnostic());
        failure.failure_kind = Some(error.failure_kind());
        failure.progress.request_error = error
            .request_error()
            .map(|diagnostic| safe_diagnostic(stage, diagnostic));
        failure.progress.http_status = error.http_status();
        failure
    }

    pub(crate) fn invariant(stage: &'static str, summary: impl Into<String>) -> Self {
        Self {
            stage,
            summary: summary.into(),
            failure_kind: None,
            progress: Box::new(AppProgress {
                observed_versions: Vec::new(),
                published_versions: Vec::new(),
                failed_version: None,
                failed_asset: None,
                request_error: None,
                http_status: None,
            }),
        }
    }

    pub(crate) fn with_failed_asset(mut self, asset: ProgressAsset) -> Self {
        self.progress.failed_asset = Some(asset);
        self
    }

    pub(crate) fn with_progress(
        mut self,
        observed_versions: Vec<ReleaseVersion>,
        published_versions: Vec<ReleaseVersion>,
        failed_version: Option<ReleaseVersion>,
    ) -> Self {
        self.progress.observed_versions = observed_versions;
        self.progress.published_versions = published_versions;
        self.progress.failed_version = failed_version;
        self
    }

    pub fn failed_asset(&self) -> Option<ProgressAsset> {
        self.progress.failed_asset
    }

    pub fn request_error(&self) -> Option<&str> {
        self.progress.request_error.as_deref()
    }

    pub fn http_status(&self) -> Option<u16> {
        self.progress.http_status
    }

    pub fn stage(&self) -> &'static str {
        self.stage
    }

    pub fn failure_kind(&self) -> Option<ProgressFailureKind> {
        self.failure_kind
    }

    pub fn summary(&self) -> &str {
        &self.summary
    }

    pub fn observed_versions(&self) -> &[ReleaseVersion] {
        &self.progress.observed_versions
    }

    pub fn published_versions(&self) -> &[ReleaseVersion] {
        &self.progress.published_versions
    }

    pub fn failed_version(&self) -> Option<&ReleaseVersion> {
        self.progress.failed_version.as_ref()
    }
}

fn safe_diagnostic(stage: &str, message: String) -> String {
    let normalized = message.to_ascii_lowercase();
    if message.len() > 512
        || message.contains(['\n', '\r', '?'])
        || normalized.contains("http://")
        || normalized.contains("https://")
        || normalized.contains("token")
        || normalized.contains("authorization")
        || normalized.contains("bearer ")
    {
        format!("operation failed during {stage}")
    } else {
        message
    }
}
