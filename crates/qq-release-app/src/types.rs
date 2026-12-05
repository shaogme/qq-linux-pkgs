use std::fmt::Display;

use thiserror::Error;

use qq_release_core::{ProgressFailureKind, ReleaseVersion};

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
        let message = error.to_string();
        let normalized = message.to_ascii_lowercase();
        let summary = if message.len() > 512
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
        };
        Self {
            stage,
            summary,
            failure_kind: None,
            progress: Box::new(AppProgress {
                observed_versions: Vec::new(),
                published_versions: Vec::new(),
                failed_version: None,
            }),
        }
    }

    pub(crate) fn network_failure(stage: &'static str, error: impl Display) -> Self {
        let mut failure = Self::failure(stage, error);
        failure.failure_kind = Some(ProgressFailureKind::Network);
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
            }),
        }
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
