use std::{
    fmt::{Display, Formatter, Result as FmtResult},
    str::FromStr,
};

use semver::Version;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use thiserror::Error as ThisError;

pub const MINIMUM_FIRST_RELEASE_VERSION: &str = "3.2.35";
pub const REQUIRED_SEED_RELEASE_VERSION: &str = "3.2.36";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReleaseVersion(Version);

#[derive(Debug, ThisError)]
pub enum CoreError {
    #[error("invalid semantic version: {0}")]
    InvalidVersion(String),
    #[error("release version must not include prerelease or build metadata: {0}")]
    UnstableVersion(String),
    #[error("unsupported schema version {found}; supported version is {supported}")]
    UnsupportedSchemaVersion { found: u32, supported: u32 },
    #[error("manifest invariant failed: {0}")]
    InvalidManifest(String),
    #[error("check state invariant failed: {0}")]
    InvalidCheckState(String),
    #[error("remote asset invariant failed: {0}")]
    InvalidRemoteAsset(String),
    #[error("remote release invariant failed: {0}")]
    InvalidRemoteRelease(String),
    #[error("downloaded artifact invariant failed: {0}")]
    InvalidDownloadedArtifact(String),
}

impl ReleaseVersion {
    pub fn parse(value: &str) -> Result<Self, CoreError> {
        value.parse()
    }

    pub fn as_semver(&self) -> &Version {
        &self.0
    }

    pub fn is_stable(&self) -> bool {
        self.0.pre.is_empty() && self.0.build.is_empty()
    }

    pub fn major(&self) -> u64 {
        self.0.major
    }

    pub fn minor(&self) -> u64 {
        self.0.minor
    }

    pub fn patch(&self) -> u64 {
        self.0.patch
    }
}

impl FromStr for ReleaseVersion {
    type Err = CoreError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let version =
            Version::parse(value).map_err(|error| CoreError::InvalidVersion(error.to_string()))?;
        if !version.pre.is_empty() || !version.build.is_empty() {
            return Err(CoreError::UnstableVersion(value.to_owned()));
        }
        Ok(Self(version))
    }
}

impl Display for ReleaseVersion {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        Display::fmt(&self.0, formatter)
    }
}

impl Serialize for ReleaseVersion {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ReleaseVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(D::Error::custom)
    }
}
