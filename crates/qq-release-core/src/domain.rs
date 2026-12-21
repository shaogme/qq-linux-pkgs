use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::ReleaseVersion;

pub const APPLICATION_NAME: &str = "QQ Linux";
pub const ARTIFACT_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const CHECK_STATE_SCHEMA_VERSION: u32 = 1;
pub const PC_CONFIG_URL: &str =
    "https://qq-web.cdn-go.cn/im.qq.com_new/latest/rainbow/pcConfig.json";
pub const PC_CONFIG_HOST: &str = "qq-web.cdn-go.cn";
pub const SIGNING_URL: &str =
    "https://im.qq.com/http2rpc/gotrpc/noauth/trpc.qqntv2.urlsign.UrlSign/GetSign";
pub const SIGNING_HOST: &str = "im.qq.com";
pub const PACKAGE_DOWNLOAD_HOST: &str = "qqdl.gtimg.cn";
pub const PROBE_PROFILE_ID: &str = "qq-pcconfig-doh";
pub const PROBE_PROFILE_VERSION: u32 = 1;
pub const PROBE_BUDGET_VERSION: u32 = 2;
pub const PROBE_PROFILE_ROUTE_HOST_SEEDS: [&str; 1] = ["qzonestyle.gtimg.cn"];
pub const PROBE_PROFILE_MAX_CANDIDATE_HOSTS: usize = 17;
pub const PROBE_PROFILE_MAX_ALTERNATE_HOSTS: usize = 16;
pub const PROBE_MAX_IPS: usize = 16;
pub const PROBE_MAX_ROUTE_ASSOCIATIONS: usize = PROBE_PROFILE_MAX_CANDIDATE_HOSTS * PROBE_MAX_IPS;
pub const PROBE_SHARED_MATRIX_VARIANTS: usize = 8;
pub const PROBE_NONCE_VARIANTS_PER_ASSOCIATION: usize = 1;
pub const PROBE_MAX_LOGICAL_HTTP_REQUESTS: usize = PROBE_SHARED_MATRIX_VARIANTS * PROBE_MAX_IPS
    + PROBE_MAX_ROUTE_ASSOCIATIONS * PROBE_NONCE_VARIANTS_PER_ASSOCIATION;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Architecture {
    X86_64,
    Arm64,
    Loongarch64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageFormat {
    Deb,
    Rpm,
    Appimage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactKey {
    architecture: Architecture,
    format: PackageFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourcePolicy {
    #[serde(rename = "official-pcconfig")]
    OfficialPcConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    pub url: String,
    pub version: ReleaseVersion,
    pub update_date: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRecord {
    pub name: String,
    pub upstream_filename: String,
    pub architecture: Architecture,
    pub format: PackageFormat,
    pub size: u64,
    pub sha256: String,
    pub source_url: String,
    pub release_asset_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseManifestInput {
    pub version: ReleaseVersion,
    pub tag: String,
    pub published_at: String,
    pub source_policy: SourcePolicy,
    pub source_config: SourceConfig,
    pub artifacts: Vec<ArtifactRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredArtifact {
    pub key: ArtifactKey,
    pub declared_version: ReleaseVersion,
    pub upstream_filename: String,
    pub source_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSnapshot {
    pub source_config: SourceConfig,
    pub artifacts: Vec<DiscoveredArtifact>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedArtifact {
    pub key: ArtifactKey,
    pub upstream_filename: String,
    pub source_url: String,
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
}

pub const REQUIRED_ARTIFACTS: [ArtifactKey; 7] = [
    ArtifactKey {
        architecture: Architecture::X86_64,
        format: PackageFormat::Deb,
    },
    ArtifactKey {
        architecture: Architecture::X86_64,
        format: PackageFormat::Rpm,
    },
    ArtifactKey {
        architecture: Architecture::X86_64,
        format: PackageFormat::Appimage,
    },
    ArtifactKey {
        architecture: Architecture::Arm64,
        format: PackageFormat::Deb,
    },
    ArtifactKey {
        architecture: Architecture::Arm64,
        format: PackageFormat::Rpm,
    },
    ArtifactKey {
        architecture: Architecture::Arm64,
        format: PackageFormat::Appimage,
    },
    ArtifactKey {
        architecture: Architecture::Loongarch64,
        format: PackageFormat::Deb,
    },
];

impl Architecture {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Arm64 => "arm64",
            Self::Loongarch64 => "loongarch64",
        }
    }
}

impl PackageFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deb => "deb",
            Self::Rpm => "rpm",
            Self::Appimage => "appimage",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Deb => "deb",
            Self::Rpm => "rpm",
            Self::Appimage => "AppImage",
        }
    }
}

impl ArtifactKey {
    pub fn new(architecture: Architecture, format: PackageFormat) -> Self {
        Self {
            architecture,
            format,
        }
    }

    pub fn architecture(self) -> Architecture {
        self.architecture
    }

    pub fn format(self) -> PackageFormat {
        self.format
    }

    pub fn canonical_filename(self, version: &ReleaseVersion) -> String {
        format!(
            "QQ_{}_{}_{}.{}",
            version,
            self.architecture.as_str(),
            self.format.as_str(),
            self.format.extension()
        )
    }

    pub fn matches_upstream_filename(self, filename: &str, version: &ReleaseVersion) -> bool {
        if !filename.starts_with(&format!("QQ_{version}_"))
            || filename == "."
            || filename == ".."
            || filename.contains(['/', '\\'])
            || !filename
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            || !filename.ends_with(&format!(".{}", self.format.extension()))
        {
            return false;
        }
        let architecture_marker = match (self.architecture, self.format) {
            (Architecture::X86_64, PackageFormat::Deb) => "_amd64_",
            (Architecture::X86_64, _) => "_x86_64_",
            (Architecture::Arm64, PackageFormat::Rpm) => "_aarch64_",
            (Architecture::Arm64, _) => "_arm64_",
            (Architecture::Loongarch64, PackageFormat::Deb) => "_loongarch64_",
            _ => return false,
        };
        filename.contains(architecture_marker)
    }
}
