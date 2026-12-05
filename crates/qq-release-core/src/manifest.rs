use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize, de::Error as _};

use crate::{
    APPLICATION_NAME, ARTIFACT_MANIFEST_SCHEMA_VERSION, ArtifactKey, ArtifactRecord, CoreError,
    PACKAGE_DOWNLOAD_HOST, PC_CONFIG_URL, REQUIRED_ARTIFACTS, ReleaseManifestInput, ReleaseVersion,
    SourceConfig, SourcePolicy,
};

fn deserialize_required_option<'de, D>(deserializer: D) -> Result<Option<ReleaseVersion>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<ReleaseVersion>::deserialize(deserializer)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    schema_version: u32,
    application: String,
    version: ReleaseVersion,
    tag: String,
    published_at: String,
    source_policy: SourcePolicy,
    source_config: SourceConfig,
    artifacts: Vec<ArtifactRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseManifestData {
    schema_version: u32,
    application: String,
    version: ReleaseVersion,
    tag: String,
    published_at: String,
    source_policy: SourcePolicy,
    source_config: SourceConfig,
    artifacts: Vec<ArtifactRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactManifest {
    schema_version: u32,
    application: String,
    latest_version: Option<ReleaseVersion>,
    releases: Vec<ReleaseManifest>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactManifestData {
    schema_version: u32,
    application: String,
    #[serde(deserialize_with = "deserialize_required_option")]
    latest_version: Option<ReleaseVersion>,
    releases: Vec<ReleaseManifest>,
}

impl ReleaseManifest {
    pub fn new(input: ReleaseManifestInput) -> Result<Self, CoreError> {
        let manifest = Self {
            schema_version: ARTIFACT_MANIFEST_SCHEMA_VERSION,
            application: APPLICATION_NAME.to_owned(),
            version: input.version,
            tag: input.tag,
            published_at: input.published_at,
            source_policy: input.source_policy,
            source_config: input.source_config,
            artifacts: input.artifacts,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn version(&self) -> &ReleaseVersion {
        &self.version
    }

    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub fn application(&self) -> &str {
        &self.application
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn published_at(&self) -> &str {
        &self.published_at
    }

    pub fn source_policy(&self) -> SourcePolicy {
        self.source_policy
    }

    pub fn source_config(&self) -> &SourceConfig {
        &self.source_config
    }

    pub fn artifacts(&self) -> &[ArtifactRecord] {
        &self.artifacts
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        if self.schema_version != ARTIFACT_MANIFEST_SCHEMA_VERSION {
            return Err(CoreError::UnsupportedSchemaVersion {
                found: self.schema_version,
                supported: ARTIFACT_MANIFEST_SCHEMA_VERSION,
            });
        }
        if self.application != APPLICATION_NAME {
            return Err(CoreError::InvalidManifest(
                "application must be QQ Linux".to_owned(),
            ));
        }
        if self.tag != format!("qq-v{}", self.version) {
            return Err(CoreError::InvalidManifest(
                "release tag does not match its version".to_owned(),
            ));
        }
        if !is_utc_timestamp(&self.published_at) {
            return Err(CoreError::InvalidManifest(
                "published_at must be an RFC 3339 UTC timestamp".to_owned(),
            ));
        }
        if self.source_policy != SourcePolicy::OfficialPcConfig {
            return Err(CoreError::InvalidManifest(
                "unsupported source policy".to_owned(),
            ));
        }
        validate_source_config(&self.source_config, &self.version)?;
        validate_artifact_records(&self.version, &self.tag, &self.artifacts)
    }
}

impl ArtifactManifest {
    pub fn new() -> Self {
        Self {
            schema_version: ARTIFACT_MANIFEST_SCHEMA_VERSION,
            application: APPLICATION_NAME.to_owned(),
            latest_version: None,
            releases: Vec::new(),
        }
    }

    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub fn application(&self) -> &str {
        &self.application
    }

    pub fn latest_version(&self) -> Option<&ReleaseVersion> {
        self.latest_version.as_ref()
    }

    pub fn releases(&self) -> &[ReleaseManifest] {
        &self.releases
    }

    pub fn release(&self, version: &ReleaseVersion) -> Option<&ReleaseManifest> {
        self.releases
            .iter()
            .find(|release| release.version == *version)
    }

    pub fn insert_release(&mut self, release: ReleaseManifest) -> Result<(), CoreError> {
        release.validate()?;
        if self.release(&release.version).is_some() {
            return Err(CoreError::InvalidManifest(format!(
                "version {} is already present and cannot be replaced",
                release.version
            )));
        }
        self.releases.push(release);
        self.releases
            .sort_by(|left, right| left.version.cmp(&right.version));
        self.latest_version = self.releases.last().map(|item| item.version.clone());
        self.validate()
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        if self.schema_version != ARTIFACT_MANIFEST_SCHEMA_VERSION {
            return Err(CoreError::UnsupportedSchemaVersion {
                found: self.schema_version,
                supported: ARTIFACT_MANIFEST_SCHEMA_VERSION,
            });
        }
        if self.application != APPLICATION_NAME {
            return Err(CoreError::InvalidManifest(
                "application must be QQ Linux".to_owned(),
            ));
        }
        let expected_latest = self.releases.last().map(|release| &release.version);
        if self.latest_version.as_ref() != expected_latest {
            return Err(CoreError::InvalidManifest(
                "latest_version must identify the highest indexed release".to_owned(),
            ));
        }
        for pair in self.releases.windows(2) {
            if pair[0].version >= pair[1].version {
                return Err(CoreError::InvalidManifest(
                    "releases must be unique and sorted by semantic version".to_owned(),
                ));
            }
        }
        for release in &self.releases {
            release.validate()?;
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for ReleaseManifest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let data = ReleaseManifestData::deserialize(deserializer)?;
        let manifest = Self {
            schema_version: data.schema_version,
            application: data.application,
            version: data.version,
            tag: data.tag,
            published_at: data.published_at,
            source_policy: data.source_policy,
            source_config: data.source_config,
            artifacts: data.artifacts,
        };
        manifest.validate().map_err(D::Error::custom)?;
        Ok(manifest)
    }
}

impl<'de> Deserialize<'de> for ArtifactManifest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let data = ArtifactManifestData::deserialize(deserializer)?;
        let manifest = Self {
            schema_version: data.schema_version,
            application: data.application,
            latest_version: data.latest_version,
            releases: data.releases,
        };
        manifest.validate().map_err(D::Error::custom)?;
        Ok(manifest)
    }
}

impl Default for ArtifactManifest {
    fn default() -> Self {
        Self::new()
    }
}

fn validate_source_config(
    source_config: &SourceConfig,
    expected_version: &ReleaseVersion,
) -> Result<(), CoreError> {
    if source_config.url != PC_CONFIG_URL {
        return Err(CoreError::InvalidManifest(
            "source_config.url must be the official pcConfig endpoint".to_owned(),
        ));
    }
    if source_config.version != *expected_version {
        return Err(CoreError::InvalidManifest(
            "source_config.version does not match the release version".to_owned(),
        ));
    }
    if !is_calendar_date(&source_config.update_date) {
        return Err(CoreError::InvalidManifest(
            "source_config.update_date must use YYYY-MM-DD".to_owned(),
        ));
    }
    Ok(())
}

fn validate_artifact_records(
    version: &ReleaseVersion,
    tag: &str,
    artifacts: &[ArtifactRecord],
) -> Result<(), CoreError> {
    let mut keys = BTreeSet::new();
    let mut names = BTreeSet::new();
    for artifact in artifacts {
        let key = ArtifactKey::new(artifact.architecture, artifact.format);
        if !REQUIRED_ARTIFACTS.contains(&key) {
            return Err(CoreError::InvalidManifest(
                "manifest contains an unsupported asset key".to_owned(),
            ));
        }
        if !keys.insert(key) {
            return Err(CoreError::InvalidManifest(
                "manifest contains duplicate architecture and format keys".to_owned(),
            ));
        }
        if !names.insert(artifact.name.as_str()) {
            return Err(CoreError::InvalidManifest(
                "manifest contains duplicate asset filenames".to_owned(),
            ));
        }
        if artifact.name != key.canonical_filename(version) {
            return Err(CoreError::InvalidManifest(
                "asset name does not match the stable naming scheme".to_owned(),
            ));
        }
        if !key.matches_upstream_filename(&artifact.upstream_filename, version) {
            return Err(CoreError::InvalidManifest(
                "upstream filename does not match the release version, architecture, and format"
                    .to_owned(),
            ));
        }
        if artifact.size == 0 {
            return Err(CoreError::InvalidManifest(
                "asset size must be greater than zero".to_owned(),
            ));
        }
        if !is_sha256(&artifact.sha256) {
            return Err(CoreError::InvalidManifest(
                "asset sha256 must be 64 lowercase hexadecimal characters".to_owned(),
            ));
        }
        if !is_https_host(&artifact.source_url, PACKAGE_DOWNLOAD_HOST)
            || !url_filename_matches(&artifact.source_url, &artifact.upstream_filename)
        {
            return Err(CoreError::InvalidManifest(
                "asset source_url must use the official Tencent download host".to_owned(),
            ));
        }
        if !is_release_asset_url(&artifact.release_asset_url, tag, &artifact.name) {
            return Err(CoreError::InvalidManifest(
                "release_asset_url must be an unsigned GitHub Releases download URL".to_owned(),
            ));
        }
    }
    ensure_required_assets(&keys)
}

fn ensure_required_assets(found: &BTreeSet<ArtifactKey>) -> Result<(), CoreError> {
    let missing = REQUIRED_ARTIFACTS
        .iter()
        .filter(|key| !found.contains(key))
        .map(|key| format!("{}/{}", key.architecture().as_str(), key.format().as_str()))
        .collect::<Vec<_>>();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(CoreError::InvalidManifest(format!(
            "required assets are missing: {}",
            missing.join(", ")
        )))
    }
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_https_host(value: &str, expected_host: &str) -> bool {
    let Some((scheme, remainder)) = value.split_once("://") else {
        return false;
    };
    if scheme != "https"
        || value.contains(['?', '#', '\\'])
        || value
            .bytes()
            .any(|byte| !byte.is_ascii() || byte.is_ascii_control() || byte == b' ')
        || !has_valid_percent_escapes(value)
    {
        return false;
    }
    let Some((authority, path)) = remainder.split_once('/') else {
        return false;
    };
    authority == expected_host && !path.is_empty() && !path.starts_with('/')
}

fn has_valid_percent_escapes(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    true
}

fn url_filename_matches(value: &str, filename: &str) -> bool {
    value
        .split_once("://")
        .and_then(|(_, remainder)| remainder.split_once('/'))
        .and_then(|(_, path)| path.rsplit('/').next())
        .is_some_and(|url_filename| url_filename == filename)
}

fn is_release_asset_url(value: &str, tag: &str, filename: &str) -> bool {
    if !is_https_host(value, "github.com") {
        return false;
    }
    let Some(remainder) = value.strip_prefix("https://github.com/") else {
        return false;
    };
    let segments = remainder.split('/').collect::<Vec<_>>();
    segments.len() == 6
        && is_safe_path_segment(segments[0])
        && is_safe_path_segment(segments[1])
        && segments[2] == "releases"
        && segments[3] == "download"
        && segments[4] == tag
        && segments[5] == filename
}

fn is_safe_path_segment(value: &str) -> bool {
    value != "."
        && value != ".."
        && !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn is_calendar_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let year = decimal_value(&bytes[0..4]);
    let month = decimal_value(&bytes[5..7]);
    let day = decimal_value(&bytes[8..10]);
    let month_length = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => return false,
    };
    year > 0 && (1..=month_length).contains(&day)
}

fn decimal_value(digits: &[u8]) -> u32 {
    digits
        .iter()
        .fold(0, |value, digit| value * 10 + u32::from(digit - b'0'))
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
    if !is_calendar_date(&value[..10])
        || decimal_value(&bytes[11..13]) > 23
        || decimal_value(&bytes[14..16]) > 59
        || decimal_value(&bytes[17..19]) > 60
    {
        return false;
    }
    if !is_calendar_date(&value[..10])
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
