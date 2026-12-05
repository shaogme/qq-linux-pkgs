use serde::{Deserialize, Deserializer, Serialize, de::Error as _};

use crate::{
    CHECK_STATE_SCHEMA_VERSION, CoreError, PROBE_PROFILE_ID, PROBE_PROFILE_VERSION,
    ProbeAddressFamily, ProbeProviderProfile, ReleaseVersion,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Published,
    NoNewVersion,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CheckState {
    schema_version: u32,
    checked_at: String,
    status: CheckStatus,
    provider_profile: ProbeProviderProfile,
    address_family: ProbeAddressFamily,
    used_transient_route_host: bool,
    observed_versions: Vec<ReleaseVersion>,
    published_versions: Vec<ReleaseVersion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latest_published_version: Option<ReleaseVersion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workflow_run: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failed_stage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_summary: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckStateData {
    schema_version: u32,
    checked_at: String,
    status: CheckStatus,
    provider_profile: ProbeProviderProfile,
    address_family: ProbeAddressFamily,
    used_transient_route_host: bool,
    observed_versions: Vec<ReleaseVersion>,
    published_versions: Vec<ReleaseVersion>,
    latest_published_version: Option<ReleaseVersion>,
    workflow_run: Option<String>,
    failed_stage: Option<String>,
    error_summary: Option<String>,
}

impl CheckState {
    pub fn new(checked_at: String, status: CheckStatus) -> Self {
        Self {
            schema_version: CHECK_STATE_SCHEMA_VERSION,
            checked_at,
            status,
            provider_profile: ProbeProviderProfile {
                id: PROBE_PROFILE_ID.to_owned(),
                version: PROBE_PROFILE_VERSION,
            },
            address_family: ProbeAddressFamily::Ipv4,
            used_transient_route_host: false,
            observed_versions: Vec::new(),
            published_versions: Vec::new(),
            latest_published_version: None,
            workflow_run: None,
            failed_stage: None,
            error_summary: None,
        }
    }

    pub fn with_probe_context(
        mut self,
        address_family: ProbeAddressFamily,
        used_transient_route_host: bool,
    ) -> Self {
        self.address_family = address_family;
        self.used_transient_route_host = used_transient_route_host;
        self
    }

    pub fn with_observed_versions(mut self, versions: Vec<ReleaseVersion>) -> Self {
        self.observed_versions = versions;
        self
    }

    pub fn with_published_versions(mut self, versions: Vec<ReleaseVersion>) -> Self {
        self.published_versions = versions;
        self
    }

    pub fn with_latest_published_version(mut self, version: Option<ReleaseVersion>) -> Self {
        self.latest_published_version = version;
        self
    }

    pub fn with_workflow_run(mut self, workflow_run: String) -> Self {
        self.workflow_run = Some(workflow_run);
        self
    }

    pub fn with_failure(
        mut self,
        failed_stage: String,
        error_summary: String,
    ) -> Result<Self, CoreError> {
        self.failed_stage = Some(failed_stage);
        self.error_summary = Some(error_summary);
        self.validate()?;
        Ok(self)
    }

    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub fn status(&self) -> CheckStatus {
        self.status
    }

    pub fn provider_profile(&self) -> &ProbeProviderProfile {
        &self.provider_profile
    }

    pub fn address_family(&self) -> ProbeAddressFamily {
        self.address_family
    }

    pub fn used_transient_route_host(&self) -> bool {
        self.used_transient_route_host
    }

    pub fn checked_at(&self) -> &str {
        &self.checked_at
    }

    pub fn observed_versions(&self) -> &[ReleaseVersion] {
        &self.observed_versions
    }

    pub fn published_versions(&self) -> &[ReleaseVersion] {
        &self.published_versions
    }

    pub fn latest_published_version(&self) -> Option<&ReleaseVersion> {
        self.latest_published_version.as_ref()
    }

    pub fn workflow_run(&self) -> Option<&str> {
        self.workflow_run.as_deref()
    }

    pub fn failed_stage(&self) -> Option<&str> {
        self.failed_stage.as_deref()
    }

    pub fn error_summary(&self) -> Option<&str> {
        self.error_summary.as_deref()
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        if self.schema_version != CHECK_STATE_SCHEMA_VERSION {
            return Err(CoreError::UnsupportedSchemaVersion {
                found: self.schema_version,
                supported: CHECK_STATE_SCHEMA_VERSION,
            });
        }
        if self.provider_profile.id != PROBE_PROFILE_ID
            || self.provider_profile.version != PROBE_PROFILE_VERSION
        {
            return Err(CoreError::InvalidCheckState(
                "provider_profile is unsupported".to_owned(),
            ));
        }
        if !is_utc_timestamp(&self.checked_at) {
            return Err(CoreError::InvalidCheckState(
                "checked_at must be an RFC 3339 UTC timestamp".to_owned(),
            ));
        }
        if !is_sorted_unique(&self.observed_versions) || !is_sorted_unique(&self.published_versions)
        {
            return Err(CoreError::InvalidCheckState(
                "version arrays must be strictly sorted and unique".to_owned(),
            ));
        }
        if let Some(workflow_run) = &self.workflow_run
            && (workflow_run.is_empty()
                || workflow_run.len() > 128
                || !workflow_run
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
        {
            return Err(CoreError::InvalidCheckState(
                "workflow_run contains invalid characters".to_owned(),
            ));
        }
        match self.status {
            CheckStatus::Failed => {
                let stage = self.failed_stage.as_deref().unwrap_or_default();
                let summary = self.error_summary.as_deref().unwrap_or_default();
                if !is_valid_stage(stage) || !is_safe_summary(summary) {
                    return Err(CoreError::InvalidCheckState(
                        "failed checks require a safe stage and error summary".to_owned(),
                    ));
                }
            }
            CheckStatus::Published => {
                if self.published_versions.is_empty()
                    || self.failed_stage.is_some()
                    || self.error_summary.is_some()
                {
                    return Err(CoreError::InvalidCheckState(
                        "published checks require at least one completed version".to_owned(),
                    ));
                }
            }
            CheckStatus::NoNewVersion => {
                if self.observed_versions.is_empty()
                    || !self.published_versions.is_empty()
                    || self.latest_published_version.is_none()
                    || self.observed_versions.iter().any(|version| {
                        self.latest_published_version
                            .as_ref()
                            .is_none_or(|latest| version > latest)
                    })
                    || self.failed_stage.is_some()
                    || self.error_summary.is_some()
                {
                    return Err(CoreError::InvalidCheckState(
                        "no_new_version requires an indexed baseline and no candidates".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for CheckState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let data = CheckStateData::deserialize(deserializer)?;
        let state = Self {
            schema_version: data.schema_version,
            checked_at: data.checked_at,
            status: data.status,
            provider_profile: data.provider_profile,
            address_family: data.address_family,
            used_transient_route_host: data.used_transient_route_host,
            observed_versions: data.observed_versions,
            published_versions: data.published_versions,
            latest_published_version: data.latest_published_version,
            workflow_run: data.workflow_run,
            failed_stage: data.failed_stage,
            error_summary: data.error_summary,
        };
        state.validate().map_err(D::Error::custom)?;
        Ok(state)
    }
}

fn is_sorted_unique(versions: &[ReleaseVersion]) -> bool {
    versions.windows(2).all(|pair| pair[0] < pair[1])
}

fn is_valid_stage(stage: &str) -> bool {
    !stage.is_empty()
        && stage.len() <= 64
        && stage.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}

fn is_safe_summary(summary: &str) -> bool {
    let normalized = summary.to_ascii_lowercase();
    !summary.is_empty()
        && summary.len() <= 512
        && !summary.contains(['\n', '\r', '?'])
        && !normalized.contains("https://")
        && !normalized.contains("http://")
        && !normalized.contains("token")
        && !normalized.contains("authorization")
        && !normalized.contains("bearer ")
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
    if year == 0
        || !(1..=month_length).contains(&day)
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

fn decimal_value(digits: &[u8]) -> u32 {
    digits
        .iter()
        .fold(0, |value, digit| value * 10 + u32::from(digit - b'0'))
}
