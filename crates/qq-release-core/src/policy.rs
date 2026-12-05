use std::collections::BTreeSet;

use crate::{
    ArtifactKey, ArtifactManifest, CoreError, DiscoveredArtifact, DownloadedArtifact,
    MINIMUM_FIRST_RELEASE_VERSION, PACKAGE_DOWNLOAD_HOST, PC_CONFIG_URL, ProbeBatch,
    REQUIRED_ARTIFACTS, REQUIRED_SEED_RELEASE_VERSION, ReleaseVersion, SourceSnapshot,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseBatchPlan {
    observed_versions: Vec<ReleaseVersion>,
    candidates: Vec<SourceSnapshot>,
}

impl ReleaseBatchPlan {
    pub fn observed_versions(&self) -> &[ReleaseVersion] {
        &self.observed_versions
    }

    pub fn candidates(&self) -> &[SourceSnapshot] {
        &self.candidates
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ReleasePolicy;

impl ReleasePolicy {
    pub fn required_artifacts(&self) -> &'static [ArtifactKey] {
        &REQUIRED_ARTIFACTS
    }

    pub fn plan_batch(
        &self,
        manifest: &ArtifactManifest,
        batch: &ProbeBatch,
    ) -> Result<ReleaseBatchPlan, CoreError> {
        manifest.validate()?;
        if !batch.is_complete() || !batch.conflicts().is_empty() {
            return Err(CoreError::InvalidManifest(
                "pcConfig probe batch is incomplete or conflicting".to_owned(),
            ));
        }
        let mut ordered = batch.snapshots();
        ordered.sort_by(|left, right| left.source_config.version.cmp(&right.source_config.version));
        let mut unique = Vec::with_capacity(ordered.len());
        for snapshot in ordered {
            self.validate_discovery(&snapshot)?;
            if let Some(previous) = unique.last() {
                let previous: &SourceSnapshot = previous;
                if previous.source_config.version == snapshot.source_config.version {
                    if previous != &snapshot {
                        return Err(CoreError::InvalidManifest(
                            "pcConfig views conflict for the same version".to_owned(),
                        ));
                    }
                    continue;
                }
            }
            unique.push(snapshot);
        }
        let observed_versions = unique
            .iter()
            .map(|snapshot| snapshot.source_config.version.clone())
            .collect::<Vec<_>>();
        let minimum = ReleaseVersion::parse(MINIMUM_FIRST_RELEASE_VERSION)?;
        if manifest.latest_version().is_none() {
            let seed = ReleaseVersion::parse(REQUIRED_SEED_RELEASE_VERSION)?;
            if !observed_versions.contains(&minimum) || !observed_versions.contains(&seed) {
                return Err(CoreError::InvalidManifest(
                    "initial batch must include both required seed versions".to_owned(),
                ));
            }
        }
        let candidates = unique
            .into_iter()
            .filter(|snapshot| {
                if manifest.latest_version().is_none() {
                    snapshot.source_config.version >= minimum
                } else {
                    manifest
                        .latest_version()
                        .is_some_and(|latest| snapshot.source_config.version > *latest)
                }
            })
            .collect();
        Ok(ReleaseBatchPlan {
            observed_versions,
            candidates,
        })
    }

    pub fn validate_discovery(&self, snapshot: &SourceSnapshot) -> Result<(), CoreError> {
        self.validate_source_config(snapshot)?;
        let mut found = BTreeSet::new();
        for artifact in &snapshot.artifacts {
            self.validate_discovered_artifact(artifact, &snapshot.source_config.version)?;
            if !found.insert(artifact.key) {
                return Err(CoreError::InvalidManifest(
                    "pcConfig contains duplicate assets for an architecture and format".to_owned(),
                ));
            }
        }
        self.ensure_complete(&found)
    }

    pub fn validate_downloaded_artifact(
        &self,
        discovered: &DiscoveredArtifact,
        downloaded: &DownloadedArtifact,
    ) -> Result<(), CoreError> {
        if downloaded.key != discovered.key
            || downloaded.upstream_filename != discovered.upstream_filename
            || downloaded.source_url != discovered.source_url
        {
            return Err(CoreError::InvalidDownloadedArtifact(
                "download metadata does not match the discovered asset".to_owned(),
            ));
        }
        if downloaded.size == 0 {
            return Err(CoreError::InvalidDownloadedArtifact(
                "downloaded asset size must be greater than zero".to_owned(),
            ));
        }
        if !is_sha256(&downloaded.sha256) {
            return Err(CoreError::InvalidDownloadedArtifact(
                "downloaded asset sha256 must be 64 lowercase hexadecimal characters".to_owned(),
            ));
        }
        Ok(())
    }

    fn validate_discovered_artifact(
        &self,
        artifact: &DiscoveredArtifact,
        expected_version: &ReleaseVersion,
    ) -> Result<(), CoreError> {
        if artifact.declared_version != *expected_version {
            return Err(CoreError::InvalidManifest(format!(
                "asset {} declares version {}, expected {}",
                artifact.upstream_filename, artifact.declared_version, expected_version
            )));
        }
        if !REQUIRED_ARTIFACTS.contains(&artifact.key) {
            return Err(CoreError::InvalidManifest(format!(
                "unsupported asset key {} / {}",
                artifact.key.architecture().as_str(),
                artifact.key.format().as_str()
            )));
        }
        if !artifact
            .key
            .matches_upstream_filename(&artifact.upstream_filename, expected_version)
        {
            return Err(CoreError::InvalidManifest(format!(
                "upstream filename does not match version, architecture, and format {expected_version}"
            )));
        }
        if !is_https_host(&artifact.source_url, PACKAGE_DOWNLOAD_HOST)
            || !url_filename_matches(&artifact.source_url, &artifact.upstream_filename)
        {
            return Err(CoreError::InvalidManifest(
                "asset filename, architecture, format, and Tencent URL must agree".to_owned(),
            ));
        }
        Ok(())
    }

    fn validate_source_config(&self, snapshot: &SourceSnapshot) -> Result<(), CoreError> {
        if snapshot.source_config.url != PC_CONFIG_URL {
            return Err(CoreError::InvalidManifest(
                "source_config.url must be the official pcConfig endpoint".to_owned(),
            ));
        }
        if !is_calendar_date(&snapshot.source_config.update_date) {
            return Err(CoreError::InvalidManifest(
                "source_config.update_date must use YYYY-MM-DD".to_owned(),
            ));
        }
        Ok(())
    }

    fn ensure_complete(&self, found: &BTreeSet<ArtifactKey>) -> Result<(), CoreError> {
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

fn url_filename_matches(value: &str, filename: &str) -> bool {
    value
        .split_once("://")
        .and_then(|(_, remainder)| remainder.split_once('/'))
        .and_then(|(_, path)| path.rsplit('/').next())
        .is_some_and(|url_filename| url_filename == filename)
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

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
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
