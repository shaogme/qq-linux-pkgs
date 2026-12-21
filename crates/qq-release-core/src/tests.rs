mod probe;
mod remote;

use std::path::PathBuf;

use crate::{
    APPLICATION_NAME, Architecture, ArtifactKey, ArtifactManifest, ArtifactRecord, CheckState,
    CheckStatus, CoreError, DiscoveredArtifact, DownloadedArtifact, PACKAGE_DOWNLOAD_HOST,
    PC_CONFIG_URL, PackageFormat, REQUIRED_ARTIFACTS, ReleaseManifest, ReleaseManifestInput,
    ReleasePolicy, ReleaseVersion, SourceConfig, SourcePolicy, SourceSnapshot,
};
use serde_json::{Value, from_str, from_value, json, to_string, to_value};

fn version(value: &str) -> ReleaseVersion {
    ReleaseVersion::parse(value).expect("valid stable version")
}

fn upstream_marker(key: ArtifactKey) -> &'static str {
    match (key.architecture(), key.format()) {
        (Architecture::X86_64, PackageFormat::Deb) => "amd64",
        (Architecture::X86_64, _) => "x86_64",
        (Architecture::Arm64, PackageFormat::Rpm) => "aarch64",
        (Architecture::Arm64, _) => "arm64",
        (Architecture::Loongarch64, _) => "loongarch64",
    }
}

fn upstream_filename(key: ArtifactKey, release_version: &ReleaseVersion) -> String {
    format!(
        "QQ_{release_version}_261202_{}_01.{}",
        upstream_marker(key),
        key.format().extension()
    )
}

fn artifact_records(release_version: &ReleaseVersion) -> Vec<ArtifactRecord> {
    REQUIRED_ARTIFACTS
        .iter()
        .map(|key| {
            let key = *key;
            let upstream_filename = upstream_filename(key, release_version);
            let name = key.canonical_filename(release_version);
            ArtifactRecord {
                name: name.clone(),
                upstream_filename: upstream_filename.clone(),
                architecture: key.architecture(),
                format: key.format(),
                size: 128,
                sha256: "a".repeat(64),
                source_url: format!(
                    "https://{PACKAGE_DOWNLOAD_HOST}/qqfile/release/{upstream_filename}"
                ),
                release_asset_url: format!(
                    "https://github.com/example/qq/releases/download/qq-v{release_version}/{name}"
                ),
            }
        })
        .collect()
}

fn release(release_version: &str) -> ReleaseManifest {
    let release_version = version(release_version);
    ReleaseManifest::new(ReleaseManifestInput {
        version: release_version.clone(),
        tag: format!("qq-v{release_version}"),
        published_at: "2026-12-04T03:17:00Z".to_owned(),
        source_policy: SourcePolicy::OfficialPcConfig,
        source_config: SourceConfig {
            url: PC_CONFIG_URL.to_owned(),
            version: release_version.clone(),
            update_date: "2026-12-02".to_owned(),
        },
        artifacts: artifact_records(&release_version),
    })
    .expect("valid release manifest")
}

fn discovered_artifacts(release_version: &ReleaseVersion) -> Vec<DiscoveredArtifact> {
    REQUIRED_ARTIFACTS
        .iter()
        .map(|key| {
            let key = *key;
            let upstream_filename = upstream_filename(key, release_version);
            DiscoveredArtifact {
                key,
                declared_version: release_version.clone(),
                source_url: format!(
                    "https://{PACKAGE_DOWNLOAD_HOST}/qqfile/release/{upstream_filename}"
                ),
                upstream_filename,
            }
        })
        .collect()
}

fn source_snapshot(release_version: &str) -> SourceSnapshot {
    let release_version = version(release_version);
    SourceSnapshot {
        source_config: SourceConfig {
            url: PC_CONFIG_URL.to_owned(),
            version: release_version.clone(),
            update_date: "2026-12-02".to_owned(),
        },
        artifacts: discovered_artifacts(&release_version),
    }
}

fn manifest_json() -> Value {
    let mut manifest = ArtifactManifest::new();
    manifest
        .insert_release(release("3.2.36"))
        .expect("valid release inserts");
    to_value(manifest).expect("manifest serializes")
}

#[test]
fn release_version_uses_numeric_semver_order_and_rejects_unstable_versions() {
    assert!(version("3.2.100") > version("3.2.99"));
    assert_eq!(version("3.2.36").major(), 3);
    assert_eq!(version("3.2.36").minor(), 2);
    assert_eq!(version("3.2.36").patch(), 36);
    assert_eq!(version("3.2.36").to_string(), "3.2.36");
    assert!(matches!(
        ReleaseVersion::parse("3.2.36-rc.1"),
        Err(CoreError::UnstableVersion(_))
    ));
    assert!(matches!(
        ReleaseVersion::parse("3.2.36+build.1"),
        Err(CoreError::UnstableVersion(_))
    ));
    assert!(ReleaseVersion::parse("03.2.36").is_err());
    assert!(from_str::<ReleaseVersion>("\"3.2.36-beta\"").is_err());
}

#[test]
fn manifests_are_ordered_immutable_and_validated_during_deserialization() {
    let mut manifest = ArtifactManifest::new();
    assert_eq!(manifest.application(), APPLICATION_NAME);
    manifest
        .insert_release(release("3.2.100"))
        .expect("insert newer");
    manifest
        .insert_release(release("3.2.99"))
        .expect("insert older");
    assert_eq!(manifest.latest_version(), Some(&version("3.2.100")));
    assert_eq!(manifest.releases()[0].version(), &version("3.2.99"));
    assert!(manifest.insert_release(release("3.2.100")).is_err());
    let encoded = to_string(&manifest).expect("manifest serializes");
    let decoded: ArtifactManifest = from_str(&encoded).expect("manifest validates");
    assert_eq!(decoded, manifest);

    let mut bad_schema = manifest_json();
    bad_schema["schema_version"] = json!(2);
    assert!(from_value::<ArtifactManifest>(bad_schema).is_err());

    let mut wrong_latest = manifest_json();
    wrong_latest["latest_version"] = json!("3.2.35");
    assert!(from_value::<ArtifactManifest>(wrong_latest).is_err());

    let mut missing_latest = manifest_json();
    missing_latest
        .as_object_mut()
        .expect("object")
        .remove("latest_version");
    assert!(from_value::<ArtifactManifest>(missing_latest).is_err());

    let mut malformed_artifact = manifest_json();
    malformed_artifact["releases"][0]["artifacts"][0]["sha256"] = json!("ABC");
    assert!(from_value::<ArtifactManifest>(malformed_artifact).is_err());

    let mut unknown = manifest_json();
    unknown["unexpected"] = json!(true);
    assert!(from_value::<ArtifactManifest>(unknown).is_err());
}

#[test]
fn manifest_validation_rejects_bad_asset_identity_urls_and_timestamps() {
    let mut artifacts = artifact_records(&version("3.2.36"));
    artifacts[0].upstream_filename = "QQ_3.2.36_261202_aarch64_01.deb".to_owned();
    assert!(
        ReleaseManifest::new(ReleaseManifestInput {
            version: version("3.2.36"),
            tag: "qq-v3.2.36".to_owned(),
            published_at: "2026-12-04T03:17:00Z".to_owned(),
            source_policy: SourcePolicy::OfficialPcConfig,
            source_config: SourceConfig {
                url: PC_CONFIG_URL.to_owned(),
                version: version("3.2.36"),
                update_date: "2026-12-02".to_owned(),
            },
            artifacts,
        })
        .is_err()
    );

    for invalid_url in [
        "https://qqdl.gtimg.cn.evil.test/file.deb",
        "https://qqdl.gtimg.cn@evil.test/file.deb",
        "http://qqdl.gtimg.cn/file.deb",
        "https://qqdl.gtimg.cn:443/file.deb",
        "https://qqdl.gtimg.cn/file.deb?token=secret",
        "https://qqdl.gtimg.cn/file%zz.deb",
    ] {
        let mut candidate = artifact_records(&version("3.2.36"));
        candidate[0].source_url = invalid_url.to_owned();
        assert!(
            ReleaseManifest::new(ReleaseManifestInput {
                version: version("3.2.36"),
                tag: "qq-v3.2.36".to_owned(),
                published_at: "2026-12-04T03:17:00Z".to_owned(),
                source_policy: SourcePolicy::OfficialPcConfig,
                source_config: SourceConfig {
                    url: PC_CONFIG_URL.to_owned(),
                    version: version("3.2.36"),
                    update_date: "2026-12-02".to_owned(),
                },
                artifacts: candidate,
            })
            .is_err()
        );
    }

    let mut placeholder_owner = artifact_records(&version("3.2.36"));
    placeholder_owner[0].release_asset_url = format!(
        "https://github.com/<owner>/qq/releases/download/qq-v3.2.36/{}",
        placeholder_owner[0].name
    );
    assert!(
        ReleaseManifest::new(ReleaseManifestInput {
            version: version("3.2.36"),
            tag: "qq-v3.2.36".to_owned(),
            published_at: "2026-12-04T03:17:00Z".to_owned(),
            source_policy: SourcePolicy::OfficialPcConfig,
            source_config: SourceConfig {
                url: PC_CONFIG_URL.to_owned(),
                version: version("3.2.36"),
                update_date: "2026-12-02".to_owned(),
            },
            artifacts: placeholder_owner,
        })
        .is_err()
    );

    let bad_timestamp = release("3.2.36");
    let mut encoded = to_value(&bad_timestamp).expect("release serializes");
    encoded["published_at"] = json!("2026-02-30T03:17:00Z");
    assert!(from_value::<ReleaseManifest>(encoded).is_err());
    assert_eq!(bad_timestamp.schema_version(), 1);
    assert_eq!(bad_timestamp.application(), APPLICATION_NAME);
}

#[test]
fn discovery_requires_complete_current_version_assets_with_matching_urls() {
    let policy = ReleasePolicy;
    let snapshot = source_snapshot("3.2.36");
    assert!(policy.validate_discovery(&snapshot).is_ok());
    assert_eq!(policy.required_artifacts().len(), 7);

    let mut incomplete = snapshot.clone();
    incomplete.artifacts.pop();
    assert!(policy.validate_discovery(&incomplete).is_err());

    let mut duplicate = snapshot.clone();
    duplicate.artifacts.push(duplicate.artifacts[0].clone());
    assert!(policy.validate_discovery(&duplicate).is_err());

    let mut stale = snapshot.clone();
    stale.artifacts[0].declared_version = version("3.2.32");
    stale.artifacts[0].upstream_filename = "QQ_3.2.32_260812_amd64_01.deb".to_owned();
    stale.artifacts[0].source_url =
        format!("https://{PACKAGE_DOWNLOAD_HOST}/qqfile/QQ_3.2.32_260812_amd64_01.deb");
    assert!(policy.validate_discovery(&stale).is_err());

    let mut mismatch = snapshot.clone();
    mismatch.artifacts[0].upstream_filename = "QQ_3.2.36_261202_aarch64_01.deb".to_owned();
    mismatch.artifacts[0].source_url =
        format!("https://{PACKAGE_DOWNLOAD_HOST}/qqfile/QQ_3.2.36_261202_aarch64_01.deb");
    assert!(policy.validate_discovery(&mismatch).is_err());

    let mut bad_source = snapshot.clone();
    bad_source.artifacts[0].source_url = format!(
        "https://{PACKAGE_DOWNLOAD_HOST}.evil.test/qqfile/{}",
        bad_source.artifacts[0].upstream_filename
    );
    assert!(policy.validate_discovery(&bad_source).is_err());

    let mut bad_date = snapshot;
    bad_date.source_config.update_date = "2026-02-29".to_owned();
    assert!(policy.validate_discovery(&bad_date).is_err());
}

#[test]
fn downloaded_artifact_must_match_discovery_and_have_a_valid_digest() {
    let policy = ReleasePolicy;
    let discovered = discovered_artifacts(&version("3.2.36")).remove(0);
    let downloaded = DownloadedArtifact {
        key: discovered.key,
        upstream_filename: discovered.upstream_filename.clone(),
        source_url: discovered.source_url.clone(),
        path: PathBuf::from("/tmp/qq.deb"),
        size: 2048,
        sha256: "b".repeat(64),
    };
    assert!(
        policy
            .validate_downloaded_artifact(&discovered, &downloaded)
            .is_ok()
    );

    let mut wrong_source = downloaded.clone();
    wrong_source.source_url.push_str("?signature=secret");
    assert!(
        policy
            .validate_downloaded_artifact(&discovered, &wrong_source)
            .is_err()
    );

    let mut invalid_digest = downloaded;
    invalid_digest.sha256 = "B".repeat(64);
    assert!(
        policy
            .validate_downloaded_artifact(&discovered, &invalid_digest)
            .is_err()
    );
}

#[test]
fn check_state_enforces_status_fields_safe_summaries_and_utc_timestamps() {
    let observed = version("3.2.36");
    let published = CheckState::new(
        "2026-12-04T03:17:00.125Z".to_owned(),
        CheckStatus::Published,
    )
    .with_observed_versions(vec![version("3.2.35"), observed.clone()])
    .with_published_versions(vec![version("3.2.35"), observed.clone()])
    .with_latest_published_version(Some(observed.clone()))
    .with_workflow_run("123456789".to_owned());
    assert_eq!(published.schema_version(), 1);
    assert_eq!(published.provider_profile().version, 1);
    assert!(published.validate().is_ok());
    let round_trip: CheckState = from_str(&to_string(&published).expect("state serializes"))
        .expect("state validates during parsing");
    assert_eq!(round_trip, published);

    let no_change = CheckState::new("2026-12-04T03:17:00Z".to_owned(), CheckStatus::NoNewVersion)
        .with_observed_versions(vec![version("3.2.36")])
        .with_latest_published_version(Some(version("3.2.36")));
    assert!(no_change.validate().is_ok());

    let invalid_no_change =
        CheckState::new("2026-12-04T03:17:00Z".to_owned(), CheckStatus::NoNewVersion)
            .with_observed_versions(vec![version("3.2.37")])
            .with_latest_published_version(Some(version("3.2.36")));
    assert!(invalid_no_change.validate().is_err());

    let failed = CheckState::new("2026-12-04T03:17:00Z".to_owned(), CheckStatus::Failed)
        .with_observed_versions(vec![observed])
        .with_failure("download".to_owned(), "HTTP request failed".to_owned());
    assert!(failed.is_ok());

    let unsafe_summary = CheckState::new("2026-12-04T03:17:00Z".to_owned(), CheckStatus::Failed)
        .with_failure(
            "download".to_owned(),
            "failed at https://example.test?token=secret".to_owned(),
        );
    assert!(unsafe_summary.is_err());

    for timestamp in [
        "2026-02-30T03:17:00Z",
        "2026-12-04T25:17:00Z",
        "2026-12-04T03:61:00Z",
        "2026-12-04T03:17:00+00:00",
        "2026-12-04T03:17:00.Z",
    ] {
        let bad_state = CheckState::new(timestamp.to_owned(), CheckStatus::Published)
            .with_observed_versions(vec![version("3.2.36")])
            .with_published_versions(vec![version("3.2.36")])
            .with_latest_published_version(Some(version("3.2.36")));
        assert!(bad_state.validate().is_err());
    }

    let mut unsupported = to_value(&published).expect("state serializes");
    unsupported["schema_version"] = json!(9);
    assert!(from_value::<CheckState>(unsupported).is_err());
}
