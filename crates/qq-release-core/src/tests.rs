mod probe;
mod remote;

use std::{collections::BTreeMap, path::PathBuf};

use crate::{
    APPLICATION_NAME, Architecture, ArtifactKey, ArtifactManifest, ArtifactRecord, CheckState,
    CheckStatus, CoreError, DiscoveredArtifact, DownloadedArtifact, PACKAGE_DOWNLOAD_HOST,
    PC_CONFIG_URL, PROBE_PROFILE_ID, PROBE_PROFILE_ROUTE_HOST_SEEDS, PROBE_PROFILE_VERSION,
    PackageFormat, ProbeAddressFamily, ProbeBatch, ProbeCacheMode, ProbeDnsAttempt,
    ProbeDnsQueryKey, ProbeDnsRecord, ProbeDnsResult, ProbeDnsView, ProbeObservation,
    ProbeObservationData, ProbeProvider, ProbeProviderProfile, ProbeRecordType, ProbeRoute,
    ProbeRouteInput, ProbeRouteSource, ProbeScope, REQUIRED_ARTIFACTS, ReleaseManifest,
    ReleaseManifestInput, ReleasePolicy, ReleaseVersion, SourceConfig, SourcePolicy,
    SourceSnapshot,
};
use serde_json::{Value, from_str, from_value, json, to_string, to_value, to_vec};
use sha2::{Digest, Sha256};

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

fn probe_batch(snapshots: Vec<SourceSnapshot>) -> ProbeBatch {
    assert!(!snapshots.is_empty());
    let address = "8.8.8.8".parse().expect("test IP");
    let observations = (1..=9)
        .map(|sequence| {
            let snapshot = snapshots[(usize::from(sequence) - 1) % snapshots.len()].clone();
            let raw_json = to_value(&snapshot).expect("snapshot JSON");
            let raw_bytes = to_vec(&raw_json).expect("snapshot bytes");
            let sha256 = format!("{:x}", Sha256::digest(&raw_bytes));
            ProbeObservation::new(ProbeObservationData {
                observation_id: ProbeObservation::stable_id("probe.test", address, sequence),
                route_host: "probe.test".to_owned(),
                connected_ip: address,
                matrix_sequence: sequence,
                accept_encoding: match sequence {
                    1 | 2 | 9 => "identity",
                    3 | 4 => "gzip",
                    5 | 6 => "br",
                    _ => "gzip, deflate, br",
                }
                .to_owned(),
                cache_mode: if matches!(sequence, 2 | 4 | 6 | 8 | 9) {
                    ProbeCacheMode::NoCache
                } else {
                    ProbeCacheMode::Default
                },
                nonce: (sequence == 9).then(|| "00".repeat(16)),
                http_status: 200,
                content_encoding: None,
                compressed_bytes: raw_bytes.len() as u64,
                decompressed_bytes: raw_bytes.len() as u64,
                sha256,
                snapshot,
                raw_json,
                raw_bytes,
                response_headers: Default::default(),
            })
        })
        .collect();
    with_dns_evidence(ProbeBatch::new(
        vec![ProbeRoute::new(
            "probe.test".to_owned(),
            vec![address],
            vec![ProbeRouteSource {
                provider: ProbeProvider::Cloudflare,
                route_host: "probe.test".to_owned(),
                address,
                record_type: ProbeRecordType::A,
                address_view_id: "test-view".to_owned(),
                address_record_id: "test-record".to_owned(),
                cname_links: Vec::new(),
            }],
        )],
        observations,
        Vec::new(),
        None,
    ))
}

fn with_dns_evidence(batch: ProbeBatch) -> ProbeBatch {
    let mut candidate_hosts = vec!["probe.test".to_owned()];
    candidate_hosts.extend(PROBE_PROFILE_ROUTE_HOST_SEEDS.map(str::to_owned));
    candidate_hosts.sort();
    let providers = [
        ProbeProvider::Cloudflare,
        ProbeProvider::Google,
        ProbeProvider::AdGuard,
        ProbeProvider::DnsPod,
    ];
    let record_types = [
        ProbeRecordType::A,
        ProbeRecordType::Aaaa,
        ProbeRecordType::Cname,
    ];
    let mut records_by_query = BTreeMap::<ProbeDnsQueryKey, Vec<ProbeDnsRecord>>::new();
    let routes = batch
        .routes()
        .iter()
        .map(|route| {
            let sources = route
                .sources()
                .iter()
                .map(|source| {
                    let key = ProbeDnsQueryKey {
                        provider: source.provider,
                        query_name: source.route_host.clone(),
                        record_type: source.record_type,
                    };
                    let record_id = dns_record_id(&key, source.address.to_string().as_str());
                    records_by_query
                        .entry(key.clone())
                        .or_default()
                        .push(ProbeDnsRecord {
                            id: record_id.clone(),
                            owner: source.route_host.clone(),
                            section: "answer".to_owned(),
                            record_type: source.record_type.number(),
                            class: 1,
                            data: source.address.to_string(),
                            ttl: 60,
                        });
                    ProbeRouteSource {
                        provider: source.provider,
                        route_host: source.route_host.clone(),
                        address: source.address,
                        record_type: source.record_type,
                        address_view_id: dns_view_id(&key),
                        address_record_id: record_id,
                        cname_links: source.cname_links.clone(),
                    }
                })
                .collect();
            ProbeRoute::new(
                route.route_host().to_owned(),
                route.addresses().to_vec(),
                sources,
            )
        })
        .collect::<Vec<_>>();
    let expected_queries = providers
        .into_iter()
        .flat_map(|provider| {
            candidate_hosts.iter().flat_map(move |query_name| {
                record_types
                    .into_iter()
                    .map(move |record_type| ProbeDnsQueryKey {
                        provider,
                        query_name: query_name.clone(),
                        record_type,
                    })
            })
        })
        .collect::<Vec<_>>();
    let response_sha256 = "c".repeat(64);
    let dns_views = expected_queries
        .iter()
        .map(|query| {
            let records = records_by_query.remove(query).unwrap_or_default();
            ProbeDnsView {
                id: dns_view_id(query),
                provider: query.provider,
                endpoint: dns_endpoint(query.provider).to_owned(),
                query_name: query.query_name.clone(),
                record_type: query.record_type,
                result: if records.is_empty() {
                    ProbeDnsResult::NoData
                } else {
                    ProbeDnsResult::Positive
                },
                dns_id: Some(0),
                flags: Some(0x8180),
                rcode: Some(0),
                attempts: vec![ProbeDnsAttempt {
                    attempt: 1,
                    http_status: Some(200),
                    received_bytes: 32,
                    response_sha256: Some(response_sha256.clone()),
                    error_kind: None,
                }],
                records,
                response_sha256: Some(response_sha256.clone()),
                error_kind: None,
            }
        })
        .collect();
    let scope = ProbeScope {
        provider_profile: ProbeProviderProfile {
            id: PROBE_PROFILE_ID.to_owned(),
            version: PROBE_PROFILE_VERSION,
        },
        address_family: ProbeAddressFamily::Ipv4,
        budget_version: 1,
        official_host: "probe.test".to_owned(),
        route_host_input_count: 0,
        candidate_hosts,
        expected_queries,
    };
    ProbeBatch::new(
        routes,
        batch.observations().to_vec(),
        batch.failures().to_vec(),
        batch.stop_reason(),
    )
    .with_dns_evidence(scope, Vec::<ProbeRouteInput>::new(), dns_views, Vec::new())
}

fn dns_endpoint(provider: ProbeProvider) -> &'static str {
    match provider {
        ProbeProvider::Cloudflare => "https://cloudflare-dns.com/dns-query",
        ProbeProvider::Google => "https://dns.google/dns-query",
        ProbeProvider::AdGuard => "https://dns.adguard-dns.com/dns-query",
        ProbeProvider::DnsPod => "https://doh.pub/dns-query",
    }
}

fn dns_view_id(query: &ProbeDnsQueryKey) -> String {
    let identity = format!(
        "{}\n{}\n{}",
        query.provider.as_str(),
        query.query_name,
        query.record_type.as_str()
    );
    format!("{:x}", Sha256::digest(identity.as_bytes()))
}

fn dns_record_id(query: &ProbeDnsQueryKey, data: &str) -> String {
    let identity = format!(
        "{}\n{}\n{}\n{data}",
        query.provider.as_str(),
        query.query_name,
        query.record_type.as_str()
    );
    format!("{:x}", Sha256::digest(identity.as_bytes()))
}

fn replace_observation_json(observation: &ProbeObservation, body: &str) -> ProbeObservation {
    let raw_json = from_str(body).expect("valid test JSON");
    let raw_bytes = body.as_bytes().to_vec();
    ProbeObservation::new(ProbeObservationData {
        observation_id: observation.observation_id().to_owned(),
        route_host: observation.route_host().to_owned(),
        connected_ip: observation.connected_ip(),
        matrix_sequence: observation.matrix_sequence(),
        accept_encoding: observation.accept_encoding().to_owned(),
        cache_mode: observation.cache_mode(),
        nonce: observation.nonce().map(str::to_owned),
        http_status: observation.http_status(),
        content_encoding: observation.content_encoding().map(str::to_owned),
        compressed_bytes: observation.compressed_bytes(),
        decompressed_bytes: body.len() as u64,
        sha256: format!("{:x}", Sha256::digest(&raw_bytes)),
        snapshot: observation.snapshot().clone(),
        raw_json,
        raw_bytes,
        response_headers: observation.response_headers().clone(),
    })
}

fn replace_probe_metadata(
    observation: &ProbeObservation,
    accept_encoding: String,
    cache_mode: ProbeCacheMode,
    nonce: Option<String>,
) -> ProbeObservation {
    ProbeObservation::new(ProbeObservationData {
        observation_id: observation.observation_id().to_owned(),
        route_host: observation.route_host().to_owned(),
        connected_ip: observation.connected_ip(),
        matrix_sequence: observation.matrix_sequence(),
        accept_encoding,
        cache_mode,
        nonce,
        http_status: observation.http_status(),
        content_encoding: observation.content_encoding().map(str::to_owned),
        compressed_bytes: observation.compressed_bytes(),
        decompressed_bytes: observation.decompressed_bytes(),
        sha256: observation.sha256().to_owned(),
        snapshot: observation.snapshot().clone(),
        raw_json: observation.raw_json().clone(),
        raw_bytes: observation.raw_bytes().to_vec(),
        response_headers: observation.response_headers().clone(),
    })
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
fn policy_respects_first_release_floor_and_publishes_only_higher_versions() {
    let policy = ReleasePolicy;
    let empty = ArtifactManifest::new();
    let plan = policy
        .plan_batch(
            &empty,
            &probe_batch(vec![source_snapshot("3.2.36"), source_snapshot("3.2.35")]),
        )
        .expect("complete initial seed batch passes");
    assert_eq!(
        plan.observed_versions(),
        &[version("3.2.35"), version("3.2.36")]
    );
    assert_eq!(plan.candidates().len(), 2);
    assert_eq!(
        plan.candidates()[0].source_config.version,
        version("3.2.35")
    );
    assert_eq!(
        plan.candidates()[1].source_config.version,
        version("3.2.36")
    );
    let plan = policy
        .plan_batch(
            &empty,
            &probe_batch(vec![
                source_snapshot("3.2.34"),
                source_snapshot("3.2.35"),
                source_snapshot("3.2.36"),
            ]),
        )
        .expect("old version is observed and excluded from candidates");
    assert_eq!(
        plan.observed_versions(),
        &[version("3.2.34"), version("3.2.35"), version("3.2.36")]
    );
    assert_eq!(plan.candidates().len(), 2);
    assert!(
        policy
            .plan_batch(&empty, &probe_batch(vec![source_snapshot("3.2.35")]))
            .is_err()
    );

    let mut manifest = empty;
    manifest
        .insert_release(release("3.2.99"))
        .expect("insert release");
    let plan = policy
        .plan_batch(
            &manifest,
            &probe_batch(vec![source_snapshot("3.2.100"), source_snapshot("3.2.99")]),
        )
        .expect("higher observed version is a candidate");
    assert_eq!(
        plan.observed_versions(),
        &[version("3.2.99"), version("3.2.100")]
    );
    assert_eq!(plan.candidates().len(), 1);
    assert_eq!(
        plan.candidates()[0].source_config.version,
        version("3.2.100")
    );
}

#[test]
fn probe_conflicts_compare_full_json_before_version_filtering() {
    let policy = ReleasePolicy;
    let manifest = ArtifactManifest::new();
    let initial = probe_batch(vec![source_snapshot("3.2.34")]);
    let canonical = r#"{"Linux":{"version":"3.2.34","extra":1}}"#;
    let mut reordered = initial
        .observations()
        .iter()
        .map(|observation| replace_observation_json(observation, canonical))
        .collect::<Vec<_>>();
    reordered[1] =
        replace_observation_json(&reordered[1], r#"{"Linux":{"extra":1,"version":"3.2.34"}}"#);
    let equivalent = with_dns_evidence(ProbeBatch::new(
        initial.routes().to_vec(),
        reordered,
        Vec::new(),
        None,
    ));
    assert!(equivalent.is_complete());
    assert!(equivalent.conflicts().is_empty());

    let mut changed = initial
        .observations()
        .iter()
        .map(|observation| replace_observation_json(observation, canonical))
        .collect::<Vec<_>>();
    changed[1] =
        replace_observation_json(&changed[1], r#"{"Linux":{"version":"3.2.34","extra":2}}"#);
    let conflict = with_dns_evidence(ProbeBatch::new(
        initial.routes().to_vec(),
        changed,
        Vec::new(),
        None,
    ));
    assert_eq!(conflict.conflicts().len(), 1);
    assert!(!conflict.is_complete());
    assert!(policy.plan_batch(&manifest, &conflict).is_err());
}

#[test]
fn probe_completeness_validates_each_required_matrix_variant() {
    let batch = probe_batch(vec![source_snapshot("3.2.36")]);
    assert!(batch.is_complete());
    assert!(
        !ProbeBatch::new(
            batch.routes().to_vec(),
            batch.observations().to_vec(),
            Vec::new(),
            None
        )
        .is_complete()
    );

    let mut wrong_encoding = batch.observations().to_vec();
    wrong_encoding[0] = replace_probe_metadata(
        &wrong_encoding[0],
        "gzip".to_owned(),
        ProbeCacheMode::Default,
        None,
    );
    assert!(
        !with_dns_evidence(ProbeBatch::new(
            batch.routes().to_vec(),
            wrong_encoding,
            Vec::new(),
            None,
        ))
        .is_complete()
    );

    let mut wrong_cache_mode = batch.observations().to_vec();
    wrong_cache_mode[0] = replace_probe_metadata(
        &wrong_cache_mode[0],
        "identity".to_owned(),
        ProbeCacheMode::NoCache,
        None,
    );
    assert!(
        !with_dns_evidence(ProbeBatch::new(
            batch.routes().to_vec(),
            wrong_cache_mode,
            Vec::new(),
            None,
        ))
        .is_complete()
    );

    let mut missing_nonce = batch.observations().to_vec();
    missing_nonce[8] = replace_probe_metadata(
        &missing_nonce[8],
        "identity".to_owned(),
        ProbeCacheMode::NoCache,
        None,
    );
    assert!(
        !with_dns_evidence(ProbeBatch::new(
            batch.routes().to_vec(),
            missing_nonce,
            Vec::new(),
            None,
        ))
        .is_complete()
    );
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
