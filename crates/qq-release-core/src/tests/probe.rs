use std::{collections::BTreeMap, net::IpAddr, slice::from_ref};

use crate::{
    Architecture, ArtifactKey, ArtifactManifest, ArtifactRecord, DiscoveredArtifact,
    PACKAGE_DOWNLOAD_HOST, PC_CONFIG_URL, PROBE_BUDGET_VERSION, PROBE_PROFILE_ID,
    PROBE_PROFILE_ROUTE_HOST_SEEDS, PROBE_PROFILE_VERSION, PackageFormat, ProbeAddressFamily,
    ProbeBatch, ProbeCacheMode, ProbeDnsAttempt, ProbeDnsQueryKey, ProbeDnsRecord, ProbeDnsResult,
    ProbeDnsView, ProbeObservation, ProbeObservationData, ProbeProvider, ProbeProviderProfile,
    ProbeRecordType, ProbeRoute, ProbeRouteInput, ProbeRouteSource, ProbeScope, REQUIRED_ARTIFACTS,
    ReleaseManifest, ReleaseManifestInput, ReleasePolicy, ReleaseVersion, SourceConfig,
    SourcePolicy, SourceSnapshot,
};
use serde_json::{from_str, to_value, to_vec};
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
    let route_hosts = vec!["probe.test".to_owned()];
    let observations = (1..=9)
        .map(|sequence| {
            let snapshot = snapshots[(usize::from(sequence) - 1) % snapshots.len()].clone();
            let raw_json = to_value(&snapshot).expect("snapshot JSON");
            let raw_bytes = to_vec(&raw_json).expect("snapshot bytes");
            let sha256 = format!("{:x}", Sha256::digest(&raw_bytes));
            ProbeObservation::new(ProbeObservationData {
                observation_id: ProbeObservation::stable_id(&route_hosts, address, sequence),
                route_hosts: route_hosts.clone(),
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
    let inputs = batch
        .routes()
        .iter()
        .filter(|route| {
            route.route_host() != "probe.test"
                && !PROBE_PROFILE_ROUTE_HOST_SEEDS.contains(&route.route_host())
        })
        .map(|route| ProbeRouteInput {
            raw_value: route.route_host().to_owned(),
            canonical_name: route.route_host().to_owned(),
            duplicate_of: None,
        })
        .collect::<Vec<_>>();
    let mut candidate_hosts = vec!["probe.test".to_owned()];
    candidate_hosts.extend(PROBE_PROFILE_ROUTE_HOST_SEEDS.map(str::to_owned));
    candidate_hosts.extend(inputs.iter().map(|input| input.canonical_name.clone()));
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
        budget_version: PROBE_BUDGET_VERSION,
        official_host: "probe.test".to_owned(),
        route_host_input_count: inputs.len(),
        candidate_hosts,
        expected_queries,
    };
    ProbeBatch::new(
        routes,
        batch.observations().to_vec(),
        batch.failures().to_vec(),
        batch.stop_reason(),
    )
    .with_dns_evidence(scope, inputs, dns_views, Vec::new())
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
        route_hosts: observation.route_hosts().to_vec(),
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
        route_hosts: observation.route_hosts().to_vec(),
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

fn replace_observation_routes(
    observation: &ProbeObservation,
    route_hosts: Vec<String>,
    nonce: Option<String>,
) -> ProbeObservation {
    ProbeObservation::new(ProbeObservationData {
        observation_id: ProbeObservation::stable_id(
            &route_hosts,
            observation.connected_ip(),
            observation.matrix_sequence(),
        ),
        route_hosts,
        connected_ip: observation.connected_ip(),
        matrix_sequence: observation.matrix_sequence(),
        accept_encoding: observation.accept_encoding().to_owned(),
        cache_mode: observation.cache_mode(),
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
fn probe_completeness_deduplicates_shared_ip_variants_and_covers_each_nonce_association() {
    let initial = probe_batch(vec![source_snapshot("3.2.36")]);
    let address = initial.routes()[0].addresses()[0];
    let first_host = initial.routes()[0].route_host().to_owned();
    let second_host = "second.test".to_owned();
    let second_sources = initial.routes()[0]
        .sources()
        .iter()
        .cloned()
        .map(|mut source| {
            source.route_host = second_host.clone();
            source
        })
        .collect();
    let routes = vec![
        initial.routes()[0].clone(),
        ProbeRoute::new(second_host.clone(), vec![address], second_sources),
    ];
    let shared_hosts = vec![first_host.clone(), second_host.clone()];
    let mut observations = initial
        .observations()
        .iter()
        .map(|observation| {
            let route_hosts = if observation.matrix_sequence() <= 8 {
                shared_hosts.clone()
            } else {
                vec![first_host.clone()]
            };
            replace_observation_routes(
                observation,
                route_hosts,
                observation.nonce().map(str::to_owned),
            )
        })
        .collect::<Vec<_>>();
    let second_nonce = replace_observation_routes(
        initial
            .observations()
            .iter()
            .find(|observation| observation.matrix_sequence() == 9)
            .expect("nonce observation"),
        vec![second_host.clone()],
        Some("11".repeat(16)),
    );
    observations.push(second_nonce);

    let complete = with_dns_evidence(ProbeBatch::new(routes, observations, Vec::new(), None));
    assert!(complete.is_complete());
    assert_eq!(complete.observations().len(), 10);
    assert_eq!(
        ProbeObservation::stable_id(&shared_hosts, address, 1),
        ProbeObservation::stable_id(from_ref(&first_host), address, 1)
    );

    let missing_nonce = complete
        .observations()
        .iter()
        .filter(|observation| observation.route_hosts() != [second_host.clone()])
        .cloned()
        .collect::<Vec<_>>();
    assert!(
        !with_dns_evidence(ProbeBatch::new(
            complete.routes().to_vec(),
            missing_nonce,
            Vec::new(),
            None,
        ))
        .is_complete()
    );

    let mut wrong_shared_hosts = complete.observations().to_vec();
    let shared_index = wrong_shared_hosts
        .iter()
        .position(|observation| observation.matrix_sequence() == 1)
        .expect("shared observation");
    wrong_shared_hosts[shared_index] =
        replace_observation_routes(&wrong_shared_hosts[shared_index], vec![first_host], None);
    assert!(
        !with_dns_evidence(ProbeBatch::new(
            complete.routes().to_vec(),
            wrong_shared_hosts,
            Vec::new(),
            None,
        ))
        .is_complete()
    );

    let mut duplicate_nonce = complete.observations().to_vec();
    let first_nonce = duplicate_nonce
        .iter()
        .find(|observation| observation.matrix_sequence() == 9)
        .and_then(ProbeObservation::nonce)
        .expect("first nonce")
        .to_owned();
    let second_nonce_index = duplicate_nonce
        .iter()
        .position(|observation| {
            observation.matrix_sequence() == 9 && observation.route_hosts() == [second_host.clone()]
        })
        .expect("second nonce");
    duplicate_nonce[second_nonce_index] = replace_observation_routes(
        &duplicate_nonce[second_nonce_index],
        vec![second_host],
        Some(first_nonce),
    );
    assert!(
        !with_dns_evidence(ProbeBatch::new(
            complete.routes().to_vec(),
            duplicate_nonce,
            Vec::new(),
            None,
        ))
        .is_complete()
    );
}

fn address(value: &str) -> IpAddr {
    value.parse().expect("valid test IP address")
}

#[test]
fn address_scope_rejects_special_use_ranges_and_normalizes_mapped_ipv4() {
    for value in [
        "0.0.0.1",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "172.16.0.1",
        "192.0.2.1",
        "192.31.196.1",
        "192.52.193.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "2001:db8::1",
        "2002::1",
        "3fff::1",
    ] {
        assert!(
            !ProbeAddressFamily::is_global_unicast_address(address(value)),
            "{value} must not be routed"
        );
    }
    assert!(ProbeAddressFamily::is_global_unicast_address(address(
        "8.8.8.8"
    )));
    assert!(ProbeAddressFamily::is_global_unicast_address(address(
        "2606:4700:4700::1111"
    )));
    for value in [
        "192.0.1.1",
        "192.31.195.255",
        "192.31.197.0",
        "192.52.192.255",
        "192.52.194.0",
        "192.175.47.255",
        "192.175.49.0",
        "198.51.99.255",
        "198.51.101.1",
    ] {
        assert!(
            ProbeAddressFamily::is_global_unicast_address(address(value)),
            "{value} must remain routable"
        );
    }
}

#[test]
fn address_family_names_are_stable_and_explicit() {
    for (family, expected) in [
        (ProbeAddressFamily::Ipv4, "ipv4"),
        (ProbeAddressFamily::Ipv6, "ipv6"),
        (ProbeAddressFamily::Dual, "dual"),
    ] {
        assert_eq!(to_value(family).expect("family serializes"), expected);
    }
}

#[test]
fn provider_and_record_type_names_match_the_report_schema() {
    assert_eq!(
        [
            ProbeProvider::Cloudflare.as_str(),
            ProbeProvider::Google.as_str(),
            ProbeProvider::AdGuard.as_str(),
            ProbeProvider::DnsPod.as_str(),
        ],
        ["cloudflare", "google", "adguard", "dnspod"]
    );
    assert_eq!(ProbeRecordType::A.number(), 1);
    assert_eq!(ProbeRecordType::Cname.number(), 5);
    assert_eq!(ProbeRecordType::Aaaa.number(), 28);
    assert_eq!(ProbeRecordType::A.as_str(), "a");
    assert_eq!(ProbeRecordType::Aaaa.as_str(), "aaaa");
    assert_eq!(ProbeRecordType::Cname.as_str(), "cname");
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
