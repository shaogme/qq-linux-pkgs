use std::{
    collections::BTreeMap,
    error::Error,
    fmt::{Display, Formatter, Result as FmtResult},
    path::Path,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

use qq_release_core::{
    Architecture, ArtifactKey, ArtifactManifest, ArtifactRecord, DiscoveredArtifact,
    DownloadedArtifact, PACKAGE_DOWNLOAD_HOST, PC_CONFIG_URL, PROBE_BUDGET_VERSION,
    PROBE_PROFILE_ID, PROBE_PROFILE_ROUTE_HOST_SEEDS, PROBE_PROFILE_VERSION, PackageFormat,
    ProbeAddressFamily, ProbeBatch, ProbeCacheMode, ProbeDnsAttempt, ProbeDnsQueryKey,
    ProbeDnsRecord, ProbeDnsResult, ProbeDnsView, ProbeObservation, ProbeObservationData,
    ProbeProvider, ProbeProviderProfile, ProbeRecordType, ProbeRoute, ProbeRouteInput,
    ProbeRouteSource, ProbeScope, ProgressAsset, ProgressEvent, ProgressEventKind,
    ProgressFailureKind, ProgressHandle, ProgressOperation, ProgressRemoteState, ProgressReporter,
    REQUIRED_ARTIFACTS, ReleaseManifest, ReleaseManifestInput, ReleaseStore, ReleaseStoreError,
    ReleaseVersion, RemoteAsset, RemoteRelease, RemoteReleaseState, SourceConfig, SourcePolicy,
    SourceSnapshot, UpstreamSource,
};
use serde_json::{Value, to_value, to_vec};
use sha2::{Digest, Sha256};
use tokio::fs::{read, write};

use crate::{AppError, PublicationOutcome, ReleasePublisher, RunOptions};

const PUBLISHED_AT: &str = "2026-12-04T03:17:00Z";

struct QuietReporter;

impl ProgressReporter for QuietReporter {
    fn report(&self, _event: ProgressEvent) {}
}

fn test_reporter() -> &'static ProgressHandle {
    static REPORTER: OnceLock<ProgressHandle> = OnceLock::new();
    REPORTER.get_or_init(|| Arc::new(QuietReporter))
}

#[derive(Default)]
struct RecordingReporter(Mutex<Vec<ProgressEvent>>);

impl ProgressReporter for RecordingReporter {
    fn report(&self, event: ProgressEvent) {
        self.0.lock().expect("progress events lock").push(event);
    }
}

#[derive(Debug)]
struct TestError;

impl Display for TestError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        formatter.write_str("test adapter error")
    }
}

impl Error for TestError {}

impl ReleaseStoreError for TestError {
    fn failure_kind(&self) -> ProgressFailureKind {
        ProgressFailureKind::Network
    }

    fn diagnostic(&self) -> String {
        self.to_string()
    }
}

#[derive(Debug)]
struct HttpTestError;

impl Display for HttpTestError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        formatter.write_str(
            "GitHub API returned HTTP 422 Unprocessable Entity while uploading a Release asset",
        )
    }
}

impl Error for HttpTestError {}

impl ReleaseStoreError for HttpTestError {
    fn failure_kind(&self) -> ProgressFailureKind {
        ProgressFailureKind::RemoteState
    }

    fn diagnostic(&self) -> String {
        self.to_string()
    }

    fn http_status(&self) -> Option<u16> {
        Some(422)
    }
}

#[test]
fn store_failures_preserve_safe_diagnostics_and_asset_identity() {
    let error = AppError::store_failure("upload", &HttpTestError)
        .with_failed_asset(ProgressAsset::Package(REQUIRED_ARTIFACTS[0]));

    assert_eq!(error.failure_kind(), Some(ProgressFailureKind::RemoteState));
    assert_eq!(
        error.summary(),
        "GitHub API returned HTTP 422 Unprocessable Entity while uploading a Release asset"
    );
    assert_eq!(error.http_status(), Some(422));
    assert_eq!(error.request_error(), None);
    assert_eq!(
        error.failed_asset(),
        Some(ProgressAsset::Package(REQUIRED_ARTIFACTS[0]))
    );
}

#[derive(Clone)]
struct MemorySource {
    snapshots: Arc<Vec<SourceSnapshot>>,
    downloads: Arc<AtomicUsize>,
    fail_version: Option<ReleaseVersion>,
}

#[derive(Default)]
struct StoreState {
    releases: BTreeMap<String, RemoteRelease>,
    asset_bytes: BTreeMap<(String, String), Vec<u8>>,
    creates: usize,
    uploads: usize,
    downloads: usize,
    publishes: usize,
    fail_create_draft_once: bool,
    fail_upload_once: bool,
    fail_publish_once: bool,
}

#[derive(Clone, Default)]
struct MemoryStore {
    state: Arc<Mutex<StoreState>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct StoreStats {
    creates: usize,
    uploads: usize,
    downloads: usize,
    publishes: usize,
}

impl MemorySource {
    fn new(version: &str) -> Self {
        let version = ReleaseVersion::parse(version).expect("valid version");
        let mut snapshots = if version >= ReleaseVersion::parse("3.2.35").expect("version") {
            vec![source_snapshot("3.2.35"), source_snapshot("3.2.36")]
        } else {
            vec![
                source_snapshot(&version.to_string()),
                source_snapshot("3.2.35"),
                source_snapshot("3.2.36"),
            ]
        };
        if version > ReleaseVersion::parse("3.2.36").expect("version") {
            snapshots.push(source_snapshot(&version.to_string()));
        }
        Self {
            snapshots: Arc::new(snapshots),
            downloads: Arc::new(AtomicUsize::new(0)),
            fail_version: None,
        }
    }

    fn download_count(&self) -> usize {
        self.downloads.load(Ordering::Relaxed)
    }

    fn probe_batch(&self) -> ProbeBatch {
        complete_probe_batch(&self.snapshots)
    }
}

impl MemoryStore {
    fn stats(&self) -> StoreStats {
        let state = self.state.lock().expect("store lock");
        StoreStats {
            creates: state.creates,
            uploads: state.uploads,
            downloads: state.downloads,
            publishes: state.publishes,
        }
    }

    fn fail_next_publish(&self) {
        self.state.lock().expect("store lock").fail_publish_once = true;
    }

    fn fail_next_upload(&self) {
        self.state.lock().expect("store lock").fail_upload_once = true;
    }

    fn fail_next_create_draft(&self) {
        self.state
            .lock()
            .expect("store lock")
            .fail_create_draft_once = true;
    }

    fn remove_release(&self, tag: &str) {
        let mut state = self.state.lock().expect("store lock");
        state.releases.remove(tag);
        state
            .asset_bytes
            .retain(|(asset_tag, _), _| asset_tag != tag);
    }

    fn corrupt_asset(&self, tag: &str, name: &str) {
        let mut state = self.state.lock().expect("store lock");
        state
            .asset_bytes
            .get_mut(&(tag.to_owned(), name.to_owned()))
            .expect("stored release asset")
            .push(b'!');
    }

    fn add_asset(&self, tag: &str, name: &str, bytes: Vec<u8>) -> Result<RemoteAsset, TestError> {
        let version = ReleaseVersion::parse(tag.strip_prefix("qq-v").ok_or(TestError)?)
            .map_err(|_| TestError)?;
        let asset = remote_asset(&version, name, &bytes);
        let mut state = self.state.lock().expect("store lock");
        let current = state.releases.get(tag).cloned().ok_or(TestError)?;
        let mut assets = current.assets().to_vec();
        if let Some(existing) = assets.iter().find(|existing| existing.name() == name) {
            let old_bytes = state
                .asset_bytes
                .get(&(tag.to_owned(), name.to_owned()))
                .ok_or(TestError)?;
            if old_bytes != &bytes {
                return Err(TestError);
            }
            return Ok(existing.clone());
        }
        assets.push(asset.clone());
        let replacement = RemoteRelease::new(version, tag.to_owned(), current.state(), assets)
            .map_err(|_| TestError)?;
        state
            .asset_bytes
            .insert((tag.to_owned(), name.to_owned()), bytes);
        state.releases.insert(tag.to_owned(), replacement);
        Ok(asset)
    }
}

impl UpstreamSource for MemorySource {
    type Error = TestError;

    async fn probe_configs(
        &self,
        _route_hosts: &[String],
        _address_family: ProbeAddressFamily,
        _reporter: &ProgressHandle,
    ) -> Result<ProbeBatch, Self::Error> {
        Ok(self.probe_batch())
    }

    async fn download_verified(
        &self,
        artifact: &DiscoveredArtifact,
        destination: &Path,
        _reporter: &ProgressHandle,
    ) -> Result<DownloadedArtifact, Self::Error> {
        self.downloads.fetch_add(1, Ordering::Relaxed);
        if self.fail_version.as_ref() == Some(&artifact.declared_version) {
            return Err(TestError);
        }
        let bytes = package_bytes(artifact.key, &artifact.declared_version);
        write(destination, &bytes).await.map_err(|_| TestError)?;
        Ok(DownloadedArtifact {
            key: artifact.key,
            upstream_filename: artifact.upstream_filename.clone(),
            source_url: artifact.source_url.clone(),
            path: destination.to_owned(),
            size: bytes.len() as u64,
            sha256: digest(&bytes),
        })
    }
}

impl ReleaseStore for MemoryStore {
    type Error = TestError;

    async fn inspect(
        &self,
        version: &ReleaseVersion,
        _reporter: &ProgressHandle,
    ) -> Result<Option<RemoteRelease>, Self::Error> {
        let tag = format!("qq-v{version}");
        Ok(self
            .state
            .lock()
            .expect("store lock")
            .releases
            .get(&tag)
            .cloned())
    }

    async fn create_draft(
        &self,
        version: &ReleaseVersion,
        _reporter: &ProgressHandle,
    ) -> Result<RemoteRelease, Self::Error> {
        let tag = format!("qq-v{version}");
        let release = RemoteRelease::new(
            version.clone(),
            tag.clone(),
            RemoteReleaseState::Draft,
            Vec::new(),
        )
        .map_err(|_| TestError)?;
        let mut state = self.state.lock().expect("store lock");
        if state.fail_create_draft_once {
            state.fail_create_draft_once = false;
            return Err(TestError);
        }
        state.creates += 1;
        state.releases.insert(tag, release.clone());
        Ok(release)
    }

    async fn upload_asset(
        &self,
        tag: &str,
        name: &str,
        path: &Path,
        _reporter: &ProgressHandle,
    ) -> Result<RemoteAsset, Self::Error> {
        let bytes = read(path).await.map_err(|_| TestError)?;
        {
            let mut state = self.state.lock().expect("store lock");
            state.uploads += 1;
            if state.fail_upload_once {
                state.fail_upload_once = false;
                return Err(TestError);
            }
        }
        self.add_asset(tag, name, bytes)
    }

    async fn download_asset(
        &self,
        tag: &str,
        name: &str,
        destination: &Path,
        _reporter: &ProgressHandle,
    ) -> Result<RemoteAsset, Self::Error> {
        let (asset, bytes) = {
            let mut state = self.state.lock().expect("store lock");
            state.downloads += 1;
            let release = state.releases.get(tag).ok_or(TestError)?;
            let asset = release
                .assets()
                .iter()
                .find(|asset| asset.name() == name)
                .cloned()
                .ok_or(TestError)?;
            let bytes = state
                .asset_bytes
                .get(&(tag.to_owned(), name.to_owned()))
                .cloned()
                .ok_or(TestError)?;
            (asset, bytes)
        };
        write(destination, &bytes).await.map_err(|_| TestError)?;
        RemoteAsset::new(
            asset.name().to_owned(),
            bytes.len() as u64,
            Some(digest(&bytes)),
            asset.download_url().to_owned(),
        )
        .map_err(|_| TestError)
    }

    async fn publish(
        &self,
        tag: &str,
        _reporter: &ProgressHandle,
    ) -> Result<RemoteRelease, Self::Error> {
        let mut state = self.state.lock().expect("store lock");
        if state.fail_publish_once {
            state.fail_publish_once = false;
            return Err(TestError);
        }
        let draft = state.releases.get(tag).cloned().ok_or(TestError)?;
        let published = RemoteRelease::new(
            draft.version().clone(),
            tag.to_owned(),
            RemoteReleaseState::Published,
            draft.assets().to_vec(),
        )
        .map_err(|_| TestError)?;
        state.publishes += 1;
        state.releases.insert(tag.to_owned(), published.clone());
        Ok(published)
    }
}

fn source_snapshot(version: &str) -> SourceSnapshot {
    let version = ReleaseVersion::parse(version).expect("valid version");
    let artifacts = REQUIRED_ARTIFACTS
        .iter()
        .copied()
        .map(|key| {
            let upstream_filename = upstream_filename(key, &version);
            DiscoveredArtifact {
                key,
                declared_version: version.clone(),
                source_url: format!("https://{PACKAGE_DOWNLOAD_HOST}/qqfile/{upstream_filename}"),
                upstream_filename,
            }
        })
        .collect();
    SourceSnapshot {
        source_config: SourceConfig {
            url: PC_CONFIG_URL.to_owned(),
            version,
            update_date: "2026-12-02".to_owned(),
        },
        artifacts,
    }
}

fn complete_probe_batch(snapshots: &[SourceSnapshot]) -> ProbeBatch {
    assert!(!snapshots.is_empty());
    let address = "8.8.8.8".parse().expect("test address");
    let route_hosts = vec!["probe.test".to_owned()];
    let observations = (1..=9)
        .map(|sequence| {
            let snapshot = snapshots[(usize::from(sequence) - 1) % snapshots.len()].clone();
            let raw_json: Value = to_value(&snapshot).expect("snapshot JSON");
            let raw_bytes = to_vec(&raw_json).expect("snapshot bytes");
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
                sha256: digest(&raw_bytes),
                snapshot,
                raw_json,
                raw_bytes,
                response_headers: BTreeMap::new(),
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
                    let address = source.address.to_string();
                    let record_id = dns_record_id(&key, &address);
                    records_by_query
                        .entry(key.clone())
                        .or_default()
                        .push(ProbeDnsRecord {
                            id: record_id.clone(),
                            owner: source.route_host.clone(),
                            section: "answer".to_owned(),
                            record_type: source.record_type.number(),
                            class: 1,
                            data: address,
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
    digest(identity.as_bytes())
}

fn dns_record_id(query: &ProbeDnsQueryKey, data: &str) -> String {
    let identity = format!(
        "{}\n{}\n{}\n{data}",
        query.provider.as_str(),
        query.query_name,
        query.record_type.as_str()
    );
    digest(identity.as_bytes())
}

fn upstream_filename(key: ArtifactKey, version: &ReleaseVersion) -> String {
    let marker = match (key.architecture(), key.format()) {
        (Architecture::X86_64, PackageFormat::Deb) => "amd64",
        (Architecture::X86_64, _) => "x86_64",
        (Architecture::Arm64, PackageFormat::Rpm) => "aarch64",
        (Architecture::Arm64, _) => "arm64",
        (Architecture::Loongarch64, PackageFormat::Deb) => "loongarch64",
        _ => panic!("unsupported test asset key"),
    };
    format!(
        "QQ_{version}_261202_{marker}_01.{}",
        key.format().extension()
    )
}

fn package_bytes(key: ArtifactKey, version: &ReleaseVersion) -> Vec<u8> {
    format!(
        "verified package {version} {}/{}",
        key.architecture().as_str(),
        key.format().as_str()
    )
    .into_bytes()
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn remote_asset(version: &ReleaseVersion, name: &str, bytes: &[u8]) -> RemoteAsset {
    RemoteAsset::new(
        name.to_owned(),
        bytes.len() as u64,
        Some(digest(bytes)),
        format!("https://github.com/example/qq/releases/download/qq-v{version}/{name}"),
    )
    .expect("valid remote asset")
}

fn publisher(
    source: &MemorySource,
    store: &MemoryStore,
) -> ReleasePublisher<MemorySource, MemoryStore> {
    ReleasePublisher::new(source.clone(), store.clone())
}

fn options() -> RunOptions {
    RunOptions::new(PUBLISHED_AT)
}

#[cfg(test)]
#[tokio::test]
async fn publishes_verified_assets_and_indexes_the_release() {
    let mut source = MemorySource::new("3.2.36");
    source.snapshots = Arc::new(vec![source_snapshot("3.2.36"), source_snapshot("3.2.35")]);
    let store = MemoryStore::default();
    let mut manifest = ArtifactManifest::new();
    let result = publisher(&source, &store)
        .run(
            &mut manifest,
            source.probe_batch(),
            options(),
            test_reporter(),
        )
        .await
        .expect("publication succeeds");

    assert_eq!(
        result,
        PublicationOutcome::Published {
            observed_versions: vec![
                ReleaseVersion::parse("3.2.35").expect("version"),
                ReleaseVersion::parse("3.2.36").expect("version"),
            ],
            published_versions: vec![
                ReleaseVersion::parse("3.2.35").expect("version"),
                ReleaseVersion::parse("3.2.36").expect("version"),
            ],
            latest_published_version: ReleaseVersion::parse("3.2.36").expect("version"),
        }
    );
    assert_eq!(manifest.releases().len(), 2);
    assert!(
        manifest
            .releases()
            .iter()
            .all(|release| release.artifacts().len() == REQUIRED_ARTIFACTS.len())
    );
    assert_eq!(source.download_count(), 2 * REQUIRED_ARTIFACTS.len());
    assert_eq!(
        store.stats(),
        StoreStats {
            creates: 2,
            uploads: 2 * (REQUIRED_ARTIFACTS.len() + 1),
            downloads: 2,
            publishes: 2,
        }
    );
}

#[cfg(test)]
#[tokio::test]
async fn newer_failure_preserves_older_release_and_stops_the_batch() {
    let mut source = MemorySource::new("3.2.36");
    source.fail_version = Some(ReleaseVersion::parse("3.2.36").expect("version"));
    let store = MemoryStore::default();
    let mut manifest = ArtifactManifest::new();
    let error = publisher(&source, &store)
        .run(
            &mut manifest,
            source.probe_batch(),
            options(),
            test_reporter(),
        )
        .await
        .expect_err("the second version fails");

    assert_eq!(error.stage(), "download");
    assert!(error.summary().contains("QQ_3.2.36_261202_amd64_01.deb"));
    assert!(error.summary().contains("test adapter error"));
    let first_version = ReleaseVersion::parse("3.2.35").expect("version");
    assert_eq!(error.published_versions(), vec![first_version.clone()]);
    assert_eq!(
        error.failed_version(),
        Some(&ReleaseVersion::parse("3.2.36").expect("version"))
    );
    assert_eq!(manifest.releases().len(), 1);
    assert_eq!(manifest.latest_version(), Some(&first_version));
    assert_eq!(source.download_count(), REQUIRED_ARTIFACTS.len() + 1);
    assert_eq!(store.stats().creates, 1);
    assert_eq!(store.stats().publishes, 1);
}

#[cfg(test)]
#[tokio::test]
async fn failed_candidate_stops_before_downloading_a_higher_version() {
    let mut source = MemorySource::new("3.2.37");
    source.fail_version = Some(ReleaseVersion::parse("3.2.36").expect("version"));
    let store = MemoryStore::default();
    let mut manifest = ArtifactManifest::new();

    let error = publisher(&source, &store)
        .run(
            &mut manifest,
            source.probe_batch(),
            RunOptions::new(PUBLISHED_AT),
            test_reporter(),
        )
        .await
        .expect_err("the middle candidate fails");

    assert_eq!(
        error.observed_versions(),
        &[
            ReleaseVersion::parse("3.2.35").expect("version"),
            ReleaseVersion::parse("3.2.36").expect("version"),
            ReleaseVersion::parse("3.2.37").expect("version"),
        ]
    );
    assert_eq!(
        error.published_versions(),
        &[ReleaseVersion::parse("3.2.35").expect("version")]
    );
    assert_eq!(
        error.failed_version(),
        Some(&ReleaseVersion::parse("3.2.36").expect("version"))
    );
    assert_eq!(source.download_count(), REQUIRED_ARTIFACTS.len() + 1);
    assert_eq!(store.stats().creates, 1);
    assert_eq!(store.stats().publishes, 1);
    assert_eq!(manifest.releases().len(), 1);
}

#[cfg(test)]
#[tokio::test]
async fn repeated_run_audits_the_release_without_reuploading_assets() {
    let source = MemorySource::new("3.2.36");
    let store = MemoryStore::default();
    let mut manifest = ArtifactManifest::new();
    publisher(&source, &store)
        .run(
            &mut manifest,
            source.probe_batch(),
            options(),
            test_reporter(),
        )
        .await
        .expect("initial publication succeeds");
    let previous_stats = store.stats();
    source.downloads.store(0, Ordering::Relaxed);

    let result = publisher(&source, &store)
        .run(
            &mut manifest,
            source.probe_batch(),
            options(),
            test_reporter(),
        )
        .await
        .expect("repeat check succeeds");

    assert!(matches!(result, PublicationOutcome::NoNewVersion { .. }));
    assert_eq!(source.download_count(), 0);
    assert_eq!(store.stats().creates, previous_stats.creates);
    assert_eq!(store.stats().uploads, previous_stats.uploads);
    assert_eq!(store.stats().publishes, previous_stats.publishes);
    assert_eq!(store.stats().downloads, previous_stats.downloads + 2);
}

#[cfg(test)]
#[tokio::test]
async fn recovers_published_release_when_repository_manifest_is_missing_it() {
    let source = MemorySource::new("3.2.36");
    let store = MemoryStore::default();
    let mut first_manifest = ArtifactManifest::new();
    publisher(&source, &store)
        .run(
            &mut first_manifest,
            source.probe_batch(),
            options(),
            test_reporter(),
        )
        .await
        .expect("initial publication succeeds");
    let previous_stats = store.stats();
    source.downloads.store(0, Ordering::Relaxed);
    let mut missing_index = ArtifactManifest::new();

    let result = publisher(&source, &store)
        .run(
            &mut missing_index,
            source.probe_batch(),
            RunOptions::new(PUBLISHED_AT),
            test_reporter(),
        )
        .await
        .expect("published release is recovered");

    assert_eq!(
        result,
        PublicationOutcome::Published {
            observed_versions: vec![
                ReleaseVersion::parse("3.2.35").expect("version"),
                ReleaseVersion::parse("3.2.36").expect("version"),
            ],
            published_versions: vec![
                ReleaseVersion::parse("3.2.35").expect("version"),
                ReleaseVersion::parse("3.2.36").expect("version"),
            ],
            latest_published_version: ReleaseVersion::parse("3.2.36").expect("version"),
        }
    );
    assert_eq!(missing_index.releases(), first_manifest.releases());
    assert_eq!(source.download_count(), 0);
    assert_eq!(store.stats().uploads, previous_stats.uploads);
    assert_eq!(store.stats().creates, previous_stats.creates);
    assert_eq!(store.stats().downloads, previous_stats.downloads + 18);
}

#[cfg(test)]
#[tokio::test]
async fn mixed_recovery_and_publication_preserve_semantic_version_order() {
    let source = MemorySource::new("3.2.36");
    let store = MemoryStore::default();
    let mut initial_manifest = ArtifactManifest::new();
    publisher(&source, &store)
        .run(
            &mut initial_manifest,
            source.probe_batch(),
            options(),
            test_reporter(),
        )
        .await
        .expect("initial seed batch publishes");
    store.remove_release("qq-v3.2.35");

    let mut manifest = ArtifactManifest::new();
    let result = publisher(&source, &store)
        .run(
            &mut manifest,
            source.probe_batch(),
            options(),
            test_reporter(),
        )
        .await
        .expect("missing older release is published before newer recovery");

    assert_eq!(
        result,
        PublicationOutcome::Published {
            observed_versions: vec![
                ReleaseVersion::parse("3.2.35").expect("version"),
                ReleaseVersion::parse("3.2.36").expect("version"),
            ],
            published_versions: vec![
                ReleaseVersion::parse("3.2.35").expect("version"),
                ReleaseVersion::parse("3.2.36").expect("version"),
            ],
            latest_published_version: ReleaseVersion::parse("3.2.36").expect("version"),
        }
    );
    assert_eq!(manifest.releases().len(), 2);
}

#[cfg(test)]
#[tokio::test]
async fn refuses_to_recover_a_published_release_with_corrupted_asset_bytes() {
    let source = MemorySource::new("3.2.36");
    let store = MemoryStore::default();
    let mut indexed_manifest = ArtifactManifest::new();
    publisher(&source, &store)
        .run(
            &mut indexed_manifest,
            source.probe_batch(),
            options(),
            test_reporter(),
        )
        .await
        .expect("initial publication succeeds");
    let version = ReleaseVersion::parse("3.2.36").expect("valid version");
    let name = REQUIRED_ARTIFACTS[0].canonical_filename(&version);
    store.corrupt_asset("qq-v3.2.36", &name);
    let mut missing_index = ArtifactManifest::new();

    let error = publisher(&source, &store)
        .run(
            &mut missing_index,
            source.probe_batch(),
            RunOptions::new(PUBLISHED_AT),
            test_reporter(),
        )
        .await
        .expect_err("recovery must verify the remote package bytes");

    assert_eq!(error.stage(), "release_audit");
    assert_eq!(missing_index.releases().len(), 1);
    assert_eq!(
        missing_index.releases()[0].version(),
        &ReleaseVersion::parse("3.2.35").expect("version")
    );
    assert_eq!(source.download_count(), 2 * REQUIRED_ARTIFACTS.len());
}

#[cfg(test)]
#[tokio::test]
async fn resumes_an_identical_draft_after_publication_failure() {
    let source = MemorySource::new("3.2.36");
    let store = MemoryStore::default();
    store.fail_next_publish();
    let mut manifest = ArtifactManifest::new();
    let publisher = publisher(&source, &store);
    let capture = Arc::new(RecordingReporter::default());
    let reporter: ProgressHandle = capture.clone();

    let error = publisher
        .run(&mut manifest, source.probe_batch(), options(), &reporter)
        .await
        .expect_err("first publish attempt is interrupted");
    assert_eq!(error.stage(), "publication");
    assert!(manifest.releases().is_empty());

    let result = publisher
        .run(
            &mut manifest,
            source.probe_batch(),
            RunOptions::new("2026-12-05T03:17:00Z"),
            &reporter,
        )
        .await
        .expect("identical draft resumes successfully");

    assert!(matches!(
        result,
        PublicationOutcome::Published {
            published_versions,
            ..
        } if published_versions.len() == 2
    ));
    assert_eq!(manifest.releases().len(), 2);
    assert_eq!(manifest.releases()[0].published_at(), PUBLISHED_AT);
    assert_eq!(store.stats().creates, 2);
    assert_eq!(store.stats().uploads, 3 * (REQUIRED_ARTIFACTS.len() + 1));
    assert_eq!(store.stats().publishes, 2);
    assert_eq!(store.stats().downloads, 3);
    let draft_manifest_reads = capture
        .0
        .lock()
        .expect("progress events lock")
        .iter()
        .filter(|event| event.kind == ProgressEventKind::DraftManifestRead)
        .count();
    assert_eq!(draft_manifest_reads, 1);
}

#[cfg(test)]
#[tokio::test]
async fn draft_creation_network_errors_keep_the_network_failure_kind() {
    let source = MemorySource::new("3.2.36");
    let store = MemoryStore::default();
    store.fail_next_create_draft();
    let mut manifest = ArtifactManifest::new();

    let error = publisher(&source, &store)
        .run(
            &mut manifest,
            source.probe_batch(),
            options(),
            test_reporter(),
        )
        .await
        .expect_err("draft creation fails at the GitHub adapter");

    assert_eq!(error.stage(), "draft");
    assert_eq!(error.failure_kind(), Some(ProgressFailureKind::Network));
    assert_eq!(
        error.failed_version(),
        Some(&ReleaseVersion::parse("3.2.35").expect("version"))
    );
}

#[cfg(test)]
#[tokio::test]
async fn candidate_failure_does_not_report_the_pre_draft_remote_state() {
    let source = MemorySource::new("3.2.36");
    let store = MemoryStore::default();
    store.fail_next_upload();
    let mut manifest = ArtifactManifest::new();
    let capture = Arc::new(RecordingReporter::default());
    let reporter: ProgressHandle = capture.clone();

    let error = publisher(&source, &store)
        .run(&mut manifest, source.probe_batch(), options(), &reporter)
        .await
        .expect_err("the first package upload fails");

    assert_eq!(error.stage(), "upload");
    assert_eq!(error.failure_kind(), Some(ProgressFailureKind::Network));
    assert_eq!(error.summary(), "test adapter error");
    assert_eq!(
        error.failed_asset(),
        Some(ProgressAsset::Package(REQUIRED_ARTIFACTS[0]))
    );
    assert_eq!(store.stats().creates, 1);
    let events = capture.0.lock().expect("progress events lock");
    let draft_created = events
        .iter()
        .find(|event| event.kind == ProgressEventKind::DraftCreated)
        .expect("draft creation is reported");
    assert_eq!(draft_created.remote_state, Some(ProgressRemoteState::Draft));
    let candidate_failed = events
        .iter()
        .find(|event| event.kind == ProgressEventKind::CandidateFailed)
        .expect("candidate failure is reported");
    assert_eq!(candidate_failed.remote_state, None);
    assert_eq!(
        candidate_failed.asset,
        Some(ProgressAsset::Package(REQUIRED_ARTIFACTS[0]))
    );
    assert_eq!(
        candidate_failed.operation,
        Some(ProgressOperation::AssetUpload)
    );
    assert_eq!(
        candidate_failed.failure_kind,
        Some(ProgressFailureKind::Network)
    );
}

#[cfg(test)]
#[tokio::test]
async fn progress_events_preserve_preflight_and_publication_boundaries() {
    let source = MemorySource::new("3.2.36");
    let store = MemoryStore::default();
    let mut manifest = ArtifactManifest::new();
    let capture = Arc::new(RecordingReporter::default());
    let reporter: ProgressHandle = capture.clone();

    publisher(&source, &store)
        .run(&mut manifest, source.probe_batch(), options(), &reporter)
        .await
        .expect("local publication succeeds");

    let events = capture.0.lock().expect("progress events lock");
    let preflight_complete = events
        .iter()
        .position(|event| event.kind == ProgressEventKind::CandidatePreflightCompleted)
        .expect("preflight completion event");
    let first_download = events
        .iter()
        .position(|event| event.kind == ProgressEventKind::PackageDownloadStarted)
        .expect("package download event");
    assert!(preflight_complete < first_download);

    let release_published = events
        .iter()
        .position(|event| event.kind == ProgressEventKind::ReleasePublished)
        .expect("remote publication event");
    let manifest_indexed = events
        .iter()
        .position(|event| event.kind == ProgressEventKind::ManifestIndexed)
        .expect("memory manifest event");
    assert!(release_published < manifest_indexed);
    assert!(events.iter().all(|event| {
        event
            .asset
            .is_none_or(|asset| !matches!(asset, ProgressAsset::Other))
    }));
}

#[cfg(test)]
#[tokio::test]
async fn invalid_discovery_fails_before_downloading_or_creating_a_release() {
    let mut snapshot = source_snapshot("3.2.37");
    snapshot.artifacts.pop();
    let mut snapshots = vec![source_snapshot("3.2.35"), source_snapshot("3.2.36")];
    snapshots.push(snapshot);
    let source = MemorySource {
        snapshots: Arc::new(snapshots),
        downloads: Arc::new(AtomicUsize::new(0)),
        fail_version: None,
    };
    let store = MemoryStore::default();
    let mut manifest = ArtifactManifest::new();

    let error = publisher(&source, &store)
        .run(
            &mut manifest,
            source.probe_batch(),
            options(),
            test_reporter(),
        )
        .await
        .expect_err("incomplete discovery is rejected");

    assert_eq!(error.stage(), "discovery");
    assert!(error.observed_versions().is_empty());
    assert_eq!(source.download_count(), 0);
    assert_eq!(store.stats().creates, 0);
    assert!(manifest.releases().is_empty());
}

#[cfg(test)]
#[tokio::test]
async fn incomplete_probe_batch_fails_before_remote_inspection_or_package_download() {
    let source = MemorySource::new("3.2.36");
    let store = MemoryStore::default();
    let mut manifest = ArtifactManifest::new();
    let complete = source.probe_batch();
    let mut observations = complete.observations().to_vec();
    observations.pop();
    let incomplete = ProbeBatch::new(complete.routes().to_vec(), observations, Vec::new(), None);

    let error = publisher(&source, &store)
        .run(&mut manifest, incomplete, options(), test_reporter())
        .await
        .expect_err("an incomplete probe cannot reach publishing stages");

    assert_eq!(error.stage(), "discovery");
    assert!(error.observed_versions().is_empty());
    assert_eq!(source.download_count(), 0);
    assert_eq!(store.stats(), StoreStats::default());
    assert!(manifest.releases().is_empty());
}

#[cfg(test)]
#[tokio::test]
async fn pre_seed_version_is_observed_but_not_published() {
    let source = MemorySource::new("3.2.34");
    let store = MemoryStore::default();
    let mut manifest = ArtifactManifest::new();

    let result = publisher(&source, &store)
        .run(
            &mut manifest,
            source.probe_batch(),
            options(),
            test_reporter(),
        )
        .await
        .expect("old observations do not block the required seed batch");

    assert_eq!(
        result,
        PublicationOutcome::Published {
            observed_versions: vec![
                ReleaseVersion::parse("3.2.34").expect("version"),
                ReleaseVersion::parse("3.2.35").expect("version"),
                ReleaseVersion::parse("3.2.36").expect("version"),
            ],
            published_versions: vec![
                ReleaseVersion::parse("3.2.35").expect("version"),
                ReleaseVersion::parse("3.2.36").expect("version"),
            ],
            latest_published_version: ReleaseVersion::parse("3.2.36").expect("version"),
        }
    );
    assert_eq!(source.download_count(), 2 * REQUIRED_ARTIFACTS.len());
    assert_eq!(store.stats().creates, 2);
}

#[cfg(test)]
#[tokio::test]
async fn conflicting_probe_batch_fails_before_remote_inspection_or_download() {
    let source = MemorySource::new("3.2.36");
    let store = MemoryStore::default();
    let mut manifest = ArtifactManifest::new();
    let baseline = source_snapshot("3.2.35");
    let mut conflicting = source_snapshot("3.2.35");
    conflicting.artifacts[0]
        .source_url
        .push_str("?different-view=1");
    let batch = complete_probe_batch(&[baseline, conflicting]);

    assert!(!batch.conflicts().is_empty());
    let error = publisher(&source, &store)
        .run(&mut manifest, batch, options(), test_reporter())
        .await
        .expect_err("conflicting probe evidence cannot reach the publisher");

    assert_eq!(error.stage(), "discovery");
    assert_eq!(source.download_count(), 0);
    assert_eq!(store.stats(), StoreStats::default());
    assert!(manifest.releases().is_empty());
}

#[cfg(test)]
#[tokio::test]
async fn indexed_manifest_requires_its_remote_release_to_exist() {
    let version = ReleaseVersion::parse("3.2.36").expect("valid version");
    let release = release_manifest(&source_snapshot("3.2.36"));
    let mut manifest = ArtifactManifest::new();
    manifest
        .insert_release(release)
        .expect("valid release manifest");
    let source = MemorySource::new("3.2.36");
    let store = MemoryStore::default();

    let error = publisher(&source, &store)
        .run(
            &mut manifest,
            source.probe_batch(),
            options(),
            test_reporter(),
        )
        .await
        .expect_err("manifest and remote release must agree");

    assert_eq!(error.stage(), "release_audit");
    assert_eq!(
        error.observed_versions(),
        &[
            ReleaseVersion::parse("3.2.35").expect("version"),
            version.clone()
        ]
    );
    assert_eq!(manifest.latest_version(), Some(&version));
    assert_eq!(store.stats().creates, 0);
}

#[cfg(test)]
#[tokio::test]
async fn every_indexed_release_is_audited_before_a_no_update_result() {
    let store = MemoryStore::default();
    let mut manifest = ArtifactManifest::new();
    let first_source = MemorySource::new("3.2.36");
    publisher(&first_source, &store)
        .run(
            &mut manifest,
            first_source.probe_batch(),
            options(),
            test_reporter(),
        )
        .await
        .expect("first release succeeds");
    let second_source = MemorySource::new("3.2.37");
    publisher(&second_source, &store)
        .run(
            &mut manifest,
            second_source.probe_batch(),
            options(),
            test_reporter(),
        )
        .await
        .expect("second release succeeds");
    assert_eq!(manifest.releases().len(), 3);

    store.remove_release("qq-v3.2.36");
    let error = publisher(&second_source, &store)
        .run(
            &mut manifest,
            second_source.probe_batch(),
            options(),
            test_reporter(),
        )
        .await
        .expect_err("a missing historical indexed release must fail closed");

    assert_eq!(error.stage(), "release_audit");
}

fn release_manifest(snapshot: &SourceSnapshot) -> ReleaseManifest {
    let artifacts = snapshot
        .artifacts
        .iter()
        .map(|source| {
            let key = source.key;
            let name = key.canonical_filename(&snapshot.source_config.version);
            let bytes = package_bytes(key, &snapshot.source_config.version);
            ArtifactRecord {
                name: name.clone(),
                upstream_filename: source.upstream_filename.clone(),
                architecture: key.architecture(),
                format: key.format(),
                size: bytes.len() as u64,
                sha256: digest(&bytes),
                source_url: source.source_url.clone(),
                release_asset_url: format!(
                    "https://github.com/example/qq/releases/download/qq-v{}/{name}",
                    snapshot.source_config.version
                ),
            }
        })
        .collect();
    let version = snapshot.source_config.version.clone();
    ReleaseManifest::new(ReleaseManifestInput {
        version: version.clone(),
        tag: format!("qq-v{version}"),
        published_at: PUBLISHED_AT.to_owned(),
        source_policy: SourcePolicy::OfficialPcConfig,
        source_config: snapshot.source_config.clone(),
        artifacts,
    })
    .expect("valid release manifest")
}
