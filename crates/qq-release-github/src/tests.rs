use std::{
    env, fs,
    path::PathBuf,
    process,
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use hex::encode;
use qq_release_core::{
    APPLICATION_NAME, Architecture, ArtifactKey, ArtifactRecord, PC_CONFIG_URL, PackageFormat,
    REQUIRED_ARTIFACTS, ReleaseManifest, ReleaseManifestInput, ReleaseStore, ReleaseVersion,
    RemoteReleaseState, SourceConfig, SourcePolicy,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wiremock::{
    Mock, MockServer, Request, Respond, ResponseTemplate,
    matchers::{body_bytes, body_json, header, method, path, query_param},
};

use crate::{GitHubError, GitHubReleaseStore};

struct TemporaryFailureThenSuccess {
    attempts: AtomicUsize,
}

impl Respond for TemporaryFailureThenSuccess {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        if self.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
            ResponseTemplate::new(503)
        } else {
            ResponseTemplate::new(200).set_body_json(api_release("qq-v3.2.36", true, Vec::new()))
        }
    }
}

fn version() -> ReleaseVersion {
    ReleaseVersion::parse("3.2.36").expect("version is valid")
}

fn release_manifest() -> ReleaseManifest {
    let release_version = version();
    let artifacts = REQUIRED_ARTIFACTS
        .iter()
        .map(|key| {
            let upstream_filename = upstream_filename(*key);
            let name = key.canonical_filename(&release_version);
            ArtifactRecord {
                name: name.clone(),
                upstream_filename: upstream_filename.clone(),
                architecture: key.architecture(),
                format: key.format(),
                size: 128,
                sha256: "a".repeat(64),
                source_url: format!("https://qqdl.gtimg.cn/pkg/{upstream_filename}"),
                release_asset_url: format!(
                    "https://github.com/owner/repo/releases/download/qq-v{release_version}/{name}"
                ),
            }
        })
        .collect();
    ReleaseManifest::new(ReleaseManifestInput {
        version: release_version.clone(),
        tag: format!("qq-v{release_version}"),
        published_at: "2026-12-04T03:17:00Z".to_owned(),
        source_policy: SourcePolicy::OfficialPcConfig,
        source_config: SourceConfig {
            url: PC_CONFIG_URL.to_owned(),
            version: release_version,
            update_date: "2026-12-02".to_owned(),
        },
        artifacts,
    })
    .expect("release manifest is valid")
}

fn upstream_filename(key: ArtifactKey) -> String {
    let platform = match (key.architecture(), key.format()) {
        (Architecture::X86_64, PackageFormat::Deb) => "amd64",
        (Architecture::X86_64, _) => "x86_64",
        (Architecture::Arm64, PackageFormat::Rpm) => "aarch64",
        (Architecture::Arm64, _) => "arm64",
        (Architecture::Loongarch64, PackageFormat::Deb) => "loongarch64",
        _ => unreachable!("the required artifact matrix only includes supported formats"),
    };
    format!(
        "QQ_3.2.36_261202_{platform}_01.{}",
        key.format().extension()
    )
}

async fn store(server: &MockServer) -> GitHubReleaseStore {
    GitHubReleaseStore::for_test(
        "owner".to_owned(),
        "repo".to_owned(),
        "secret-token".to_owned(),
        server.uri(),
    )
    .expect("test store is valid")
}

async fn mount_tag_ref(server: &MockServer, status: u16) {
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/git/ref/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(status))
        .mount(server)
        .await;
}

async fn mount_release_listing_page(
    server: &MockServer,
    page: u32,
    releases: Vec<Value>,
    expected_requests: u64,
) {
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases"))
        .and(query_param("per_page", "100"))
        .and(query_param("page", page.to_string()))
        .and(header("authorization", "Bearer secret-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(releases))
        .expect(expected_requests)
        .mount(server)
        .await;
}

fn api_release(tag: &str, draft: bool, assets: Vec<Value>) -> Value {
    json!({
        "id": 7,
        "tag_name": tag,
        "draft": draft,
        "assets": assets,
    })
}

fn api_asset(name: &str, id: u64, bytes: &[u8]) -> Value {
    let digest = encode(Sha256::digest(bytes));
    json!({
        "id": id,
        "name": name,
        "size": bytes.len(),
        "browser_download_url": format!(
            "https://github.com/owner/repo/releases/download/qq-v3.2.36/{name}"
        ),
        "digest": format!("sha256:{digest}"),
    })
}

fn published_assets() -> Vec<Value> {
    let release_version = version();
    let mut assets = REQUIRED_ARTIFACTS
        .iter()
        .enumerate()
        .map(|(index, key)| {
            let name = key.canonical_filename(&release_version);
            api_asset(&name, index as u64 + 1, b"asset")
        })
        .collect::<Vec<_>>();
    assets.push(api_asset("manifest.json", 20, b"{}"));
    assets
}

fn temp_path(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time is after UNIX epoch")
        .as_nanos();
    env::temp_dir().join(format!(
        "qq-release-github-{label}-{}-{nonce}",
        process::id()
    ))
}

#[tokio::test]
async fn inspect_maps_a_draft_release_and_its_digest() {
    let server = MockServer::start().await;
    let asset = api_asset("manifest.json", 11, b"{}\n");
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .and(header("authorization", "Bearer secret-token"))
        .and(header("x-github-api-version", "2022-11-28"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(
            "qq-v3.2.36",
            true,
            vec![asset],
        )))
        .expect(1)
        .mount(&server)
        .await;
    mount_tag_ref(&server, 200).await;

    let result = store(&server)
        .await
        .inspect(&version())
        .await
        .expect("GitHub draft can be inspected")
        .expect("draft exists");

    assert_eq!(result.tag(), "qq-v3.2.36");
    assert_eq!(result.state(), RemoteReleaseState::Draft);
    assert_eq!(result.assets()[0].name(), "manifest.json");
    assert_eq!(
        result.assets()[0].sha256(),
        Some(encode(Sha256::digest(b"{}\n")).as_str())
    );
}

#[tokio::test]
async fn retries_transient_github_get_responses_a_bounded_number_of_times() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(TemporaryFailureThenSuccess {
            attempts: AtomicUsize::new(0),
        })
        .expect(2)
        .mount(&server)
        .await;
    mount_tag_ref(&server, 200).await;

    let result = store(&server)
        .await
        .inspect(&version())
        .await
        .expect("temporary failures are retried")
        .expect("release exists");
    assert_eq!(result.tag(), "qq-v3.2.36");
}

#[tokio::test]
async fn stops_after_the_configured_number_of_transient_get_failures() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(503))
        .expect(3)
        .mount(&server)
        .await;

    let error = store(&server)
        .await
        .inspect(&version())
        .await
        .expect_err("transient errors are bounded");
    server.verify().await;

    assert!(error.to_string().contains("503"));
}

#[tokio::test]
async fn inspect_distinguishes_a_missing_release_from_an_orphan_tag() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    mount_release_listing_page(&server, 1, Vec::new(), 1).await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/git/ref/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;

    assert!(
        store(&server)
            .await
            .inspect(&version())
            .await
            .expect("missing release is a normal result")
            .is_none()
    );

    let orphan_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&orphan_server)
        .await;
    mount_release_listing_page(&orphan_server, 1, Vec::new(), 1).await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/git/ref/tags/qq-v3.2.36"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "ref": "refs/tags/qq-v3.2.36" })),
        )
        .mount(&orphan_server)
        .await;

    let error = store(&orphan_server)
        .await
        .inspect(&version())
        .await
        .expect_err("an orphan tag must stop release creation");
    assert!(matches!(error, GitHubError::TagWithoutRelease { .. }));
}

#[tokio::test]
async fn inspect_and_upload_find_draft_releases_in_the_authenticated_paginated_listing() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(404))
        .expect(2)
        .mount(&server)
        .await;
    let first_page = vec![api_release("qq-v3.2.1", false, Vec::new()); 100];
    mount_release_listing_page(&server, 1, first_page, 2).await;
    mount_release_listing_page(
        &server,
        2,
        vec![api_release("qq-v3.2.36", true, Vec::new())],
        2,
    )
    .await;
    mount_tag_ref(&server, 200).await;

    let result = store(&server)
        .await
        .inspect(&version())
        .await
        .expect("draft release can be found in the release listing")
        .expect("draft exists");

    assert_eq!(result.state(), RemoteReleaseState::Draft);
    let bytes = b"new draft package";
    let name = "sample.deb";
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/releases/7/assets"))
        .and(query_param("name", name))
        .and(body_bytes(bytes))
        .respond_with(ResponseTemplate::new(201).set_body_json(api_asset(name, 19, bytes)))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/assets/19"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let source = temp_path("draft-list-upload");
    fs::write(&source, bytes).expect("source file can be written");
    let result = store(&server)
        .await
        .upload_asset("qq-v3.2.36", name, &source)
        .await
        .expect("assets can be uploaded to a draft found in the listing");
    fs::remove_file(source).expect("source file can be removed");

    assert!(result.name() == name && result.size() == bytes.len() as u64);
    server.verify().await;
}

#[tokio::test]
async fn creates_a_draft_release_with_manifest_reference() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    mount_release_listing_page(&server, 1, Vec::new(), 1).await;
    mount_tag_ref(&server, 404).await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/releases"))
        .and(header("authorization", "Bearer secret-token"))
        .and(body_json(json!({
            "tag_name": "qq-v3.2.36",
            "name": "QQ Linux 3.2.36",
            "body": "QQ Linux 3.2.36. Asset metadata and checksums are in manifest.json.",
            "draft": true,
            "prerelease": false,
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(api_release(
            "qq-v3.2.36",
            true,
            Vec::new(),
        )))
        .expect(1)
        .mount(&server)
        .await;

    let result = store(&server)
        .await
        .create_draft(release_manifest().version())
        .await
        .expect("draft can be created");
    assert_eq!(result.state(), RemoteReleaseState::Draft);
    assert_eq!(result.version().to_string(), "3.2.36");
}

#[tokio::test]
async fn uploads_a_stream_and_verifies_the_remote_bytes_before_returning() {
    let server = MockServer::start().await;
    let bytes = b"QQ package bytes";
    let digest = encode(Sha256::digest(bytes));
    let name = "sample.deb";
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(
            "qq-v3.2.36",
            true,
            Vec::new(),
        )))
        .mount(&server)
        .await;
    mount_tag_ref(&server, 200).await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/releases/7/assets"))
        .and(query_param("name", name))
        .and(header("authorization", "Bearer secret-token"))
        .and(header("content-type", "application/octet-stream"))
        .and(body_bytes(bytes))
        .respond_with(ResponseTemplate::new(201).set_body_json(api_asset(name, 19, bytes)))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/assets/19"))
        .and(header("authorization", "Bearer secret-token"))
        .and(header("accept", "application/octet-stream"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let source = temp_path("upload");
    fs::write(&source, bytes).expect("source file can be written");
    let result = store(&server)
        .await
        .upload_asset("qq-v3.2.36", name, &source)
        .await
        .expect("asset is uploaded and verified");
    fs::remove_file(source).expect("source file can be removed");

    assert_eq!(result.name(), name);
    assert_eq!(result.size(), bytes.len() as u64);
    assert_eq!(result.sha256(), Some(digest.as_str()));
}

#[tokio::test]
async fn upload_resumes_an_identical_existing_asset_without_creating_a_duplicate() {
    let server = MockServer::start().await;
    let bytes = b"existing package";
    let name = "sample.deb";
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(
            "qq-v3.2.36",
            true,
            vec![api_asset(name, 21, bytes)],
        )))
        .mount(&server)
        .await;
    mount_tag_ref(&server, 200).await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/assets/21"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/releases/7/assets"))
        .respond_with(ResponseTemplate::new(201))
        .expect(0)
        .mount(&server)
        .await;

    let source = temp_path("resume-upload");
    fs::write(&source, bytes).expect("source file can be written");
    let result = store(&server)
        .await
        .upload_asset("qq-v3.2.36", name, &source)
        .await
        .expect("matching remote asset can be resumed");
    fs::remove_file(source).expect("source file can be removed");
    server.verify().await;

    assert_eq!(result.name(), name);
    assert_eq!(
        result.sha256(),
        Some(encode(Sha256::digest(bytes)).as_str())
    );
}

#[tokio::test]
async fn upload_refuses_to_replace_an_existing_asset_with_different_bytes() {
    let server = MockServer::start().await;
    let existing_bytes = b"original";
    let replacement_bytes = b"modified";
    let name = "sample.deb";
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(
            "qq-v3.2.36",
            true,
            vec![api_asset(name, 22, existing_bytes)],
        )))
        .mount(&server)
        .await;
    mount_tag_ref(&server, 200).await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/assets/22"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(existing_bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/releases/7/assets"))
        .respond_with(ResponseTemplate::new(201))
        .expect(0)
        .mount(&server)
        .await;

    let source = temp_path("conflicting-upload");
    fs::write(&source, replacement_bytes).expect("source file can be written");
    let error = store(&server)
        .await
        .upload_asset("qq-v3.2.36", name, &source)
        .await
        .expect_err("an existing asset cannot be replaced");
    fs::remove_file(source).expect("source file can be removed");
    server.verify().await;

    assert!(matches!(error, GitHubError::AssetConflict { .. }));
}

#[tokio::test]
async fn upload_detects_remote_bytes_that_differ_from_the_local_file() {
    let server = MockServer::start().await;
    let local_bytes = b"expected bytes";
    let remote_bytes = b"wrong bytes!!!";
    let name = "sample.deb";
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(
            "qq-v3.2.36",
            true,
            Vec::new(),
        )))
        .mount(&server)
        .await;
    mount_tag_ref(&server, 200).await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/releases/7/assets"))
        .and(body_bytes(local_bytes))
        .respond_with(ResponseTemplate::new(201).set_body_json(api_asset(name, 23, remote_bytes)))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/assets/23"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(remote_bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let source = temp_path("mismatched-upload");
    fs::write(&source, local_bytes).expect("source file can be written");
    let error = store(&server)
        .await
        .upload_asset("qq-v3.2.36", name, &source)
        .await
        .expect_err("the uploaded bytes must match the local file");
    fs::remove_file(source).expect("source file can be removed");

    assert!(matches!(error, GitHubError::DigestMismatch { .. }));
}

#[tokio::test]
async fn downloads_an_asset_to_the_requested_path_and_checks_its_digest() {
    let server = MockServer::start().await;
    let bytes = b"release manifest\n";
    let name = "manifest.json";
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(
            "qq-v3.2.36",
            true,
            vec![api_asset(name, 31, bytes)],
        )))
        .mount(&server)
        .await;
    mount_tag_ref(&server, 200).await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/assets/31"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let destination = temp_path("download");
    let result = store(&server)
        .await
        .download_asset("qq-v3.2.36", name, &destination)
        .await
        .expect("asset can be downloaded and checked");

    assert_eq!(fs::read(&destination).expect("destination exists"), bytes);
    assert_eq!(
        result.sha256(),
        Some(encode(Sha256::digest(bytes)).as_str())
    );
    fs::remove_file(destination).expect("destination can be removed");
}

#[tokio::test]
async fn download_removes_a_partial_file_when_the_content_digest_is_wrong() {
    let server = MockServer::start().await;
    let expected_bytes = b"expected";
    let actual_bytes = b"modified";
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(
            "qq-v3.2.36",
            true,
            vec![api_asset("manifest.json", 32, expected_bytes)],
        )))
        .mount(&server)
        .await;
    mount_tag_ref(&server, 200).await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/assets/32"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(actual_bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let destination = temp_path("bad-digest-download");
    let error = store(&server)
        .await
        .download_asset("qq-v3.2.36", "manifest.json", &destination)
        .await
        .expect_err("downloaded bytes must match the API digest");

    assert!(matches!(error, GitHubError::DigestMismatch { .. }));
    assert!(!destination.exists());
}

#[tokio::test]
async fn download_rejects_a_content_length_that_disagrees_with_release_metadata() {
    let server = MockServer::start().await;
    let bytes = b"manifest";
    let mut asset = api_asset("manifest.json", 33, bytes);
    asset["size"] = json!(bytes.len() + 1);
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(
            "qq-v3.2.36",
            true,
            vec![asset],
        )))
        .mount(&server)
        .await;
    mount_tag_ref(&server, 200).await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/assets/33"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let destination = temp_path("wrong-content-length");
    let error = store(&server)
        .await
        .download_asset("qq-v3.2.36", "manifest.json", &destination)
        .await
        .expect_err("download length must match the release metadata");

    assert!(matches!(error, GitHubError::SizeMismatch { .. }));
    assert!(!destination.exists());
}

#[tokio::test]
async fn inspect_rejects_published_releases_with_missing_required_assets() {
    let server = MockServer::start().await;
    let assets = published_assets();
    let incomplete = assets
        .into_iter()
        .filter(|asset| asset["name"] != REQUIRED_ARTIFACTS[0].canonical_filename(&version()))
        .collect();
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(
            "qq-v3.2.36",
            false,
            incomplete,
        )))
        .mount(&server)
        .await;
    mount_tag_ref(&server, 200).await;

    let error = store(&server)
        .await
        .inspect(&version())
        .await
        .expect_err("published releases must have the full required asset set");

    assert!(matches!(error, GitHubError::Core(_)));
}

#[tokio::test]
async fn rejects_untrusted_asset_redirects_without_creating_a_destination() {
    let server = MockServer::start().await;
    let bytes = b"release manifest\n";
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(
            "qq-v3.2.36",
            true,
            vec![api_asset("manifest.json", 41, bytes)],
        )))
        .mount(&server)
        .await;
    mount_tag_ref(&server, 200).await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/assets/41"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("Location", "http://example.test/file"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let destination = temp_path("rejected-download");
    let error = store(&server)
        .await
        .download_asset("qq-v3.2.36", "manifest.json", &destination)
        .await
        .expect_err("untrusted asset redirects are rejected");
    assert!(matches!(error, GitHubError::UntrustedRedirect));
    assert!(!destination.exists());
}

#[tokio::test]
async fn publishing_is_idempotent_for_already_published_releases() {
    let server = MockServer::start().await;
    let assets = published_assets();
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(
            "qq-v3.2.36",
            false,
            assets,
        )))
        .expect(1)
        .mount(&server)
        .await;
    mount_tag_ref(&server, 200).await;
    Mock::given(method("PATCH"))
        .and(path("/repos/owner/repo/releases/7"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let result = store(&server)
        .await
        .publish("qq-v3.2.36")
        .await
        .expect("already published release is returned without mutation");
    assert_eq!(result.state(), RemoteReleaseState::Published);
    assert_eq!(result.assets().len(), REQUIRED_ARTIFACTS.len() + 1);
    server.verify().await;
}

#[tokio::test]
async fn publish_marks_a_draft_release_public_only_after_all_assets_exist() {
    let server = MockServer::start().await;
    let assets = published_assets();
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(
            "qq-v3.2.36",
            true,
            assets.clone(),
        )))
        .expect(1)
        .mount(&server)
        .await;
    mount_tag_ref(&server, 200).await;
    Mock::given(method("PATCH"))
        .and(path("/repos/owner/repo/releases/7"))
        .and(header("authorization", "Bearer secret-token"))
        .and(body_json(json!({ "draft": false })))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(
            "qq-v3.2.36",
            false,
            assets,
        )))
        .expect(1)
        .mount(&server)
        .await;

    let result = store(&server)
        .await
        .publish("qq-v3.2.36")
        .await
        .expect("complete draft can be published");
    assert_eq!(result.state(), RemoteReleaseState::Published);
}

#[tokio::test]
async fn refuses_to_publish_a_draft_with_missing_assets() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(
            "qq-v3.2.36",
            true,
            Vec::new(),
        )))
        .expect(1)
        .mount(&server)
        .await;
    mount_tag_ref(&server, 200).await;

    let error = store(&server)
        .await
        .publish("qq-v3.2.36")
        .await
        .expect_err("incomplete releases cannot be made public");
    assert!(matches!(error, GitHubError::Core(_)));
}

#[tokio::test]
async fn api_errors_are_sanitized_and_invalid_configuration_is_rejected() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(403).set_body_string("secret-token"))
        .expect(1)
        .mount(&server)
        .await;

    let error = store(&server)
        .await
        .inspect(&version())
        .await
        .expect_err("forbidden response is an error");
    assert!(error.to_string().contains("403"));
    assert!(!error.to_string().contains("secret-token"));
    server.verify().await;
    assert!(GitHubReleaseStore::new("owner/repo", "repo", "token").is_err());
    assert!(GitHubReleaseStore::new("owner", "repo", "  ").is_err());
    assert!(matches!(
        store(&server).await.publish("qq-v3.2.36/unsafe").await,
        Err(GitHubError::InvalidTag)
    ));
}

#[test]
fn release_manifest_fixture_uses_the_contract_application_name() {
    let manifest = release_manifest();
    assert_eq!(manifest.application(), APPLICATION_NAME);
    assert_eq!(manifest.artifacts().len(), REQUIRED_ARTIFACTS.len());
    assert_eq!(
        REQUIRED_ARTIFACTS[0],
        ArtifactKey::new(Architecture::X86_64, PackageFormat::Deb)
    );
}
