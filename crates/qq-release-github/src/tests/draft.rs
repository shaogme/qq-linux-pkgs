use std::sync::{Arc, OnceLock};

use hex::encode;
use qq_release_core::{
    ProgressEvent, ProgressHandle, ProgressReporter, REQUIRED_ARTIFACTS, ReleaseStore,
    ReleaseVersion, RemoteReleaseState,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, header, method, path},
};

use crate::{GitHubError, GitHubReleaseStore};

struct QuietReporter;

impl ProgressReporter for QuietReporter {
    fn report(&self, _event: ProgressEvent) {}
}

fn test_reporter() -> &'static ProgressHandle {
    static REPORTER: OnceLock<ProgressHandle> = OnceLock::new();
    REPORTER.get_or_init(|| Arc::new(QuietReporter))
}

fn version() -> ReleaseVersion {
    ReleaseVersion::parse("3.2.36").expect("version is valid")
}

fn api_release(draft: bool, assets: Vec<Value>) -> Value {
    json!({
        "id": 7,
        "tag_name": "qq-v3.2.36",
        "draft": draft,
        "assets": assets,
    })
}

fn api_asset(name: &str, id: u64, bytes: &[u8]) -> Value {
    let digest = encode(Sha256::digest(bytes));
    json!({
        "id": id,
        "name": name,
        "state": "uploaded",
        "size": bytes.len(),
        "browser_download_url": format!(
            "https://github.com/owner/repo/releases/download/qq-v3.2.36/{name}"
        ),
        "digest": format!("sha256:{digest}"),
    })
}

fn draft_api_asset(name: &str, id: u64, bytes: &[u8]) -> Value {
    let mut asset = api_asset(name, id, bytes);
    asset["browser_download_url"] = json!(format!(
        "https://github.com/owner/repo/releases/download/untagged-a5f7eb381bf7c780e6a3/{name}"
    ));
    asset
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

#[tokio::test]
async fn inspect_accepts_a_draft_release_before_its_tag_exists() {
    let server = MockServer::start().await;
    let asset = draft_api_asset("manifest.json", 11, b"{}\n");
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(true, vec![asset])))
        .expect(1)
        .mount(&server)
        .await;
    mount_tag_ref(&server, 404).await;

    let result = store(&server)
        .await
        .inspect(&version(), test_reporter())
        .await
        .expect("a draft release can exist before its Git tag")
        .expect("draft exists");

    assert_eq!(result.tag(), "qq-v3.2.36");
    assert_eq!(result.state(), RemoteReleaseState::Draft);
    assert_eq!(result.assets()[0].name(), "manifest.json");
    server.verify().await;
}

#[tokio::test]
async fn inspect_still_rejects_a_published_release_without_its_tag() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(false, Vec::new())))
        .expect(1)
        .mount(&server)
        .await;
    mount_tag_ref(&server, 404).await;

    let error = store(&server)
        .await
        .inspect(&version(), test_reporter())
        .await
        .expect_err("published releases must have a Git tag");

    assert!(matches!(error, GitHubError::ReleaseTagMissing { .. }));
    server.verify().await;
}

#[tokio::test]
async fn publish_creates_a_missing_tag_after_validating_draft_assets() {
    let server = MockServer::start().await;
    let mut draft_assets = published_assets();
    for asset in &mut draft_assets {
        let name = asset["name"].as_str().expect("release asset has a name");
        asset["browser_download_url"] = json!(format!(
            "https://github.com/owner/repo/releases/download/untagged-a5f7eb381bf7c780e6a3/{name}"
        ));
    }
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(true, draft_assets)))
        .expect(1)
        .mount(&server)
        .await;
    mount_tag_ref(&server, 404).await;
    Mock::given(method("PATCH"))
        .and(path("/repos/owner/repo/releases/7"))
        .and(header("authorization", "Bearer secret-token"))
        .and(body_json(json!({ "draft": false })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(api_release(false, published_assets())),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = store(&server)
        .await
        .publish("qq-v3.2.36", test_reporter())
        .await
        .expect("a complete draft can be published while its tag is absent");

    assert_eq!(result.state(), RemoteReleaseState::Published);
    assert_eq!(result.assets().len(), REQUIRED_ARTIFACTS.len() + 1);
    server.verify().await;
}
