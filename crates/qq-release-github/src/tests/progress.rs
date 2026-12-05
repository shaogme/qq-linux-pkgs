use std::{
    env, fs,
    path::PathBuf,
    process::id,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use hex::encode;
use qq_release_core::{
    ProgressEvent, ProgressEventKind, ProgressFailureKind, ProgressHandle, ProgressOperation,
    ProgressReporter, REQUIRED_ARTIFACTS, ReleaseStore, ReleaseStoreError, ReleaseVersion,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wiremock::{
    Mock, MockServer, Request, Respond, ResponseTemplate,
    matchers::{body_bytes, header, method, path, query_param},
};

use crate::{GitHubError, GitHubReleaseStore};

static NEXT_FILE_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct RecordingReporter(Mutex<Vec<ProgressEvent>>);

impl ProgressReporter for RecordingReporter {
    fn report(&self, event: ProgressEvent) {
        self.0.lock().expect("progress events lock").push(event);
    }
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

fn api_release(assets: Vec<Value>) -> Value {
    api_release_with_state(assets, true)
}

fn api_release_with_state(assets: Vec<Value>, draft: bool) -> Value {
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

fn temp_path() -> PathBuf {
    env::temp_dir().join(format!(
        "qq-release-github-progress-{}-{}",
        id(),
        NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed)
    ))
}

#[tokio::test]
async fn upload_uses_the_release_id_returned_when_the_draft_was_created() {
    let server = MockServer::start().await;
    let bytes = b"first package after draft creation";
    let name = "sample.deb";
    let tag = "qq-v3.2.35";
    Mock::given(method("GET"))
        .and(path(format!("/repos/owner/repo/releases/tags/{tag}")))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases"))
        .and(query_param("per_page", "100"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(Vec::<Value>::new()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/repos/owner/repo/git/ref/tags/{tag}")))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/releases"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": 7,
            "tag_name": tag,
            "draft": true,
            "assets": [],
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/releases/7/assets"))
        .and(query_param("name", name))
        .and(body_bytes(bytes))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": 21,
            "name": name,
            "state": "uploaded",
            "size": bytes.len(),
            "browser_download_url": format!(
                "https://github.com/owner/repo/releases/download/untagged-a5f7eb381bf7c780e6a3/{name}"
            ),
            "digest": format!("sha256:{}", encode(Sha256::digest(bytes))),
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/assets/21"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let store = store(&server).await;
    let reporter: ProgressHandle = Arc::new(RecordingReporter::default());
    let draft = store
        .create_draft(
            &ReleaseVersion::parse("3.2.35").expect("valid version"),
            &reporter,
        )
        .await
        .expect("draft can be created");
    let source = temp_path();
    fs::write(&source, bytes).expect("source file can be written");
    let uploaded = store
        .upload_asset(draft.tag(), name, &source, &reporter)
        .await
        .expect("the returned release ID is used before draft listing catches up");
    fs::remove_file(source).expect("source file can be removed");

    assert_eq!(uploaded.name(), name);
    assert_eq!(uploaded.size(), bytes.len() as u64);
    assert_eq!(
        uploaded.download_url(),
        format!("https://github.com/owner/repo/releases/download/{tag}/{name}")
    );
    server.verify().await;
}

#[tokio::test]
async fn get_retry_reports_the_failed_attempt_and_safe_operation() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(Vec::new())))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/git/ref/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    let capture = Arc::new(RecordingReporter::default());
    let reporter: ProgressHandle = capture.clone();
    store(&server)
        .await
        .inspect(
            &ReleaseVersion::parse("3.2.36").expect("valid version"),
            &reporter,
        )
        .await
        .expect("temporary GET failure is retried")
        .expect("release exists");

    let events = capture.0.lock().expect("progress events lock");
    let retries = events
        .iter()
        .filter(|event| event.kind == ProgressEventKind::RetryBackoffStarted)
        .collect::<Vec<_>>();
    assert_eq!(retries.len(), 1);
    assert_eq!(
        retries[0].operation,
        Some(ProgressOperation::GitHubReleaseRead)
    );
    assert_eq!(retries[0].attempt, Some(1));
    assert_eq!(retries[0].request_attempt, Some(1));
    assert_eq!(retries[0].next_attempt, Some(2));
    assert_eq!(retries[0].max_attempts, Some(3));
    assert_eq!(retries[0].retry_delay_ms, Some(250));
    assert_eq!(retries[0].http_status, Some(503));
}

#[tokio::test]
async fn short_upload_reports_api_and_remote_verification_without_chunk_events() {
    let server = MockServer::start().await;
    let bytes = b"QQ package bytes";
    let expected_digest = encode(Sha256::digest(bytes));
    let name = "sample.deb";
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(Vec::new())))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/git/ref/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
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

    let source = temp_path();
    fs::write(&source, bytes).expect("source file can be written");
    let capture = Arc::new(RecordingReporter::default());
    let reporter: ProgressHandle = capture.clone();
    let result = store(&server)
        .await
        .upload_asset("qq-v3.2.36", name, &source, &reporter)
        .await
        .expect("asset is uploaded and verified");
    fs::remove_file(source).expect("source file can be removed");

    assert_eq!(result.name(), name);
    assert_eq!(result.size(), bytes.len() as u64);
    assert_eq!(result.sha256(), Some(expected_digest.as_str()));
    let events = capture.0.lock().expect("progress events lock");
    let kinds = events.iter().map(|event| event.kind).collect::<Vec<_>>();
    let api_accepted = kinds
        .iter()
        .position(|kind| *kind == ProgressEventKind::AssetApiAccepted)
        .expect("API accepted event");
    let stream_verified = kinds
        .iter()
        .position(|kind| *kind == ProgressEventKind::AssetStreamCompleted)
        .expect("remote stream completion event");
    let verified = kinds
        .iter()
        .position(|kind| *kind == ProgressEventKind::AssetVerified)
        .expect("verified asset event");
    assert!(api_accepted < stream_verified && stream_verified < verified);
    assert!(!kinds.contains(&ProgressEventKind::AssetUploadProgress));
    assert!(!kinds.contains(&ProgressEventKind::AssetStreamProgress));
}

#[tokio::test]
async fn upload_retries_temporary_api_failures_after_checking_for_a_completed_asset() {
    let server = MockServer::start().await;
    let bytes = b"retry package";
    let name = "sample.deb";
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(Vec::new())))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/git/ref/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/releases/7/assets"))
        .and(query_param("name", name))
        .and(body_bytes(bytes))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&server)
        .await;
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

    let source = temp_path();
    fs::write(&source, bytes).expect("source file can be written");
    let capture = Arc::new(RecordingReporter::default());
    let reporter: ProgressHandle = capture.clone();
    store(&server)
        .await
        .upload_asset("qq-v3.2.36", name, &source, &reporter)
        .await
        .expect("temporary upload failure is retried");
    fs::remove_file(source).expect("source file can be removed");

    let events = capture.0.lock().expect("progress events lock");
    let retries = events
        .iter()
        .filter(|event| event.kind == ProgressEventKind::RetryBackoffStarted)
        .collect::<Vec<_>>();
    assert_eq!(retries.len(), 1);
    assert_eq!(retries[0].operation, Some(ProgressOperation::AssetUpload));
    assert_eq!(retries[0].attempt, Some(1));
    assert_eq!(retries[0].request_attempt, Some(1));
    assert_eq!(retries[0].next_attempt, Some(2));
    assert_eq!(retries[0].max_attempts, Some(3));
    assert_eq!(retries[0].retry_delay_ms, Some(250));
    assert_eq!(retries[0].http_status, Some(503));
}

#[tokio::test]
async fn upload_error_exposes_safe_http_diagnostics_and_remote_state_classification() {
    let server = MockServer::start().await;
    let bytes = b"rejected package";
    let name = "sample.deb";
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(Vec::new())))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/git/ref/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/releases/7/assets"))
        .and(query_param("name", name))
        .and(body_bytes(bytes))
        .respond_with(ResponseTemplate::new(422))
        .expect(1)
        .mount(&server)
        .await;

    let source = temp_path();
    fs::write(&source, bytes).expect("source file can be written");
    let reporter: ProgressHandle = Arc::new(RecordingReporter::default());
    let error = store(&server)
        .await
        .upload_asset("qq-v3.2.36", name, &source, &reporter)
        .await
        .expect_err("a rejected upload is surfaced to the caller");
    fs::remove_file(source).expect("source file can be removed");

    assert_eq!(
        ReleaseStoreError::failure_kind(&error),
        ProgressFailureKind::RemoteState
    );
    assert_eq!(
        ReleaseStoreError::diagnostic(&error),
        "GitHub API returned HTTP 422 Unprocessable Entity while uploading a Release asset"
    );
    assert_eq!(ReleaseStoreError::request_error(&error), None);
}

#[tokio::test]
async fn published_releases_reject_draft_untagged_asset_urls() {
    let server = MockServer::start().await;
    let version = ReleaseVersion::parse("3.2.36").expect("version");
    let reporter: ProgressHandle = Arc::new(RecordingReporter::default());
    let mut assets = REQUIRED_ARTIFACTS
        .iter()
        .enumerate()
        .map(|(index, key)| {
            api_asset(
                &key.canonical_filename(&version),
                index as u64 + 1,
                b"package",
            )
        })
        .collect::<Vec<_>>();
    let name = assets[0]["name"].as_str().expect("asset name");
    assets[0]["browser_download_url"] = json!(format!(
        "https://github.com/owner/repo/releases/download/untagged-a5f7eb381bf7c780e6a3/{name}"
    ));
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(api_release_with_state(assets, false)),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/git/ref/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let error = store(&server)
        .await
        .inspect(&version, &reporter)
        .await
        .expect_err("published releases must use their immutable tag paths");

    assert!(matches!(error, GitHubError::InvalidApiResponse(_)));
}

struct ReleaseShowsAssetAfterFirstRead {
    reads: AtomicUsize,
    asset: Value,
}

impl Respond for ReleaseShowsAssetAfterFirstRead {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        let assets = if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
            Vec::new()
        } else {
            vec![self.asset.clone()]
        };
        ResponseTemplate::new(200).set_body_json(api_release(assets))
    }
}

#[tokio::test]
async fn upload_recovers_when_the_server_accepts_the_asset_but_returns_a_transient_error() {
    let server = MockServer::start().await;
    let bytes = b"accepted before response failure";
    let name = "sample.deb";
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ReleaseShowsAssetAfterFirstRead {
            reads: AtomicUsize::new(0),
            asset: api_asset(name, 20, bytes),
        })
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/git/ref/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/releases/7/assets"))
        .and(query_param("name", name))
        .and(body_bytes(bytes))
        .respond_with(ResponseTemplate::new(502))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/assets/20"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let source = temp_path();
    fs::write(&source, bytes).expect("source file can be written");
    let capture = Arc::new(RecordingReporter::default());
    let reporter: ProgressHandle = capture.clone();
    let asset = store(&server)
        .await
        .upload_asset("qq-v3.2.36", name, &source, &reporter)
        .await
        .expect("the accepted remote asset can be recovered");
    fs::remove_file(source).expect("source file can be removed");

    assert_eq!(asset.sha256(), Some(encode(Sha256::digest(bytes)).as_str()));
    let events = capture.0.lock().expect("progress events lock");
    assert!(
        events
            .iter()
            .any(|event| event.kind == ProgressEventKind::AssetReusedVerified)
    );
    assert!(
        !events
            .iter()
            .any(|event| event.kind == ProgressEventKind::RetryBackoffStarted)
    );
}

#[tokio::test]
async fn upload_removes_a_starter_asset_left_by_a_gateway_failure_before_retrying() {
    let server = MockServer::start().await;
    let bytes = b"package after gateway failure";
    let name = "sample.deb";
    let mut incomplete_asset = api_asset(name, 20, b"");
    incomplete_asset["state"] = json!("starter");
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ReleaseShowsAssetAfterFirstRead {
            reads: AtomicUsize::new(0),
            asset: incomplete_asset,
        })
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/git/ref/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/releases/7/assets"))
        .and(query_param("name", name))
        .and(body_bytes(bytes))
        .respond_with(ResponseTemplate::new(502))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/repos/owner/repo/releases/assets/20"))
        .and(header("authorization", "Bearer secret-token"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/releases/7/assets"))
        .and(query_param("name", name))
        .and(body_bytes(bytes))
        .respond_with(ResponseTemplate::new(201).set_body_json(api_asset(name, 21, bytes)))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/assets/21"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let source = temp_path();
    fs::write(&source, bytes).expect("source file can be written");
    let capture = Arc::new(RecordingReporter::default());
    let reporter: ProgressHandle = capture.clone();
    store(&server)
        .await
        .upload_asset("qq-v3.2.36", name, &source, &reporter)
        .await
        .expect("incomplete GitHub starter asset can be removed and retried");
    fs::remove_file(source).expect("source file can be removed");

    let events = capture.0.lock().expect("progress events lock");
    let retries = events
        .iter()
        .filter(|event| event.kind == ProgressEventKind::RetryBackoffStarted)
        .collect::<Vec<_>>();
    assert_eq!(retries.len(), 1);
    assert_eq!(retries[0].operation, Some(ProgressOperation::AssetUpload));
    assert_eq!(retries[0].http_status, Some(502));
}

#[tokio::test]
async fn large_upload_and_remote_read_report_threshold_progress() {
    let server = MockServer::start().await;
    let bytes = vec![b'x'; 16 * 1024 * 1024];
    let expected_digest = encode(Sha256::digest(&bytes));
    let name = "large.bin";
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200).set_body_json(api_release(Vec::new())))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/git/ref/tags/qq-v3.2.36"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/repo/releases/7/assets"))
        .and(query_param("name", name))
        .respond_with(ResponseTemplate::new(201).set_body_json(api_asset(name, 19, &bytes)))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/repo/releases/assets/19"))
        .and(header("accept", "application/octet-stream"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.clone()))
        .expect(1)
        .mount(&server)
        .await;

    let source = temp_path();
    fs::write(&source, &bytes).expect("source file can be written");
    let capture = Arc::new(RecordingReporter::default());
    let reporter: ProgressHandle = capture.clone();
    let result = store(&server)
        .await
        .upload_asset("qq-v3.2.36", name, &source, &reporter)
        .await
        .expect("large asset is uploaded and verified");
    fs::remove_file(source).expect("source file can be removed");

    assert_eq!(result.sha256(), Some(expected_digest.as_str()));
    let events = capture.0.lock().expect("progress events lock");
    let upload_progress = events
        .iter()
        .filter(|event| event.kind == ProgressEventKind::AssetUploadProgress)
        .collect::<Vec<_>>();
    let read_progress = events
        .iter()
        .filter(|event| event.kind == ProgressEventKind::AssetStreamProgress)
        .collect::<Vec<_>>();
    assert!(upload_progress.len() >= 9);
    assert!(read_progress.len() >= 9);
    assert!(upload_progress.iter().all(|event| {
        event.operation == Some(ProgressOperation::AssetUpload)
            && event.expected_bytes == Some(bytes.len() as u64)
            && event
                .bytes_transferred
                .is_some_and(|count| count <= bytes.len() as u64)
    }));
    assert!(read_progress.iter().all(|event| {
        event.operation == Some(ProgressOperation::GitHubAssetRead)
            && event.expected_bytes == Some(bytes.len() as u64)
            && event
                .bytes_transferred
                .is_some_and(|count| count <= bytes.len() as u64)
    }));
    let verified = events
        .iter()
        .position(|event| event.kind == ProgressEventKind::AssetVerified)
        .expect("verified event follows remote content check");
    let read_completed = events
        .iter()
        .position(|event| event.kind == ProgressEventKind::AssetStreamCompleted)
        .expect("remote stream completion event");
    assert!(read_completed < verified);
    assert_eq!(result.size(), bytes.len() as u64);
}
