use crate::{REQUIRED_ARTIFACTS, ReleaseVersion, RemoteAsset, RemoteRelease, RemoteReleaseState};
use serde_json::{from_value, json};

fn version(value: &str) -> ReleaseVersion {
    ReleaseVersion::parse(value).expect("valid stable version")
}

fn release_assets(release_version: &ReleaseVersion) -> Vec<RemoteAsset> {
    let mut assets = REQUIRED_ARTIFACTS
        .iter()
        .map(|key| {
            let name = key.canonical_filename(release_version);
            RemoteAsset::new(
                name.clone(),
                128,
                Some("a".repeat(64)),
                format!(
                    "https://github.com/example/qq/releases/download/qq-v{release_version}/{name}"
                ),
            )
            .expect("valid package asset")
        })
        .collect::<Vec<_>>();
    assets.push(
        RemoteAsset::new(
            "manifest.json".to_owned(),
            128,
            None,
            format!(
                "https://github.com/example/qq/releases/download/qq-v{release_version}/manifest.json"
            ),
        )
        .expect("valid release manifest asset"),
    );
    assets
}

#[test]
fn remote_release_contract_rejects_unsafe_assets_and_incomplete_published_releases() {
    assert!(
        RemoteAsset::new(
            "package.deb".to_owned(),
            32,
            Some("c".repeat(64)),
            "https://github.com/example/qq/releases/download/qq-v3.2.36/package.deb".to_owned(),
        )
        .is_ok()
    );
    for invalid_url in [
        "https://github.com.evil.test/example/qq/releases/download/qq-v3.2.36/package.deb",
        "https://github.com@evil.test/example/qq/releases/download/qq-v3.2.36/package.deb",
        "https://github.com:443/example/qq/releases/download/qq-v3.2.36/package.deb",
        "https://github.com/example/qq/releases/download/qq-v3.2.36/package.deb?token=secret",
    ] {
        assert!(
            RemoteAsset::new("package.deb".to_owned(), 32, None, invalid_url.to_owned()).is_err()
        );
    }

    let release_version = version("3.2.36");
    assert!(
        RemoteRelease::new(
            release_version.clone(),
            "qq-v3.2.36".to_owned(),
            RemoteReleaseState::Published,
            vec![],
        )
        .is_err()
    );
    let published = RemoteRelease::new(
        release_version.clone(),
        "qq-v3.2.36".to_owned(),
        RemoteReleaseState::Published,
        release_assets(&release_version),
    )
    .expect("complete published release");
    assert!(published.validate().is_ok());

    let draft = RemoteRelease::new(
        release_version.clone(),
        "qq-v3.2.36".to_owned(),
        RemoteReleaseState::Draft,
        vec![],
    )
    .expect("empty draft is resumable");
    assert_eq!(draft.state(), RemoteReleaseState::Draft);
    assert!(
        RemoteRelease::new(
            release_version,
            "qq-v3.2.36".to_owned(),
            RemoteReleaseState::Draft,
            vec![
                RemoteAsset::new(
                    "package.deb".to_owned(),
                    32,
                    None,
                    "https://github.com/example/qq/releases/download/qq-v3.2.35/package.deb"
                        .to_owned(),
                )
                .expect("valid asset URL")
            ],
        )
        .is_err()
    );

    let malformed: Result<RemoteAsset, _> = from_value(json!({
        "name": "../secret",
        "size": 32,
        "sha256": null,
        "download_url": "https://github.com/example/qq/releases/download/qq-v3.2.36/secret"
    }));
    assert!(malformed.is_err());
}
