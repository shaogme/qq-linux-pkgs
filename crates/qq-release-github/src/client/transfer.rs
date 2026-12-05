use std::{
    io,
    path::Path,
    pin::Pin,
    task::{Context, Poll},
};

use hex::encode;
use reqwest::{
    Body, Client, Response,
    header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE},
};
use sha2::{Digest, Sha256};
use tokio::{
    fs::{File, remove_file},
    io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, ReadBuf, SeekFrom},
};
use tokio_util::io::ReaderStream;

use qq_release_core::{
    ProgressAsset, ProgressEventFactory, ProgressEventKind, ProgressHandle, ProgressOperation,
    ReleaseVersion,
};

use super::{ApiAsset, GitHubError, protocol::GitHubProtocol};

pub(super) struct AssetDigest {
    pub(super) size: u64,
    pub(super) sha256: String,
}

pub(super) struct AssetStreamRequest<'a> {
    pub(super) asset: &'a ApiAsset,
    pub(super) destination: Option<&'a Path>,
    pub(super) progress_asset: ProgressAsset,
    pub(super) version: &'a ReleaseVersion,
    pub(super) reporter: &'a ProgressHandle,
}

pub(super) struct UploadFileRequest<'a> {
    pub(super) client: &'a Client,
    pub(super) url: String,
    pub(super) api_version: &'static str,
    pub(super) token: &'a str,
    pub(super) name: &'a str,
    pub(super) file: File,
    pub(super) digest: &'a AssetDigest,
    pub(super) progress_asset: ProgressAsset,
    pub(super) version: &'a ReleaseVersion,
    pub(super) reporter: &'a ProgressHandle,
}

struct CountingReader {
    inner: File,
    reporter: ProgressHandle,
    asset: ProgressAsset,
    version: ReleaseVersion,
    expected_bytes: u64,
    bytes_transferred: u64,
    next_threshold: u64,
}

pub(super) struct AssetTransfer;

impl AssetTransfer {
    pub(super) async fn hash_path(path: &Path) -> Result<(File, AssetDigest), GitHubError> {
        let mut file = File::open(path).await.map_err(GitHubError::Io)?;
        let digest = hash_file(&mut file).await?;
        file.seek(SeekFrom::Start(0))
            .await
            .map_err(GitHubError::Io)?;
        if digest.size == 0 {
            return Err(GitHubError::InvalidApiResponse(
                "empty assets cannot be uploaded",
            ));
        }
        Ok((file, digest))
    }

    pub(super) async fn upload_file(
        request: UploadFileRequest<'_>,
    ) -> Result<Response, GitHubError> {
        let UploadFileRequest {
            client,
            url,
            api_version,
            token,
            name,
            file,
            digest,
            progress_asset,
            version,
            reporter,
        } = request;
        let response = client
            .post(url)
            .query(&[("name", name)])
            .bearer_auth(token)
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", api_version)
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(CONTENT_LENGTH, digest.size.to_string())
            .body(Body::wrap_stream(ReaderStream::new(CountingReader {
                inner: file,
                reporter: reporter.clone(),
                asset: progress_asset,
                version: version.clone(),
                expected_bytes: digest.size,
                bytes_transferred: 0,
                next_threshold: if digest.size >= 16 * 1024 * 1024 {
                    (digest.size / 10).max(1)
                } else {
                    u64::MAX
                },
            })))
            .send()
            .await
            .map_err(|_| GitHubError::Request)?;
        Ok(response)
    }

    pub(super) async fn stream_asset(
        response: Response,
        request: AssetStreamRequest<'_>,
    ) -> Result<AssetDigest, GitHubError> {
        let AssetStreamRequest {
            asset,
            destination,
            progress_asset,
            version,
            reporter,
        } = request;
        let declared_length = response.content_length();
        let mut started = ProgressEventFactory::event(ProgressEventKind::AssetStreamStarted);
        started.asset = Some(progress_asset);
        started.version = Some(version.clone());
        started.operation = Some(ProgressOperation::GitHubAssetRead);
        started.expected_bytes = Some(asset.size);
        reporter.report(started);
        let mut file = match destination {
            Some(path) => Some(File::create(path).await.map_err(GitHubError::Io)?),
            None => None,
        };
        let result = async {
            let mut response = response;
            let mut hasher = Sha256::new();
            let mut size = 0_u64;
            let mut next_threshold = match declared_length {
                Some(length) if length >= 16 * 1024 * 1024 => (length / 10).max(1),
                Some(_) => u64::MAX,
                None => 16 * 1024 * 1024,
            };
            while let Some(chunk) = response.chunk().await.map_err(|_| GitHubError::Request)? {
                size = size.saturating_add(chunk.len() as u64);
                if size > asset.size {
                    return Err(GitHubError::SizeMismatch {
                        name: asset.name.clone(),
                    });
                }
                hasher.update(&chunk);
                if let Some(output) = file.as_mut() {
                    output.write_all(&chunk).await.map_err(GitHubError::Io)?;
                }
                if size >= next_threshold {
                    let mut progress =
                        ProgressEventFactory::event(ProgressEventKind::AssetStreamProgress);
                    progress.asset = Some(progress_asset);
                    progress.version = Some(version.clone());
                    progress.operation = Some(ProgressOperation::GitHubAssetRead);
                    progress.bytes_transferred = Some(size);
                    progress.expected_bytes = Some(asset.size);
                    reporter.report(progress);
                    next_threshold = next_threshold.saturating_add(match declared_length {
                        Some(length) => (length / 10).max(1),
                        None => 16 * 1024 * 1024,
                    });
                }
            }
            if let Some(output) = file.as_mut() {
                output.flush().await.map_err(GitHubError::Io)?;
            }
            if size != asset.size {
                return Err(GitHubError::SizeMismatch {
                    name: asset.name.clone(),
                });
            }
            let sha256 = encode(hasher.finalize());
            if GitHubProtocol::parse_api_digest(asset.digest.as_deref())?
                .is_some_and(|expected| expected != sha256)
            {
                return Err(GitHubError::DigestMismatch {
                    name: asset.name.clone(),
                });
            }
            let mut completed =
                ProgressEventFactory::event(ProgressEventKind::AssetStreamCompleted);
            completed.asset = Some(progress_asset);
            completed.version = Some(version.clone());
            completed.operation = Some(ProgressOperation::GitHubAssetRead);
            completed.bytes_transferred = Some(size);
            completed.expected_bytes = Some(asset.size);
            reporter.report(completed);
            Ok(AssetDigest { size, sha256 })
        }
        .await;
        if result.is_err()
            && let Some(destination) = destination
        {
            let _ = remove_file(destination).await;
        }
        result
    }
}

impl AsyncRead for CountingReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let before = buffer.filled().len();
        match Pin::new(&mut this.inner).poll_read(context, buffer) {
            Poll::Ready(Ok(())) => {
                let read = buffer.filled().len().saturating_sub(before) as u64;
                this.bytes_transferred = this.bytes_transferred.saturating_add(read);
                if this.bytes_transferred >= this.next_threshold {
                    let mut progress =
                        ProgressEventFactory::event(ProgressEventKind::AssetUploadProgress);
                    progress.asset = Some(this.asset);
                    progress.version = Some(this.version.clone());
                    progress.operation = Some(ProgressOperation::AssetUpload);
                    progress.bytes_transferred = Some(this.bytes_transferred);
                    progress.expected_bytes = Some(this.expected_bytes);
                    this.reporter.report(progress);
                    this.next_threshold = this
                        .next_threshold
                        .saturating_add((this.expected_bytes / 10).max(1));
                }
                Poll::Ready(Ok(()))
            }
            result => result,
        }
    }
}

async fn hash_file(file: &mut File) -> Result<AssetDigest, GitHubError> {
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).await.map_err(GitHubError::Io)?;
        if read == 0 {
            break;
        }
        size = size.saturating_add(read as u64);
        hasher.update(&buffer[..read]);
    }
    Ok(AssetDigest {
        size,
        sha256: encode(hasher.finalize()),
    })
}
