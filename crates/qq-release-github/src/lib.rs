//! GitHub Releases and asset storage adapter.

mod client;

#[cfg(test)]
mod tests;

pub use client::{GitHubError, GitHubReleaseStore, RequestFailureKind};
