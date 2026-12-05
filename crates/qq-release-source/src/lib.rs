//! Tencent pcConfig discovery, constrained downloads, and package validation.

mod client;
mod discovery;
mod doh;
mod duplicate_json;
mod edge;
mod matrix;
mod packages;

pub use client::{SourceError, TencentSource};
