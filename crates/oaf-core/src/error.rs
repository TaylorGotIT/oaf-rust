// SPDX-License-Identifier: MIT
//! Crate-wide error type.

use thiserror::Error;

/// Result alias used throughout oaf-core.
pub type Result<T> = std::result::Result<T, OafError>;

/// Unified error type with actionable, typed variants.
#[derive(Debug, Error)]
pub enum OafError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("invalid feature database: {0}")]
    InvalidFeatureDb(String),

    #[error("invalid feature signature: {0}")]
    InvalidFeature(String),

    #[error("config error: {0}")]
    Config(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("packet parse error: {0}")]
    Packet(String),

    #[error("invalid input: {0}")]
    Invalid(String),

    #[error("network error: {0}")]
    Net(String),
}
