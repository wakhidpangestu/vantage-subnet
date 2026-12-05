//! Error types for vantage-core.

use thiserror::Error;

/// Unified error type across Vantage core modules.
#[derive(Debug, Error)]
pub enum VantageError {
    #[error("validation error: {0}")]
    Validation(String),

    #[error("SSRF policy blocked target: {0}")]
    SsrfBlocked(String),

    #[error("redirect limit exceeded: {0}")]
    TooManyRedirects(String),

    #[error("HTTP probe failed: {0}")]
    HttpProbe(String),

    #[error("authentication error: {0}")]
    Auth(String),

    #[error("encoding error: {0}")]
    Encoding(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, VantageError>;
