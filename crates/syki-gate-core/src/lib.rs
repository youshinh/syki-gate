pub mod attachment;
pub mod cache;
pub mod ir;
pub mod pipeline;
pub mod sse_rehydrate;
pub mod vault;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum GateError {
    #[error("Filter error: {0}")]
    Filter(#[from] syki_filter_core::FilterError),
    #[error("Path access denied (Fail-Closed): {0}")]
    PathDenied(String),
    #[error("File size exceeds limit ({size} > {limit} bytes)")]
    FileTooLarge { size: u64, limit: u64 },
    #[error("Unsupported attachment format: {0}")]
    UnsupportedFormat(String),
    #[error("Attachment extraction error: {0}")]
    Extraction(String),
    #[error("Worker error: {0}")]
    Worker(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
