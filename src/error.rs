use std::io;

use thiserror::Error;

/// Errors that can occur while reading, analyzing, or rendering a capture.
#[derive(Debug, Error)]
pub enum Error {
    /// The capture file could not be opened.
    #[error("failed to open capture '{path}': {source}")]
    OpenCapture {
        /// Sanitized capture path.
        path: String,
        /// Operating-system error.
        #[source]
        source: io::Error,
    },

    /// The capture header is invalid or the file ended inside a record.
    #[error("invalid capture '{path}': {reason}")]
    InvalidCapture {
        /// Sanitized capture path.
        path: String,
        /// Safe description of the parse failure.
        reason: String,
    },

    /// A read operation failed after the capture was opened.
    #[error("failed while reading capture '{path}'")]
    ReadCapture {
        /// Sanitized capture path.
        path: String,
    },

    /// Analysis options exceed supported resource limits.
    #[error("invalid analysis options: {0}")]
    InvalidOptions(String),

    /// The report could not be serialized as JSON.
    #[error("failed to serialize report: {0}")]
    Serialize(#[from] serde_json::Error),
}
