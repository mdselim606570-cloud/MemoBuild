use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageAnalysisErrorKind {
    InvalidOciLayout,
    InvalidJson,
    InvalidDescriptorDigest,
    MissingBlob,
    DescriptorSizeMismatch,
    DescriptorDigestMismatch,
    UnsupportedManifestMediaType,
    UnsupportedConfigMediaType,
    UnsupportedLayerMediaType,
    UnsupportedCompression,
    DiffIdMismatch,
    MalformedLayerTar,
    UnsafeArchivePath,
    ResourceLimitExceeded,
    PlatformNotFound,
    PlatformAmbiguous,
    InvalidLimit,
    Io,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{kind:?}: {message}")]
pub struct ImageAnalysisError {
    pub kind: ImageAnalysisErrorKind,
    pub message: String,
    pub safe_context: Option<String>,
}

impl ImageAnalysisError {
    pub fn new(kind: ImageAnalysisErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            safe_context: None,
        }
    }

    pub fn with_context(
        kind: ImageAnalysisErrorKind,
        message: impl Into<String>,
        safe_context: impl fmt::Display,
    ) -> Self {
        Self {
            kind,
            message: message.into(),
            safe_context: Some(safe_context.to_string()),
        }
    }
}
