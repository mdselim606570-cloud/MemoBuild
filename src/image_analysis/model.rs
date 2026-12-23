use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::image_analysis::config::AnalysisLimits;
use crate::image_analysis::error::ImageAnalysisError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageAnalysisRequest {
    pub source: ImageSourceSpec,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<PlatformSpec>,
    pub include_file_details: bool,
    pub calculate_duplicates: bool,
    pub calculate_waste: bool,
    pub recommendations: bool,
}

impl Default for ImageAnalysisRequest {
    fn default() -> Self {
        Self {
            source: ImageSourceSpec::OciLayout {
                path: PathBuf::new(),
            },
            platform: None,
            include_file_details: false,
            calculate_duplicates: false,
            calculate_waste: false,
            recommendations: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ImageSourceSpec {
    OciLayout { path: PathBuf },
    OciArchive { path: PathBuf },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformSpec {
    pub os: String,
    pub architecture: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
}

impl PlatformSpec {
    pub fn matches(&self, platform: &Platform) -> bool {
        self.os == platform.os
            && self.architecture == platform.architecture
            && self
                .variant
                .as_deref()
                .map_or(true, |variant| platform.variant.as_deref() == Some(variant))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Platform {
    pub os: String,
    pub architecture: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
}

impl From<&PlatformSpec> for Platform {
    fn from(spec: &PlatformSpec) -> Self {
        Self {
            os: spec.os.clone(),
            architecture: spec.architecture.clone(),
            variant: spec.variant.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Digest {
    pub algorithm: String,
    pub encoded: String,
}

impl Digest {
    pub fn sha256(encoded: impl Into<String>) -> Result<Self, ImageAnalysisError> {
        Self::parse(&format!("sha256:{}", encoded.into()))
    }

    pub fn parse(value: &str) -> Result<Self, ImageAnalysisError> {
        let (algorithm, encoded) = value.split_once(':').ok_or_else(|| {
            ImageAnalysisError::new(
                crate::image_analysis::error::ImageAnalysisErrorKind::InvalidDescriptorDigest,
                "digest must use algorithm:encoded form",
            )
        })?;

        if algorithm != "sha256" {
            return Err(ImageAnalysisError::new(
                crate::image_analysis::error::ImageAnalysisErrorKind::InvalidDescriptorDigest,
                "unsupported digest algorithm; sha256 is required",
            ));
        }
        if encoded.len() != 64
            || !encoded
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ImageAnalysisError::new(
                crate::image_analysis::error::ImageAnalysisErrorKind::InvalidDescriptorDigest,
                "sha256 digest must contain exactly 64 lowercase hexadecimal characters",
            ));
        }

        Ok(Self {
            algorithm: algorithm.into(),
            encoded: encoded.into(),
        })
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}:{}", self.algorithm, self.encoded)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivePath {
    value: String,
}

impl ArchivePath {
    pub fn parse(value: &str) -> Result<Self, ImageAnalysisError> {
        Self::parse_with_limit(value, AnalysisLimits::default().max_path_bytes)
    }

    pub fn parse_with_limit(
        value: &str,
        max_path_bytes: usize,
    ) -> Result<Self, ImageAnalysisError> {
        if value.is_empty() {
            return Err(Self::unsafe_error("archive path is empty"));
        }
        if value.as_bytes().contains(&0) {
            return Err(Self::unsafe_error("archive path contains a NUL byte"));
        }
        if value.len() > max_path_bytes {
            return Err(Self::unsafe_error(
                "archive path exceeds the configured path limit",
            ));
        }
        if value.starts_with('/') || value.starts_with('\\') {
            return Err(Self::unsafe_error("absolute archive paths are not allowed"));
        }
        if value.contains('\\') {
            return Err(Self::unsafe_error(
                "backslash separators are not allowed in archive-native paths",
            ));
        }
        if value.len() >= 2
            && value.as_bytes()[1] == b':'
            && value.as_bytes()[0].is_ascii_alphabetic()
        {
            return Err(Self::unsafe_error(
                "Windows absolute archive paths are not allowed",
            ));
        }

        let mut normalized = Vec::new();
        for component in value.split('/') {
            if component.is_empty() || component == "." {
                continue;
            }
            if component == ".." {
                return Err(Self::unsafe_error("archive path contains parent traversal"));
            }
            normalized.push(component);
        }
        if normalized.is_empty() {
            return Err(Self::unsafe_error(
                "archive path has no normalized components",
            ));
        }

        Ok(Self {
            value: normalized.join("/"),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.value
    }

    fn unsafe_error(message: &str) -> ImageAnalysisError {
        ImageAnalysisError::new(
            crate::image_analysis::error::ImageAnalysisErrorKind::UnsafeArchivePath,
            message,
        )
    }
}

impl std::fmt::Display for ArchivePath {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageDescriptor {
    pub media_type: String,
    pub digest: Digest,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<Platform>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageManifestModel {
    pub config: ImageDescriptor,
    pub layers: Vec<ImageDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerMetadata {
    pub index: usize,
    pub digest: Digest,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_id: Option<Digest>,
    pub media_type: String,
    pub compressed_size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uncompressed_size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    RegularFile,
    Directory,
    Symlink,
    Hardlink,
    Fifo,
    CharacterDevice,
    BlockDevice,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeasurementStatus {
    Verified,
    Estimated,
    Unsupported,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSchema {
    pub version: String,
}

impl Default for ReportSchema {
    fn default() -> Self {
        Self {
            version: crate::image_analysis::REPORT_SCHEMA_VERSION.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageAnalysisReport {
    pub schema: ReportSchema,
    pub complete: bool,
    pub omissions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<ResolvedImage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<ImageVerificationReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_profile: Option<crate::image_analysis::analysis::SizeProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub largest_files: Option<Vec<crate::image_analysis::analysis::LargestFileView>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waste: Option<Vec<crate::image_analysis::report::WasteFinding>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommendations: Option<Vec<crate::image_analysis::report::Recommendation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicate_analysis: Option<serde_json::Value>,
}

impl Default for ImageAnalysisReport {
    fn default() -> Self {
        Self {
            schema: ReportSchema::default(),
            complete: false,
            omissions: vec!["analysis_not_implemented".into()],
            image: None,
            verification: None,
            size_profile: None,
            largest_files: None,
            waste: None,
            recommendations: None,
            duplicate_analysis: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedImage {
    pub manifest: ImageManifestModel,
    pub platform: Platform,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DescriptorVerification {
    pub digest: Digest,
    pub size_bytes: u64,
    pub size_verified: bool,
    pub digest_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerVerification {
    pub index: usize,
    pub descriptor: DescriptorVerification,
    pub diff_id: Option<Digest>,
    pub diff_id_verified: bool,
    pub uncompressed_size_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageVerificationReport {
    pub manifest: DescriptorVerification,
    pub config: DescriptorVerification,
    pub layers: Vec<LayerVerification>,
}

pub trait ImageSource {
    fn resolve(
        &self,
        request: &ImageAnalysisRequest,
        limits: &AnalysisLimits,
    ) -> Result<ResolvedImage, ImageAnalysisError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_accepts_valid_sha256() {
        let digest = Digest::parse(&format!("sha256:{}", "a".repeat(64))).expect("valid digest");
        assert_eq!(digest.algorithm, "sha256");
        assert_eq!(digest.encoded.len(), 64);
    }

    #[test]
    fn digest_rejects_uppercase_and_wrong_length() {
        assert!(Digest::parse(&format!("sha256:{}", "A".repeat(64))).is_err());
        assert!(Digest::parse("sha256:1234").is_err());
        assert!(Digest::parse("sha512:1234").is_err());
        assert!(Digest::parse("not-a-digest").is_err());
    }

    #[test]
    fn archive_path_normalizes_duplicate_slashes_and_dot_components() {
        let path = ArchivePath::parse("./usr//bin/tool").expect("safe path");
        assert_eq!(path.as_str(), "usr/bin/tool");
    }

    #[test]
    fn archive_path_rejects_traversal_absolute_and_nul() {
        assert!(ArchivePath::parse("../etc/passwd").is_err());
        assert!(ArchivePath::parse("/etc/passwd").is_err());
        assert!(ArchivePath::parse("C:/Windows/System32").is_err());
        assert!(ArchivePath::parse("safe\0/path").is_err());
    }

    #[test]
    fn report_schema_serializes_with_schema_version() {
        let report = ImageAnalysisReport::default();
        let value = serde_json::to_value(report).expect("serialize report");
        assert_eq!(
            value["schema"]["version"],
            crate::image_analysis::REPORT_SCHEMA_VERSION
        );
        assert_eq!(value["complete"], false);
    }
}
