//! Core contracts for source-independent Image Observatory analysis.
//!
//! Verified values and estimate values are distinguished by
//! [`MeasurementStatus`]. Reports must only label byte counts as
//! `Verified` when their source stream was inspected; heuristic waste or
//! runtime usage findings must use `Estimated`, `Unsupported`, or
//! `Unavailable`.

pub mod analysis;
mod config;
mod error;
pub mod filesystem;
pub mod layer;
mod model;
pub mod report;
pub mod service;
pub mod source;

pub use analysis::{
    largest_layers, largest_visible_files, profile_sizes, LargestFileView, LargestLayerView,
    LayerSizeProfile, SizeAccountingStatus, SizeProfile,
};
pub use config::{
    AnalysisLimits, HardCeiling, LimitViolation, HARD_CEILING, MAX_COMPRESSED_BYTES,
    MAX_DUPLICATE_HASH_BYTES, MAX_ENTRIES_PER_LAYER, MAX_LAYERS, MAX_PATH_BYTES,
    MAX_SINGLE_FILE_BYTES, MAX_TOTAL_ENTRIES, MAX_UNCOMPRESSED_BYTES,
};
pub use error::{ImageAnalysisError, ImageAnalysisErrorKind};
pub use filesystem::{build_layer_changes, ChangeKind, LayerChange};
pub use layer::{LayerTarEntry, LayerTarReadReport};
pub use model::{
    ArchivePath, DescriptorVerification, Digest, EntryKind, ImageAnalysisReport,
    ImageAnalysisRequest, ImageDescriptor, ImageManifestModel, ImageSource, ImageSourceSpec,
    ImageVerificationReport, LayerMetadata, LayerVerification, MeasurementStatus, Platform,
    PlatformSpec, ReportSchema, ResolvedImage,
};
pub use report::{
    build_report, serialize_report_json, serialize_report_json_line, write_report_atomic,
    Recommendation, WasteFinding,
};
pub use service::{ImageAnalysisResult, ImageAnalysisService};
pub use source::{OciLayoutDescriptor, OciLayoutIndex, OciLayoutManifest, OciLayoutSource};

pub const REPORT_SCHEMA_VERSION: &str = "memobuild.image-report/v1";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_schema_is_stable() {
        assert_eq!(REPORT_SCHEMA_VERSION, "memobuild.image-report/v1");
    }

    #[test]
    fn public_contracts_have_deterministic_json() {
        let request = ImageAnalysisRequest {
            source: ImageSourceSpec::OciLayout {
                path: "oci-layout".into(),
            },
            platform: Some(PlatformSpec {
                os: "linux".into(),
                architecture: "amd64".into(),
                variant: None,
            }),
            include_file_details: false,
            calculate_duplicates: false,
            calculate_waste: false,
            recommendations: false,
        };

        let value = serde_json::to_value(request).expect("serialize request");
        assert_eq!(value["source"]["type"], "oci_layout");
    }
}
