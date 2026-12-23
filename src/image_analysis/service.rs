use crate::image_analysis::filesystem::{merge_layer_reports, MergedFilesystem};
use crate::image_analysis::source::OciLayoutSource;
use crate::image_analysis::{
    profile_sizes, AnalysisLimits, ImageAnalysisError, ImageAnalysisReport, ImageAnalysisRequest,
    ImageManifestModel, ImageVerificationReport, PlatformSpec, ResolvedImage,
};
use std::path::Path;

pub struct ImageAnalysisService;

#[derive(Debug, Clone)]
pub struct ImageAnalysisResult {
    pub verification: ImageVerificationReport,
    pub report: ImageAnalysisReport,
    pub merged: MergedFilesystem,
}

impl ImageAnalysisService {
    pub fn analyze(
        source_path: &Path,
        platform: Option<PlatformSpec>,
        limits: &AnalysisLimits,
        calculate_duplicates: bool,
        include_file_details: bool,
    ) -> Result<ImageAnalysisResult, ImageAnalysisError> {
        limits.checked()?;
        let source = OciLayoutSource::open(source_path)?;
        let request = ImageAnalysisRequest {
            source: crate::image_analysis::ImageSourceSpec::OciLayout {
                path: source_path.to_path_buf(),
            },
            platform,
            include_file_details,
            calculate_duplicates,
            calculate_waste: false,
            recommendations: false,
        };
        let index = source.load_index()?;
        let selected = index.resolve_platform(request.platform.as_ref())?;
        let resolved_platform =
            selected
                .platform
                .clone()
                .unwrap_or_else(|| crate::image_analysis::Platform {
                    os: "linux".to_string(),
                    architecture: "unknown".to_string(),
                    variant: None,
                });
        let manifest = source.load_manifest(&selected)?;
        let verification = source.verify_image(&selected)?;
        let mut layer_reports = Vec::new();
        for (index, layer) in manifest.layers.iter().enumerate() {
            let report = source.read_layer_entries(layer, index, limits, calculate_duplicates)?;
            layer_reports.push(report);
        }

        let merged = merge_layer_reports(&layer_reports, limits)?;
        let compressed_sizes = manifest
            .layers
            .iter()
            .map(|layer| layer.image_descriptor.size)
            .collect::<Vec<_>>();
        let uncompressed_sizes = verification
            .layers
            .iter()
            .map(|layer| layer.uncompressed_size_bytes.unwrap_or(0))
            .collect::<Vec<_>>();
        let size_profile = profile_sizes(
            &layer_reports,
            &compressed_sizes,
            &uncompressed_sizes,
            &merged,
            limits,
        )?;
        let mut report = crate::image_analysis::build_report();
        report.complete = true;
        report.omissions.clear();
        report.image = Some(ResolvedImage {
            manifest: ImageManifestModel {
                config: manifest.config.image_descriptor.clone(),
                layers: manifest
                    .layers
                    .iter()
                    .map(|layer| layer.image_descriptor.clone())
                    .collect(),
            },
            platform: resolved_platform,
        });
        report.verification = Some(verification.clone());
        report.size_profile = Some(size_profile);
        if calculate_duplicates {
            report
                .omissions
                .push("duplicate_analysis_not_available".to_string());
        }

        Ok(ImageAnalysisResult {
            verification,
            report,
            merged,
        })
    }
}
