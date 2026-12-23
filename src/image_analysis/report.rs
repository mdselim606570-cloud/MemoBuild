use std::fs;
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::image_analysis::error::{ImageAnalysisError, ImageAnalysisErrorKind};
use crate::image_analysis::{
    ImageAnalysisReport, MeasurementStatus, ReportSchema, REPORT_SCHEMA_VERSION,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasteFinding {
    pub kind: String,
    pub estimated_bytes: Option<u64>,
    pub status: MeasurementStatus,
    pub evidence: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recommendation {
    pub id: String,
    pub title: String,
    pub reason: String,
    pub evidence: Vec<String>,
}

pub fn build_report() -> ImageAnalysisReport {
    ImageAnalysisReport {
        schema: ReportSchema {
            version: REPORT_SCHEMA_VERSION.to_string(),
        },
        complete: false,
        omissions: vec!["analysis_pipeline_not_implemented".to_string()],
        image: None,
        verification: None,
        size_profile: None,
        largest_files: None,
        waste: Some(Vec::new()),
        recommendations: Some(Vec::new()),
        duplicate_analysis: None,
    }
}

pub fn serialize_report_json(report: &ImageAnalysisReport) -> Result<Vec<u8>, ImageAnalysisError> {
    serde_json::to_vec_pretty(report).map_err(|error| {
        ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::InvalidJson,
            "cannot serialize image analysis report",
            error,
        )
    })
}

pub fn serialize_report_json_line(
    report: &ImageAnalysisReport,
) -> Result<String, ImageAnalysisError> {
    let mut json = serialize_report_json(report)?;
    json.push(b'\n');
    String::from_utf8(json).map_err(|error| {
        ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::InvalidJson,
            "serialized image report is not valid UTF-8",
            error,
        )
    })
}

pub fn write_report_atomic(
    report: &ImageAnalysisReport,
    output_path: &Path,
) -> Result<(), ImageAnalysisError> {
    let parent = output_path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = output_path.file_name().ok_or_else(|| {
        ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::Io,
            "invalid report output path",
            output_path.display(),
        )
    })?;
    let temp_name = format!(
        ".{}.{}.tmp",
        file_name.to_string_lossy(),
        std::process::id()
    );
    let temp_path = parent.join(temp_name);

    let mut temp_file = match fs::File::create(&temp_path) {
        Ok(file) => file,
        Err(error) => {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::Io,
                "cannot create report temporary file",
                format!("{}: {error}", output_path.display()),
            ));
        }
    };

    let json = serialize_report_json(report)?;
    if let Err(error) = temp_file.write_all(&json) {
        let _ = fs::remove_file(&temp_path);
        return Err(ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::Io,
            "cannot write report temporary file",
            format!("{}: {error}", output_path.display()),
        ));
    }
    if let Err(error) = temp_file.sync_all() {
        let _ = fs::remove_file(&temp_path);
        return Err(ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::Io,
            "cannot sync report temporary file",
            format!("{}: {error}", output_path.display()),
        ));
    }
    drop(temp_file);

    if let Err(error) = fs::rename(&temp_path, output_path) {
        let _ = fs::remove_file(&temp_path);
        return Err(ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::Io,
            "cannot atomically replace report output",
            format!("{}: {error}", output_path.display()),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_analysis::MeasurementStatus;
    use tempfile::tempdir;

    #[test]
    fn serialized_report_is_deterministic_and_versioned() {
        let report = build_report();
        let first = serialize_report_json_line(&report).expect("serialize");
        let second = serialize_report_json_line(&report).expect("serialize");
        assert_eq!(first, second);
        assert!(first.contains("memobuild.image-report/v1"));
        assert!(!first.contains("\u{1b}"));
    }

    #[test]
    fn unavailable_values_remain_explicit() {
        let finding = WasteFinding {
            kind: "unknown-runtime-usage".to_string(),
            estimated_bytes: None,
            status: MeasurementStatus::Unavailable,
            evidence: vec!["no runtime usage source".to_string()],
            reason: "static inspection cannot infer runtime usage".to_string(),
        };
        let mut report = build_report();
        report.waste = Some(vec![finding]);
        let json = serialize_report_json(&report).expect("serialize");
        let value: serde_json::Value = serde_json::from_slice(&json).expect("parse");
        assert_eq!(
            value["waste"][0]["estimated_bytes"],
            serde_json::Value::Null
        );
        assert_eq!(value["waste"][0]["status"], "unavailable");
    }

    #[test]
    fn atomic_output_writes_parseable_json() {
        let temp = tempdir().expect("tempdir");
        let path = temp.path().join("report.json");
        write_report_atomic(&build_report(), &path).expect("write");
        let bytes = fs::read(&path).expect("read");
        let _: serde_json::Value = serde_json::from_slice(&bytes).expect("parse");
        assert!(!path.with_file_name(".report.json.tmp").exists());
    }

    #[test]
    fn unwritable_output_path_returns_io_error() {
        let temp = tempdir().expect("tempdir");
        let path = temp.path().join("missing").join("report.json");
        let error = write_report_atomic(&build_report(), &path).expect_err("invalid path");
        assert_eq!(error.kind, ImageAnalysisErrorKind::Io);
    }

    #[test]
    fn golden_reports_are_parseable_and_optional_fields_compatible() {
        for fixture in [
            "tests/golden/image_report_single.json",
            "tests/golden/image_report_multi_whiteout.json",
        ] {
            let bytes = fs::read(fixture).expect("fixture");
            let report: serde_json::Value =
                serde_json::from_slice(&bytes).expect("parse golden report");
            assert_eq!(report["schema"]["version"], "memobuild.image-report/v1");
        }

        let legacy =
            br#"{"schema":{"version":"memobuild.image-report/v1"},"complete":true,"omissions":[]}"#;
        let report: ImageAnalysisReport =
            serde_json::from_slice(legacy).expect("optional fields compatible");
        assert!(report.image.is_none());
        assert!(report.verification.is_none());
        assert!(report.size_profile.is_none());
    }
}
