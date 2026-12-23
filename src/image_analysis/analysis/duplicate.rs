use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::image_analysis::config::AnalysisLimits;
use crate::image_analysis::error::{ImageAnalysisError, ImageAnalysisErrorKind};
use crate::image_analysis::layer::LayerTarReadReport;
use crate::image_analysis::{Digest, EntryKind};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateLocation {
    pub path: String,
    pub source_layer: usize,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateContentGroup {
    pub digest: Digest,
    pub size_bytes: u64,
    pub locations: Vec<DuplicateLocation>,
    pub within_layer: bool,
    pub cross_layer: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DuplicateAnalysis {
    pub enabled: bool,
    pub groups: Vec<DuplicateContentGroup>,
    pub hashed_bytes: u64,
    pub skipped_entries: u64,
    pub skipped_bytes: u64,
    pub hash_budget_exhausted: bool,
}

pub fn detect_duplicates(
    reports: &[LayerTarReadReport],
    limits: &AnalysisLimits,
    enabled: bool,
) -> Result<DuplicateAnalysis, ImageAnalysisError> {
    limits.checked()?;

    if !enabled {
        return Ok(DuplicateAnalysis::default());
    }

    let mut by_digest = BTreeMap::<String, Vec<DuplicateLocation>>::new();
    let mut hashed_bytes = 0_u64;
    let mut skipped_entries = 0_u64;
    let mut skipped_bytes = 0_u64;

    for report in reports {
        if report.layer_index >= limits.max_layers {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::ResourceLimitExceeded,
                "duplicate analysis layer index exceeds the configured limit",
                format!("layer={}; limit={}", report.layer_index, limits.max_layers),
            ));
        }
        hashed_bytes = hashed_bytes
            .checked_add(
                report
                    .regular_file_payload_bytes
                    .saturating_sub(report.duplicate_hash_skipped_bytes),
            )
            .ok_or_else(|| {
                ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::ResourceLimitExceeded,
                    "duplicate hashed-byte count overflow",
                    format!("layer={}", report.layer_index),
                )
            })?;
        skipped_entries = skipped_entries
            .checked_add(report.duplicate_hash_skipped_entries)
            .ok_or_else(|| {
                ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::ResourceLimitExceeded,
                    "duplicate skipped-entry count overflow",
                    format!("layer={}", report.layer_index),
                )
            })?;
        skipped_bytes = skipped_bytes
            .checked_add(report.duplicate_hash_skipped_bytes)
            .ok_or_else(|| {
                ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::ResourceLimitExceeded,
                    "duplicate skipped-byte count overflow",
                    format!("layer={}", report.layer_index),
                )
            })?;

        for entry in &report.entries {
            if entry.kind != EntryKind::RegularFile {
                continue;
            }
            let Some(digest) = &entry.content_digest else {
                continue;
            };
            by_digest
                .entry(digest.to_string())
                .or_default()
                .push(DuplicateLocation {
                    path: entry.path.as_str().to_string(),
                    source_layer: report.layer_index,
                    size_bytes: entry.declared_size_bytes,
                });
        }
    }

    if hashed_bytes > limits.max_duplicate_hash_bytes {
        return Err(ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::ResourceLimitExceeded,
            "duplicate hashed-byte total exceeds the configured limit",
            format!("limit={}", limits.max_duplicate_hash_bytes),
        ));
    }

    let mut groups = Vec::new();
    for (digest_text, mut locations) in by_digest {
        locations.sort_by(|left, right| {
            left.source_layer
                .cmp(&right.source_layer)
                .then_with(|| left.path.cmp(&right.path))
        });
        if locations.len() < 2 {
            continue;
        }

        let mut layer_counts = BTreeMap::<usize, usize>::new();
        for location in &locations {
            *layer_counts.entry(location.source_layer).or_default() += 1;
        }
        let within_layer = layer_counts.values().any(|count| *count >= 2);
        let cross_layer = layer_counts.len() > 1;

        let size_bytes = locations
            .first()
            .map(|location| location.size_bytes)
            .unwrap_or(0);
        let digest = Digest::parse(&digest_text)?;
        groups.push(DuplicateContentGroup {
            digest,
            size_bytes,
            locations,
            within_layer,
            cross_layer,
        });
    }
    groups.sort_by(|left, right| {
        right
            .size_bytes
            .cmp(&left.size_bytes)
            .then_with(|| left.digest.to_string().cmp(&right.digest.to_string()))
    });

    let hash_budget_exhausted = skipped_entries > 0;
    Ok(DuplicateAnalysis {
        enabled: true,
        groups,
        hashed_bytes,
        skipped_entries,
        skipped_bytes,
        hash_budget_exhausted,
    })
}

#[cfg(test)]
mod tests {
    use sha2::Digest as _;

    use super::*;
    use crate::image_analysis::{ArchivePath, EntryKind, LayerTarEntry};

    fn entry(path: &str, content: &[u8], size: u64) -> LayerTarEntry {
        let digest = if content.is_empty() {
            Some(Digest::sha256("0".repeat(64)).expect("digest"))
        } else {
            let mut hasher = sha2::Sha256::new();
            sha2::Digest::update(&mut hasher, content);
            Some(Digest::sha256(format!("{:x}", sha2::Digest::finalize(hasher))).expect("digest"))
        };
        LayerTarEntry {
            path: ArchivePath::parse(path).expect("path"),
            kind: EntryKind::RegularFile,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            link_target: None,
            declared_size_bytes: size,
            content_digest: digest,
        }
    }

    fn report(layer: usize, entries: Vec<LayerTarEntry>) -> LayerTarReadReport {
        LayerTarReadReport {
            layer_index: layer,
            entries,
            regular_file_payload_bytes: 0,
            total_declared_entry_bytes: 0,
            duplicate_hash_skipped_entries: 0,
            duplicate_hash_skipped_bytes: 0,
        }
    }

    #[test]
    fn detects_same_content_at_different_paths_and_layers() {
        let reports = vec![
            report(
                0,
                vec![entry("a.txt", b"same", 4), entry("b.txt", b"same", 4)],
            ),
            report(1, vec![entry("a.txt", b"same", 4)]),
        ];
        let analysis =
            detect_duplicates(&reports, &AnalysisLimits::default(), true).expect("analysis");
        assert_eq!(analysis.groups.len(), 1);
        assert!(analysis.groups[0].within_layer);
        assert!(analysis.groups[0].cross_layer);
    }

    #[test]
    fn filename_with_distinct_bytes_is_not_duplicate() {
        let reports = vec![report(
            0,
            vec![entry("same.txt", b"one", 3), entry("same.txt", b"two", 3)],
        )];
        let analysis =
            detect_duplicates(&reports, &AnalysisLimits::default(), true).expect("analysis");
        assert!(analysis.groups.is_empty());
    }

    #[test]
    fn covers_zero_bytes_and_hash_budget_limitation() {
        let reports = vec![LayerTarReadReport {
            layer_index: 0,
            entries: vec![entry("empty", b"", 0)],
            regular_file_payload_bytes: 0,
            total_declared_entry_bytes: 0,
            duplicate_hash_skipped_entries: 1,
            duplicate_hash_skipped_bytes: 1,
        }];
        let analysis =
            detect_duplicates(&reports, &AnalysisLimits::default(), true).expect("analysis");
        assert!(analysis.groups.is_empty());
        assert!(analysis.hash_budget_exhausted);
        assert_eq!(analysis.skipped_entries, 1);
    }

    #[test]
    fn disabled_analysis_is_explicit() {
        let analysis = detect_duplicates(&[], &AnalysisLimits::default(), false).expect("analysis");
        assert!(!analysis.enabled);
        assert!(analysis.groups.is_empty());
    }
}
