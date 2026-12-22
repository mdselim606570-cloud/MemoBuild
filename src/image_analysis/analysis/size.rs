use serde::{Deserialize, Serialize};

use crate::image_analysis::config::AnalysisLimits;
use crate::image_analysis::error::{ImageAnalysisError, ImageAnalysisErrorKind};
use crate::image_analysis::filesystem::MergedFilesystem;
use crate::image_analysis::layer::LayerTarReadReport;
use crate::image_analysis::EntryKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SizeAccountingStatus {
    Verified,
    Estimated,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerSizeProfile {
    pub layer_index: usize,
    pub compressed_bytes: u64,
    pub compressed_status: SizeAccountingStatus,
    pub uncompressed_tar_bytes: u64,
    pub uncompressed_status: SizeAccountingStatus,
    pub regular_file_payload_bytes: u64,
    pub regular_file_payload_status: SizeAccountingStatus,
    pub declared_metadata_bytes: u64,
    pub metadata_status: SizeAccountingStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SizeProfile {
    pub compressed_bytes: u64,
    pub uncompressed_tar_bytes: u64,
    pub regular_file_payload_bytes: u64,
    pub visible_filesystem_bytes: u64,
    pub metadata_bytes: u64,
    pub metadata_status: SizeAccountingStatus,
    pub per_layer: Vec<LayerSizeProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargestFileView {
    pub path: String,
    pub source_layer: usize,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargestLayerView {
    pub layer_index: usize,
    pub compressed_bytes: u64,
    pub uncompressed_tar_bytes: u64,
}

pub fn largest_visible_files(
    merged: &MergedFilesystem,
    top_n: usize,
    path_prefix: Option<&str>,
    limits: &AnalysisLimits,
) -> Result<Vec<LargestFileView>, ImageAnalysisError> {
    limits.checked()?;
    if top_n > limits.max_total_entries {
        return Err(ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::ResourceLimitExceeded,
            "largest-file view exceeds the total-entry limit",
            format!("top_n={top_n}; limit={}", limits.max_total_entries),
        ));
    }

    let mut files = merged
        .entries()
        .filter(|(path, visible)| {
            visible.entry.kind == EntryKind::RegularFile && path_matches_prefix(path, path_prefix)
        })
        .map(|(path, visible)| LargestFileView {
            path: path.to_string(),
            source_layer: visible.source_layer,
            size_bytes: visible.entry.declared_size_bytes,
        })
        .collect::<Vec<_>>();

    files.sort_by(|left, right| {
        right
            .size_bytes
            .cmp(&left.size_bytes)
            .then_with(|| left.path.cmp(&right.path))
    });
    files.truncate(top_n);
    Ok(files)
}

pub fn largest_layers(
    profile: &SizeProfile,
    top_n: usize,
    by_uncompressed: bool,
    limits: &AnalysisLimits,
) -> Result<Vec<LargestLayerView>, ImageAnalysisError> {
    limits.checked()?;
    if top_n > limits.max_layers {
        return Err(ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::ResourceLimitExceeded,
            "largest-layer view exceeds the layer limit",
            format!("top_n={top_n}; limit={}", limits.max_layers),
        ));
    }

    let mut layers = profile
        .per_layer
        .iter()
        .map(|layer| LargestLayerView {
            layer_index: layer.layer_index,
            compressed_bytes: layer.compressed_bytes,
            uncompressed_tar_bytes: layer.uncompressed_tar_bytes,
        })
        .collect::<Vec<_>>();

    layers.sort_by(|left, right| {
        if by_uncompressed {
            right
                .uncompressed_tar_bytes
                .cmp(&left.uncompressed_tar_bytes)
                .then_with(|| {
                    right
                        .compressed_bytes
                        .cmp(&left.compressed_bytes)
                        .then_with(|| left.layer_index.cmp(&right.layer_index))
                })
        } else {
            right
                .compressed_bytes
                .cmp(&left.compressed_bytes)
                .then_with(|| {
                    right
                        .uncompressed_tar_bytes
                        .cmp(&left.uncompressed_tar_bytes)
                        .then_with(|| left.layer_index.cmp(&right.layer_index))
                })
        }
    });
    layers.truncate(top_n);
    Ok(layers)
}

fn path_matches_prefix(path: &str, prefix: Option<&str>) -> bool {
    match prefix {
        None => true,
        Some(prefix) if prefix.is_empty() => true,
        Some(prefix) => path == prefix || path.starts_with(&format!("{prefix}/")),
    }
}

pub fn profile_sizes(
    layer_reports: &[LayerTarReadReport],
    compressed_sizes: &[u64],
    uncompressed_sizes: &[u64],
    merged: &MergedFilesystem,
    limits: &AnalysisLimits,
) -> Result<SizeProfile, ImageAnalysisError> {
    limits.checked()?;
    if compressed_sizes.len() != layer_reports.len()
        || uncompressed_sizes.len() != layer_reports.len()
    {
        return Err(ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::InvalidOciLayout,
            "size profile arrays must align with layer reports",
            format!(
                "layers={}, compressed={}, uncompressed={}",
                layer_reports.len(),
                compressed_sizes.len(),
                uncompressed_sizes.len()
            ),
        ));
    }

    let mut per_layer = Vec::with_capacity(layer_reports.len());
    let mut compressed_total = 0_u64;
    let mut uncompressed_total = 0_u64;
    let mut payload_total = 0_u64;

    for (index, report) in layer_reports.iter().enumerate() {
        if report.layer_index >= limits.max_layers {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::ResourceLimitExceeded,
                "size profile layer index exceeds the configured limit",
                format!("layer={}; limit={}", report.layer_index, limits.max_layers),
            ));
        }

        compressed_total = checked_add(
            compressed_total,
            compressed_sizes[index],
            "compressed image size",
        )?;
        uncompressed_total = checked_add(
            uncompressed_total,
            uncompressed_sizes[index],
            "uncompressed image size",
        )?;
        payload_total = checked_add(
            payload_total,
            report.regular_file_payload_bytes,
            "regular-file payload size",
        )?;

        per_layer.push(LayerSizeProfile {
            layer_index: report.layer_index,
            compressed_bytes: compressed_sizes[index],
            compressed_status: SizeAccountingStatus::Verified,
            uncompressed_tar_bytes: uncompressed_sizes[index],
            uncompressed_status: if uncompressed_sizes[index] == 0
                && report.total_declared_entry_bytes > 0
            {
                SizeAccountingStatus::Unsupported
            } else {
                SizeAccountingStatus::Verified
            },
            regular_file_payload_bytes: report.regular_file_payload_bytes,
            regular_file_payload_status: SizeAccountingStatus::Verified,
            declared_metadata_bytes: 0,
            metadata_status: SizeAccountingStatus::Unsupported,
        });
    }

    let visible_filesystem_bytes = merged.entries().try_fold(0_u64, |total, (_, visible)| {
        let payload = match visible.entry.kind {
            EntryKind::RegularFile => visible.entry.declared_size_bytes,
            _ => 0,
        };
        checked_add(total, payload, "visible filesystem size")
    })?;

    Ok(SizeProfile {
        compressed_bytes: compressed_total,
        uncompressed_tar_bytes: uncompressed_total,
        regular_file_payload_bytes: payload_total,
        visible_filesystem_bytes,
        metadata_bytes: 0,
        metadata_status: SizeAccountingStatus::Unsupported,
        per_layer,
    })
}

fn checked_add(left: u64, right: u64, measurement: &str) -> Result<u64, ImageAnalysisError> {
    left.checked_add(right).ok_or_else(|| {
        ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::ResourceLimitExceeded,
            "size accumulation overflow",
            measurement,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_analysis::filesystem::merge_layer_reports;
    use crate::image_analysis::layer::{LayerTarEntry, LayerTarReadReport};
    use crate::image_analysis::ArchivePath;

    fn entry(path: &str, kind: EntryKind, size: u64) -> LayerTarEntry {
        LayerTarEntry {
            path: ArchivePath::parse(path).expect("safe test path"),
            kind,
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            link_target: None,
            declared_size_bytes: size,
            content_digest: None,
        }
    }

    fn report(layer_index: usize, entries: Vec<LayerTarEntry>) -> LayerTarReadReport {
        let regular_file_payload_bytes = entries
            .iter()
            .filter(|entry| entry.kind == EntryKind::RegularFile)
            .map(|entry| entry.declared_size_bytes)
            .sum();
        let total_declared_entry_bytes =
            entries.iter().map(|entry| entry.declared_size_bytes).sum();
        LayerTarReadReport {
            layer_index,
            entries,
            regular_file_payload_bytes,
            total_declared_entry_bytes,
            duplicate_hash_skipped_entries: 0,
            duplicate_hash_skipped_bytes: 0,
        }
    }

    #[test]
    fn profiles_one_and_multi_layer_totals_separately() {
        let reports = vec![
            report(
                0,
                vec![
                    entry("small", EntryKind::RegularFile, 10),
                    entry("directory", EntryKind::Directory, 0),
                    entry("link", EntryKind::Symlink, 0),
                ],
            ),
            report(1, vec![entry("large", EntryKind::RegularFile, 50)]),
        ];
        let merged = merge_layer_reports(&reports, &AnalysisLimits::default()).expect("merge");
        let profile = profile_sizes(
            &reports,
            &[100, 200],
            &[150, 300],
            &merged,
            &AnalysisLimits::default(),
        )
        .expect("profile");

        assert_eq!(profile.compressed_bytes, 300);
        assert_eq!(profile.uncompressed_tar_bytes, 450);
        assert_eq!(profile.regular_file_payload_bytes, 60);
        assert_eq!(profile.visible_filesystem_bytes, 60);
        assert_eq!(profile.metadata_status, SizeAccountingStatus::Unsupported);
        assert_eq!(profile.per_layer.len(), 2);
    }

    #[test]
    fn empty_layer_reconciles_to_zero() {
        let reports = vec![report(0, vec![])];
        let merged = merge_layer_reports(&reports, &AnalysisLimits::default()).expect("merge");
        let profile = profile_sizes(&reports, &[0], &[0], &merged, &AnalysisLimits::default())
            .expect("profile");

        assert_eq!(profile.compressed_bytes, 0);
        assert_eq!(profile.uncompressed_tar_bytes, 0);
        assert_eq!(profile.visible_filesystem_bytes, 0);
    }

    #[test]
    fn replaced_and_deleted_files_only_affect_visible_total() {
        let reports = vec![
            report(0, vec![entry("replace", EntryKind::RegularFile, 100)]),
            report(1, vec![entry("replace", EntryKind::RegularFile, 20)]),
            report(2, vec![entry(".wh.replace", EntryKind::RegularFile, 0)]),
        ];
        let merged = merge_layer_reports(&reports, &AnalysisLimits::default()).expect("merge");
        let profile = profile_sizes(
            &reports,
            &[100, 100, 100],
            &[100, 100, 100],
            &merged,
            &AnalysisLimits::default(),
        )
        .expect("profile");

        assert_eq!(profile.regular_file_payload_bytes, 120);
        assert_eq!(profile.visible_filesystem_bytes, 0);
    }

    #[test]
    fn rejects_misaligned_size_arrays() {
        let reports = vec![report(0, vec![])];
        let merged = merge_layer_reports(&reports, &AnalysisLimits::default()).expect("merge");
        let error = profile_sizes(&reports, &[], &[0], &merged, &AnalysisLimits::default())
            .expect_err("misaligned");
        assert_eq!(error.kind, ImageAnalysisErrorKind::InvalidOciLayout);
    }

    #[test]
    fn rejects_overflow_safe_accumulation() {
        let reports = vec![report(0, vec![]), report(1, vec![])];
        let merged = merge_layer_reports(&reports, &AnalysisLimits::default()).expect("merge");
        let error = profile_sizes(
            &reports,
            &[u64::MAX, 1],
            &[u64::MAX, 1],
            &merged,
            &AnalysisLimits::default(),
        )
        .expect_err("overflow");
        assert_eq!(error.kind, ImageAnalysisErrorKind::ResourceLimitExceeded);
    }

    #[test]
    fn ranks_visible_files_deterministically_with_prefix_filter() {
        let reports = vec![report(
            0,
            vec![
                entry("usr/a", EntryKind::RegularFile, 9),
                entry("usr/b", EntryKind::RegularFile, 9),
                entry("usr/empty", EntryKind::RegularFile, 0),
                entry("var/log.txt", EntryKind::RegularFile, 100),
                entry("usr/directory", EntryKind::Directory, 100),
            ],
        )];
        let merged = merge_layer_reports(&reports, &AnalysisLimits::default()).expect("merge");
        let all =
            largest_visible_files(&merged, 10, None, &AnalysisLimits::default()).expect("rank");
        let usr = largest_visible_files(&merged, 10, Some("usr"), &AnalysisLimits::default())
            .expect("rank");

        assert_eq!(all[0].path, "var/log.txt");
        assert_eq!(usr.len(), 3);
        assert_eq!(usr[0].path, "usr/a");
        assert_eq!(usr[1].path, "usr/b");
        assert_eq!(usr[2].path, "usr/empty");
    }

    #[test]
    fn top_n_zero_and_boundary_are_stable() {
        let reports = vec![report(0, vec![entry("one", EntryKind::RegularFile, 1)])];
        let merged = merge_layer_reports(&reports, &AnalysisLimits::default()).expect("merge");
        assert!(
            largest_visible_files(&merged, 0, None, &AnalysisLimits::default(),)
                .expect("zero")
                .is_empty()
        );
        assert_eq!(
            largest_visible_files(&merged, usize::MAX, None, &AnalysisLimits::default(),)
                .expect_err("too large")
                .kind,
            ImageAnalysisErrorKind::ResourceLimitExceeded
        );
    }

    #[test]
    fn ranks_layers_by_compressed_and_uncompressed_with_ties() {
        let reports = vec![report(0, vec![]), report(1, vec![]), report(2, vec![])];
        let merged = merge_layer_reports(&reports, &AnalysisLimits::default()).expect("merge");
        let profile = profile_sizes(
            &reports,
            &[50, 100, 100],
            &[200, 300, 300],
            &merged,
            &AnalysisLimits::default(),
        )
        .expect("profile");

        let compressed =
            largest_layers(&profile, 3, false, &AnalysisLimits::default()).expect("rank");
        assert_eq!(compressed[0].layer_index, 1);
        assert_eq!(compressed[1].layer_index, 2);
        assert_eq!(compressed[2].layer_index, 0);

        let uncompressed =
            largest_layers(&profile, 2, true, &AnalysisLimits::default()).expect("rank");
        assert_eq!(uncompressed[0].layer_index, 1);
        assert_eq!(uncompressed[1].layer_index, 2);
    }
}
