use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::image_analysis::config::AnalysisLimits;
use crate::image_analysis::error::{ImageAnalysisError, ImageAnalysisErrorKind};
use crate::image_analysis::filesystem::{
    apply_whiteouts, build_layer_changes, LayerChange, WhiteoutReport,
};
use crate::image_analysis::layer::{LayerTarEntry, LayerTarReadReport};
use crate::image_analysis::EntryKind;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisibleEntry {
    pub source_layer: usize,
    pub entry: LayerTarEntry,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedFilesystem {
    visible: BTreeMap<String, VisibleEntry>,
    changes: Vec<LayerChange>,
    whiteouts: Vec<WhiteoutReport>,
}

impl MergedFilesystem {
    pub fn get(&self, path: &str) -> Option<&VisibleEntry> {
        self.visible.get(path)
    }

    pub fn entries(&self) -> impl Iterator<Item = (&str, &VisibleEntry)> {
        self.visible
            .iter()
            .map(|(path, entry)| (path.as_str(), entry))
    }

    pub fn visible_entry_count(&self) -> usize {
        self.visible.len()
    }

    pub fn changes(&self) -> &[LayerChange] {
        &self.changes
    }

    pub fn whiteout_reports(&self) -> &[WhiteoutReport] {
        &self.whiteouts
    }

    pub fn largest_regular_files(&self, limit: usize) -> Vec<(&str, &VisibleEntry)> {
        let mut files = self
            .visible
            .iter()
            .filter(|(_, visible)| visible.entry.kind == EntryKind::RegularFile)
            .map(|(path, visible)| (path.as_str(), visible))
            .collect::<Vec<_>>();

        files.sort_by(|(left_path, left), (right_path, right)| {
            right
                .entry
                .declared_size_bytes
                .cmp(&left.entry.declared_size_bytes)
                .then_with(|| left_path.cmp(right_path))
        });
        files.truncate(limit);
        files
    }

    fn insert_visible(
        visible: &mut BTreeMap<String, VisibleEntry>,
        layer_index: usize,
        entry: LayerTarEntry,
        limits: &AnalysisLimits,
    ) -> Result<(), ImageAnalysisError> {
        let path = entry.path.as_str().to_string();

        if let Some((ancestor_path, _)) = visible
            .iter()
            .find(|(candidate, visible)| {
                candidate.as_str() != path.as_str()
                    && path
                        .strip_prefix(candidate.as_str())
                        .is_some_and(|suffix| suffix.starts_with('/'))
                    && visible.entry.kind != EntryKind::Directory
            })
            .map(|(candidate, visible)| (candidate.clone(), visible.clone()))
        {
            visible.remove(&ancestor_path);
        }

        if let Some(previous) = visible.get(&path) {
            if previous.entry.kind != entry.kind {
                if previous.entry.kind == EntryKind::Directory && entry.kind != EntryKind::Directory
                {
                    let descendants = visible
                        .keys()
                        .filter(|candidate| {
                            candidate
                                .strip_prefix(path.as_str())
                                .is_some_and(|suffix| suffix.starts_with('/'))
                        })
                        .cloned()
                        .collect::<Vec<_>>();
                    for descendant in descendants {
                        visible.remove(&descendant);
                    }
                }
            }
        }

        if entry.kind != EntryKind::Directory {
            let descendants = visible
                .keys()
                .filter(|candidate| {
                    candidate
                        .strip_prefix(path.as_str())
                        .is_some_and(|suffix| suffix.starts_with('/'))
                })
                .cloned()
                .collect::<Vec<_>>();
            for descendant in descendants {
                visible.remove(&descendant);
            }
        }

        visible.insert(
            path,
            VisibleEntry {
                source_layer: layer_index,
                entry,
            },
        );

        if visible.len() > limits.max_total_entries {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::ResourceLimitExceeded,
                "merged filesystem exceeds the total-entry limit",
                format!("layer={layer_index}; limit={}", limits.max_total_entries),
            ));
        }
        Ok(())
    }
}

pub fn merge_layer_reports(
    reports: &[LayerTarReadReport],
    limits: &AnalysisLimits,
) -> Result<MergedFilesystem, ImageAnalysisError> {
    limits.checked()?;
    let mut visible_entries = BTreeMap::<String, VisibleEntry>::new();
    let mut changes = Vec::new();
    let mut whiteouts = Vec::new();

    for report in reports {
        if report.layer_index >= limits.max_layers {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::ResourceLimitExceeded,
                "layer index exceeds the configured layer limit",
                format!("layer={}; limit={}", report.layer_index, limits.max_layers),
            ));
        }

        let mut visible_for_whiteouts = visible_entries
            .iter()
            .map(|(path, visible)| (path.clone(), visible.entry.clone()))
            .collect::<BTreeMap<_, _>>();
        let (ordinary_entries, layer_whiteouts) = apply_whiteouts(
            report.layer_index,
            &report.entries,
            &mut visible_for_whiteouts,
            limits,
        )?;
        whiteouts.extend(layer_whiteouts);

        for path in visible_entries
            .keys()
            .filter(|path| !visible_for_whiteouts.contains_key(*path))
            .cloned()
            .collect::<Vec<_>>()
        {
            visible_entries.remove(&path);
        }

        let previous = visible_entries
            .iter()
            .map(|(path, visible)| (path.clone(), visible.entry.clone()))
            .collect::<BTreeMap<_, _>>();
        let layer_changes =
            build_layer_changes(report.layer_index, &ordinary_entries, &previous, limits)?;
        changes.extend(layer_changes);

        for entry in ordinary_entries {
            MergedFilesystem::insert_visible(
                &mut visible_entries,
                report.layer_index,
                entry,
                limits,
            )?;
        }
    }

    Ok(MergedFilesystem {
        visible: visible_entries,
        changes,
        whiteouts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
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
        LayerTarReadReport {
            layer_index,
            regular_file_payload_bytes: entries
                .iter()
                .filter(|entry| entry.kind == EntryKind::RegularFile)
                .map(|entry| entry.declared_size_bytes)
                .sum(),
            total_declared_entry_bytes: entries.iter().map(|entry| entry.declared_size_bytes).sum(),
            entries,
            duplicate_hash_skipped_entries: 0,
            duplicate_hash_skipped_bytes: 0,
        }
    }

    #[test]
    fn merges_multi_layer_in_manifest_order() {
        let reports = vec![
            report(0, vec![entry("bin/tool", EntryKind::RegularFile, 10)]),
            report(1, vec![entry("bin/tool", EntryKind::RegularFile, 20)]),
        ];
        let merged = merge_layer_reports(&reports, &AnalysisLimits::default()).expect("merge");

        assert_eq!(merged.visible_entry_count(), 1);
        assert_eq!(merged.get("bin/tool").unwrap().source_layer, 1);
        assert_eq!(merged.changes().len(), 2);
    }

    #[test]
    fn applies_whiteout_then_readd_sequence() {
        let reports = vec![
            report(0, vec![entry("app/gone", EntryKind::RegularFile, 5)]),
            report(1, vec![entry("app/.wh.gone", EntryKind::RegularFile, 0)]),
            report(2, vec![entry("app/gone", EntryKind::RegularFile, 7)]),
        ];
        let merged = merge_layer_reports(&reports, &AnalysisLimits::default()).expect("merge");

        assert!(merged.get("app/gone").is_some());
        assert_eq!(merged.get("app/gone").unwrap().source_layer, 2);
        assert_eq!(merged.whiteout_reports().len(), 1);
    }

    #[test]
    fn handles_directory_file_conflict() {
        let reports = vec![
            report(
                0,
                vec![
                    entry("app", EntryKind::Directory, 0),
                    entry("app/old", EntryKind::RegularFile, 5),
                ],
            ),
            report(1, vec![entry("app", EntryKind::RegularFile, 9)]),
        ];
        let merged = merge_layer_reports(&reports, &AnalysisLimits::default()).expect("merge");

        assert_eq!(
            merged.get("app").unwrap().entry.kind,
            EntryKind::RegularFile
        );
        assert!(merged.get("app/old").is_none());
    }

    #[test]
    fn empty_layer_preserves_visible_state_and_is_deterministic() {
        let reports = vec![
            report(0, vec![entry("z", EntryKind::RegularFile, 1)]),
            report(1, vec![]),
        ];
        let first = merge_layer_reports(&reports, &AnalysisLimits::default()).expect("merge");
        let second = merge_layer_reports(&reports, &AnalysisLimits::default()).expect("merge");

        assert_eq!(first, second);
        let paths = first.entries().map(|(path, _)| path).collect::<Vec<_>>();
        assert_eq!(paths, vec!["z"]);
    }

    #[test]
    fn largest_regular_files_are_bounded_and_deterministically_sorted() {
        let reports = vec![report(
            0,
            vec![
                entry("small", EntryKind::RegularFile, 2),
                entry("large-a", EntryKind::RegularFile, 9),
                entry("large-b", EntryKind::RegularFile, 9),
            ],
        )];
        let merged = merge_layer_reports(&reports, &AnalysisLimits::default()).expect("merge");
        let largest = merged.largest_regular_files(2);

        assert_eq!(largest.len(), 2);
        assert_eq!(largest[0].0, "large-a");
        assert_eq!(largest[1].0, "large-b");
    }
}
