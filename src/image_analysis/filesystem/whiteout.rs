use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::image_analysis::config::AnalysisLimits;
use crate::image_analysis::error::{ImageAnalysisError, ImageAnalysisErrorKind};
use crate::image_analysis::layer::LayerTarEntry;

const OCI_OPAQUE_MARKER: &str = ".wh..wh..opq";
const OCI_WHITEOUT_PREFIX: &str = ".wh.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WhiteoutAction {
    DeletePath,
    DeleteTree,
    OpaqueDirectory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhiteoutReport {
    pub layer_index: usize,
    pub action: WhiteoutAction,
    pub marker_path: String,
    pub affected_paths: Vec<String>,
}

pub fn apply_whiteouts(
    layer_index: usize,
    entries: &[LayerTarEntry],
    visible: &mut BTreeMap<String, LayerTarEntry>,
    limits: &AnalysisLimits,
) -> Result<(Vec<LayerTarEntry>, Vec<WhiteoutReport>), ImageAnalysisError> {
    limits.checked()?;
    if entries.len() > limits.max_entries_per_layer {
        return Err(ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::ResourceLimitExceeded,
            "whiteout entry count exceeds the per-layer limit",
            format!(
                "layer={layer_index}; limit={}",
                limits.max_entries_per_layer
            ),
        ));
    }

    let mut ordinary_entries = Vec::new();
    let mut reports = Vec::new();

    for entry in entries {
        let path = entry.path.as_str();
        let marker = path.rsplit('/').next().unwrap_or(path);

        if marker == OCI_OPAQUE_MARKER {
            let directory = path
                .strip_suffix(OCI_OPAQUE_MARKER)
                .and_then(|prefix| prefix.strip_suffix('/'))
                .unwrap_or("");

            let affected = existing_descendants(visible, directory);
            for affected_path in &affected {
                visible.remove(affected_path);
            }

            reports.push(WhiteoutReport {
                layer_index,
                action: WhiteoutAction::OpaqueDirectory,
                marker_path: path.to_string(),
                affected_paths: affected,
            });
            continue;
        }

        if let Some(deleted_name) = marker.strip_prefix(OCI_WHITEOUT_PREFIX) {
            if deleted_name.is_empty() {
                return Err(ImageAnalysisError::new(
                    ImageAnalysisErrorKind::UnsafeArchivePath,
                    "OCI whiteout marker has an empty deleted name",
                ));
            }

            let parent = path
                .rsplit_once('/')
                .map(|(parent, _)| parent)
                .unwrap_or("");
            let deleted_path = if parent.is_empty() {
                deleted_name.to_string()
            } else {
                format!("{parent}/{deleted_name}")
            };

            let mut affected = Vec::new();
            if visible.contains_key(&deleted_path) {
                affected.push(deleted_path.clone());
            }
            for descendant in visible
                .keys()
                .filter(|candidate| is_descendant(candidate, &deleted_path))
                .cloned()
                .collect::<Vec<_>>()
            {
                affected.push(descendant.clone());
                visible.remove(&descendant);
            }
            visible.remove(&deleted_path);

            let action = if affected
                .iter()
                .any(|affected_path| affected_path != &deleted_path)
            {
                WhiteoutAction::DeleteTree
            } else {
                WhiteoutAction::DeletePath
            };

            reports.push(WhiteoutReport {
                layer_index,
                action,
                marker_path: path.to_string(),
                affected_paths: affected,
            });
            continue;
        }

        ordinary_entries.push(entry.clone());
    }

    let mut max_total_entries = visible.len();
    max_total_entries = max_total_entries.saturating_add(ordinary_entries.len());
    if max_total_entries > limits.max_total_entries {
        return Err(ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::ResourceLimitExceeded,
            "whiteout application would exceed the total-entry limit",
            format!("layer={layer_index}; limit={}", limits.max_total_entries),
        ));
    }

    Ok((ordinary_entries, reports))
}

fn existing_descendants(visible: &BTreeMap<String, LayerTarEntry>, directory: &str) -> Vec<String> {
    visible
        .keys()
        .filter(|candidate| {
            if directory.is_empty() {
                true
            } else {
                is_descendant(candidate, directory)
            }
        })
        .cloned()
        .collect()
}

fn is_descendant(candidate: &str, parent: &str) -> bool {
    candidate
        .strip_prefix(parent)
        .is_some_and(|suffix| suffix.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_analysis::ArchivePath;
    use crate::image_analysis::EntryKind;

    fn entry(path: &str, kind: EntryKind) -> LayerTarEntry {
        LayerTarEntry {
            path: ArchivePath::parse(path).expect("safe test path"),
            kind,
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            link_target: None,
            declared_size_bytes: 1,
            content_digest: None,
        }
    }

    fn visible(entries: &[(&str, EntryKind)]) -> BTreeMap<String, LayerTarEntry> {
        entries
            .iter()
            .map(|(path, kind)| ((*path).to_string(), entry(path, *kind)))
            .collect()
    }

    #[test]
    fn deletes_root_level_path_and_excludes_marker() {
        let mut visible = visible(&[
            ("old.txt", EntryKind::RegularFile),
            ("keep.txt", EntryKind::RegularFile),
        ]);
        let entries = vec![entry(".wh.old.txt", EntryKind::RegularFile)];
        let (ordinary, reports) =
            apply_whiteouts(1, &entries, &mut visible, &AnalysisLimits::default()).expect("apply");

        assert!(ordinary.is_empty());
        assert!(!visible.contains_key("old.txt"));
        assert!(visible.contains_key("keep.txt"));
        assert_eq!(reports[0].action, WhiteoutAction::DeletePath);
    }

    #[test]
    fn deletes_nested_directory_subtree_with_whiteout() {
        let mut visible = visible(&[
            ("var/lib/cache", EntryKind::Directory),
            ("var/lib/cache/a", EntryKind::RegularFile),
            ("var/lib/cache/b", EntryKind::RegularFile),
            ("var/lib/keep", EntryKind::RegularFile),
        ]);
        let entries = vec![entry("var/lib/.wh.cache", EntryKind::RegularFile)];
        let (_, reports) =
            apply_whiteouts(2, &entries, &mut visible, &AnalysisLimits::default()).expect("apply");

        assert!(!visible.contains_key("var/lib/cache"));
        assert!(!visible.contains_key("var/lib/cache/a"));
        assert!(visible.contains_key("var/lib/keep"));
        assert_eq!(reports[0].action, WhiteoutAction::DeleteTree);
    }

    #[test]
    fn opaque_directory_removes_lower_children_not_marker() {
        let mut visible = visible(&[
            ("etc/app", EntryKind::Directory),
            ("etc/app/old", EntryKind::RegularFile),
            ("etc/keep", EntryKind::RegularFile),
        ]);
        let entries = vec![
            entry("etc/app/.wh..wh..opq", EntryKind::RegularFile),
            entry("etc/app/new", EntryKind::RegularFile),
        ];
        let (ordinary, reports) =
            apply_whiteouts(3, &entries, &mut visible, &AnalysisLimits::default()).expect("apply");

        assert_eq!(ordinary.len(), 1);
        assert_eq!(ordinary[0].path.as_str(), "etc/app/new");
        assert!(!visible.contains_key("etc/app/old"));
        assert!(visible.contains_key("etc/keep"));
        assert_eq!(reports[0].action, WhiteoutAction::OpaqueDirectory);
    }

    #[test]
    fn later_normal_entry_readds_deleted_path() {
        let mut visible = visible(&[("gone", EntryKind::RegularFile)]);
        let (_, _) = apply_whiteouts(
            1,
            &[entry(".wh.gone", EntryKind::RegularFile)],
            &mut visible,
            &AnalysisLimits::default(),
        )
        .expect("delete");

        visible.insert("gone".to_string(), entry("gone", EntryKind::RegularFile));
        assert_eq!(visible["gone"].kind, EntryKind::RegularFile);
    }

    #[test]
    fn mixed_whiteout_and_replacement_applies_marker_first() {
        let mut visible = visible(&[
            ("app/old", EntryKind::RegularFile),
            ("app/new", EntryKind::RegularFile),
        ]);
        let entries = vec![
            entry("app/old", EntryKind::RegularFile),
            entry("app/.wh.old", EntryKind::RegularFile),
        ];
        let (ordinary, reports) =
            apply_whiteouts(4, &entries, &mut visible, &AnalysisLimits::default()).expect("apply");

        assert_eq!(ordinary.len(), 1);
        assert_eq!(reports.len(), 1);
        assert!(visible.contains_key("app/new"));
    }
}
