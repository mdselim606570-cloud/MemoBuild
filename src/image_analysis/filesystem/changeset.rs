use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::image_analysis::config::AnalysisLimits;
use crate::image_analysis::error::{ImageAnalysisError, ImageAnalysisErrorKind};
use crate::image_analysis::layer::LayerTarEntry;
use crate::image_analysis::{ArchivePath, EntryKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Added,
    Modified,
    Replaced,
    Deleted,
    OpaqueDirectory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerChange {
    pub layer_index: usize,
    pub path: ArchivePath,
    pub change: ChangeKind,
    pub previous_kind: Option<EntryKind>,
    pub new_kind: Option<EntryKind>,
    pub entry: Option<LayerTarEntry>,
}

pub fn build_layer_changes(
    layer_index: usize,
    entries: &[LayerTarEntry],
    previous: &BTreeMap<String, LayerTarEntry>,
    limits: &AnalysisLimits,
) -> Result<Vec<LayerChange>, ImageAnalysisError> {
    limits.checked()?;
    if entries.len() > limits.max_entries_per_layer {
        return Err(ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::ResourceLimitExceeded,
            "layer changeset entry count exceeds the per-layer limit",
            format!(
                "layer={layer_index}; limit={}",
                limits.max_entries_per_layer
            ),
        ));
    }

    let mut normalized = BTreeMap::<String, LayerTarEntry>::new();
    for entry in entries {
        normalized.insert(entry.path.as_str().to_string(), entry.clone());
    }

    if normalized.len() > limits.max_total_entries {
        return Err(ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::ResourceLimitExceeded,
            "layer changeset entry count exceeds the total-entry limit",
            format!("layer={layer_index}; limit={}", limits.max_total_entries),
        ));
    }

    let mut changes = Vec::with_capacity(normalized.len());
    for (path_text, new_entry) in normalized {
        let previous_entry = previous.get(&path_text);
        let change = match previous_entry {
            None => ChangeKind::Added,
            Some(previous_entry) if previous_entry.kind == new_entry.kind => {
                if previous_entry.kind == EntryKind::RegularFile
                    && previous_entry.content_digest == new_entry.content_digest
                {
                    ChangeKind::Modified
                } else {
                    ChangeKind::Modified
                }
            }
            Some(_) => ChangeKind::Replaced,
        };

        changes.push(LayerChange {
            layer_index,
            path: new_entry.path.clone(),
            change,
            previous_kind: previous_entry.map(|entry| entry.kind),
            new_kind: Some(new_entry.kind),
            entry: Some(new_entry),
        });
    }

    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_analysis::ArchivePath;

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

    #[test]
    fn classifies_added_path() {
        let entries = vec![entry("usr/bin/tool", EntryKind::RegularFile)];
        let changes =
            build_layer_changes(0, &entries, &BTreeMap::new(), &AnalysisLimits::default())
                .expect("changes");
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].change, ChangeKind::Added);
        assert_eq!(changes[0].previous_kind, None);
    }

    #[test]
    fn classifies_same_type_as_modified() {
        let previous_entry = entry("app/config", EntryKind::RegularFile);
        let previous = BTreeMap::from([("app/config".to_string(), previous_entry)]);
        let entries = vec![entry("app/config", EntryKind::RegularFile)];
        let changes = build_layer_changes(2, &entries, &previous, &AnalysisLimits::default())
            .expect("changes");
        assert_eq!(changes[0].change, ChangeKind::Modified);
        assert_eq!(changes[0].previous_kind, Some(EntryKind::RegularFile));
    }

    #[test]
    fn classifies_type_change_as_replaced() {
        let previous_entry = entry("app", EntryKind::Directory);
        let previous = BTreeMap::from([("app".to_string(), previous_entry)]);
        let entries = vec![entry("app", EntryKind::RegularFile)];
        let changes = build_layer_changes(1, &entries, &previous, &AnalysisLimits::default())
            .expect("changes");
        assert_eq!(changes[0].change, ChangeKind::Replaced);
    }

    #[test]
    fn preserves_nested_and_case_sensitive_paths() {
        let entries = vec![
            entry("usr/share/Name", EntryKind::RegularFile),
            entry("usr/share/name", EntryKind::RegularFile),
        ];
        let changes =
            build_layer_changes(0, &entries, &BTreeMap::new(), &AnalysisLimits::default())
                .expect("changes");
        assert_eq!(changes[0].path.as_str(), "usr/share/Name");
        assert_eq!(changes[1].path.as_str(), "usr/share/name");
    }

    #[test]
    fn sorts_changes_and_deduplicates_duplicate_entries() {
        let entries = vec![
            entry("z", EntryKind::RegularFile),
            entry("a", EntryKind::Directory),
            entry("z", EntryKind::Directory),
        ];
        let changes =
            build_layer_changes(0, &entries, &BTreeMap::new(), &AnalysisLimits::default())
                .expect("changes");
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].path.as_str(), "a");
        assert_eq!(changes[1].path.as_str(), "z");
        assert_eq!(changes[1].new_kind, Some(EntryKind::Directory));
    }

    #[test]
    fn rejects_changeset_over_total_entry_limit() {
        let entries = vec![entry("a", EntryKind::RegularFile)];
        let limits = AnalysisLimits {
            max_entries_per_layer: 1,
            max_total_entries: 0,
            ..AnalysisLimits::default()
        };
        let error =
            build_layer_changes(0, &entries, &BTreeMap::new(), &limits).expect_err("invalid");
        assert_eq!(error.kind, ImageAnalysisErrorKind::InvalidLimit);
    }
}
