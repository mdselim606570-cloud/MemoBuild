use std::io::Read;

use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use tar::EntryType;

use crate::image_analysis::config::AnalysisLimits;
use crate::image_analysis::error::{ImageAnalysisError, ImageAnalysisErrorKind};
use crate::image_analysis::{ArchivePath, Digest, EntryKind};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerTarEntry {
    pub path: ArchivePath,
    pub kind: EntryKind,
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
    pub mtime: u64,
    pub link_target: Option<String>,
    pub declared_size_bytes: u64,
    pub content_digest: Option<Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerTarReadReport {
    pub layer_index: usize,
    pub entries: Vec<LayerTarEntry>,
    pub regular_file_payload_bytes: u64,
    pub total_declared_entry_bytes: u64,
    pub duplicate_hash_skipped_entries: u64,
    pub duplicate_hash_skipped_bytes: u64,
}

pub fn read_tar_entries<R: Read>(
    reader: R,
    layer_index: usize,
    limits: &AnalysisLimits,
    hash_regular_files: bool,
) -> Result<LayerTarReadReport, ImageAnalysisError> {
    limits.checked()?;

    let mut archive = tar::Archive::new(reader);
    let mut entries = Vec::new();
    let mut total_declared_entry_bytes = 0_u64;
    let mut regular_file_payload_bytes = 0_u64;
    let mut duplicate_hash_skipped_entries = 0_u64;
    let mut duplicate_hash_skipped_bytes = 0_u64;

    let mut archive_entries = archive.entries().map_err(|error| {
        ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::MalformedLayerTar,
            "cannot open layer tar entries",
            format!("layer={layer_index}; {}", error.kind()),
        )
    })?;

    while let Some(entry) = archive_entries.next() {
        let mut entry = entry.map_err(|error| {
            ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::MalformedLayerTar,
                "cannot read layer tar entry",
                format!("layer={layer_index}; {}", error.kind()),
            )
        })?;

        if entries.len() >= limits.max_entries_per_layer {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::ResourceLimitExceeded,
                "tar entry count exceeds the per-layer limit",
                format!(
                    "layer={layer_index}; limit={}",
                    limits.max_entries_per_layer
                ),
            ));
        }

        let path = entry.path().map_err(|error| {
            ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::MalformedLayerTar,
                "cannot decode layer tar path",
                format!("layer={layer_index}; {}", error.kind()),
            )
        })?;
        let path_text = path.to_str().ok_or_else(|| {
            ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::MalformedLayerTar,
                "tar path is not valid UTF-8",
                format!("layer={layer_index}"),
            )
        })?;
        let archive_path = ArchivePath::parse_with_limit(path_text, limits.max_path_bytes)
            .map_err(|error| error.with_context(format!("layer={layer_index}; {path_text}")))?;

        let header = entry.header();
        let entry_type = header.entry_type();
        let kind = entry_kind(entry_type)?;
        let mode = header.mode().unwrap_or(0);
        let uid = header.uid().unwrap_or(0);
        let gid = header.gid().unwrap_or(0);
        let mtime = header.mtime().unwrap_or(0);
        let link_target = entry
            .link_name()
            .ok()
            .flatten()
            .and_then(|path| path.to_str().map(str::to_owned));

        let declared_size = header.size().unwrap_or(entry.size());
        total_declared_entry_bytes = total_declared_entry_bytes
            .checked_add(declared_size)
            .ok_or_else(|| {
                ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::ResourceLimitExceeded,
                    "total declared entry bytes overflow",
                    format!("layer={layer_index}"),
                )
            })?;
        if total_declared_entry_bytes > limits.max_uncompressed_bytes {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::ResourceLimitExceeded,
                "declared tar entry bytes exceed the uncompressed limit",
                format!("layer={layer_index}"),
            ));
        }

        let content_digest = if kind == EntryKind::RegularFile {
            if declared_size > limits.max_single_file_bytes {
                return Err(ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::ResourceLimitExceeded,
                    "regular file exceeds the single-file limit",
                    format!(
                        "layer={layer_index}; path={archive_path}; limit={}",
                        limits.max_single_file_bytes
                    ),
                ));
            }

            regular_file_payload_bytes = regular_file_payload_bytes
                .checked_add(declared_size)
                .ok_or_else(|| {
                    ImageAnalysisError::with_context(
                        ImageAnalysisErrorKind::ResourceLimitExceeded,
                        "regular-file payload bytes overflow",
                        format!("layer={layer_index}"),
                    )
                })?;
            if regular_file_payload_bytes > limits.max_duplicate_hash_bytes {
                if hash_regular_files {
                    duplicate_hash_skipped_entries = duplicate_hash_skipped_entries
                        .checked_add(1)
                        .ok_or_else(|| {
                            ImageAnalysisError::with_context(
                                ImageAnalysisErrorKind::ResourceLimitExceeded,
                                "duplicate hash skipped-entry count overflow",
                                format!("layer={layer_index}"),
                            )
                        })?;
                    duplicate_hash_skipped_bytes = duplicate_hash_skipped_bytes
                        .checked_add(declared_size)
                        .ok_or_else(|| {
                            ImageAnalysisError::with_context(
                                ImageAnalysisErrorKind::ResourceLimitExceeded,
                                "duplicate hash skipped-byte count overflow",
                                format!("layer={layer_index}"),
                            )
                        })?;
                }
            }

            if hash_regular_files && regular_file_payload_bytes <= limits.max_duplicate_hash_bytes {
                Some(hash_entry_content(
                    &mut entry,
                    declared_size,
                    layer_index,
                    &archive_path,
                )?)
            } else {
                None
            }
        } else {
            None
        };

        entries.push(LayerTarEntry {
            path: archive_path,
            kind,
            mode,
            uid,
            gid,
            mtime,
            link_target,
            declared_size_bytes: declared_size,
            content_digest,
        });
    }

    Ok(LayerTarReadReport {
        layer_index,
        entries,
        regular_file_payload_bytes,
        total_declared_entry_bytes,
        duplicate_hash_skipped_entries,
        duplicate_hash_skipped_bytes,
    })
}

fn entry_kind(entry_type: EntryType) -> Result<EntryKind, ImageAnalysisError> {
    if entry_type == EntryType::Regular {
        Ok(EntryKind::RegularFile)
    } else if entry_type == EntryType::Directory {
        Ok(EntryKind::Directory)
    } else if entry_type == EntryType::Symlink {
        Ok(EntryKind::Symlink)
    } else if entry_type == EntryType::Link {
        Ok(EntryKind::Hardlink)
    } else if entry_type == EntryType::Fifo {
        Ok(EntryKind::Fifo)
    } else if entry_type == EntryType::Char {
        Ok(EntryKind::CharacterDevice)
    } else if entry_type == EntryType::Block {
        Ok(EntryKind::BlockDevice)
    } else if entry_type == EntryType::GNUSparse {
        Err(ImageAnalysisError::new(
            ImageAnalysisErrorKind::MalformedLayerTar,
            "GNU sparse tar entries are not supported",
        ))
    } else {
        Ok(EntryKind::Other)
    }
}

fn hash_entry_content<R: Read>(
    entry: &mut tar::Entry<R>,
    declared_size: u64,
    layer_index: usize,
    path: &ArchivePath,
) -> Result<Digest, ImageAnalysisError> {
    let mut hasher = Sha256::new();
    let mut remaining = declared_size;
    let mut buffer = [0_u8; 64 * 1024];

    while remaining > 0 {
        let requested = remaining.min(buffer.len() as u64) as usize;
        let read = entry.read(&mut buffer[..requested]).map_err(|error| {
            ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::MalformedLayerTar,
                "cannot read regular-file payload",
                format!("layer={layer_index}; path={path}; {}", error.kind()),
            )
        })?;
        if read == 0 {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::MalformedLayerTar,
                "regular-file payload is truncated",
                format!("layer={layer_index}; path={path}"),
            ));
        }
        hasher.update(&buffer[..read]);
        remaining -= read as u64;
    }

    Digest::sha256(format!("{:x}", hasher.finalize()))
}

trait ImageAnalysisErrorContext {
    fn with_context(self, context: impl std::fmt::Display) -> Self;
}

impl ImageAnalysisErrorContext for ImageAnalysisError {
    fn with_context(mut self, context: impl std::fmt::Display) -> Self {
        self.safe_context = Some(context.to_string());
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tar::Builder;

    fn make_tar(entries: &[(&str, &[u8], u8)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        {
            let mut builder = Builder::new(&mut bytes);
            for (path, content, kind) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o755);
                header.set_mtime(0);
                header.set_uid(0);
                header.set_gid(0);
                header.set_entry_type(match kind {
                    b'5' => EntryType::Directory,
                    b'2' => EntryType::Symlink,
                    _ => EntryType::Regular,
                });
                header.set_cksum();
                if *kind == b'5' {
                    header.set_size(0);
                }
                if *kind == b'2' {
                    header.set_size(0);
                    builder
                        .append_link(&mut header, path, "/target")
                        .expect("append symlink");
                } else {
                    builder
                        .append_data(&mut header, path, *content)
                        .expect("append entry");
                }
            }
            builder.finish().expect("finish tar");
        }
        bytes
    }

    fn make_raw_tar_entry(name: &str) -> Vec<u8> {
        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o755);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_entry_type(EntryType::Regular);

        let name_bytes = name.as_bytes();
        header.as_mut_bytes()[..name_bytes.len().min(100)]
            .copy_from_slice(&name_bytes[..name_bytes.len().min(100)]);
        header.set_cksum();
        let checksum_bytes = header.as_bytes();

        let mut bytes = Vec::new();
        bytes.extend_from_slice(checksum_bytes);
        bytes.extend_from_slice(b"x");
        bytes.resize(1024, 0);
        bytes
    }

    #[test]
    fn parses_regular_directory_and_symlink_entries() {
        let tar_bytes = make_tar(&[
            ("usr/bin/tool", b"hello", b'0'),
            ("usr/bin", b"", b'5'),
            ("usr/bin/link", b"", b'2'),
        ]);
        let report = read_tar_entries(tar_bytes.as_slice(), 0, &AnalysisLimits::default(), true)
            .expect("read tar");

        assert_eq!(report.entries.len(), 3);
        assert_eq!(report.entries[0].kind, EntryKind::RegularFile);
        assert_eq!(report.entries[0].path.as_str(), "usr/bin/tool");
        assert!(report.entries[0].content_digest.is_some());
        assert_eq!(report.entries[1].kind, EntryKind::Directory);
        assert_eq!(report.entries[2].kind, EntryKind::Symlink);
        assert_eq!(report.entries[2].link_target.as_deref(), Some("/target"));
    }

    #[test]
    fn rejects_parent_traversal_absolute_and_nul_paths() {
        for path in ["../escape", "/absolute"] {
            let tar_bytes = make_raw_tar_entry(path);
            let error = read_tar_entries(tar_bytes.as_slice(), 0, &AnalysisLimits::default(), true)
                .expect_err("unsafe path");
            assert_eq!(error.kind, ImageAnalysisErrorKind::UnsafeArchivePath);
        }
    }

    #[test]
    fn rejects_regular_file_over_entry_limit() {
        let tar_bytes = make_tar(&[("large.bin", &[b'x'; 2048], b'0')]);
        let limits = AnalysisLimits {
            max_single_file_bytes: 1024,
            ..AnalysisLimits::default()
        };
        let error =
            read_tar_entries(tar_bytes.as_slice(), 0, &limits, true).expect_err("file too large");
        assert_eq!(error.kind, ImageAnalysisErrorKind::ResourceLimitExceeded);
    }

    #[test]
    fn duplicate_hash_budget_reports_skip_instead_of_unique_evidence() {
        let tar_bytes = make_tar(&[
            ("first.bin", &[b'a'; 8], b'0'),
            ("second.bin", &[b'b'; 8], b'0'),
        ]);
        let limits = AnalysisLimits {
            max_duplicate_hash_bytes: 8,
            ..AnalysisLimits::default()
        };
        let report = read_tar_entries(tar_bytes.as_slice(), 0, &limits, true).expect("read tar");

        assert_eq!(report.entries[0].content_digest.is_some(), true);
        assert_eq!(report.entries[1].content_digest, None);
        assert_eq!(report.duplicate_hash_skipped_entries, 1);
        assert_eq!(report.duplicate_hash_skipped_bytes, 8);
    }

    #[test]
    fn rejects_entry_over_per_layer_limit() {
        let mut entries = Vec::new();
        for index in 0..3 {
            entries.push((format!("file-{index}"), vec![], b'0'));
        }
        let mut bytes = Vec::new();
        {
            let mut builder = Builder::new(&mut bytes);
            for (path, content, _kind) in &entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o755);
                header.set_mtime(0);
                header.set_uid(0);
                header.set_gid(0);
                header.set_entry_type(EntryType::Regular);
                header.set_cksum();
                builder
                    .append_data(&mut header, path, content.as_slice())
                    .expect("append");
            }
            builder.finish().expect("finish");
        }
        let limits = AnalysisLimits {
            max_entries_per_layer: 2,
            ..AnalysisLimits::default()
        };
        let error =
            read_tar_entries(bytes.as_slice(), 0, &limits, true).expect_err("too many entries");
        assert_eq!(error.kind, ImageAnalysisErrorKind::ResourceLimitExceeded);
    }

    #[test]
    fn rejects_truncated_tar_payload() {
        let mut tar_bytes = make_tar(&[("file", b"abcdef", b'0')]);
        tar_bytes.truncate(200);
        let error = read_tar_entries(tar_bytes.as_slice(), 0, &AnalysisLimits::default(), true)
            .expect_err("truncated");
        assert_eq!(error.kind, ImageAnalysisErrorKind::MalformedLayerTar);
    }
}
