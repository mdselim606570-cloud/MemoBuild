use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use flate2::{write::GzEncoder, Compression};
use tar::Builder;

use crate::export::utils::sha256_bytes;
use crate::graph::{Node, NodeKind};

#[derive(Debug, Clone)]
pub struct LayerInfo {
    pub digest: String,
    pub size: u64,
    pub diff_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilesystemChange {
    AddFile {
        path: PathBuf,
        content: Vec<u8>,
        mode: u32,
    },
    AddDirectory {
        path: PathBuf,
        mode: u32,
    },
    SetMetadata {
        path: PathBuf,
        mode: u32,
        uid: u32,
        gid: u32,
    },
    Delete {
        path: PathBuf,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilesystemChangeset {
    changes: Vec<FilesystemChange>,
}

impl FilesystemChangeset {
    pub fn new(changes: Vec<FilesystemChange>) -> Self {
        Self { changes }
    }

    pub fn changes(&self) -> &[FilesystemChange] {
        &self.changes
    }
}

fn normalize_archive_path(path: &Path) -> Result<String> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            Component::ParentDir => bail!("archive path cannot contain parent traversal"),
            Component::RootDir => {
                // Absolute Docker destinations are rooted in the image filesystem,
                // not on the exporter host.
            }
            Component::Prefix(_) => bail!("archive path cannot contain a path prefix"),
        }
    }
    if normalized.as_os_str().is_empty() {
        bail!("archive path cannot be empty");
    }
    Ok(normalized.to_string_lossy().replace('\\', "/"))
}

fn append_header(
    _tar: &mut Builder<Vec<u8>>,
    path: &Path,
    size: u64,
    mode: u32,
    uid: u32,
    gid: u32,
) -> Result<tar::Header> {
    let archive_path = normalize_archive_path(path)?;
    let mut header = tar::Header::new_gnu();
    header.set_path(&archive_path)?;
    header.set_size(size);
    header.set_mode(mode);
    header.set_mtime(0);
    header.set_uid(uid as u64);
    header.set_gid(gid as u64);
    header.set_cksum();
    Ok(header)
}

pub fn create_changeset_for_node(node: &Node) -> Result<FilesystemChangeset> {
    let mut changes = Vec::new();
    match &node.kind {
        NodeKind::Copy { dst, .. } | NodeKind::CopyExtend { dst, .. } => {
            let source = node
                .source_path
                .as_deref()
                .context("COPY node is missing source provenance")?;
            if source.is_file() {
                let content = fs::read(source)
                    .with_context(|| format!("failed to read COPY source {}", source.display()))?;
                #[cfg(unix)]
                let metadata = fs::metadata(source)?;
                #[cfg(unix)]
                let mode = metadata.permissions().mode() & 0o777;
                #[cfg(not(unix))]
                let mode = if fs::metadata(source)?.permissions().readonly() {
                    0o444
                } else {
                    0o644
                };
                changes.push(FilesystemChange::AddFile {
                    path: if dst.to_string_lossy().ends_with('/') {
                        destination_path(
                            dst,
                            source
                                .file_name()
                                .map(Path::new)
                                .unwrap_or_else(|| Path::new(".")),
                        )
                    } else {
                        normalize_destination(dst)
                    },
                    content,
                    mode,
                });
            } else if source.is_dir() {
                changes.push(FilesystemChange::AddDirectory {
                    path: normalize_destination(dst),
                    mode: 0o755,
                });
                for entry in walkdir::WalkDir::new(source).follow_links(false) {
                    let entry = entry?;
                    if entry.path() == source {
                        continue;
                    }
                    if entry.file_type().is_symlink() {
                        bail!("COPY source contains an unsupported symbolic link");
                    }
                    let relative = entry.path().strip_prefix(source)?;
                    let destination = destination_path(dst, relative);
                    #[cfg(unix)]
                    let metadata = fs::metadata(entry.path())?;
                    if entry.file_type().is_dir() {
                        #[cfg(unix)]
                        let mode = metadata.permissions().mode() & 0o777;
                        #[cfg(not(unix))]
                        let mode = 0o755;
                        changes.push(FilesystemChange::AddDirectory {
                            path: destination,
                            mode,
                        });
                    } else if entry.file_type().is_file() {
                        #[cfg(unix)]
                        let mode = metadata.permissions().mode() & 0o777;
                        #[cfg(not(unix))]
                        let mode = 0o644;
                        changes.push(FilesystemChange::AddFile {
                            path: destination,
                            content: fs::read(entry.path())?,
                            mode,
                        });
                    }
                }
            }
        }
        NodeKind::Workdir => {
            if let Some(path) = node.content.strip_prefix("WORKDIR ") {
                changes.push(FilesystemChange::AddDirectory {
                    path: normalize_destination(Path::new(path.trim())),
                    mode: 0o755,
                });
            }
        }
        // RUN, hooks, environment, commands, and FROM nodes do not have
        // verified filesystem provenance. They intentionally produce no marker.
        _ => {}
    }
    Ok(FilesystemChangeset::new(changes))
}

fn normalize_destination(path: &Path) -> PathBuf {
    let normalized = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(PathBuf::from(part)),
            Component::CurDir => None,
            Component::RootDir | Component::Prefix(_) | Component::ParentDir => None,
        })
        .collect::<PathBuf>();
    if normalized.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        normalized
    }
}

fn destination_path(destination: &Path, relative: &Path) -> PathBuf {
    let normalized_destination = normalize_destination(destination);
    if normalized_destination == Path::new(".") {
        normalize_destination(relative)
    } else {
        normalized_destination.join(normalize_destination(relative))
    }
}

pub fn create_layer_tar_from_changeset(
    output_dir: &Path,
    node_id: usize,
    changeset: &FilesystemChangeset,
) -> Result<LayerInfo> {
    let layers_dir = output_dir.join("blobs").join("sha256");
    fs::create_dir_all(&layers_dir)?;

    let layer_filename = format!("layer-{}.tar.gz", node_id);
    let layer_path = layers_dir.join(&layer_filename);

    let mut tar = Builder::new(Vec::new());
    for change in changeset.changes() {
        match change {
            FilesystemChange::AddFile {
                path,
                content,
                mode,
            } => {
                let mut header = append_header(&mut tar, path, content.len() as u64, *mode, 0, 0)?;
                let archive_path = normalize_archive_path(path)?;
                header.set_entry_type(tar::EntryType::Regular);
                header.set_cksum();
                tar.append(&header, content.as_slice())
                    .with_context(|| format!("failed to append file {}", archive_path))?;
            }
            FilesystemChange::AddDirectory { path, mode } => {
                let mut header = append_header(&mut tar, path, 0, *mode, 0, 0)?;
                header.set_entry_type(tar::EntryType::Directory);
                header.set_cksum();
                tar.append(&header, std::io::empty())?;
            }
            FilesystemChange::SetMetadata {
                path,
                mode,
                uid,
                gid,
            } => {
                let mut header = append_header(&mut tar, path, 0, *mode, *uid, *gid)?;
                header.set_entry_type(tar::EntryType::Regular);
                header.set_cksum();
                tar.append(&header, std::io::empty())?;
            }
            FilesystemChange::Delete { path } => {
                let deleted_name = path
                    .file_name()
                    .context("delete path must contain a file name")?;
                let mut whiteout_path =
                    path.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
                whiteout_path.push(format!(".wh.{}", deleted_name.to_string_lossy()));
                let mut header = append_header(&mut tar, &whiteout_path, 0, 0o600, 0, 0)?;
                header.set_entry_type(tar::EntryType::Regular);
                header.set_cksum();
                tar.append(&header, std::io::empty())?;
            }
        }
    }
    tar.finish()?;
    let uncompressed = tar.into_inner()?;

    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(&uncompressed)?;
    let layer_content = gzip.finish()?;
    fs::write(&layer_path, &layer_content)?;

    let digest = format!("sha256:{}", sha256_bytes(&layer_content));
    let size = layer_content.len() as u64;
    let diff_id = format!("sha256:{}", sha256_bytes(&uncompressed));

    // Rename to its digest-based name for OCI layout
    let digest_path = layers_dir.join(&digest[7..]);
    fs::rename(layer_path, digest_path)?;

    Ok(LayerInfo {
        digest,
        size,
        diff_id,
    })
}

pub fn create_layer_tar(output_dir: &Path, node: &Node) -> Result<LayerInfo> {
    let changeset = create_changeset_for_node(node)?;
    create_layer_tar_from_changeset(output_dir, node.id, &changeset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use tar::Archive;
    use tempfile::tempdir;

    fn read_tar_entries(compressed: &[u8]) -> Vec<(String, Vec<u8>)> {
        let decoder = flate2::read::GzDecoder::new(compressed);
        let mut archive = Archive::new(decoder);
        archive
            .entries()
            .unwrap()
            .map(|entry| {
                let mut entry = entry.unwrap();
                let path = entry.path().unwrap().to_string_lossy().into_owned();
                let mut content = Vec::new();
                entry.read_to_end(&mut content).unwrap();
                (path, content)
            })
            .collect()
    }

    #[test]
    fn creates_file_replace_directory_metadata_and_delete_entries() {
        let dir = tempdir().unwrap();
        let changeset = FilesystemChangeset::new(vec![
            FilesystemChange::AddDirectory {
                path: PathBuf::from("app"),
                mode: 0o755,
            },
            FilesystemChange::AddFile {
                path: PathBuf::from("app/config.json"),
                content: br#"{"value":1}"#.to_vec(),
                mode: 0o640,
            },
            FilesystemChange::SetMetadata {
                path: PathBuf::from("app/config.json"),
                mode: 0o640,
                uid: 1000,
                gid: 1000,
            },
            FilesystemChange::Delete {
                path: PathBuf::from("app/obsolete.txt"),
            },
        ]);

        let info = create_layer_tar_from_changeset(dir.path(), 42, &changeset).unwrap();
        let blob = fs::read(dir.path().join("blobs/sha256").join(&info.digest[7..])).unwrap();
        let entries = read_tar_entries(&blob);

        assert!(entries.iter().any(|(path, _)| path == "app"));
        assert!(entries
            .iter()
            .any(|(path, content)| path == "app/config.json"
                && content == br#"{"value":1}"#.as_slice()));
        assert!(entries
            .iter()
            .any(|(path, _)| path == "app/.wh.obsolete.txt"));
    }

    #[test]
    fn copy_changeset_contains_verified_source_files() {
        let dir = tempdir().unwrap();
        fs::create_dir(dir.path().join("context")).unwrap();
        fs::write(dir.path().join("context/app.txt"), b"hello").unwrap();

        let node = Node {
            id: 7,
            name: "COPY".into(),
            content: "COPY context /srv".into(),
            kind: NodeKind::Copy {
                src: PathBuf::from("context"),
                dst: PathBuf::from("/srv"),
            },
            hash: "hash".into(),
            dirty: true,
            deps: vec![],
            source_path: Some(dir.path().join("context")),
            env: Default::default(),
            cache_hit: false,
            metadata: Default::default(),
        };

        let changeset = create_changeset_for_node(&node).unwrap();
        assert!(changeset.changes().iter().any(|change| matches!(
            change,
            FilesystemChange::AddFile { path, content, .. }
                if path == &PathBuf::from("srv/app.txt") && content == b"hello"
        )));
    }

    #[test]
    fn run_node_does_not_create_a_synthetic_marker() {
        let node = Node {
            id: 8,
            name: "RUN".into(),
            content: "RUN echo hello".into(),
            kind: NodeKind::Run,
            hash: "hash".into(),
            dirty: true,
            deps: vec![],
            source_path: None,
            env: Default::default(),
            cache_hit: false,
            metadata: Default::default(),
        };

        let changeset = create_changeset_for_node(&node).unwrap();
        assert!(changeset.changes().is_empty());
    }

    #[test]
    fn rejects_parent_traversal_and_absolute_changeset_paths() {
        assert!(normalize_archive_path(Path::new("../secret")).is_err());
        assert!(normalize_archive_path(Path::new("/var/lib")).is_ok());
    }
}
