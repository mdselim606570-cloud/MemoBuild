use std::fs;
use std::io::Write;
use std::path::Path;

use anyhow::Result;
use flate2::{Compression, GzBuilder};
use tar::Builder;

use crate::export::utils::sha256_bytes;
use crate::graph::Node;

#[derive(Debug, Clone)]
pub struct LayerInfo {
    pub digest: String,
    pub size: u64,
    pub diff_id: String,
}

fn build_reproducible_layer(node: &Node) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut tar = Builder::new(Vec::new());
    let content = format!(
        "Node: {}\nHash: {}\nEnv: {:?}",
        node.name, node.hash, node.env
    );
    let mut header = tar::Header::new_gnu();
    header.set_size(content.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    header.set_cksum();
    tar.append_data(
        &mut header,
        format!("memobuild/node-{}.txt", node.id),
        content.as_bytes(),
    )?;
    tar.finish()?;
    let uncompressed = tar.into_inner()?;

    let encoder = GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), Compression::default());
    let mut encoder = encoder;
    encoder.write_all(&uncompressed)?;
    let compressed = encoder.finish()?;

    Ok((uncompressed, compressed))
}

#[cfg(test)]
fn build_layer_with_compression(
    node: &Node,
    compression: Compression,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut tar = Builder::new(Vec::new());
    let content = format!(
        "Node: {}\nHash: {}\nEnv: {:?}",
        node.name, node.hash, node.env
    );
    let mut header = tar::Header::new_gnu();
    header.set_size(content.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    header.set_cksum();
    tar.append_data(
        &mut header,
        format!("memobuild/node-{}.txt", node.id),
        content.as_bytes(),
    )?;
    tar.finish()?;
    let uncompressed = tar.into_inner()?;

    let encoder = GzBuilder::new().mtime(0).write(Vec::new(), compression);
    let mut encoder = encoder;
    encoder.write_all(&uncompressed)?;
    let compressed = encoder.finish()?;
    Ok((uncompressed, compressed))
}

pub fn create_layer_tar(output_dir: &Path, node: &Node) -> Result<LayerInfo> {
    let layers_dir = output_dir.join("blobs").join("sha256");
    fs::create_dir_all(&layers_dir)?;

    let layer_filename = format!("layer-{}.tar.gz", node.id);
    let layer_path = layers_dir.join(&layer_filename);

    let (uncompressed, compressed) = build_reproducible_layer(node)?;
    fs::write(&layer_path, &compressed)?;

    let digest = format!("sha256:{}", sha256_bytes(&compressed));
    let size = compressed.len() as u64;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::NodeMetadata;
    use flate2::read::GzDecoder;
    use std::collections::HashMap;
    use std::io::Read;
    use tempfile::tempdir;

    fn test_node() -> Node {
        Node {
            id: 3,
            name: "test".to_string(),
            content: "COPY fixture /fixture".to_string(),
            kind: crate::graph::NodeKind::Copy {
                src: Path::new("fixture").to_path_buf(),
                dst: Path::new("/fixture").to_path_buf(),
            },
            hash: "node-hash".to_string(),
            dirty: false,
            deps: vec![],
            source_path: None,
            env: HashMap::new(),
            cache_hit: false,
            metadata: NodeMetadata::default(),
        }
    }

    #[test]
    fn recomputes_descriptor_and_diffid_from_exact_bytes() {
        let temp = tempdir().unwrap();
        let info = create_layer_tar(temp.path(), &test_node()).unwrap();
        let blob = fs::read(
            temp.path()
                .join("blobs")
                .join("sha256")
                .join(&info.digest[7..]),
        )
        .unwrap();

        assert_eq!(format!("sha256:{}", sha256_bytes(&blob)), info.digest);
        assert_eq!(info.size, blob.len() as u64);

        let mut uncompressed = Vec::new();
        GzDecoder::new(blob.as_slice())
            .read_to_end(&mut uncompressed)
            .unwrap();
        assert_eq!(
            format!("sha256:{}", sha256_bytes(&uncompressed)),
            info.diff_id
        );
    }

    #[test]
    fn compression_change_preserves_diffid_but_changes_descriptor() {
        let node = test_node();
        let (default_tar, default_gzip) = build_reproducible_layer(&node).unwrap();
        let (best_tar, best_gzip) =
            build_layer_with_compression(&node, Compression::best()).unwrap();

        assert_eq!(default_tar, best_tar);
        assert_eq!(
            format!("sha256:{}", sha256_bytes(&default_tar)),
            format!("sha256:{}", sha256_bytes(&best_tar))
        );
        assert_ne!(
            format!("sha256:{}", sha256_bytes(&default_gzip)),
            format!("sha256:{}", sha256_bytes(&best_gzip))
        );
    }

    #[test]
    fn corruption_changes_recomputed_digest() {
        let temp = tempdir().unwrap();
        let info = create_layer_tar(temp.path(), &test_node()).unwrap();
        let blob_path = temp
            .path()
            .join("blobs")
            .join("sha256")
            .join(&info.digest[7..]);
        let mut corrupted = fs::read(&blob_path).unwrap();
        corrupted[0] ^= 0xff;

        assert_ne!(format!("sha256:{}", sha256_bytes(&corrupted)), info.digest);
    }

    #[test]
    fn repeated_exports_are_reproducible() {
        let node = test_node();
        let first = build_reproducible_layer(&node).unwrap();
        let second = build_reproducible_layer(&node).unwrap();
        assert_eq!(first, second);
    }
}
