use memobuild::export::config::OCIPlatform;
use memobuild::export::OciExporter;
use memobuild::graph::{BuildGraph, Node, NodeKind, NodeMetadata};
use std::collections::HashMap;
use tempfile::tempdir;

fn empty_node(id: usize) -> Node {
    Node {
        id,
        name: "empty".to_string(),
        content: "FROM scratch".to_string(),
        kind: NodeKind::From,
        hash: "empty".to_string(),
        dirty: false,
        deps: vec![],
        source_path: None,
        env: HashMap::new(),
        cache_hit: false,
        metadata: NodeMetadata::default(),
    }
}

#[test]
fn arm64_export_has_matching_config_and_index_platform() {
    let temp = tempdir().unwrap();
    let graph = BuildGraph {
        nodes: vec![empty_node(1)],
    };
    let mut exporter = OciExporter::with_platform(temp.path(), OCIPlatform::linux_arm64());
    let layer = exporter.create_layer(&graph.nodes[0]).unwrap();
    exporter.add_layer(layer).unwrap();
    exporter.write_manifest(&graph, true).unwrap();

    let index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(temp.path().join("index.json")).unwrap()).unwrap();
    assert_eq!(
        index["mediaType"],
        "application/vnd.oci.image.index.v1+json"
    );
    assert_eq!(index["manifests"][0]["platform"]["os"], "linux");
    assert_eq!(index["manifests"][0]["platform"]["architecture"], "arm64");

    let manifest_digest = index["manifests"][0]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap();
    let manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(temp.path().join("blobs/sha256").join(manifest_digest)).unwrap(),
    )
    .unwrap();
    assert_eq!(
        manifest["mediaType"],
        "application/vnd.oci.image.manifest.v1+json"
    );

    let config_digest = manifest["config"]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap();
    let config: serde_json::Value = serde_json::from_slice(
        &std::fs::read(temp.path().join("blobs/sha256").join(config_digest)).unwrap(),
    )
    .unwrap();
    assert_eq!(config["os"], "linux");
    assert_eq!(config["architecture"], "arm64");
}

#[test]
fn unknown_platform_is_rejected() {
    let temp = tempdir().unwrap();
    let graph = BuildGraph::new();
    let exporter = OciExporter::with_platform(
        temp.path(),
        OCIPlatform {
            os: "unknown".to_string(),
            architecture: "unknown".to_string(),
            variant: None,
        },
    );

    assert!(exporter.write_manifest(&graph, true).is_err());
}
