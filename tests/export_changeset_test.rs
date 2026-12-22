use memobuild::docker::dag::build_graph_from_instructions;
use memobuild::docker::parser::parse_dockerfile;
use std::fs;
use std::io::Read;
use tempfile::tempdir;

#[test]
fn copy_export_creates_real_files_in_an_oci_layout() {
    let context = tempdir().unwrap();
    fs::create_dir(context.path().join("data")).unwrap();
    fs::write(context.path().join("data/app.txt"), b"exported payload").unwrap();

    let instructions = parse_dockerfile("FROM scratch\nCOPY data /app");
    let graph = build_graph_from_instructions(instructions, context.path().to_path_buf());

    let output = tempdir().unwrap();
    let output_dir = output.path().join("layout");

    let mut exporter = memobuild::export::OciExporter::new(&output_dir);
    for node in &graph.nodes {
        let layer = exporter.create_layer(node).unwrap();
        exporter.add_layer(layer).unwrap();
    }
    exporter.write_manifest(&graph, true).unwrap();

    assert!(output_dir.join("oci-layout").is_file());
    assert!(output_dir.join("index.json").is_file());

    let index: serde_json::Value =
        serde_json::from_slice(&fs::read(output_dir.join("index.json")).unwrap()).unwrap();
    let manifest_digest = index["manifests"][0]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap();
    let manifest: serde_json::Value = serde_json::from_slice(
        &fs::read(output_dir.join("blobs/sha256").join(manifest_digest)).unwrap(),
    )
    .unwrap();
    let mut found = false;
    for layer_descriptor in manifest["layers"].as_array().unwrap() {
        let layer_digest = layer_descriptor["digest"]
            .as_str()
            .unwrap()
            .strip_prefix("sha256:")
            .unwrap();
        let layer = fs::read(output_dir.join("blobs/sha256").join(layer_digest)).unwrap();
        let decoder = flate2::read::GzDecoder::new(layer.as_slice());
        let mut archive = tar::Archive::new(decoder);
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().to_path_buf();
            if path == std::path::Path::new("app/app.txt") {
                let mut content = Vec::new();
                entry.read_to_end(&mut content).unwrap();
                assert_eq!(content, b"exported payload");
                found = true;
            }
            assert_ne!(
                path.to_string_lossy(),
                "memobuild/node-0.txt",
                "synthetic marker entries must not be exported"
            );
        }
    }
    assert!(found);
}
