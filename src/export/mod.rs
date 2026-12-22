pub mod config;
pub mod layer;
pub mod manifest;
pub mod oci_exporter;
pub mod registry;
pub mod utils;

use std::path::PathBuf;

use anyhow::Result;
pub use oci_exporter::OciExporter;

use crate::export::config::OCIPlatform;
use crate::graph::BuildGraph;

pub fn export_image(graph: &BuildGraph, image_name: &str, reproducible: bool) -> Result<PathBuf> {
    export_image_for_platform(graph, image_name, reproducible, OCIPlatform::detect())
}

pub fn export_image_for_platform(
    graph: &BuildGraph,
    image_name: &str,
    reproducible: bool,
    platform: OCIPlatform,
) -> Result<PathBuf> {
    let output_dir = PathBuf::from(".memobuild-output").join(image_name.replace(':', "-"));

    let mut exporter = OciExporter::with_platform(&output_dir, platform);

    for node in &graph.nodes {
        // In this demo, we export all nodes as layers
        let layer_info = exporter.create_layer(node)?;
        exporter.add_layer(layer_info)?;
    }

    exporter.write_manifest(graph, reproducible)
}
