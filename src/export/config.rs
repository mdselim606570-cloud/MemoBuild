use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::export::layer::LayerInfo;
use crate::graph::BuildGraph;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OCIPlatform {
    pub os: String,
    pub architecture: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
}

impl OCIPlatform {
    pub fn linux(architecture: &str) -> Self {
        Self {
            os: "linux".to_string(),
            architecture: architecture.to_string(),
            variant: None,
        }
    }

    pub fn linux_amd64() -> Self {
        Self::linux("amd64")
    }

    pub fn linux_arm64() -> Self {
        Self::linux("arm64")
    }

    pub fn from_rust_target(target: &str) -> Option<Self> {
        match target {
            "x86_64-unknown-linux-gnu" | "x86_64-unknown-linux-musl" => Some(Self::linux_amd64()),
            "aarch64-unknown-linux-gnu" | "aarch64-unknown-linux-musl" => Some(Self::linux_arm64()),
            _ => None,
        }
    }

    pub fn detect() -> Self {
        if let Ok(target) = std::env::var("MEMOBUILD_TARGET") {
            if let Some(platform) = Self::from_rust_target(&target) {
                return platform;
            }
        }

        #[cfg(target_arch = "x86_64")]
        return Self::linux_amd64();
        #[cfg(target_arch = "aarch64")]
        return Self::linux_arm64();
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        return Self {
            os: "unknown".to_string(),
            architecture: "unknown".to_string(),
            variant: None,
        };
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OCIConfig {
    pub architecture: String,
    pub os: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    pub config: OCIImageConfig,
    pub rootfs: OCIRootFS,
    pub history: Vec<OCIHistory>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OCIImageConfig {
    #[serde(rename = "Env")]
    pub env: Vec<String>,
    #[serde(rename = "Cmd")]
    pub cmd: Option<Vec<String>>,
    #[serde(rename = "WorkingDir")]
    pub working_dir: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OCIRootFS {
    #[serde(rename = "type")]
    pub fs_type: String,
    pub diff_ids: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OCIHistory {
    pub created: String,
    pub created_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub empty_layer: Option<bool>,
}

pub fn create_config(graph: &BuildGraph, layers: &[LayerInfo], reproducible: bool) -> OCIConfig {
    create_config_for_platform(graph, layers, reproducible, &OCIPlatform::detect())
}

pub fn create_config_for_platform(
    graph: &BuildGraph,
    layers: &[LayerInfo],
    reproducible: bool,
    platform: &OCIPlatform,
) -> OCIConfig {
    let mut env = Vec::new();
    for node in &graph.nodes {
        for (k, v) in &node.env {
            env.push(format!("{}={}", k, v));
        }
    }

    let timestamp = if reproducible {
        "1970-01-01T00:00:00Z".to_string()
    } else {
        Utc::now().to_rfc3339()
    };

    OCIConfig {
        architecture: platform.architecture.clone(),
        os: platform.os.clone(),
        variant: platform.variant.clone(),
        config: OCIImageConfig {
            env,
            cmd: Some(vec!["/bin/sh".to_string()]),
            working_dir: Some("/".to_string()),
        },
        rootfs: OCIRootFS {
            fs_type: "layers".to_string(),
            diff_ids: layers.iter().map(|l| l.diff_id.clone()).collect(),
        },
        history: graph
            .nodes
            .iter()
            .map(|n| OCIHistory {
                created: timestamp.clone(),
                created_by: format!("MemoBuild: {}", n.name),
                empty_layer: Some(false),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_supported_rust_linux_targets() {
        assert_eq!(
            OCIPlatform::from_rust_target("x86_64-unknown-linux-gnu"),
            Some(OCIPlatform::linux_amd64())
        );
        assert_eq!(
            OCIPlatform::from_rust_target("aarch64-unknown-linux-musl"),
            Some(OCIPlatform::linux_arm64())
        );
        assert_eq!(
            OCIPlatform::from_rust_target("wasm32-unknown-unknown"),
            None
        );
    }

    #[test]
    fn amd64_and_arm64_configs_use_explicit_architecture() {
        let graph = BuildGraph::new();
        let amd64 = create_config_for_platform(&graph, &[], true, &OCIPlatform::linux_amd64());
        let arm64 = create_config_for_platform(&graph, &[], true, &OCIPlatform::linux_arm64());

        assert_eq!(amd64.os, "linux");
        assert_eq!(amd64.architecture, "amd64");
        assert_eq!(arm64.os, "linux");
        assert_eq!(arm64.architecture, "arm64");
    }
}
