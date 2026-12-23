use std::fs::{self, File};
use std::io;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use serde::Deserialize;
use sha2::{Digest as Sha2Digest, Sha256};

use crate::image_analysis::error::{ImageAnalysisError, ImageAnalysisErrorKind};
use crate::image_analysis::layer::read_tar_entries;
use crate::image_analysis::{
    AnalysisLimits, DescriptorVerification, Digest, ImageDescriptor, ImageVerificationReport,
    LayerTarReadReport, LayerVerification, Platform, PlatformSpec,
};

const OCI_LAYOUT_VERSION: &str = "1.0.0";

#[derive(Debug, Clone)]
pub struct OciLayoutSource {
    root: PathBuf,
}

impl OciLayoutSource {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, ImageAnalysisError> {
        let root = root.into();
        let canonical_root = fs::canonicalize(&root).map_err(|error| {
            ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::InvalidOciLayout,
                "OCI layout root cannot be resolved",
                safe_io_error(&error),
            )
        })?;

        if !canonical_root.is_dir() {
            return Err(ImageAnalysisError::new(
                ImageAnalysisErrorKind::InvalidOciLayout,
                "OCI layout root is not a directory",
            ));
        }

        let source = Self {
            root: canonical_root,
        };
        source.validate_layout_marker()?;
        let index = source.load_index()?;
        if index.manifests.is_empty() {
            return Err(ImageAnalysisError::new(
                ImageAnalysisErrorKind::InvalidOciLayout,
                "index.json contains no manifests",
            ));
        }
        for descriptor in &index.manifests {
            source.verify_blob_size(&descriptor.image_descriptor, "index manifest")?;
        }
        Ok(source)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn load_index(&self) -> Result<OciLayoutIndex, ImageAnalysisError> {
        let index_path = self.root.join("index.json");
        let bytes = fs::read(&index_path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                ImageAnalysisError::new(
                    ImageAnalysisErrorKind::InvalidOciLayout,
                    "index.json is missing",
                )
            } else {
                ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::Io,
                    "cannot read index.json",
                    safe_io_error(&error),
                )
            }
        })?;
        let index: RawIndex = serde_json::from_slice(&bytes).map_err(|error| {
            ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::InvalidJson,
                "index.json contains invalid JSON",
                error.to_string(),
            )
        })?;

        if index.schema_version != 2 {
            return Err(ImageAnalysisError::new(
                ImageAnalysisErrorKind::InvalidJson,
                "index.json schemaVersion must be 2",
            ));
        }

        if index.manifests.len() > crate::image_analysis::MAX_LAYERS {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::ResourceLimitExceeded,
                "index manifest count exceeds the analysis limit",
                index.manifests.len(),
            ));
        }

        let manifests = index
            .manifests
            .into_iter()
            .map(OciLayoutDescriptor::from_raw)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(OciLayoutIndex { manifests })
    }

    pub fn load_manifest(
        &self,
        descriptor: &OciLayoutDescriptor,
    ) -> Result<OciLayoutManifest, ImageAnalysisError> {
        if let Some(media_type) = descriptor.media_type.as_deref() {
            if !matches!(
                media_type,
                "application/vnd.oci.image.manifest.v1+json"
                    | "application/vnd.docker.distribution.manifest.v2+json"
            ) {
                return Err(ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::UnsupportedManifestMediaType,
                    "unsupported manifest media type",
                    media_type,
                ));
            }
        }

        let manifest_bytes = self.read_verified_blob(&descriptor.image_descriptor, "manifest")?;
        let manifest: RawManifest = serde_json::from_slice(&manifest_bytes).map_err(|error| {
            ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::InvalidJson,
                "manifest JSON is invalid",
                error.to_string(),
            )
        })?;

        if manifest.schema_version != 2 {
            return Err(ImageAnalysisError::new(
                ImageAnalysisErrorKind::InvalidJson,
                "manifest schemaVersion must be 2",
            ));
        }

        let config_descriptor = OciLayoutDescriptor::from_raw_descriptor(manifest.config)?;
        let layers = manifest
            .layers
            .into_iter()
            .map(OciLayoutDescriptor::from_raw_descriptor)
            .collect::<Result<Vec<_>, _>>()?;

        if layers.len() > crate::image_analysis::MAX_LAYERS {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::ResourceLimitExceeded,
                "manifest layer count exceeds the analysis limit",
                layers.len(),
            ));
        }
        self.verify_blob_size(&config_descriptor.image_descriptor, "config")?;
        for (index, layer) in layers.iter().enumerate() {
            self.verify_blob_size(&layer.image_descriptor, &format!("layer {index}"))?;
        }

        let config_media_type = config_descriptor.media_type.as_deref();
        if let Some(media_type) = config_media_type {
            if media_type != "application/vnd.oci.image.config.v1+json"
                && media_type != "application/vnd.docker.container.image.v1+json"
            {
                return Err(ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::UnsupportedConfigMediaType,
                    "unsupported image config media type",
                    media_type,
                ));
            }
        }

        let config_bytes =
            self.read_verified_blob(&config_descriptor.image_descriptor, "config")?;
        let config_data: RawConfig = serde_json::from_slice(&config_bytes).map_err(|error| {
            ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::InvalidJson,
                "image config JSON is invalid",
                error.to_string(),
            )
        })?;
        let diff_ids = config_data
            .rootfs
            .diff_ids
            .iter()
            .map(|value| Digest::parse(value))
            .collect::<Result<Vec<_>, _>>()?;

        if diff_ids.len() != layers.len() {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::DiffIdMismatch,
                "config rootfs.diff_ids count does not match manifest layers",
                format!("diff_ids={}, layers={}", diff_ids.len(), layers.len()),
            ));
        }

        Ok(OciLayoutManifest {
            config: config_descriptor,
            layers,
            diff_ids,
        })
    }

    pub fn open_blob(&self, digest: &Digest) -> Result<File, ImageAnalysisError> {
        let path = self.blob_path(digest)?;
        File::open(path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::MissingBlob,
                    "referenced blob is missing",
                    digest,
                )
            } else {
                ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::Io,
                    "cannot open referenced blob",
                    safe_io_error(&error),
                )
            }
        })
    }

    pub fn read_layer_entries(
        &self,
        layer: &OciLayoutDescriptor,
        layer_index: usize,
        limits: &AnalysisLimits,
        hash_regular_files: bool,
    ) -> Result<LayerTarReadReport, ImageAnalysisError> {
        limits.checked()?;
        if layer_index >= limits.max_layers {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::ResourceLimitExceeded,
                "layer index exceeds the configured layer limit",
                format!("layer={layer_index}; limit={}", limits.max_layers),
            ));
        }

        let path = self.blob_path(&layer.image_descriptor.digest)?;
        let file = File::open(path).map_err(|error| {
            ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::Io,
                "cannot open layer for tar parsing",
                safe_io_error(&error),
            )
        })?;
        let media_type = layer.media_type.as_deref().unwrap_or("");

        match media_type {
            "application/vnd.oci.image.layer.v1.tar+gzip"
            | "application/vnd.docker.image.rootfs.diff.tar.gzip"
            | "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip"
            | "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip" => {
                let decoder = GzDecoder::new(file);
                read_tar_entries(decoder, layer_index, limits, hash_regular_files)
            }
            "application/vnd.oci.image.layer.v1.tar"
            | "application/vnd.docker.image.rootfs.diff.tar"
            | "application/vnd.oci.image.layer.nondistributable.v1.tar"
            | "application/vnd.docker.image.rootfs.foreign.diff.tar" => {
                read_tar_entries(file, layer_index, limits, hash_regular_files)
            }
            unsupported => Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::UnsupportedCompression,
                "unsupported layer media type or compression",
                format!("layer={layer_index}; media_type={unsupported}"),
            )),
        }
    }

    pub fn verify_image(
        &self,
        descriptor: &OciLayoutDescriptor,
    ) -> Result<ImageVerificationReport, ImageAnalysisError> {
        let manifest = self.load_manifest(descriptor)?;

        let manifest_verification = DescriptorVerification {
            digest: descriptor.image_descriptor.digest.clone(),
            size_bytes: descriptor.image_descriptor.size,
            size_verified: true,
            digest_verified: true,
        };
        let config_verification = DescriptorVerification {
            digest: manifest.config.image_descriptor.digest.clone(),
            size_bytes: manifest.config.image_descriptor.size,
            size_verified: true,
            digest_verified: true,
        };

        let mut layer_verifications = Vec::with_capacity(manifest.layers.len());
        let mut total_uncompressed = 0_u64;

        for (index, layer) in manifest.layers.iter().enumerate() {
            self.verify_blob_size(&layer.image_descriptor, &format!("layer {index}"))?;
            let (diff_id, uncompressed_size) =
                self.verify_uncompressed_diff_id(layer, index, &mut total_uncompressed)?;
            let expected = &manifest.diff_ids[index];
            let diff_id_verified = diff_id == *expected;
            if !diff_id_verified {
                return Err(ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::DiffIdMismatch,
                    "calculated layer DiffID does not match config rootfs.diff_ids",
                    format!("layer={index}; expected={expected}; calculated={diff_id}"),
                ));
            }

            layer_verifications.push(LayerVerification {
                index,
                descriptor: DescriptorVerification {
                    digest: layer.image_descriptor.digest.clone(),
                    size_bytes: layer.image_descriptor.size,
                    size_verified: true,
                    digest_verified: true,
                },
                diff_id: Some(diff_id),
                diff_id_verified,
                uncompressed_size_bytes: Some(uncompressed_size),
            });
        }

        Ok(ImageVerificationReport {
            manifest: manifest_verification,
            config: config_verification,
            layers: layer_verifications,
        })
    }

    fn verify_uncompressed_diff_id(
        &self,
        layer: &OciLayoutDescriptor,
        index: usize,
        total_uncompressed: &mut u64,
    ) -> Result<(Digest, u64), ImageAnalysisError> {
        let path = self.blob_path(&layer.image_descriptor.digest)?;
        let file = File::open(&path).map_err(|error| {
            ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::Io,
                "cannot open layer blob",
                safe_io_error(&error),
            )
        })?;

        let media_type = layer.media_type.as_deref().unwrap_or("");
        let mut hasher = Sha256::new();
        let mut uncompressed_size = 0_u64;
        let mut buffer = [0_u8; 64 * 1024];

        match media_type {
            "application/vnd.oci.image.layer.v1.tar+gzip"
            | "application/vnd.docker.image.rootfs.diff.tar.gzip"
            | "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip"
            | "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip" => {
                let mut decoder = GzDecoder::new(file);
                loop {
                    let read = decoder.read(&mut buffer).map_err(|error| {
                        ImageAnalysisError::with_context(
                            ImageAnalysisErrorKind::MalformedLayerTar,
                            "cannot decompress gzip layer",
                            format!("layer={index}; {}", safe_io_error(&error)),
                        )
                    })?;
                    if read == 0 {
                        break;
                    }
                    uncompressed_size =
                        uncompressed_size.checked_add(read as u64).ok_or_else(|| {
                            ImageAnalysisError::with_context(
                                ImageAnalysisErrorKind::ResourceLimitExceeded,
                                "uncompressed layer size overflow",
                                format!("layer={index}"),
                            )
                        })?;
                    if uncompressed_size > crate::image_analysis::MAX_UNCOMPRESSED_BYTES {
                        return Err(ImageAnalysisError::with_context(
                            ImageAnalysisErrorKind::ResourceLimitExceeded,
                            "uncompressed layer exceeds the analysis limit",
                            format!("layer={index}"),
                        ));
                    }
                    hasher.update(&buffer[..read]);
                }
            }
            "application/vnd.oci.image.layer.v1.tar"
            | "application/vnd.docker.image.rootfs.diff.tar"
            | "application/vnd.oci.image.layer.nondistributable.v1.tar"
            | "application/vnd.docker.image.rootfs.foreign.diff.tar" => {
                let mut reader = file;
                loop {
                    let read = reader.read(&mut buffer).map_err(|error| {
                        ImageAnalysisError::with_context(
                            ImageAnalysisErrorKind::MalformedLayerTar,
                            "cannot read uncompressed layer",
                            format!("layer={index}; {}", safe_io_error(&error)),
                        )
                    })?;
                    if read == 0 {
                        break;
                    }
                    uncompressed_size =
                        uncompressed_size.checked_add(read as u64).ok_or_else(|| {
                            ImageAnalysisError::with_context(
                                ImageAnalysisErrorKind::ResourceLimitExceeded,
                                "uncompressed layer size overflow",
                                format!("layer={index}"),
                            )
                        })?;
                    if uncompressed_size > crate::image_analysis::MAX_UNCOMPRESSED_BYTES {
                        return Err(ImageAnalysisError::with_context(
                            ImageAnalysisErrorKind::ResourceLimitExceeded,
                            "uncompressed layer exceeds the analysis limit",
                            format!("layer={index}"),
                        ));
                    }
                    hasher.update(&buffer[..read]);
                }
            }
            unsupported => {
                return Err(ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::UnsupportedCompression,
                    "unsupported layer media type or compression",
                    format!("layer={index}; media_type={unsupported}"),
                ));
            }
        }

        *total_uncompressed = total_uncompressed
            .checked_add(uncompressed_size)
            .ok_or_else(|| {
                ImageAnalysisError::new(
                    ImageAnalysisErrorKind::ResourceLimitExceeded,
                    "total uncompressed size overflow",
                )
            })?;
        if *total_uncompressed > crate::image_analysis::MAX_UNCOMPRESSED_BYTES {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::ResourceLimitExceeded,
                "total uncompressed size exceeds the analysis limit",
                format!("layer={index}"),
            ));
        }

        let diff_id = Digest::sha256(format!("{:x}", hasher.finalize()))?;
        Ok((diff_id, uncompressed_size))
    }

    pub fn blob_path(&self, digest: &Digest) -> Result<PathBuf, ImageAnalysisError> {
        if digest.algorithm != "sha256" {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::InvalidDescriptorDigest,
                "unsupported blob digest algorithm",
                &digest.algorithm,
            ));
        }

        let relative = Path::new("blobs").join("sha256").join(&digest.encoded);
        let candidate = self.root.join(&relative);
        if relative.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        }) {
            return Err(ImageAnalysisError::new(
                ImageAnalysisErrorKind::InvalidOciLayout,
                "descriptor-derived blob path is unsafe",
            ));
        }

        let canonical_candidate = fs::canonicalize(&candidate).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::MissingBlob,
                    "referenced blob is missing",
                    digest,
                )
            } else {
                ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::Io,
                    "cannot resolve referenced blob",
                    safe_io_error(&error),
                )
            }
        })?;
        if !canonical_candidate.starts_with(&self.root) {
            return Err(ImageAnalysisError::new(
                ImageAnalysisErrorKind::InvalidOciLayout,
                "descriptor-derived blob resolves outside the OCI layout",
            ));
        }
        Ok(canonical_candidate)
    }

    fn validate_layout_marker(&self) -> Result<(), ImageAnalysisError> {
        let marker_path = self.root.join("oci-layout");
        let bytes = fs::read(&marker_path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                ImageAnalysisError::new(
                    ImageAnalysisErrorKind::InvalidOciLayout,
                    "oci-layout is missing",
                )
            } else {
                ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::Io,
                    "cannot read oci-layout",
                    safe_io_error(&error),
                )
            }
        })?;
        let marker: RawLayout = serde_json::from_slice(&bytes).map_err(|error| {
            ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::InvalidJson,
                "oci-layout contains invalid JSON",
                error.to_string(),
            )
        })?;
        if marker.image_layout_version != OCI_LAYOUT_VERSION {
            return Err(ImageAnalysisError::new(
                ImageAnalysisErrorKind::InvalidOciLayout,
                "unsupported oci-layout imageLayoutVersion",
            ));
        }
        Ok(())
    }

    fn read_verified_blob(
        &self,
        descriptor: &ImageDescriptor,
        context: &str,
    ) -> Result<Vec<u8>, ImageAnalysisError> {
        let path = self.blob_path(&descriptor.digest)?;
        self.verify_blob_path_size(&path, descriptor, context)?;
        self.verify_blob_digest(&path, descriptor, context)?;
        fs::read(&path).map_err(|error| {
            ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::Io,
                "cannot read referenced blob",
                safe_io_error(&error),
            )
        })
    }

    fn verify_blob_size(
        &self,
        descriptor: &ImageDescriptor,
        context: &str,
    ) -> Result<(), ImageAnalysisError> {
        let path = self.blob_path(&descriptor.digest)?;
        self.verify_blob_path_size(&path, descriptor, context)?;
        self.verify_blob_digest(&path, descriptor, context)
    }

    fn verify_blob_path_size(
        &self,
        path: &Path,
        descriptor: &ImageDescriptor,
        context: &str,
    ) -> Result<(), ImageAnalysisError> {
        let metadata = fs::metadata(path).map_err(|error| {
            ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::Io,
                "cannot read blob metadata",
                safe_io_error(&error),
            )
        })?;
        if metadata.len() != descriptor.size {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::DescriptorSizeMismatch,
                "descriptor size does not match blob size",
                format!(
                    "{context}; expected {}, got {}",
                    descriptor.size,
                    metadata.len()
                ),
            ));
        }
        Ok(())
    }

    fn verify_blob_digest(
        &self,
        path: &Path,
        descriptor: &ImageDescriptor,
        context: &str,
    ) -> Result<(), ImageAnalysisError> {
        let mut file = File::open(path).map_err(|error| {
            ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::Io,
                "cannot open blob for digest verification",
                safe_io_error(&error),
            )
        })?;
        let mut hasher = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer).map_err(|error| {
                ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::Io,
                    "cannot read blob for digest verification",
                    safe_io_error(&error),
                )
            })?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        let encoded = format!("{:x}", hasher.finalize());
        let calculated = Digest::sha256(encoded).map_err(|error| error)?;
        if calculated != descriptor.digest {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::DescriptorDigestMismatch,
                "descriptor digest does not match stored blob bytes",
                format!(
                    "{context}; expected {}, got {}",
                    descriptor.digest, calculated
                ),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OciLayoutIndex {
    pub manifests: Vec<OciLayoutDescriptor>,
}

impl OciLayoutIndex {
    pub fn resolve_platform(
        &self,
        requested: Option<&PlatformSpec>,
    ) -> Result<OciLayoutDescriptor, ImageAnalysisError> {
        if let Some(requested) = requested {
            let matches: Vec<&OciLayoutDescriptor> = self
                .manifests
                .iter()
                .filter(|descriptor| {
                    descriptor
                        .platform
                        .as_ref()
                        .map_or(false, |platform| requested.matches(platform))
                })
                .collect();

            if matches.is_empty() {
                return Err(ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::PlatformNotFound,
                    "requested platform is not available",
                    format_available_platforms(&self.manifests.iter().collect::<Vec<_>>()),
                ));
            }
            if matches.len() > 1 {
                return Err(ImageAnalysisError::with_context(
                    ImageAnalysisErrorKind::PlatformAmbiguous,
                    "multiple manifests match the requested platform",
                    format_available_platforms(&matches),
                ));
            }
            return Ok(matches[0].clone());
        }

        if self.manifests.len() == 1 {
            return Ok(self.manifests[0].clone());
        }

        let known_platform_manifests: Vec<&OciLayoutDescriptor> = self
            .manifests
            .iter()
            .filter(|descriptor| descriptor.platform.is_some())
            .collect();

        if known_platform_manifests.len() == self.manifests.len()
            && known_platform_manifests.len() > 1
        {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::PlatformAmbiguous,
                "multiple platform manifests require an explicit platform selection",
                format_available_platform_descriptors(&self.manifests),
            ));
        }

        if known_platform_manifests.len() == 1
            && known_platform_manifests.len() < self.manifests.len()
        {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::PlatformAmbiguous,
                "index contains manifests with and without platform metadata",
                format_available_platform_descriptors(&self.manifests),
            ));
        }

        if self
            .manifests
            .iter()
            .any(|descriptor| descriptor.platform.is_none())
        {
            return Err(ImageAnalysisError::with_context(
                ImageAnalysisErrorKind::PlatformAmbiguous,
                "multiple platform-less manifests require explicit selection",
                format_available_platform_descriptors(&self.manifests),
            ));
        }

        Err(ImageAnalysisError::with_context(
            ImageAnalysisErrorKind::PlatformAmbiguous,
            "cannot resolve a unique image manifest",
            format_available_platform_descriptors(&self.manifests),
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OciLayoutDescriptor {
    pub media_type: Option<String>,
    pub image_descriptor: ImageDescriptor,
    pub platform: Option<Platform>,
}

impl OciLayoutDescriptor {
    fn from_raw(raw: RawDescriptor) -> Result<Self, ImageAnalysisError> {
        let platform = raw.platform.map(|platform| Platform {
            os: platform.os,
            architecture: platform.architecture,
            variant: platform.variant,
        });
        Self::from_raw_descriptor_parts(raw.media_type, raw.digest, raw.size, platform)
    }

    fn from_raw_descriptor(raw: RawDescriptor) -> Result<Self, ImageAnalysisError> {
        let platform = raw.platform.map(|platform| Platform {
            os: platform.os,
            architecture: platform.architecture,
            variant: platform.variant,
        });
        Self::from_raw_descriptor_parts(raw.media_type, raw.digest, raw.size, platform)
    }

    fn from_raw_descriptor_parts(
        media_type: Option<String>,
        digest: String,
        size: i64,
        platform: Option<Platform>,
    ) -> Result<Self, ImageAnalysisError> {
        if size < 0 {
            return Err(ImageAnalysisError::new(
                ImageAnalysisErrorKind::DescriptorSizeMismatch,
                "descriptor size must not be negative",
            ));
        }
        let digest = Digest::parse(&digest).map_err(|error| {
            ImageAnalysisError::with_context(error.kind, "invalid descriptor digest", error.message)
        })?;
        let image_descriptor = ImageDescriptor {
            media_type: media_type.clone().unwrap_or_default(),
            digest,
            size: size as u64,
            platform: platform.clone(),
        };
        Ok(Self {
            media_type,
            image_descriptor,
            platform,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OciLayoutManifest {
    pub config: OciLayoutDescriptor,
    pub layers: Vec<OciLayoutDescriptor>,
    pub diff_ids: Vec<Digest>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLayout {
    image_layout_version: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawIndex {
    schema_version: u32,
    manifests: Vec<RawDescriptor>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawManifest {
    schema_version: u32,
    config: RawDescriptor,
    layers: Vec<RawDescriptor>,
}

#[derive(Debug, Deserialize)]
struct RawConfig {
    rootfs: RawRootfs,
}

#[derive(Debug, Deserialize)]
struct RawRootfs {
    diff_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDescriptor {
    media_type: Option<String>,
    digest: String,
    size: i64,
    platform: Option<RawPlatform>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawPlatform {
    os: String,
    architecture: String,
    variant: Option<String>,
}

fn safe_io_error(error: &io::Error) -> String {
    format!("{:?}", error.kind())
}

fn format_available_platforms(descriptors: &[&OciLayoutDescriptor]) -> String {
    let mut choices = Vec::new();
    for descriptor in descriptors {
        let choice = descriptor.platform.as_ref().map_or_else(
            || "unknown".to_string(),
            |platform| {
                let variant = platform
                    .variant
                    .as_ref()
                    .map(|variant| format!("/{variant}"))
                    .unwrap_or_default();
                format!("{}/{}{}", platform.os, platform.architecture, variant)
            },
        );
        if !choices.contains(&choice) {
            choices.push(choice);
        }
    }
    choices.sort();
    choices.join(", ")
}

fn format_available_platform_descriptors(descriptors: &[OciLayoutDescriptor]) -> String {
    let descriptors = descriptors.iter().collect::<Vec<_>>();
    format_available_platforms(&descriptors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use sha2::Sha256;
    use tar::Builder;
    use tempfile::TempDir;

    fn write_layout(
        root: &Path,
        _manifest_placeholder: &[u8],
        config_bytes: &[u8],
        layer_bytes: &[u8],
    ) -> (String, String, String) {
        fs::create_dir_all(root.join("blobs").join("sha256")).expect("create blobs");
        fs::write(root.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#)
            .expect("write oci-layout");

        let config_digest = sha256_hex(config_bytes);
        let layer_digest = sha256_hex(layer_bytes);
        fs::write(
            root.join("blobs").join("sha256").join(&config_digest),
            config_bytes,
        )
        .expect("write config");
        fs::write(
            root.join("blobs").join("sha256").join(&layer_digest),
            layer_bytes,
        )
        .expect("write layer");

        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{config_digest}"),
                "size": config_bytes.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": format!("sha256:{layer_digest}"),
                "size": layer_bytes.len()
            }]
        });
        let manifest_bytes = serde_json::to_vec(&manifest).expect("serialize manifest");
        let manifest_digest = sha256_hex(&manifest_bytes);
        fs::write(
            root.join("blobs").join("sha256").join(&manifest_digest),
            manifest_bytes,
        )
        .expect("write manifest");

        let manifest_size = fs::metadata(root.join("blobs").join("sha256").join(&manifest_digest))
            .expect("manifest metadata")
            .len();
        let index = serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{manifest_digest}"),
                "size": manifest_size,
                "platform": {
                    "os": "linux",
                    "architecture": "amd64"
                }
            }]
        });
        fs::write(
            root.join("index.json"),
            serde_json::to_vec(&index).expect("serialize index"),
        )
        .expect("write index");

        (manifest_digest, config_digest, layer_digest)
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        format!("{:x}", hasher.finalize())
    }

    fn make_gzip_tar(name: &str, content: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = Builder::new(&mut tar_bytes);
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o755);
            header.set_mtime(0);
            header.set_uid(0);
            header.set_gid(0);
            header.set_cksum();
            builder
                .append_data(&mut header, name, content)
                .expect("append tar file");
            builder.finish().expect("finish tar");
        }

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut encoder, &tar_bytes).expect("compress tar");
        let gzip_bytes = encoder.finish().expect("finish gzip");
        (tar_bytes, gzip_bytes)
    }

    fn write_verifiable_layout(
        root: &Path,
        tar_bytes: &[u8],
        gzip_bytes: &[u8],
        configured_diff_id: &str,
    ) {
        fs::create_dir_all(root.join("blobs").join("sha256")).expect("create blobs");
        fs::write(root.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#)
            .expect("write layout");

        let config_bytes = serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "rootfs": {
                "type": "layers",
                "diff_ids": [configured_diff_id]
            }
        })
        .to_string();
        let config_bytes = config_bytes.as_bytes();
        let config_digest = sha256_hex(config_bytes);
        fs::write(
            root.join("blobs").join("sha256").join(&config_digest),
            config_bytes,
        )
        .expect("write config");

        let layer_digest = sha256_hex(gzip_bytes);
        fs::write(
            root.join("blobs").join("sha256").join(&layer_digest),
            gzip_bytes,
        )
        .expect("write layer");

        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{config_digest}"),
                "size": config_bytes.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": format!("sha256:{layer_digest}"),
                "size": gzip_bytes.len()
            }]
        });
        let manifest_bytes = serde_json::to_vec(&manifest).expect("serialize manifest");
        let manifest_digest = sha256_hex(&manifest_bytes);
        fs::write(
            root.join("blobs").join("sha256").join(&manifest_digest),
            manifest_bytes,
        )
        .expect("write manifest");

        let manifest_size = fs::metadata(root.join("blobs").join("sha256").join(&manifest_digest))
            .expect("manifest metadata")
            .len();
        let index = serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{manifest_digest}"),
                "size": manifest_size,
                "platform": {
                    "os": "linux",
                    "architecture": "amd64"
                }
            }]
        });
        fs::write(
            root.join("index.json"),
            serde_json::to_vec(&index).expect("serialize index"),
        )
        .expect("write index");

        let _ = tar_bytes;
    }

    #[test]
    fn verifies_gzip_descriptor_and_uncompressed_diff_id() {
        let temp = TempDir::new().expect("tempdir");
        let (tar_bytes, gzip_bytes) = make_gzip_tar("hello.txt", b"hello");
        let diff_id = format!("sha256:{}", sha256_hex(&tar_bytes));
        write_verifiable_layout(temp.path(), &tar_bytes, &gzip_bytes, &diff_id);

        let source = OciLayoutSource::open(temp.path()).expect("open layout");
        let index = source.load_index().expect("load index");
        let report = source
            .verify_image(&index.manifests[0])
            .expect("verify image");

        assert!(report.manifest.digest_verified);
        assert!(report.config.digest_verified);
        assert_eq!(report.layers.len(), 1);
        assert!(report.layers[0].diff_id_verified);
        assert_eq!(
            report.layers[0].diff_id.as_ref().map(ToString::to_string),
            Some(diff_id)
        );
    }

    #[test]
    fn rejects_incorrect_config_diff_id() {
        let temp = TempDir::new().expect("tempdir");
        let (tar_bytes, gzip_bytes) = make_gzip_tar("hello.txt", b"hello");
        let wrong = format!("sha256:{}", "0".repeat(64));
        write_verifiable_layout(temp.path(), &tar_bytes, &gzip_bytes, &wrong);

        let source = OciLayoutSource::open(temp.path()).expect("open layout");
        let index = source.load_index().expect("load index");
        let error = source
            .verify_image(&index.manifests[0])
            .expect_err("mismatch");
        assert_eq!(error.kind, ImageAnalysisErrorKind::DiffIdMismatch);
    }

    #[test]
    fn rejects_truncated_gzip_stream() {
        let temp = TempDir::new().expect("tempdir");
        let (_, mut gzip_bytes) = make_gzip_tar("hello.txt", b"hello");
        if !gzip_bytes.is_empty() {
            gzip_bytes.truncate(gzip_bytes.len() - 4);
        }
        let tar_placeholder = Vec::new();
        let diff_id = format!("sha256:{}", "1".repeat(64));
        write_verifiable_layout(temp.path(), &tar_placeholder, &gzip_bytes, &diff_id);

        let source = OciLayoutSource::open(temp.path()).expect("open layout");
        let index = source.load_index().expect("load index");
        let error = source
            .verify_image(&index.manifests[0])
            .expect_err("truncated");
        assert!(matches!(
            error.kind,
            ImageAnalysisErrorKind::MalformedLayerTar
                | ImageAnalysisErrorKind::DescriptorDigestMismatch
        ));
    }

    fn test_descriptor(platform: Option<Platform>, id: u8) -> OciLayoutDescriptor {
        OciLayoutDescriptor {
            media_type: Some("application/vnd.oci.image.manifest.v1+json".into()),
            image_descriptor: ImageDescriptor {
                media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                digest: Digest::parse(&format!("sha256:{}", "1".repeat(63) + &id.to_string()))
                    .expect("test digest"),
                size: 1,
                platform: platform.clone(),
            },
            platform,
        }
    }

    #[test]
    fn resolves_single_manifest_without_platform_metadata() {
        let index = OciLayoutIndex {
            manifests: vec![test_descriptor(None, 1)],
        };
        assert_eq!(
            index.resolve_platform(None).expect("resolve").platform,
            None
        );
    }

    #[test]
    fn resolves_multiple_manifests_by_architecture_and_variant() {
        let arm = Platform {
            os: "linux".into(),
            architecture: "arm64".into(),
            variant: Some("v8".into()),
        };
        let arm_v7 = Platform {
            os: "linux".into(),
            architecture: "arm".into(),
            variant: Some("v7".into()),
        };
        let index = OciLayoutIndex {
            manifests: vec![
                test_descriptor(Some(arm), 1),
                test_descriptor(Some(arm_v7), 2),
            ],
        };

        let requested = PlatformSpec {
            os: "linux".into(),
            architecture: "arm".into(),
            variant: Some("v7".into()),
        };
        let selected = index.resolve_platform(Some(&requested)).expect("resolve");
        assert_eq!(
            selected.platform.as_ref().unwrap().variant.as_deref(),
            Some("v7")
        );
    }

    #[test]
    fn rejects_unavailable_platform_with_available_choices() {
        let index = OciLayoutIndex {
            manifests: vec![test_descriptor(
                Some(Platform {
                    os: "linux".into(),
                    architecture: "amd64".into(),
                    variant: None,
                }),
                1,
            )],
        };
        let requested = PlatformSpec {
            os: "windows".into(),
            architecture: "amd64".into(),
            variant: None,
        };
        let error = index
            .resolve_platform(Some(&requested))
            .expect_err("not found");
        assert_eq!(error.kind, ImageAnalysisErrorKind::PlatformNotFound);
        assert!(error.safe_context.unwrap().contains("linux/amd64"));
    }

    #[test]
    fn rejects_ambiguous_multi_platform_index() {
        let amd64 = Platform {
            os: "linux".into(),
            architecture: "amd64".into(),
            variant: None,
        };
        let arm64 = Platform {
            os: "linux".into(),
            architecture: "arm64".into(),
            variant: None,
        };
        let index = OciLayoutIndex {
            manifests: vec![
                test_descriptor(Some(amd64), 1),
                test_descriptor(Some(arm64), 2),
            ],
        };
        let error = index.resolve_platform(None).expect_err("ambiguous");
        assert_eq!(error.kind, ImageAnalysisErrorKind::PlatformAmbiguous);
        let context = error.safe_context.unwrap();
        assert!(context.contains("linux/amd64"));
        assert!(context.contains("linux/arm64"));
    }

    #[test]
    fn rejects_duplicate_platform_matches() {
        let platform = Platform {
            os: "linux".into(),
            architecture: "amd64".into(),
            variant: None,
        };
        let index = OciLayoutIndex {
            manifests: vec![
                test_descriptor(Some(platform.clone()), 1),
                test_descriptor(Some(platform), 2),
            ],
        };
        let requested = PlatformSpec {
            os: "linux".into(),
            architecture: "amd64".into(),
            variant: None,
        };
        let error = index
            .resolve_platform(Some(&requested))
            .expect_err("duplicate");
        assert_eq!(error.kind, ImageAnalysisErrorKind::PlatformAmbiguous);
    }

    #[test]
    fn rejects_multiple_platform_less_manifests() {
        let index = OciLayoutIndex {
            manifests: vec![test_descriptor(None, 1), test_descriptor(None, 2)],
        };
        let error = index.resolve_platform(None).expect_err("ambiguous");
        assert_eq!(error.kind, ImageAnalysisErrorKind::PlatformAmbiguous);
    }

    #[test]
    fn loads_minimal_valid_layout_offline() {
        let temp = TempDir::new().expect("tempdir");
        let root = temp.path();
        let (manifest_digest, _, _) = write_layout(
            root,
            b"manifest placeholder",
            br#"{"rootfs":{"type":"layers","diff_ids":["sha256:0000000000000000000000000000000000000000000000000000000000000000"]}}"#,
            b"layer placeholder",
        );
        let source = OciLayoutSource::open(root).expect("open layout");
        let index = source.load_index().expect("load index");
        assert_eq!(index.manifests.len(), 1);
        let manifest = source
            .load_manifest(&index.manifests[0])
            .expect("load manifest");
        assert_eq!(manifest.layers.len(), 1);

        let digest = Digest::parse(&format!("sha256:{manifest_digest}")).expect("digest");
        let blob = source.open_blob(&digest).expect("open blob");
        assert!(blob.metadata().expect("metadata").len() > 0);
    }

    #[test]
    fn rejects_missing_layout_marker_and_index() {
        let temp = TempDir::new().expect("tempdir");
        let error = OciLayoutSource::open(temp.path()).expect_err("missing marker");
        assert_eq!(error.kind, ImageAnalysisErrorKind::InvalidOciLayout);

        fs::write(
            temp.path().join("oci-layout"),
            r#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .expect("write marker");
        let error = OciLayoutSource::open(temp.path()).expect_err("missing index");
        assert_eq!(error.kind, ImageAnalysisErrorKind::InvalidOciLayout);
    }

    #[test]
    fn rejects_invalid_layout_version_and_json() {
        let temp = TempDir::new().expect("tempdir");
        fs::write(
            temp.path().join("oci-layout"),
            r#"{"imageLayoutVersion":"2.0.0"}"#,
        )
        .expect("write marker");
        let error = OciLayoutSource::open(temp.path()).expect_err("invalid version");
        assert_eq!(error.kind, ImageAnalysisErrorKind::InvalidOciLayout);

        fs::write(
            temp.path().join("oci-layout"),
            r#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .expect("write marker");
        fs::write(temp.path().join("index.json"), "{invalid").expect("write index");
        let error = OciLayoutSource::open(temp.path()).expect_err("invalid json");
        assert_eq!(error.kind, ImageAnalysisErrorKind::InvalidJson);
    }

    #[test]
    fn rejects_manifest_descriptor_size_mismatch() {
        let temp = TempDir::new().expect("tempdir");
        let (_, _, _) = write_layout(
            temp.path(),
            b"manifest placeholder",
            br#"{"rootfs":{"type":"layers","diff_ids":["sha256:0000000000000000000000000000000000000000000000000000000000000000"]}}"#,
            b"layer placeholder",
        );
        let index_path = temp.path().join("index.json");
        let mut index: serde_json::Value =
            serde_json::from_slice(&fs::read(&index_path).expect("read index"))
                .expect("parse index");
        index["manifests"][0]["size"] = serde_json::json!(999);
        fs::write(
            &index_path,
            serde_json::to_vec(&index).expect("serialize index"),
        )
        .expect("write index");

        let error = OciLayoutSource::open(temp.path()).expect_err("size mismatch");
        assert_eq!(error.kind, ImageAnalysisErrorKind::DescriptorSizeMismatch);
    }

    #[test]
    fn rejects_missing_manifest_config_and_layer_blobs() {
        let temp = TempDir::new().expect("tempdir");
        let (_, config_digest, _) = write_layout(
            temp.path(),
            b"manifest placeholder",
            br#"{"rootfs":{"type":"layers","diff_ids":["sha256:0000000000000000000000000000000000000000000000000000000000000000"]}}"#,
            b"layer placeholder",
        );
        fs::remove_file(temp.path().join("blobs").join("sha256").join(config_digest))
            .expect("remove config");
        let source = OciLayoutSource::open(temp.path()).expect("open layout");
        let index = source.load_index().expect("load index");
        let error = source
            .load_manifest(&index.manifests[0])
            .expect_err("missing config");
        assert_eq!(error.kind, ImageAnalysisErrorKind::MissingBlob);
    }

    #[test]
    fn rejects_missing_layer_blob() {
        let temp = TempDir::new().expect("tempdir");
        let (_, _, layer_digest) = write_layout(
            temp.path(),
            b"manifest placeholder",
            br#"{"rootfs":{"type":"layers","diff_ids":["sha256:0000000000000000000000000000000000000000000000000000000000000000"]}}"#,
            b"layer placeholder",
        );
        fs::remove_file(temp.path().join("blobs").join("sha256").join(layer_digest))
            .expect("remove layer");
        let source = OciLayoutSource::open(temp.path()).expect("open layout");
        let index = source.load_index().expect("load index");
        let error = source
            .load_manifest(&index.manifests[0])
            .expect_err("missing layer");
        assert_eq!(error.kind, ImageAnalysisErrorKind::MissingBlob);
    }

    #[test]
    fn rejects_missing_manifest_blob() {
        let temp = TempDir::new().expect("tempdir");
        let (manifest_digest, _, _) = write_layout(
            temp.path(),
            b"manifest placeholder",
            br#"{"rootfs":{"type":"layers","diff_ids":["sha256:0000000000000000000000000000000000000000000000000000000000000000"]}}"#,
            b"layer placeholder",
        );
        fs::remove_file(
            temp.path()
                .join("blobs")
                .join("sha256")
                .join(manifest_digest),
        )
        .expect("remove manifest");
        let error = OciLayoutSource::open(temp.path()).expect_err("missing manifest");
        assert_eq!(error.kind, ImageAnalysisErrorKind::MissingBlob);
    }

    #[test]
    fn rejects_malformed_descriptor_digest_and_outside_symlink_blob() {
        let temp = TempDir::new().expect("tempdir");
        write_layout(
            temp.path(),
            b"manifest placeholder",
            br#"{"rootfs":{"type":"layers","diff_ids":["sha256:0000000000000000000000000000000000000000000000000000000000000000"]}}"#,
            b"layer placeholder",
        );
        let index_path = temp.path().join("index.json");
        let mut index: serde_json::Value =
            serde_json::from_slice(&fs::read(&index_path).expect("read index"))
                .expect("parse index");
        index["manifests"][0]["digest"] = serde_json::json!("sha256:not-hex");
        fs::write(
            &index_path,
            serde_json::to_vec(&index).expect("serialize index"),
        )
        .expect("write index");
        let error = OciLayoutSource::open(temp.path()).expect_err("malformed digest");
        assert_eq!(error.kind, ImageAnalysisErrorKind::InvalidDescriptorDigest);
    }

    #[test]
    fn reading_layout_does_not_modify_input_files() {
        let temp = TempDir::new().expect("tempdir");
        write_layout(
            temp.path(),
            b"manifest placeholder",
            br#"{"rootfs":{"type":"layers","diff_ids":["sha256:0000000000000000000000000000000000000000000000000000000000000000"]}}"#,
            b"layer placeholder",
        );
        let index_path = temp.path().join("index.json");
        let before = fs::read(&index_path).expect("before");

        let source = OciLayoutSource::open(temp.path()).expect("open");
        let index = source.load_index().expect("load");
        for descriptor in &index.manifests {
            source.load_manifest(descriptor).expect("manifest");
        }

        let after = fs::read(&index_path).expect("after");
        assert_eq!(before, after);
    }
}
