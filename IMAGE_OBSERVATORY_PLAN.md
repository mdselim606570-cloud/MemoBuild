# MemoBuild Image Observatory — Engineering Plan

> **Status:** Experimental design / implementation roadmap  
> **Repository:** [`iscexpo-dev/MemoBuild`](https://github.com/iscexpo-dev/MemoBuild)  
> **Baseline inspected:** 2026-12-12, default branch `main`  
> **Primary reference:** [`wagoodman/dive`](https://github.com/wagoodman/dive)  
> **Standards reference:** [Open Container Initiative (OCI) Image Specification](https://github.com/opencontainers/image-spec)

---

## 1. Executive summary

**Image Observatory** is a read-only Docker/OCI image analysis subsystem for MemoBuild. It should make an image explainable at several levels:

1. **Image:** platform, config, manifest, compressed and uncompressed size, layer count, digest/integrity status.
2. **Layer:** ordered layer list, media type, compressed size, uncompressed size, DiffID, file-entry counts, and size contribution.
3. **Filesystem:** files added, modified, replaced, and deleted by each layer; the final merged filesystem view; largest files and duplicate contents.
4. **Efficiency:** likely wasted bytes, repeated payload, and actionable Dockerfile/build recommendations.
5. **Operations:** stable JSON reports, CLI output, optional CI thresholds, metrics, and tracing.

The first release should analyze an existing OCI image layout from local disk. It must not need a running Docker daemon, registry credentials, or the MemoBuild image exporter. This isolates correctness and makes fixtures reproducible. Additional source adapters can be added after the OCI-layout path is reliable.

The feature is inspired by Dive's layer-by-layer filesystem inspection, image-efficiency estimates, and automation-oriented output. MemoBuild should reuse those product ideas without copying its implementation or treating its waste estimate as a guaranteed amount of reclaimable storage.

### Product principle

> **Inspect the bytes and filesystem changes that are actually present in the image. Explain likely inefficiencies without mutating the image or overstating savings.**

### Initial delivery target

A developer should be able to run:

```bash
memobuild image analyze ./path/to/oci-layout
memobuild image analyze ./path/to/oci-layout --format json --output image-report.json
memobuild image layers ./path/to/oci-layout
memobuild image files ./path/to/oci-layout --largest 30
```

The exact Clap nesting may be adjusted to fit the current command structure, but the user-facing capabilities and stable report contract should remain.

---

## 2. Repository baseline and evidence

This plan is based on remote source inspection of the default branch on 2026-12-12. No repository code was built or tested as part of this documentation task. Every implementation task must re-check the live branch before editing.

### 2.1 Relevant current code

| Area | Current location | Observed state | Design implication |
|---|---|---|---|
| Rust package | `Cargo.toml` | Single package named `memobuild`, Rust 2021; not currently a multi-crate workspace | Add a focused module first; do not introduce a workspace migration for this feature |
| Public library | `src/lib.rs` | Exposes modules including `docker`, `export`, `graph`, `metrics`, `sbom`, and `tracing` | Add `pub mod image_analysis` only when its module API is ready |
| Dockerfile parsing | `src/docker/parser.rs` | Parses a subset of Dockerfile instructions | Treat Dockerfile advice as best-effort attribution, not as proof of runtime filesystem effects |
| Build graph | `src/graph.rs` | Represents build nodes and dependencies | A graph node is not a substitute for a captured filesystem changeset |
| OCI export | `src/export/` | Contains config, layer, manifest, exporter, registry, and utility modules | Keep source-image analysis separate from export implementation |
| Layer writer | `src/export/layer.rs` | `create_layer_tar()` currently writes a marker file for a graph node rather than a real build filesystem diff | Exported layers are not yet suitable as realistic filesystem-analysis fixtures |
| OCI config | `src/export/config.rs` | Copies `LayerInfo.diff_id` into `rootfs.diff_ids`; currently hardcodes `amd64` / `linux` | Correct DiffID calculation and platform selection in a separate exporter workstream |
| OCI manifest/index | `src/export/manifest.rs` | Has local manifest, descriptor, and index structures | Reuse or replace only after checking coverage of the OCI spec and current `oci-spec` dependency |
| Export orchestration | `src/export/oci_exporter.rs` | Writes blobs, manifest, index, and `oci-layout` | Analyzer must independently validate layouts instead of trusting exporter output |
| Metrics | `src/metrics.rs` | Uses `prometheus-client`; current metrics focus on cache, builds, cluster, replication, artifact size, and GC | Add bounded-cardinality image-analysis instruments; do not assume an HTTP `/metrics` endpoint is already wired |
| CLI | `src/main.rs` | Uses Clap; includes an `InspectResource::Image` variant | Inspect the existing image-inspection handler before adding a new command; extend rather than duplicate it where appropriate |
| Container image | `docker/Dockerfile.server` | Uses `TARGETARCH` to form a Rust target triple | Audit Buildx architecture mapping separately; Docker `amd64` / `arm64` are not Rust target-triple architecture names |

### 2.2 Confirmed correctness issue in the current exporter

`src/export/layer.rs::create_layer_tar()` currently:

- creates a gzip-compressed tar;
- writes one synthetic `memobuild/node-<id>.txt` marker entry;
- calculates the descriptor digest from the compressed file bytes;
- calculates `diff_id` from `content` (the marker text), not from the complete uncompressed tar byte stream.

For OCI images, these are different values:

- **Layer descriptor digest:** digest of the stored layer blob bytes (for a gzip layer, the compressed tar stream).
- **DiffID:** digest of the uncompressed layer tar stream.

The analyzer must calculate and verify both independently. The exporter correction is tracked separately in Section 12 so that it does not block building a source-independent analyzer.

### 2.3 Known unknowns to resolve during implementation

Do not assume any of the following without inspecting the relevant handler or running the code:

- whether the existing `inspect image` command performs real OCI analysis or only prints metadata;
- whether a Prometheus scrape endpoint is registered and served by the server;
- whether all OCI media types and compression formats emitted or accepted by MemoBuild are supported;
- whether integration tests cover real OCI layouts and platform selection;
- whether the current CI baseline is green on all supported targets.

Record these as **unknown** until verified.

---

## 3. Goals, non-goals, and design principles

### 3.1 Goals

- Read and validate an OCI image layout from a local directory.
- Resolve an image index to a platform-specific manifest.
- Verify descriptor digests and sizes.
- Stream-decompress supported layer formats and verify DiffIDs.
- Parse layer tar entries without extracting them to arbitrary host paths.
- Build a layer-aware filesystem model, including OCI whiteouts.
- Explain per-layer changes and final visible filesystem contents.
- Report compressed, uncompressed, and final-filesystem size metrics separately.
- Estimate superseded/deleted lower-layer payload and duplicate file contents.
- Emit deterministic JSON and readable terminal output.
- Provide rules-based recommendations with evidence and confidence.
- Add low-cardinality metrics and useful OpenTelemetry spans.
- Keep analysis read-only, offline-first, bounded, and testable.

### 3.2 Non-goals for the first release

- Running arbitrary commands inside an image.
- Modifying, squashing, rewriting, signing, or pushing an image.
- Replacing Docker/BuildKit as the image builder.
- Claiming that every reported waste byte can be recovered by a particular Dockerfile edit.
- Reconstructing exact original Dockerfile instructions from an arbitrary registry image.
- Supporting every registry, runtime, compression, filesystem feature, or foreign layer type in the first release.
- Automatically applying recommendations.
- Moving the repository into a Cargo workspace as part of Image Observatory.

### 3.3 Non-negotiable principles

1. **Read-only:** analysis never changes source image content.
2. **Source-independent core:** parsing and analysis do not depend on MemoBuild's exporter or build graph.
3. **OCI-correct:** descriptor digest, uncompressed DiffID, media type, platform, and whiteout semantics are handled explicitly.
4. **No unsafe extraction:** tar paths are parsed as archive paths; never join an untrusted entry path to a host extraction directory.
5. **Bounded resources:** enforce limits for image size, layer count, uncompressed bytes, entries, file sizes, path length, and analysis time.
6. **Evidence-based estimates:** label heuristic findings and distinguish them from verified byte counts.
7. **Deterministic output:** same input and options produce stable JSON apart from explicitly volatile metadata.
8. **Incremental integration:** one coherent capability per change; do not combine feature delivery with broad module or package restructuring.

---

## 4. Proposed architecture

### 4.1 High-level data flow

```text
CLI
 └── ImageAnalysisService
      ├── SourceResolver
      │    └── OCI layout directory (P0)
      │         ├── oci-layout
      │         ├── index.json
      │         ├── manifest(s)
      │         ├── config blob
      │         └── layer blobs
      ├── PlatformResolver
      ├── DescriptorVerifier
      ├── LayerReader
      │    ├── compressed blob digest verification
      │    ├── decompression
      │    ├── uncompressed DiffID verification
      │    └── streaming tar entry reader
      ├── FilesystemAnalyzer
      │    ├── per-layer changeset
      │    ├── OCI whiteout handling
      │    └── merged filesystem index
      ├── AnalysisEngines
      │    ├── size profiler
      │    ├── largest files
      │    ├── duplicate-content detector
      │    ├── wasted-byte estimator
      │    └── recommendation rules
      ├── ReportBuilder
      │    ├── terminal summary
      │    └── versioned JSON report
      └── Instrumentation
           ├── Prometheus metrics
           └── OpenTelemetry spans
```

### 4.2 Module layout

Create a focused module under the existing single crate:

```text
src/
  image_analysis/
    mod.rs
    service.rs
    config.rs
    error.rs
    model.rs
    source/
      mod.rs
      oci_layout.rs
      oci_archive.rs       # later
      docker_archive.rs    # later
      registry.rs          # later
    oci/
      mod.rs
      descriptor.rs
      index.rs
      manifest.rs
      platform.rs
      config.rs
      verify.rs
    layer/
      mod.rs
      reader.rs
      decompress.rs
      tar_entry.rs
    filesystem/
      mod.rs
      path.rs
      changeset.rs
      whiteout.rs
      merged.rs
    analysis/
      mod.rs
      size.rs
      largest.rs
      duplicate.rs
      waste.rs
      recommendation.rs
    report/
      mod.rs
      json.rs
      text.rs
    instrumentation.rs
```

Keep modules private by default. Re-export only stable public request, response, configuration, and error types from `image_analysis::mod`.

### 4.3 Dependency direction

```text
CLI / server adapter
       |
       v
ImageAnalysisService
       |
       +--> source adapters
       +--> OCI metadata and verification
       +--> layer streaming
       +--> filesystem model
       +--> analysis engines
       +--> report serialization
       +--> instrumentation adapter
```

Core parsing and analysis must not import Clap, Axum, Docker client libraries, registry credentials, or server state. The CLI translates user input to a request and formats the result. Future HTTP endpoints should use the same service and report model.

---

## 5. Core contracts and data model

The following are design contracts, not code that already exists. Names may be adjusted to match local conventions, but semantic guarantees must be preserved.

### 5.1 Analysis request and limits

```rust
pub struct ImageAnalysisRequest {
    pub source: ImageSourceSpec,
    pub platform: Option<PlatformSpec>,
    pub include_file_details: bool,
    pub calculate_duplicates: bool,
    pub calculate_waste: bool,
    pub recommendations: bool,
}

pub struct AnalysisLimits {
    pub max_layers: usize,
    pub max_entries_per_layer: usize,
    pub max_total_entries: usize,
    pub max_compressed_bytes: u64,
    pub max_uncompressed_bytes: u64,
    pub max_single_file_bytes: u64,
    pub max_path_bytes: usize,
    pub max_duplicate_hash_bytes: u64,
}
```

Requirements:

- Provide safe defaults.
- Allow explicit user overrides only within documented hard ceilings or an explicit unsafe override if the project later decides one is necessary.
- Reject limit violations with an actionable error; do not silently truncate and report the result as complete.
- A partial report, if introduced later, must be explicitly marked `complete: false` with machine-readable omissions.

### 5.2 Source adapter contract

```rust
pub enum ImageSourceSpec {
    OciLayout { path: std::path::PathBuf },
    OciArchive { path: std::path::PathBuf },
    // Future: DockerArchive, RegistryReference, ContainerdImage
}

pub trait ImageSource {
    fn resolve(&self, request: &ImageAnalysisRequest)
        -> Result<ResolvedImage, ImageAnalysisError>;
}
```

`ResolvedImage` should contain verified/readable metadata references and blob access handles, not an eagerly materialized copy of every layer. Blob access should support bounded streaming.

P0 source support:

- directory contains `oci-layout`, `index.json`, and referenced blobs;
- descriptor references resolve within the selected layout root;
- absolute paths and path traversal in descriptor-derived file paths are rejected;
- missing blobs and malformed metadata produce typed errors.

Later sources must adapt to the same core interfaces. A registry adapter must not introduce authentication or network behavior into the OCI parser.

### 5.3 OCI metadata contract

Represent at minimum:

```rust
pub struct ImageDescriptor {
    pub media_type: String,
    pub digest: Digest,
    pub size: u64,
    pub platform: Option<Platform>,
}

pub struct Platform {
    pub os: String,
    pub architecture: String,
    pub variant: Option<String>,
}

pub struct ImageManifestModel {
    pub config: ImageDescriptor,
    pub layers: Vec<ImageDescriptor>,
}

pub struct LayerMetadata {
    pub index: usize,
    pub digest: Digest,
    pub diff_id: Option<Digest>,
    pub media_type: String,
    pub compressed_size_bytes: u64,
    pub uncompressed_size_bytes: Option<u64>,
}
```

Requirements:

- Parse an OCI index and choose the requested platform deterministically.
- If no platform is supplied and several manifests are available, report the available choices and require explicit selection rather than silently choosing an arbitrary manifest.
- Validate `schemaVersion`, media types, descriptor size, and digest syntax.
- Hash the exact stored blob bytes for descriptor verification.
- Hash the exact uncompressed layer tar stream for DiffID verification.
- Do not infer DiffIDs from extracted file contents or from JSON metadata.
- Treat config rootfs DiffID count/order alignment with manifest layers as a validation condition.
- Preserve unknown annotations and media types when safe to do so; reject unsupported content when it prevents a trustworthy analysis.

### 5.4 Digest contract

Use a typed digest value:

```rust
pub struct Digest {
    pub algorithm: String,
    pub encoded: String,
}
```

Initial mandatory algorithm: `sha256`.

Rules:

- Validate algorithm and digest length/format before reading a blob.
- Compute the descriptor digest over the bytes stored in the layout.
- Compute DiffID over the uncompressed tar bytes, including tar headers, padding, and end-of-archive blocks as represented by the uncompressed stream.
- Do not assume the compressed digest equals the DiffID.
- Report `verified`, `mismatch`, or `not_checked` separately for each verification stage.
- A mismatch is an analysis error by default. Any future override must be explicit and must keep the mismatch visible in the report.

### 5.5 Layer and filesystem contract

```rust
pub enum EntryKind {
    RegularFile,
    Directory,
    Symlink,
    Hardlink,
    Fifo,
    CharacterDevice,
    BlockDevice,
    Other,
}

pub enum ChangeKind {
    Added,
    Modified,
    Replaced,
    Deleted,
    OpaqueDirectory,
}

pub struct LayerChange {
    pub path: ArchivePath,
    pub change: ChangeKind,
    pub entry_kind: Option<EntryKind>,
    pub declared_size_bytes: u64,
    pub content_digest: Option<Digest>,
}
```

`ArchivePath` must be a normalized, archive-native path type. Do not treat an archive path as a host-native path. Reject absolute paths, parent-directory components, embedded NULs, and overlong paths. Preserve case and path bytes according to the supported archive format; do not silently lowercase paths.

Layer changes must distinguish:

- a path newly introduced in this layer;
- a path that replaces a lower-layer path;
- a path updated in place;
- a path hidden by a whiteout;
- a directory marked opaque.

The final merged filesystem view should expose the visible entry for each path after applying layers in order. It should also retain enough provenance to answer “which layer introduced the currently visible entry?”

### 5.6 OCI whiteout rules

Whiteouts are essential; a simple union of tar entries is incorrect.

Implement and test these semantics:

- `.wh.<basename>` represents deletion of the corresponding lower-layer path.
- `.wh..wh..opq` marks its containing directory opaque, hiding lower-layer children under that directory.
- Whiteout marker entries are metadata operations, not ordinary visible files.
- Whiteouts affect lower layers; an entry introduced in a later layer can become visible again.
- Directory replacement and file/directory type conflicts must have explicit deterministic behavior.
- Do not interpret arbitrary `.wh.*` paths as normal user files when they match the OCI whiteout convention.

The implementation should follow the OCI image layer specification and include fixtures for nested paths and opaque directories.

### 5.7 Size definitions

Never expose one ambiguous `size_bytes` field for all meanings. Use names that encode what is measured.

| Metric | Definition |
|---|---|
| `compressed_layer_bytes` | Sum of manifest layer descriptor sizes; stored layer bytes |
| `uncompressed_layer_bytes` | Sum of verified uncompressed layer tar stream lengths |
| `regular_file_payload_bytes` | Sum of regular-file payload lengths represented in layer tar entries |
| `final_filesystem_bytes` | Sum of sizes of visible regular files in the merged filesystem |
| `superseded_payload_bytes` | Earlier file payloads hidden by later replacements or deletion markers |
| `duplicate_payload_bytes` | Repeated content bytes under the selected duplicate-counting policy |
| `estimated_wasted_bytes` | A documented heuristic combining specific non-overlapping inefficiency categories |

Rules:

- Explain whether the OCI config blob and manifest bytes are included in total image bytes; default layer-size summaries should keep metadata bytes separate.
- Avoid double-counting. `superseded_payload_bytes` and `duplicate_payload_bytes` can overlap, so do not blindly sum them.
- Hardlinks, sparse files, special files, directory entries, compression ratios, and whiteouts need separately documented handling.
- A size report must identify whether a value is exact, estimated, unsupported, or unavailable.
- Never call `final_filesystem_bytes` “download size” or `compressed_layer_bytes` “installed size”.

### 5.8 Waste and duplicate analysis

**Waste analysis** estimates lower-layer payload that remains in the image even though a later layer replaces or deletes the corresponding path. It must be labelled as an estimate and include a reason per finding.

Example reason types:

- `overwritten_in_later_layer`
- `deleted_by_whiteout`
- `repeated_package_cache_candidate`
- `duplicate_content_candidate`

The first two can be derived from observed layer history for supported entry types. Package-cache conclusions require heuristics and must have lower confidence.

**Duplicate detection** should:

- compare content digests, not filenames;
- distinguish duplicate paths within one layer from repeated content across layers;
- stream file content into a hash rather than loading large files fully into memory;
- use a configured byte budget and maximum file size;
- state which entry types are excluded;
- report potential duplication, not guaranteed registry/storage savings.

For the initial release, hash regular-file contents only. Defer hardlink target resolution and sparse-file physical-block accounting unless a fixture proves the behavior can be supported correctly.

### 5.9 Recommendation contract

```rust
pub struct Recommendation {
    pub rule_id: String,
    pub category: RecommendationCategory,
    pub severity: RecommendationSeverity,
    pub confidence: Confidence,
    pub title: String,
    pub explanation: String,
    pub evidence: Vec<EvidenceReference>,
    pub estimated_impact_bytes: Option<u64>,
    pub suggested_action: Option<String>,
}
```

Recommendations should be rule-based and deterministic. Every recommendation must include evidence, for example a layer index, archive path, or measured size. Do not recommend deleting data needed at runtime. Do not generate a Dockerfile patch automatically in the first release.

Initial rules:

- package manager cache left in a later retained layer;
- build toolchain and runtime dependencies co-located when a multi-stage build may help;
- large files added in a build context;
- duplicate regular-file payload;
- large layer with low final-filesystem contribution;
- likely unnecessary package or debug artifact based on known evidence.

Confidence values should be `high`, `medium`, or `low`, with documented rules for assigning them.

---

## 6. CLI and report design

### 6.1 Proposed CLI

```text
memobuild image analyze <source>
  --platform <os/architecture[/variant]>
  --format <text|json>
  --output <path>
  --largest <count>
  --no-file-details
  --no-duplicates
  --no-waste
  --no-recommendations
  --max-uncompressed-bytes <bytes>

memobuild image layers <source>
memobuild image files <source> --largest <count>
memobuild image compare <before> <after>       # later
```

Implementation notes:

- First inspect current `InspectResource::Image` behavior and route compatible functionality through the shared analysis service.
- Do not break existing `memobuild inspect image ...` invocations.
- If Clap's current command organization makes `image` a breaking or confusing addition, use the existing `inspect image` route initially and document the command decision.
- Output to stdout by default; diagnostics and progress go to stderr.
- JSON output must not contain terminal color codes or progress text.
- `--output` should write atomically (temporary file + rename) and must not overwrite an input image file.
- Exit non-zero for invalid inputs, integrity failures, unsupported required content, and limit violations.

### 6.2 Versioned JSON report

Top-level schema:

```json
{
  "schema_version": "1.0",
  "tool": {
    "name": "memobuild",
    "version": "..."
  },
  "source": {
    "kind": "oci-layout",
    "reference": "..."
  },
  "platform": {
    "os": "linux",
    "architecture": "amd64",
    "variant": null
  },
  "integrity": {
    "manifest": "verified",
    "config": "verified",
    "layers": "verified"
  },
  "summary": {
    "layer_count": 0,
    "compressed_layer_bytes": 0,
    "uncompressed_layer_bytes": 0,
    "final_filesystem_bytes": 0,
    "superseded_payload_bytes": 0,
    "duplicate_payload_bytes": 0,
    "estimated_wasted_bytes": 0,
    "waste_method": "layer-history-v1"
  },
  "layers": [],
  "largest_files": [],
  "duplicates": [],
  "waste_findings": [],
  "recommendations": [],
  "limitations": []
}
```

The example is illustrative and contains no real measurements.

Schema requirements:

- `schema_version` is mandatory.
- Byte quantities are unsigned integers.
- Missing or unsupported measurements are `null`, not zero.
- Keep arrays in deterministic order (layer order, then normalized path, then rule ID as appropriate).
- Include algorithm and verification status for digests.
- Include warnings/limitations in machine-readable form.
- Add golden JSON fixtures and a compatibility policy before adding optional fields or changing meanings.

### 6.3 Terminal summary

The default text output should show:

1. image reference and selected platform;
2. integrity result;
3. total compressed and uncompressed layer bytes;
4. final visible filesystem bytes;
5. layer table with size and file-change counts;
6. top largest files;
7. waste and duplicate estimates with confidence;
8. actionable recommendations;
9. limitations and unsupported features.

Do not print thousands of paths by default. Provide `--largest`, filters, and JSON for full data.

---

## 7. Observability integration

### 7.1 Prometheus metrics

Integrate with the existing `src/metrics.rs` registry only after checking how that registry is exposed and scraped. Proposed metrics:

| Metric | Type | Labels |
|---|---|---|
| `memobuild_image_analysis_total` | Counter | `status`, `source_kind` |
| `memobuild_image_analysis_duration_seconds` | Histogram | `source_kind`, `status` |
| `memobuild_image_compressed_layer_bytes` | Histogram | `source_kind` |
| `memobuild_image_uncompressed_layer_bytes` | Histogram | `source_kind` |
| `memobuild_image_layers` | Histogram | `source_kind` |
| `memobuild_image_files` | Histogram | `source_kind` |
| `memobuild_image_estimated_wasted_bytes` | Histogram | `source_kind` |
| `memobuild_image_duplicate_payload_bytes` | Histogram | `source_kind` |

Cardinality rules:

- Never use image digest, image tag, registry hostname, file path, Dockerfile line, or arbitrary user input as Prometheus labels.
- Keep labels finite and bounded.
- Do not add a metric per layer or per file.
- Do not create a second registry if the existing application registry can be extended safely.
- Metric registration must not panic if initialization order changes; follow the existing registry conventions and test registration.

If the server has no metrics route, track endpoint exposure as a distinct integration task. Do not state that the endpoint exists until an HTTP test verifies it.

### 7.2 OpenTelemetry spans

Create nested spans around:

- `image_analysis.resolve_source`
- `image_analysis.resolve_platform`
- `image_analysis.verify_descriptor`
- `image_analysis.read_layer`
- `image_analysis.decompress_layer`
- `image_analysis.verify_diff_id`
- `image_analysis.parse_tar`
- `image_analysis.apply_whiteouts`
- `image_analysis.merge_filesystem`
- `image_analysis.calculate_sizes`
- `image_analysis.detect_duplicates`
- `image_analysis.estimate_waste`
- `image_analysis.generate_recommendations`
- `image_analysis.serialize_report`

Useful attributes: source kind, platform, layer index, media type, compressed size, uncompressed size, entry count, result status, and bounded error category.

Do not attach full file paths, secrets, registry credentials, or unbounded image identifiers as span attributes by default. A digest may be recorded in a debug log or opt-in diagnostic report, but it should not be a default metric label.

### 7.3 Dashboard integration — later phase

After stable reports and metrics exist, add:

- compressed vs. uncompressed size;
- per-layer size distribution;
- final filesystem contributors;
- largest files;
- superseded/deleted payload trend;
- duplicate-content trend;
- recommendations by category/confidence;
- analysis duration and failure rate;
- before/after image comparison.

Dashboard work must consume the same versioned report/service model; do not build a second independent analyzer in the UI.

---

## 8. Security, robustness, and resource limits

Treat image archives as untrusted input.

### 8.1 Archive safety

- Never extract layer tar entries into the host filesystem for analysis.
- Reject absolute paths, `..`, NUL bytes, malformed paths, and path-length limit violations.
- Do not follow archive symlinks during analysis.
- Do not open device nodes, FIFOs, or special files.
- Do not execute file content or metadata.
- Bound layer count, tar entries, file size, total uncompressed bytes, decompression ratio, path bytes, and hash work.
- Stop safely on truncated streams, invalid headers, malformed PAX/GNU metadata, checksum failures, or decompression errors.
- Be careful with concatenated gzip members and end-of-stream handling; behavior must be tested and documented.
- Reject unsupported encryption or foreign-layer formats rather than interpreting bytes as an ordinary tar stream.

### 8.2 Integrity and error handling

Typed errors should distinguish:

- invalid OCI layout;
- invalid JSON metadata;
- invalid descriptor digest;
- missing blob;
- descriptor size mismatch;
- descriptor digest mismatch;
- unsupported manifest/config/layer media type;
- unsupported compression;
- DiffID mismatch;
- malformed layer tar;
- unsafe archive path;
- resource limit exceeded;
- platform not found or ambiguous;
- I/O failure.

No panic for invalid user input. Preserve enough context (layer index, safe digest prefix, error category) to troubleshoot without leaking sensitive details.

### 8.3 Performance

- Stream blob verification and decompression.
- Avoid reading entire compressed or uncompressed layers into memory.
- Keep an in-memory path index bounded by configured entry limits.
- Hash file content incrementally.
- Offer a metadata-only mode that skips content hashing.
- Benchmark large synthetic OCI layouts and report peak memory.
- Do not parallelize layer merge operations until ordering semantics are proven; independent blob verification can be evaluated separately.

---

## 9. Prioritized engineering roadmap

The following work items are deliberately small enough to review independently. Priority is relative to the feature, not a claim about current GitHub issue state.

### Phase 0 — Baseline audit and contracts

#### IMG-001 — Audit current image inspection and telemetry entry points [P0]

**Tasks**
- Trace the `InspectResource::Image` Clap path from parsing to handler.
- Identify the existing image metadata model and any existing image source code.
- Find where `MetricsRegistry` is instantiated, exposed, and scraped.
- Find current tracing initialization and span conventions.
- Inventory relevant unit/integration fixtures and current build/test baseline.
- Record behavior in a short design note; do not refactor in this task.

**Acceptance**
- A checked-in audit note identifies reuse points and duplicate functionality.
- Every finding is tagged implemented / partial / missing / unknown with file references.
- Existing `inspect image` behavior is captured by tests or an executable smoke-test transcript.

**Tests**
- Existing CLI help and inspect-image tests run.
- No code behavior changes in this task.

#### IMG-002 — Define analysis contracts and typed errors [P0]

**Tasks**
- Add `image_analysis` module skeleton and public request/config/report models.
- Add typed errors and explicit resource-limit configuration.
- Add digest/platform/archive-path value types.
- Add report schema version constant.
- Add documentation for exact vs. estimated measurements.

**Acceptance**
- Module builds without wiring a new CLI command.
- Core contracts do not depend on Clap, Axum, or a Docker daemon.
- Types serialize deterministically where applicable.

**Tests**
- Model serialization tests.
- Digest parsing tests (valid, malformed, unsupported algorithm).
- Archive path validation tests.
- Configuration default and limit-validation tests.

### Phase 1 — Read OCI layouts and verify layers

#### IMG-003 — Implement OCI layout source adapter [P0]

**Tasks**
- Read and validate `oci-layout`.
- Read `index.json`.
- Resolve descriptors only within the selected layout root.
- Validate manifest/config/layer blob existence and descriptor sizes.
- Expose streaming blob readers.
- Add typed source errors.

**Acceptance**
- Valid OCI layout loads without Docker or network access.
- Missing or path-traversing blobs fail safely.
- No source blob is modified.
- Large blobs are not eagerly loaded into memory.

**Tests**
- Minimal valid layout.
- Missing `oci-layout`, `index.json`, manifest, config, and layer blob.
- Invalid JSON and unsupported layout version.
- Descriptor size mismatch.
- Descriptor path traversal / absolute path attempts.
- Read-only behavior (input file hashes unchanged).

#### IMG-004 — Add index and platform resolution [P0]

**Tasks**
- Parse OCI image index descriptors and platform information.
- Support explicit OS/architecture/variant selection.
- Define behavior for a single image manifest with no platform metadata.
- Fail with available platform choices when ambiguous.

**Acceptance**
- Platform resolution is deterministic.
- Explicitly requested unavailable platform returns a typed error.
- No silent “first entry wins” selection when multiple platform manifests exist.

**Tests**
- Single-platform image.
- Multi-platform index.
- Architecture and variant selection.
- Missing platform metadata.
- Duplicate or ambiguous platform descriptors.

#### IMG-005 — Verify config, manifest, layer descriptors, and DiffIDs [P0]

**Tasks**
- Validate supported manifest/config media types.
- Verify config and manifest descriptor digests and sizes.
- Verify each stored layer blob digest and size.
- Read rootfs DiffIDs from config.
- Stream-decompress each supported layer and hash the exact uncompressed tar stream.
- Compare calculated DiffID to config DiffID by layer position.

**Acceptance**
- Compressed digest and uncompressed DiffID are separately reported.
- A mismatch cannot produce a “verified” success report.
- Unsupported compression/media type produces a clear error.
- Verification does not require extracting layer files.

**Tests**
- Correct gzip layer.
- Correct uncompressed layer, if supported.
- Corrupt compressed blob.
- Corrupt config / manifest.
- Correct descriptor digest but incorrect DiffID.
- Incorrect descriptor size.
- DiffID count/order mismatch.
- Truncated compressed stream.

#### IMG-006 — Implement streaming layer tar reader [P0]

**Tasks**
- Read tar entries from the decompressed stream.
- Capture path, type, mode, ownership metadata where useful, mtime, link target, and declared file size.
- Hash regular-file payloads only when requested.
- Keep tar metadata and file payload accounting separate.
- Enforce entry and byte limits.

**Acceptance**
- Supported tar entries are parsed without host extraction.
- Unsupported entry types are represented as unsupported/known metadata, not executed.
- Limits stop parsing with typed errors.
- File content hashing uses bounded memory.

**Tests**
- Regular file, directory, symlink, hardlink, FIFO/device metadata.
- Long paths and PAX metadata.
- GNU long-name fixtures where supported.
- Malformed header and checksum.
- Truncated file payload.
- Large sparse/special-file policy.
- Absolute path, parent traversal, NUL, and overlong path rejection.

### Phase 2 — Reconstruct layer-aware filesystem state

#### IMG-007 — Build normalized archive path and layer changeset model [P0]

**Tasks**
- Normalize archive-native path components.
- Track each path's previous and new layer entry.
- Classify added, modified, replaced, and deleted entries.
- Preserve layer provenance for currently visible files.

**Acceptance**
- Layer changes are deterministic and distinguish replaced from added files.
- File/directory type changes have explicit behavior.
- No host filesystem path normalization is used for OCI archive semantics.

**Tests**
- Add new path.
- Replace existing path with same type.
- Change file to directory and directory to file.
- Nested paths and case-sensitive names.
- Path normalization and rejection properties.

#### IMG-008 — Implement OCI whiteouts and opaque directories [P0]

**Tasks**
- Recognize `.wh.<name>` deletion markers.
- Recognize `.wh..wh..opq` opaque-directory marker.
- Apply markers to lower layers in correct order.
- Exclude whiteout markers from visible final filesystem entries.
- Preserve deletion/opaque provenance for waste analysis.

**Acceptance**
- Final visible filesystem matches OCI layer semantics for supported fixtures.
- Deleted lower-layer payload remains represented in layer history.
- A later layer can reintroduce a previously deleted path.

**Tests**
- Delete root-level file.
- Delete nested file.
- Delete directory subtree as represented by whiteouts.
- Opaque directory hides lower-layer children.
- Re-add path in a later layer.
- Whiteout marker is not exposed as a normal file.
- Mixed whiteouts and replacements in the same layer.

#### IMG-009 — Build merged filesystem index [P0]

**Tasks**
- Apply layers in manifest order.
- Produce final visible path map.
- Track source layer and entry metadata for each visible path.
- Expose a bounded query API for file summaries and largest-file analysis.

**Acceptance**
- Layer order is preserved.
- Final path map agrees with all golden fixtures.
- Memory use is bounded by configured entry limits.
- Merged filesystem is read-only and does not materialize files on disk.

**Tests**
- Multi-layer merge golden fixtures.
- Whiteout + re-add sequence.
- Directory/file conflict.
- Empty layer.
- Deterministic ordering across repeated runs.

### Phase 3 — Image size and efficiency analysis

#### IMG-010 — Implement size profiler [P0]

**Tasks**
- Calculate compressed layer bytes from descriptors.
- Calculate uncompressed layer bytes from streamed decompression.
- Calculate regular-file payload bytes per layer.
- Calculate final visible filesystem bytes.
- Report metadata bytes separately.
- Report exactness and unsupported accounting cases.

**Acceptance**
- Each size field has one documented definition.
- Totals do not silently mix compressed, uncompressed, and final filesystem sizes.
- Per-layer and image-level totals reconcile against fixtures.

**Tests**
- One-layer and multi-layer totals.
- Empty layer.
- Large file and small files.
- Directory and symlink sizes.
- Replaced and deleted file accounting.
- Metadata excluded/included policy.
- Overflow-safe accumulation.

#### IMG-011 — Add largest-file and largest-layer views [P1]

**Tasks**
- Rank visible files by payload size.
- Rank layers by compressed and uncompressed size.
- Add deterministic tie-breaking.
- Add filters for path prefix and entry kind if useful.

**Acceptance**
- Top-N output is stable and correct.
- Directories and special files are not misreported as regular-file payload.
- Full paths appear in reports only, not metrics.

**Tests**
- Tied sizes.
- Empty file.
- Top-N boundary cases.
- Prefix filters.
- Stable sort across runs.

#### IMG-012 — Implement duplicate content detector [P1]

**Tasks**
- Hash regular file payloads incrementally.
- Group identical content by digest and report paths/layers.
- Separate within-layer duplicates from cross-layer duplicates.
- Enforce byte budget and size threshold.
- State the counting policy in report metadata.

**Acceptance**
- Same filename with different bytes is not a duplicate.
- Different filenames with identical bytes are detected.
- Skipped content is reported as a limitation, not treated as unique.
- Estimated duplication is never presented as guaranteed image-size reduction.

**Tests**
- Same content at different paths.
- Same path across different layers.
- Same filename with distinct content.
- Zero-byte files.
- Hash-budget exhaustion.
- Large-file skip behavior.
- Deterministic grouping.

#### IMG-013 — Implement superseded/deleted payload estimator [P1]

**Tasks**
- Estimate lower-layer regular-file payload hidden by later replacement.
- Estimate payload hidden by whiteout deletion.
- Keep replacement and deletion reasons separate.
- Define how hardlinks, sparse files, type changes, and unknown entries are excluded.
- Avoid overlap with duplicate totals.

**Acceptance**
- Known replacement/deletion fixtures produce expected candidate byte totals.
- Findings include path, source layer, hiding layer, byte count, and reason.
- Field names explicitly say “estimated” or “candidate”.
- Report does not add overlapping categories into a misleading total.

**Tests**
- Overwrite small file with larger file.
- Overwrite large file with smaller file.
- Delete with whiteout.
- Replace directory tree.
- Re-add path later.
- Hardlink and special-file exclusions.
- Duplicate + overwrite overlap test.

### Phase 4 — Reports, CLI, and recommendations

#### IMG-014 — Add versioned JSON report [P1]

**Tasks**
- Serialize image metadata, integrity checks, layers, size summary, files, duplicates, waste findings, recommendations, and limitations.
- Add a schema version.
- Ensure deterministic ordering.
- Add golden files.
- Document compatibility expectations.

**Acceptance**
- JSON output is parseable and stable for the same fixture/options.
- Unknown or unavailable values serialize as null/explicit status, not fabricated zero.
- No terminal escape sequences or progress output appear in JSON mode.

**Tests**
- Golden report for one-layer image.
- Golden report for multi-layer/whiteout image.
- Optional field compatibility.
- Deterministic serialization.
- Invalid output path and atomic write failure.

#### IMG-015 — Add CLI analysis and layer/file views [P1]

**Tasks**
- Reuse `ImageAnalysisService` from CLI handlers.
- Extend existing image inspection if appropriate.
- Add platform, output, format, limit, and analysis-disable flags.
- Keep output and errors on the correct streams.
- Update CLI reference/help docs.

**Acceptance**
- CLI works against a local OCI layout without a daemon.
- Existing inspect-image invocations remain compatible.
- Exit statuses are documented and tested.
- JSON can be piped to other tools.

**Tests**
- CLI help snapshot.
- Valid analyze command.
- Explicit platform selection.
- JSON stdout and file output.
- Invalid source, integrity failure, limit failure.
- Existing CLI regression tests.

#### IMG-016 — Add rules-based recommendations [P1]

**Tasks**
- Implement deterministic rules against measured evidence.
- Add severity and confidence.
- Include evidence references and optional estimated impact.
- Document false-positive risks.
- Do not generate or apply source changes.

**Acceptance**
- Every recommendation includes a rule ID and evidence.
- Same report input yields same recommendations and ordering.
- Low-confidence advice is visibly identified.
- Unsupported evidence never produces a high-confidence recommendation.

**Tests**
- One positive fixture per rule.
- Negative fixture per rule.
- Confidence assignment cases.
- Stable rule ordering.
- No advice based solely on unverified paths/content.

### Phase 5 — Platform observability and automation

#### IMG-017 — Instrument analysis with OpenTelemetry [P1]

**Tasks**
- Add spans around source resolution, validation, layer reading, decompression, merge, analysis, and report generation.
- Add bounded attributes and error categories.
- Propagate existing tracing context.
- Avoid logging credentials and full file contents.

**Acceptance**
- A test subscriber observes the expected span names for a successful analysis.
- Failure paths record an error status/category.
- Core can run without an OTLP collector configured.

**Tests**
- Span presence and parent/child relationships.
- Failure span status.
- No sensitive attribute regression.

#### IMG-018 — Add Prometheus image-analysis metrics [P1]

**Tasks**
- Extend existing metrics registry.
- Add analysis counts, durations, and bounded size/count histograms.
- Inspect current server scrape wiring.
- Add or fix a scrape endpoint only as a separately reviewed server integration.
- Add metrics documentation.

**Acceptance**
- Metrics can be encoded from a successful and failed analysis.
- No digest/path/user-supplied label values.
- Repeated analyses do not create unbounded label families.
- If `/metrics` is claimed, an HTTP integration test proves it.

**Tests**
- Registry encoding snapshot/contains checks.
- Label-cardinality test across many image paths/digests.
- Endpoint test if endpoint is implemented.
- Concurrent update test.

#### IMG-019 — Add CI efficiency checks [P2]

**Tasks**
- Add optional flags/config for max compressed size, max layer count, max waste estimate, and max largest-file size.
- Define warning vs. failure behavior.
- Keep thresholds opt-in and repository-configurable.
- Emit actionable CI output and JSON artifact.

**Acceptance**
- No threshold changes default builds unless explicitly enabled.
- Failure message names the exceeded threshold and observed value.
- CI gate uses the same report model as local CLI.

**Tests**
- Threshold under/equal/over.
- Multiple threshold failures.
- Missing measurement policy.
- Exit code and JSON artifact behavior.

### Phase 6 — Additional sources and UX

#### IMG-020 — OCI archive source adapter [P2]

Analyze OCI archive files using the same validated layout/descriptor pipeline.

#### IMG-021 — Docker archive source adapter [P2]

Support Docker save/archive formats through a dedicated adapter. Do not mix Docker archive assumptions into OCI layout parsing.

#### IMG-022 — Registry source adapter [P2]

Add remote registry support only after a credential and transport security review. Reuse the core manifest/layer pipeline; make network access explicit.

#### IMG-023 — Interactive TUI [P2]

Add layer tree, file view, size summaries, and recommendation navigation using the report/service layer. Do not reimplement analysis in the TUI.

#### IMG-024 — Image comparison and dashboard [P3]

Compare two reports by digest/path/layer provenance and show size/waste deltas. Dashboard charts should consume stable reports and low-cardinality metrics.

---

## 10. Test strategy and fixture design

### 10.1 Fixture layout

Keep small, deterministic OCI fixtures under a dedicated test directory, for example:

```text
tests/fixtures/image_analysis/
  single-layer/
  multi-layer/
  overwrite-file/
  delete-whiteout/
  opaque-directory/
  duplicate-content/
  multi-platform/
  empty-layer/
  corrupt-descriptor/
  corrupt-diff-id/
  malformed-tar/
  truncated-gzip/
  unsupported-media-type/
```

Each fixture should include a small manifest/config/layer set and a fixture README describing expected behavior. Generate fixtures from scripts where possible, then check in the resulting small blobs or deterministic generation inputs. Do not use large public images as unit-test dependencies.

### 10.2 Required unit tests

- Digest parsing and hashing.
- Descriptor size/digest validation.
- Platform matching and ambiguity.
- Media type and compression selection.
- Archive path safety.
- Tar entry parsing.
- Whiteout and opaque-directory semantics.
- Layer merge and provenance.
- Size reconciliation.
- Duplicate grouping.
- Waste overlap policy.
- Recommendation confidence.
- Deterministic report serialization.
- Resource-limit enforcement.

### 10.3 Required integration tests

- Analyze a valid OCI layout end to end.
- Analyze a multi-platform layout with explicit selection.
- Fail an image with a corrupt layer descriptor digest.
- Fail an image with a DiffID mismatch.
- Produce correct merged filesystem state after overwrite and whiteout.
- Produce a stable JSON report.
- Run CLI without Docker daemon/network access.
- Confirm input layout blob hashes do not change.
- Confirm metrics/tracing are optional and do not prevent offline analysis.

### 10.4 Property and fuzz tests

Add property-based tests where they reduce risk:

- archive path normalization never accepts parent traversal or absolute paths;
- digest verification is stable for a byte stream;
- adding a later whiteout hides the targeted lower-layer path;
- applying an empty layer does not change visible filesystem state;
- layer processing order is deterministic;
- malformed or truncated input returns an error, not a panic.

Fuzz targets should cover metadata JSON, descriptor resolution, archive path parsing, and tar entry iteration. Keep fuzz inputs bounded.

### 10.5 Performance tests

Benchmarks should include:

- many small files;
- a few large files;
- many layers;
- high compression ratio;
- duplicate-heavy content;
- deep paths;
- large but valid metadata.

Track wall time and peak memory. Avoid brittle performance assertions in ordinary unit tests; use benchmark baselines and explicit regression review.

### 10.6 Validation commands

Run the repository's current documented checks and confirm CI requirements before merging. Baseline commands to evaluate:

```bash
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
```

If the current repository requires `protoc`, optional features, native libraries, or environment variables, document and run the required setup. Do not report a check as passed unless its exit status was observed. Run focused tests during development, then the broad suite before merge.

---

## 11. Definition of done

The first useful Image Observatory release is complete only when all of these are true:

- [ ] A local OCI layout can be analyzed with no Docker daemon and no network access.
- [ ] Platform selection is deterministic and ambiguous indexes are reported clearly.
- [ ] Manifest/config/layer descriptor sizes and digests are verified.
- [ ] Supported layer DiffIDs are verified against uncompressed tar streams.
- [ ] Layer entries are parsed without extracting untrusted paths to the host.
- [ ] OCI whiteouts and opaque directories are handled correctly for supported cases.
- [ ] Layer-by-layer changes and final visible filesystem can be inspected.
- [ ] Compressed, uncompressed, and final filesystem sizes are separate metrics.
- [ ] Superseded/deleted payload is explicitly estimated with evidence.
- [ ] Duplicate-content findings use streamed hashes and documented exclusions.
- [ ] JSON report is versioned, deterministic, and covered by golden tests.
- [ ] CLI is documented and existing inspect behavior remains compatible.
- [ ] Invalid, corrupt, oversized, or unsupported inputs fail safely.
- [ ] Metrics avoid unbounded labels; tracing is optional.
- [ ] Test fixtures cover single/multiple layers, overwrite, delete, opaque directory, duplicate content, multi-platform, and corruption.
- [ ] No feature claim exceeds what tests and implementation prove.

---

## 12. Separate exporter-correctness workstream

This workstream is related but should not be bundled into the initial analyzer PRs. Source-image analysis must work on images produced by other conforming tools.

### EXP-001 — Produce real filesystem layer changesets

Replace the current marker-file placeholder only when MemoBuild has a reliable source of executed filesystem changes. A Dockerfile graph node alone does not contain the actual resulting root filesystem.

**Acceptance**
- Each non-empty exported layer represents the actual intended filesystem changeset.
- Copy, run, delete, metadata, and directory behavior are tested.
- Exporter output can be independently analyzed by Image Observatory.

### EXP-002 — Correct DiffID calculation

Calculate DiffID from the exact uncompressed tar stream bytes. Calculate the descriptor digest from the stored compressed blob bytes.

**Acceptance**
- Independent recomputation matches both values.
- Changing compression settings changes the descriptor digest but not the DiffID for the same uncompressed tar stream.
- OCI config `rootfs.diff_ids` align one-for-one and in order with manifest layers.

### EXP-003 — Correct platform and OCI metadata

Remove hardcoded `amd64` where the actual target platform is known. Validate index/manifest media types and descriptor fields with OCI fixtures/conformance checks.

### EXP-004 — Build architecture mapping audit

Audit `docker/Dockerfile.server` and its Buildx workflow. Map Docker's `TARGETARCH` values (`amd64`, `arm64`) to valid Rust target triples (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`) or use an explicit build platform mapping. Add an amd64/arm64 CI build that verifies the copied binary path.

---

## 13. Suggested PR sequence

Keep each PR small and independently reviewable:

1. **PR 1:** IMG-001 audit note; no behavior changes.
2. **PR 2:** IMG-002 core contracts, typed errors, and unit tests.
3. **PR 3:** IMG-003/004 local OCI source and platform resolution.
4. **PR 4:** IMG-005 descriptor/DiffID verification.
5. **PR 5:** IMG-006 streaming tar reader and safety limits.
6. **PR 6:** IMG-007/008 changesets and whiteouts.
7. **PR 7:** IMG-009 merged filesystem and provenance.
8. **PR 8:** IMG-010 size profiler.
9. **PR 9:** IMG-014 JSON report and golden tests.
10. **PR 10:** IMG-015 CLI integration.
11. **PR 11:** IMG-011/012/013 largest files, duplicates, and waste estimate.
12. **PR 12:** IMG-016 recommendations.
13. **PR 13:** IMG-017/018 tracing and metrics.
14. **PR 14+:** CI gates, additional sources, TUI, comparison, and dashboard.
15. **Separate exporter PRs:** EXP-001 through EXP-004.

A PR may split an item further. Do not combine unrelated items merely to reduce PR count.

---

## 14. Risks and decisions

| Risk / open decision | Required response |
|---|---|
| Incorrect layer semantics | Implement OCI descriptor, DiffID, and whiteout semantics before making efficiency claims |
| False-positive waste estimates | Separate exact measurements from estimates; attach reasons, confidence, and limitations |
| Memory pressure from large images | Stream all blobs and file content; enforce explicit resource limits |
| Platform ambiguity | Require explicit platform if index resolution is ambiguous |
| Unsupported compression/media types | Reject or report unsupported; never silently parse as gzip/tar |
| Archive path attacks | Parse paths as archive-native components and never extract into host directories |
| Duplicate calculation cost | Make it optional and bounded by a byte budget |
| Metrics cardinality | Use only finite labels; never label by path or digest |
| Existing CLI overlap | Audit current `inspect image` handler before selecting final command shape |
| Exporter is a demo implementation | Keep analyzer independent; fix exporter correctness in separate PRs |
| Documentation drift | Update README/CLI docs only after actual command behavior is merged |

### Decisions required before implementation

1. Which layer compression formats will P0 support? Recommended initial support: gzip and uncompressed tar when media types are explicit; add zstd only with tests and explicit dependency review.
2. Should `inspect image` become the compatibility front door, with `image analyze` as an alias, or should the project retain two separate command families? Resolve in IMG-001.
3. What are the project's supported Rust versions and CI feature matrix today? Re-check before choosing APIs or adding dependencies.
4. Should full file metadata be default, or should the default command use metadata-only mode with optional content hashing? Recommended: metadata analysis by default; duplicates are opt-in initially.

---

## 15. References

- [Dive — explore a Docker image, layer contents, and discover ways to shrink image size](https://github.com/wagoodman/dive)
- [OCI Image Specification](https://github.com/opencontainers/image-spec)
- [OCI Image Layer Specification](https://github.com/opencontainers/image-spec/blob/main/layer.md)
- [OCI Image Configuration Specification](https://github.com/opencontainers/image-spec/blob/main/config.md)
- [OCI Image Layout Specification](https://github.com/opencontainers/image-spec/blob/main/image-layout.md)
- [google/go-containerregistry](https://github.com/google/go-containerregistry) — useful reference implementation for registry and OCI image handling

---

## 16. Implementation status tracker

Update this table only from observed repository state. Do not mark work complete because a design, issue, or PR exists.

| Workstream | Status | Evidence / PR |
|---|---|---|
| Baseline audit | Implemented | [IMAGE_OBSERVATORY_AUDIT.md](./IMAGE_OBSERVATORY_AUDIT.md) |
| Core contracts | Implemented | [src/image_analysis/](/workspaces/MemoBuild/src/image_analysis/) — 40 focused unit tests pass |
| OCI layout source | Implemented | [src/image_analysis/source/oci_layout.rs](/workspaces/MemoBuild/src/image_analysis/source/oci_layout.rs) — layout parsing, blob checks, and focused tests pass |
| Platform resolver | Implemented | [src/image_analysis/source/oci_layout.rs](/workspaces/MemoBuild/src/image_analysis/source/oci_layout.rs) — explicit, unavailable, duplicate, and ambiguous platform tests pass |
| Descriptor and DiffID verification | Implemented | [src/image_analysis/source/oci_layout.rs](/workspaces/MemoBuild/src/image_analysis/source/oci_layout.rs) — exact blob digest/size and gzip/uncompressed tar DiffID tests pass |
| Streaming tar parser | Implemented | [src/image_analysis/layer/reader.rs](/workspaces/MemoBuild/src/image_analysis/layer/reader.rs) — streaming metadata/payload, unsafe path, limit, and truncation tests pass |
| Filesystem changesets | Implemented | [src/image_analysis/filesystem/changeset.rs](/workspaces/MemoBuild/src/image_analysis/filesystem/changeset.rs) — normalized deterministic added/modified/replaced tests pass |
| Whiteout semantics | Implemented | [src/image_analysis/filesystem/whiteout.rs](/workspaces/MemoBuild/src/image_analysis/filesystem/whiteout.rs) — root/nested deletion, opaque directory, re-add, and mixed-marker tests pass |
| Merged filesystem | Implemented | [src/image_analysis/filesystem/merged.rs](/workspaces/MemoBuild/src/image_analysis/filesystem/merged.rs) — ordered merge, provenance, whiteout/re-add, conflicts, empty layers, and bounded largest-file tests pass |
| Size profiler | Implemented | [src/image_analysis/analysis/size.rs](/workspaces/MemoBuild/src/image_analysis/analysis/size.rs) — separate compressed, uncompressed, payload, visible, and metadata accounting with reconciliation/overflow tests pass |
| Largest-file and largest-layer views | Implemented | [src/image_analysis/analysis/size.rs](/workspaces/MemoBuild/src/image_analysis/analysis/size.rs) — deterministic file/layer rankings, prefix filtering, tie-breaking, and Top-N tests pass |
| Duplicate detector | Not started | |
| Waste estimator | Not started | |
| JSON report | Not started | |
| CLI integration | Not started | |
| Recommendations | Not started | |
| OpenTelemetry | Not started | |
| Prometheus metrics | Not started | |
| CI thresholds | Not started | |
| Additional source adapters | Not started | |
| Exporter correctness | Separate workstream | |
