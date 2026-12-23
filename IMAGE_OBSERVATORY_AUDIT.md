# Image Observatory Baseline Audit

Status: Implemented (IMG-001)

## IMG-002 implementation status

- **Partial:** Added the public `image_analysis` contracts and unit tests in [src/image_analysis/](/workspaces/MemoBuild/src/image_analysis/).
- **Not verified:** `cargo fmt --all -- --check` and `cargo test --lib image_analysis` could not start because the sandbox could not configure its iptables networking backend.

## Current image inspection

- **Partial:** `memobuild inspect image <name>` is wired in [src/main.rs](/workspaces/MemoBuild/src/main.rs:244) and [src/main.rs](/workspaces/MemoBuild/src/main.rs:793). It looks up the latest recorded build through `CliState` and prints build metadata, output directory, and build ID.
- **Missing:** The existing inspect path does not read an OCI layout, resolve platform manifests, verify descriptors or DiffIDs, parse layers, or expose a source-independent image-analysis report.
- **No image source model:** No `image_analysis` module or public source/service contract exists in [src/lib.rs](/workspaces/MemoBuild/src/lib.rs:1).

## Telemetry

- **Implemented:** `MetricsRegistry` is instantiated by the server in [src/server/mod.rs](/workspaces/MemoBuild/src/server/mod.rs:75), stored in `AppState`, and exposed at `GET /metrics` in [src/server/mod.rs](/workspaces/MemoBuild/src/server/mod.rs:100).
- **Implemented:** The scrape handler encodes the Prometheus registry in [src/server/mod.rs](/workspaces/MemoBuild/src/server/mod.rs:605).
- **Implemented:** Prometheus metrics and a bounded label model are defined in [src/metrics.rs](/workspaces/MemoBuild/src/metrics.rs:41). Existing labels include cache tier/node ID, build status, cluster region/status, and replication node ID. Future image metrics must not use digests, tags, registry hosts, paths, or arbitrary image identifiers as labels.
- **Partial:** OpenTelemetry is initialized only when `OTEL_EXPORTER_OTLP_ENDPOINT` is configured in [src/tracing.rs](/workspaces/MemoBuild/src/tracing.rs:15). Initialization is called by the CLI in [src/main.rs](/workspaces/MemoBuild/src/main.rs:355).
- **Missing:** No image-analysis spans or image-analysis metrics are currently registered.

## Existing OCI and export code

- **Partial:** The exporter creates OCI layout structures in [src/export/](/workspaces/MemoBuild/src/export/).
- **Missing/known correctness gap:** [src/export/layer.rs](/workspaces/MemoBuild/src/export/layer.rs:10) writes a synthetic marker file and derives `diff_id` from the marker text rather than the exact uncompressed tar stream. This is an exporter correctness workstream and must not be treated as verified analysis evidence.
- **Unknown:** No OCI-layout integration fixtures or Image Observatory tests are present in [tests/](/workspaces/MemoBuild/tests/).

## Baseline validation

- `cargo fmt --all -- --check && cargo check --all-targets` was started after branch creation and did not reach a code check.
- It failed while building `protoc-gen-rust-grpc v0.9.0`: CMake could not archive `libprotobufd.a` because `/workspaces` reported `No space left on device`.
- `cargo clean` removed 15.8 GiB of generated build cache; `/workspaces` now has 15 GiB available.
- CLI help and `inspect image` smoke commands were also attempted but were blocked by the same build-script disk failure; the source behavior above is therefore verified from code, not from a passing executable smoke test.
- A follow-up `cargo fmt --all -- --check` and `cargo check --all-targets` attempt was blocked before Cargo started because Bubblewrap could not configure sandbox networking: `/usr/sbin/iptables` resolved to the legacy backend and `/run/xtables.lock` was not writable.
- For IMG-002, focused formatting and contract-test commands were also blocked before Cargo started by the same Bubblewrap/iptables sandbox policy.
- For IMG-003, the OCI layout adapter and focused unit tests were added; compilation and tests remain unverified due to the same sandbox/iptables policy.
- For IMG-004, deterministic platform resolution was added to the OCI layout index model, including explicit OS/architecture/variant matching and duplicate/ambiguous/missing-platform typed failures.
- For IMG-005, exact blob digest/size verification and streamed gzip or uncompressed tar DiffID verification were added, with mismatch and truncated-stream unit fixtures.
- For IMG-006, a streaming tar entry reader was added with archive-native path validation, entry metadata, bounded regular-file hashing, malformed-truncated handling, and resource-limit checks.
- For IMG-007, a deterministic normalized layer changeset model was added to distinguish added, modified, and replaced entries while preserving previous/new entry kinds and layer provenance.
- For IMG-008, OCI `.wh.<name>` and `.wh..wh..opq` markers are recognized and applied to lower-layer visible state without exposing marker entries.
- For IMG-009, a read-only merged filesystem index was added with manifest-order merging, source-layer provenance, whiteout/re-add handling, directory/file conflict behavior, deterministic ordering, and bounded largest-file queries.
- For IMG-010, a size profiler was added with separate compressed, uncompressed tar, regular-file payload, visible-filesystem, and metadata measurements plus overflow-safe accumulation.
- For IMG-011, deterministic largest-visible-file and largest-layer views were added with prefix filtering and stable tie-breaking.

## Validation update

- `cargo fmt --all` completed successfully.
- `cargo test --lib image_analysis` completed successfully: 58 passed, 0 failed.
- The remaining warning is an unused `grpc-protobuf-build` direct dependency in [Cargo.toml](/workspaces/MemoBuild/Cargo.toml).
- Existing CLI behavior in [src/main.rs](/workspaces/MemoBuild/src/main.rs:820) should be preserved until a reviewed CLI extension supersedes it.

## Next implementation boundary

Implement **IMG-009** next: build the merged filesystem index by applying ordered layers and provenance while bounding entries according to analysis limits.
