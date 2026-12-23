# MemoBuild Copilot Instructions

## Repository orientation

- MemoBuild is a Rust 2021 incremental build system with a Clap CLI, DAG-based build graph, hybrid cache, remote execution, and OCI image export.
- `src/lib.rs` is the public library module map. The executable entrypoint is `src/main.rs`; CLI dispatch is the top-level `run()` function, with command-specific handlers below it.
- `src/core.rs`, `src/docker/`, `src/graph.rs`, and `src/executor.rs` form the local build path: Dockerfile parsing produces graph nodes, the executor dispatches work, and cache/artifact modules determine reuse and restoration.
- `src/cache/`, `src/cache_cluster.rs`, `src/cache_redis.rs`, and `src/remote_cache.rs` implement local, remote, clustered, and Redis-backed cache behavior.
- `src/export/` writes OCI layouts and pushes images. `src/remote_exec/`, `src/sandbox/`, `src/server/`, and `src/cluster_server.rs` contain remote execution and server-side behavior.
- `src/metrics.rs` owns the Prometheus registry and `src/tracing.rs` owns optional OpenTelemetry setup.
- Integration tests live in `tests/`; unit tests are generally colocated with their modules.

## Build and validation

The Rust toolchain must be Rust 1.75 or newer. `protoc` is required for `--all-features` and containerd/remote-exec builds. Bootstrap or verify the host with:

```bash
./scripts/bootstrap
./scripts/bootstrap --check
```

Common Make targets are defined in `Makefile`:

```bash
make build
make fmt
make fmt-check
make clippy
make test
make test-containerd
make check
make check-all
make presubmit
make security
```

Run the direct Rust checks CI and the repository guide use:

```bash
cargo fmt --all -- --check
cargo check --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

For a focused unit test, pass the test name to Cargo:

```bash
cargo test test_node_key_computation
cargo test test_node_key_computation -- --exact
```

For one integration test target or test:

```bash
cargo test --test executor_coverage_test
cargo test --test scalability_test test_concurrent_cache_operations
```

Use verbose uncaptured output when debugging:

```bash
cargo test --all-features -- --nocapture
```

Shell-script changes require:

```bash
./scripts/lint_shellcheck
./scripts/lint_shellcheck --ci
```

`make presubmit` runs formatting, ShellCheck, and Clippy. `make check-all`/`bash scripts/check.sh` runs formatting, workspace all-target checking, Clippy, tests, and a release build. Do not report a check as passing unless it was run successfully.

## Module and API conventions

- Keep public modules explicit in `src/lib.rs`. Compile modules unconditionally unless an existing feature boundary requires otherwise.
- Library modules should use specific `thiserror`-style errors where possible. Top-level executable logic may use `anyhow::Result` and `Context` for error propagation.
- Avoid `unwrap()` and `expect()` on user-controlled paths. Existing tests may use panicking assertions, and static guarantees may use a descriptive `expect`.
- Constants should be declared and shared rather than embedded as unexplained magic numbers.
- Use `serde` for JSON data and version JSON schemas when output contracts change.
- The CLI uses derived Clap types in `src/main.rs`. Preserve existing subcommands and add options compatibly where possible.
- Machine-readable output belongs on stdout only. Diagnostics and progress belong on stderr.
- Use the existing metrics registry and tracing macros. Prometheus labels must have bounded cardinality; never label metrics by image digest/tag, registry host, filesystem path, or user-controlled strings.
- The existing `memobuild inspect image` path in `src/main.rs` only reports recorded build metadata. It does not yet provide source-independent OCI filesystem analysis.

## OCI and Image Observatory work

When a change concerns Image Observatory or OCI analysis, treat `IMAGE_OBSERVATORY_PLAN.md` and `AGENTS.md` as mandatory repository requirements. Implement one roadmap item at a time and do not turn the task into a workspace migration or exporter rewrite.

- Keep analysis core code independent of Clap, Axum, Docker daemon state, registry credentials, and exporter/server lifecycle.
- Source adapters, OCI parsing, layer processing, and filesystem analysis belong in separate modules.
- Verify each descriptor against the exact compressed blob bytes and each DiffID against the exact uncompressed tar stream. Never derive DiffID from payload text or extracted files.
- Preserve manifest layer order and align it with `rootfs.diff_ids`.
- Resolve platform selection explicitly and support only formats that are validated and decompressed correctly.
- Treat layer archives as untrusted: reject traversal, absolute and NUL-containing paths, symlinks and device entries, and configured resource limits; never extract into a host directory.
- Implement OCI whiteout and opaque-directory semantics before filesystem or waste results.
- Keep compressed size, uncompressed tar size, visible filesystem size, and estimated waste as separate measurements.
- Label waste as estimated, and base recommendations on evidence rather than inferred runtime usage.
- Do not modify Dockerfiles, source files, or images automatically.
- Reuse existing `tar`, `flate2`, `sha2`, and `oci-spec` dependencies before proposing another crate.
- The OCI exporter currently creates marker layers and does not prove real filesystem changes. Do not present its output as realistic application filesystem data unless the exporter is explicitly and separately corrected.

## Tests and changes

- Add focused unit tests and integration tests under `tests/` for CLI, source resolution, OCI semantics, or telemetry changes.
- Image analysis fixtures should be small and deterministic. Cover success and malformed/adversarial inputs, and verify that source OCI layouts remain unchanged.
- For Image Observatory changes, include relevant golden JSON tests and tests for integrity mismatches, multi-platform selection, whiteouts, replacements, duplicates, empty layers, and resource limits.
- Update directly related documentation and API/JSON schema references when behavior changes.
