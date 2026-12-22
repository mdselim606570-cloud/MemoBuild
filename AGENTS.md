# AGENTS.md — MemoBuild Engineering Requirements

These instructions are mandatory for agents and contributors modifying this repository. They supplement, and do not replace, detailed design documents such as [`IMAGE_OBSERVATORY_PLAN.md`](./IMAGE_OBSERVATORY_PLAN.md).

## 1. Mission and scope

When implementing Image Observatory, follow the goals, contracts, priorities, and acceptance criteria in `IMAGE_OBSERVATORY_PLAN.md`.

The objective is a read-only, source-independent Docker/OCI image analyzer. Do not turn this task into a general repository rewrite, Cargo workspace migration, exporter rewrite, or dashboard redesign.

`AGENTS.md` defines mandatory agent behavior. `IMAGE_OBSERVATORY_PLAN.md` defines the feature architecture, module contracts, task sequence, and tests.

## 2. Mandatory workflow

Before changing code:

1. Inspect the current branch, working tree, and latest repository state.
2. Read `IMAGE_OBSERVATORY_PLAN.md`, `Cargo.toml`, relevant code in `src/main.rs`, `src/export/`, `src/metrics.rs`, `src/tracing.rs`, and the relevant tests.
3. Trace the existing implementation path before adding a new abstraction or command.
4. Record the baseline validation commands and their actual results.
5. Classify each relevant capability as **implemented**, **partial**, **missing**, or **unknown**. Cite file paths and symbols in the implementation report.
6. Work on a dedicated feature branch or isolated worktree. Do not commit directly to `main`.

Do not repeat an audit that is already current and supported by code/test evidence. Re-verify any assumption that could have changed since the last report.

## 3. Incremental change requirements

- Implement one cohesive roadmap item at a time.
- Keep changes small enough to review and test independently.
- Do not perform broad file moves, module extraction, workspace conversion, or unrelated refactors as part of an Image Observatory task.
- Preserve existing CLI behavior and public APIs unless a reviewed change explicitly requires otherwise.
- Reuse existing dependencies and patterns where reasonable. Before adding a crate, document the missing capability, alternatives considered, security implications, maintenance status, and build impact.
- Do not modify lockfiles or generated files manually when the project's toolchain should generate them.
- Do not mark roadmap tasks complete until implementation, tests, and acceptance criteria are verified.

## 4. Architecture boundaries

- Keep the analysis core independent of Clap, Axum, Docker daemon state, registry credentials, and server lifecycle.
- Keep source adapters separate from OCI parsing and filesystem analysis.
- Use the same service/report model for CLI, future API, CI, TUI, and dashboard consumers.
- Treat build-graph nodes as build metadata, not as proof of actual filesystem changes.
- Do not make the analyzer depend on MemoBuild's exporter. It must analyze conforming OCI layouts from other tools.
- Keep public module exports minimal and intentional.

## 5. OCI correctness rules

These rules are mandatory:

- Verify stored layer descriptor digests against the exact stored blob bytes.
- Verify DiffIDs against the exact uncompressed layer tar stream bytes.
- Never calculate DiffID from file payload text, a list of entries, or extracted filesystem contents.
- Preserve manifest layer order and align config `rootfs.diff_ids` by index.
- Resolve multi-platform indexes deterministically; require explicit selection when ambiguous.
- Validate media types and compression instead of guessing.
- Implement OCI whiteouts and opaque directories before presenting final filesystem or waste results.
- Keep compressed bytes, uncompressed tar bytes, regular-file payload bytes, final visible filesystem bytes, and estimated waste as separate measurements.
- Treat unsupported formats and metadata as explicit limitations or errors, not as successful partial verification.

## 6. Archive and input safety

Images and archives are untrusted input.

- Never extract layer entries to a host directory as part of analysis.
- Reject absolute paths, parent traversal components, NUL bytes, and paths beyond configured limits.
- Never follow archive symlinks or open device nodes/FIFOs.
- Stream compressed blobs and file contents; do not load entire layers into memory.
- Enforce configured limits for layers, entries, compressed bytes, uncompressed bytes, individual files, path length, and hashing work.
- Convert malformed input, I/O failures, decompression failures, and limit violations into typed errors.
- Do not use `unwrap()` or `expect()` on user-controlled data paths.
- Never execute image contents or commands during static analysis.
- Keep registry network access out of the initial offline OCI-layout path.

## 7. Measurement and recommendation integrity

- Label verified values, estimates, unsupported values, and unavailable values distinctly.
- Every waste finding and recommendation must include evidence and a reason.
- Do not call estimated waste guaranteed reclaimable bytes.
- Do not double-count overlapping replacement, deletion, and duplicate-content categories.
- Do not infer runtime-unused status from static archive inspection alone.
- Recommendations must not automatically modify Dockerfiles, source files, or images.
- Keep output deterministic and version the JSON schema.

## 8. Observability requirements

- Reuse the existing metrics registry and tracing conventions when this is safe and practical.
- Prometheus labels must be bounded. Never use image digest, tag, registry host, filesystem path, or arbitrary user data as labels.
- Do not add one metric series per file or layer.
- Do not claim an HTTP `/metrics` endpoint exists unless the server route is verified and covered by an HTTP test.
- Tracing must be optional and must not prevent offline analysis when no collector is configured.
- Never attach credentials, secrets, file contents, or unbounded path data to telemetry.

## 9. Testing requirements

For every behavior change:

1. Add focused unit tests for the behavior.
2. Add or update integration tests when source resolution, CLI behavior, OCI semantics, or telemetry wiring changes.
3. Add deterministic small fixtures for OCI metadata and layer archives.
4. Include malformed and adversarial inputs for parsing/security-sensitive code.
5. Add golden JSON tests for report changes.
6. Test both success and failure paths.
7. Verify the input OCI layout remains unchanged after analysis.

Image Observatory must include tests for:

- single-layer and multi-layer images;
- descriptor size/digest mismatch;
- DiffID mismatch;
- multiple platform manifests;
- tar path traversal and malformed tar;
- file replacement;
- OCI whiteout deletion;
- opaque directories;
- re-adding a deleted path;
- duplicate content;
- empty layers;
- resource-limit exhaustion;
- deterministic JSON;
- offline CLI behavior.

Run the repository's current formatting, check, test, and lint commands. Typical candidates are:

```bash
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
```

First verify that the commands are valid for the current project configuration and note required system tools/features. Never report a command as passing unless it was run and its successful exit status was observed. If a broad check is blocked by a pre-existing failure, report the exact failure and distinguish it from failures introduced by the change.

## 10. CLI and compatibility requirements

- Inspect the existing `InspectResource::Image` path before adding new CLI commands.
- Preserve existing invocations unless a reviewed breaking change is explicitly approved.
- Send machine-readable JSON only to stdout in JSON mode; progress and diagnostics go to stderr.
- Use meaningful non-zero exit codes for invalid input, integrity failure, unsupported required format, and resource-limit failure.
- Test CLI help and existing image-inspection behavior.

## 11. Exporter separation

Do not silently treat current MemoBuild-generated marker layers as representative application filesystem layers.

The current exporter has a separate correctness track:
- real filesystem changesets must replace marker-only layer content;
- descriptor digest must cover stored compressed bytes;
- DiffID must cover the complete uncompressed tar stream;
- platform metadata must reflect the actual target.

Do not bundle exporter changes into source-analyzer work unless the active roadmap item explicitly targets the exporter and includes dedicated tests.

## 12. Pull request and reporting requirements

Every implementation PR must include:

- roadmap item IDs;
- concise problem statement and design summary;
- changed modules and public API impact;
- security/resource-limit considerations;
- tests added and exact commands run;
- observed command results;
- known limitations and follow-up items;
- screenshots or CLI examples only when they materially help review.

The final implementation report must separate:

- **Implemented:** backed by code and passing tests.
- **Partial:** some behavior exists but acceptance is incomplete.
- **Not implemented:** no implementation exists.
- **Unknown:** not verified.

Do not claim OCI compliance, exact wasted-space detection, production readiness, or performance improvements without corresponding evidence.

## 13. Completion checklist

Before declaring an Image Observatory task complete, verify:

- [ ] The change maps to one or more explicit roadmap items.
- [ ] Existing behavior is preserved or migration is documented.
- [ ] OCI semantics and safety limits are correct for the supported scope.
- [ ] Tests cover expected, malformed, and limit-exceeded inputs.
- [ ] Formatting, check, tests, and relevant lint commands were run.
- [ ] No unbounded telemetry labels or sensitive attributes were introduced.
- [ ] Documentation matches actual behavior.
- [ ] The implementation report states verified results and remaining gaps.

When uncertain, stop at the smallest safe implementation boundary, document the uncertainty, and do not invent behavior.
