SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

.PHONY: help all build build-release release install install-local fmt fmt-check clippy lint test test-containerd check check-all presubmit security security-audit doctor disk-audit cache-stats clean clean-target bootstrap bootstrap-check

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------

bootstrap: ## Prepare this checkout for development
	./scripts/bootstrap

bootstrap-check: ## Verify the toolchain without installing anything
	./scripts/bootstrap --check

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

all: build ## Build the project

build: ## Build debug binaries
	cargo build

build-release: ## Build optimized release binaries
	cargo build --workspace --release --locked

release: build-release ## Alias for build-release

install: ## Build and install locally
	cargo install --path .

install-local: install ## Alias for install

# ---------------------------------------------------------------------------
# Format and lint
# ---------------------------------------------------------------------------

fmt: ## Format Rust files
	cargo fmt --all

fmt-check: ## Verify formatting
	cargo fmt --all -- --check

clippy: ## Run Clippy with warnings as errors
	cargo clippy --workspace --all-targets --locked -- -D warnings

lint: clippy ## Alias for clippy

# ---------------------------------------------------------------------------
# Test and quality gates
# ---------------------------------------------------------------------------

test: ## Run the test suite
	cargo test

test-containerd: ## Run the test suite with the containerd backend
	cargo test --features containerd

check: ## Run local quality gates
	bash scripts/check.sh

check-all: check ## Alias for the full local quality gate suite

presubmit: ## Run the same checks CI runs before a PR
	bash scripts/presubmit

security: ## Run security scanners that are installed
	@command -v cargo-audit >/dev/null 2>&1 && cargo audit || echo "SKIP: cargo-audit not installed"
	@command -v cargo-deny >/dev/null 2>&1 && cargo deny check || echo "SKIP: cargo-deny not installed"

security-audit: ## Run the repository security audit script
	bash scripts/security-audit.sh

# ---------------------------------------------------------------------------
# Maintenance
# ---------------------------------------------------------------------------

doctor: ## Diagnose local tools and disk headroom
	bash scripts/doctor.sh

disk-audit: ## Read-only disk and cache audit
	bash scripts/disk-audit.sh

cache-stats: ## Show sccache statistics if installed
	@command -v sccache >/dev/null 2>&1 && sccache --show-stats || echo "SKIP: sccache not installed"

clean: ## Remove Cargo build artifacts
	cargo clean

clean-target: ## Remove this project's target directory after confirmation
	bash scripts/safe-clean.sh --target

# ---------------------------------------------------------------------------
# Help
# ---------------------------------------------------------------------------

help: ## Show available commands
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-18s\033[0m %s\n", $$1, $$2}'
