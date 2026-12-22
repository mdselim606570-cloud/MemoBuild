#!/usr/bin/env bash

set -euo pipefail

map_docker_target() {
    case "$1" in
        amd64)
            printf '%s\n' 'x86_64-unknown-linux-gnu'
            ;;
        arm64)
            printf '%s\n' 'aarch64-unknown-linux-gnu'
            ;;
        *)
            printf 'Unsupported Docker TARGETARCH: %s\n' "$1" >&2
            return 1
            ;;
    esac
}

docker_arch="${1:-}"
rust_target="${2:-}"

if [[ -z "$docker_arch" || -z "$rust_target" ]]; then
    printf 'Usage: %s <TARGETARCH> <RUST_TARGET>\n' "$0" >&2
    exit 2
fi

expected_target="$(map_docker_target "$docker_arch")"
if [[ "$rust_target" != "$expected_target" ]]; then
    printf 'TARGETARCH %s requires Rust target %s, got %s\n' \
        "$docker_arch" "$expected_target" "$rust_target" >&2
    exit 1
fi

printf 'Docker %s maps to Rust target %s\n' "$docker_arch" "$rust_target"
