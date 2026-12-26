#!/usr/bin/env bash
# Fixed binding glue only. Policy and provider operations live in Rust.
set -euo pipefail

# Resolve from this trusted hub script, NEVER from the consumer working tree.
hub_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
binary="${hub_root}/target/debug/bos-automation"

# Builds run in an empty environment: dependency build scripts cannot inherit
# GitHub, App, registry, provider or backend credentials. The caller environment
# is restored only when executing the compiled use case.
(
# Cargo discovers configuration from cwd and its ancestors, even with an
# absolute --manifest-path. A Hub checkout nested in a consumer tree must not
# discover that consumer's .cargo/config.toml or rust-toolchain file.
build_dir="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/bos-hub-cargo.XXXXXX")"
trap 'rmdir -- "${build_dir}"' EXIT
cd -- "${build_dir}"
env -i \
  HOME="${HOME}" \
  PATH="${PATH}" \
  TMPDIR="${TMPDIR:-/tmp}" \
  CARGO_HOME="${HOME}/.cargo" \
  RUSTUP_HOME="${HOME}/.rustup" \
  RUSTUP_TOOLCHAIN="1.99.1" \
  cargo build --locked --manifest-path "${hub_root}/Cargo.toml" \
    --target-dir "${hub_root}/target" --package bos-automation-cli
)

exec "${binary}" "$@"
