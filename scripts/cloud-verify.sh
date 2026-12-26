#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "[laminar] Step 1/6: cargo test --workspace --all-targets"
cargo test --workspace --all-targets

echo "[laminar] Step 2/6: cargo clippy --workspace --all-targets -- -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

echo "[laminar] Step 3/6: cargo test --manifest-path src-tauri/Cargo.toml --no-default-features"
cargo test --manifest-path src-tauri/Cargo.toml --no-default-features

echo "[laminar] Step 4/6: cargo clippy --manifest-path src-tauri/Cargo.toml --no-default-features --all-targets -- -D warnings"
cargo clippy --manifest-path src-tauri/Cargo.toml --no-default-features --all-targets -- -D warnings

echo "[laminar] Step 5/6: cross-target check (x86_64-pc-windows-gnu)"
installed_targets="$(rustup target list --installed)"
if ! printf '%s\n' "${installed_targets}" | grep -qx 'x86_64-pc-windows-gnu'; then
  rustup target add x86_64-pc-windows-gnu
fi
cargo check --workspace --target x86_64-pc-windows-gnu

echo "[laminar] Step 6/6: node scripts/ui-smoke.mjs"
node scripts/ui-smoke.mjs

echo "[laminar] cloud-verify: PASS"
