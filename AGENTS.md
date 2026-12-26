# Laminar Repository Rules

Use this guide for cloud verification and release changes in `Relulujp/laminar`.

## Cloud Verification

Run `bash scripts/cloud-verify.sh` on Linux `x86_64` before every commit or pull request.

The script runs these checks in sequence:
- `cargo test --workspace --all-targets` across all five crates (`ipc-contract`, `rule-engine`, `win-platform`, `elevated-worker`, `optimizer-cli`)
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --manifest-path src-tauri/Cargo.toml --no-default-features`
- `cargo clippy --manifest-path src-tauri/Cargo.toml --no-default-features --all-targets -- -D warnings`
- `cargo check --workspace --target x86_64-pc-windows-gnu` (installs the `x86_64-pc-windows-gnu` target when absent)
- `node scripts/ui-smoke.mjs` (headless Chrome CDP smoke test against `ui/` with mocked Tauri invoke)

The UI script mocks `window.__TAURI_INTERNALS__.invoke` and mirrors it to `window.__TAURI__.core.invoke` because `ui/app.js` reads `window.__TAURI__.core.invoke` (`withGlobalTauri: true` in `src-tauri/tauri.conf.json`).

## Architecture and Safety Invariants

- Keep Laminar offline with zero telemetry and zero external network requests.
- Keep Laminar zero-resident with no background services and no startup registration.
- Do not touch Microsoft Defender, Windows Security, firewall rules, `SOFTWARE\Policies`, or `UCPD.sys` protected keys.
- Preserve `#![forbid(unsafe_code)]` in `ipc-contract`, `rule-engine`, `elevated-worker`, `optimizer-cli`, and `src-tauri`. Keep `#![deny(unsafe_op_in_unsafe_fn)]` in `crates/win-platform/src/lib.rs` with Win32/COM `unsafe` isolated under `#[cfg(target_os = "windows")]`, and keep `#![deny(clippy::unwrap_used)]` and `-D warnings` cleanliness across Rust crates.
- Keep `strip = "none"`, `panic = "unwind"`, and `trim-paths = "object"` in release profiles to avoid Windows Defender false positives.
- Preserve the four-layer creator safety fence (active apps, protected services, creative extensions and app dirs, temp age floor >= 24 hours).
- Record original values in the rollback journal before every mutation and route temp deletion to the Recycle Bin.
- Keep `ui/app.js` compliant with strict CSP (`style-src 'self'`, no inline style mutations).

## Windows Release Pipeline

Keep `.github/workflows/release-windows.yml` intact.
It builds `x86_64-pc-windows-msvc` `start.exe`, signs PE binaries with Azure Trusted Signing when configured, packages the zero-scatter portable ZIP, and scans release assets with Windows Defender `MpCmdRun.exe`.
Do not remove or weaken signing, ZIP layout checks, or Defender scan steps.
