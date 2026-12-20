#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

//! Build script embedding:
//! 1. `requireAdministrator` UAC application manifest (`1.0.0.0`) into `elevated-worker.exe`.
//! 2. Standard PE `VS_VERSION_INFO` version metadata via Windows SDK `rc.exe` (when available)
//!    so Windows Security / SmartScreen never sees an anonymous metadata-less executable.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

const REQUIRE_ADMIN_MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity
    version="1.0.0.0"
    processorArchitecture="*"
    name="Relulu.CreatorPcOptimizer.ElevatedWorker"
    type="win32"
  />
  <description>Creator PC Optimizer On-Demand Transactional Elevated Worker</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" />
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>
"#;

const VERSION_RESOURCE_RC: &str = r#"#pragma code_page(65001)
1 VERSIONINFO
FILEVERSION 1,0,0,0
PRODUCTVERSION 1,0,0,0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "041104b0"
        BEGIN
            VALUE "CompanyName", "Relulu.jp\0"
            VALUE "FileDescription", "Creator PC Optimizer Transactional Elevated Worker\0"
            VALUE "FileVersion", "1.0.0.0\0"
            VALUE "InternalName", "elevated-worker.exe\0"
            VALUE "LegalCopyright", "Copyright (C) 2026 Relulu.jp\0"
            VALUE "OriginalFilename", "elevated-worker.exe\0"
            VALUE "ProductName", "Creator PC Optimizer\0"
            VALUE "ProductVersion", "1.0.0.0\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0411, 1200
    END
END
"#;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let Some(out_dir) = env::var_os("OUT_DIR").map(PathBuf::from) else {
        return;
    };
    let manifest_path = out_dir.join("elevated-worker.exe.manifest");
    assert!(
        fs::write(&manifest_path, REQUIRE_ADMIN_MANIFEST).is_ok(),
        "failed writing requireAdministrator manifest to OUT_DIR"
    );

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
       println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:NO");
      println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}",
            manifest_path.display()
        );
        println!("cargo:rustc-link-arg-bins=/WX");

        let rc_path = out_dir.join("elevated-worker-version.rc");
        let res_path = out_dir.join("elevated-worker-version.res");
        if fs::write(&rc_path, VERSION_RESOURCE_RC).is_ok() {
            let compiled = Command::new("rc.exe")
                .args(["/nologo", "/fo"])
                .arg(&res_path)
                .arg(&rc_path)
                .status();
            if matches!(compiled, Ok(st) if st.success()) && res_path.exists() {
                println!("cargo:rustc-link-arg-bins={}", res_path.display());
            }
        }
    }

    if target_env == "gnu" {
        let manifest_escaped = manifest_path.display().to_string().replace('\\', "/");
        let combined_rc = format!(
            "{VERSION_RESOURCE_RC}\n1 24 \"{manifest_escaped}\"\n"
        );
        let rc_path = out_dir.join("gnu-resources.rc");
        let obj_path = out_dir.join("gnu-resources.o");
        if fs::write(&rc_path, combined_rc).is_ok() {
            for tool in ["x86_64-w64-mingw32-windres", "windres"] {
                let status = Command::new(tool)
                    .arg(&rc_path)
                    .arg("-O")
                    .arg("coff")
                    .arg("-o")
                    .arg(&obj_path)
                    .status();
                if matches!(status, Ok(st) if st.success()) && obj_path.exists() {
                    println!("cargo:rustc-link-arg-bins={}", obj_path.display());
                    break;
                }
            }
        }
    }
}
