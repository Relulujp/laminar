#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

//! Embeds the application icon (`icon.ico`), an `asInvoker` UAC manifest (`1.0.0.0`),
//! and PE `VS_VERSION_INFO` metadata into `start.exe` on Windows MSVC (`rc.exe`) and GNU (`windres`) builds.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

const AS_INVOKER_START_MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity
    version="1.0.0.0"
    processorArchitecture="*"
    name="Relulu.CreatorPcOptimizer.Launcher"
    type="win32"
  />
  <description>Relulu.jp Creator PC Optimizer Launcher and CLI</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false" />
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
            VALUE "FileDescription", "Creator PC Optimizer Launcher\0"
            VALUE "FileVersion", "1.0.0.0\0"
            VALUE "InternalName", "start.exe\0"
            VALUE "LegalCopyright", "Copyright (C) 2026 Relulu.jp\0"
            VALUE "OriginalFilename", "start.exe\0"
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
    println!("cargo:rerun-if-changed=../../src-tauri/icons/icon.ico");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }
    let Some(out_dir) = env::var_os("OUT_DIR").map(PathBuf::from) else {
        return;
    };
    let manifest_path = out_dir.join("start.exe.manifest");
    if fs::write(&manifest_path, AS_INVOKER_START_MANIFEST).is_err() {
        return;
    }

    let icon_line = env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .map(|dir| dir.join("../../src-tauri/icons/icon.ico"))
        .filter(|p| p.exists())
        .map(|p| {
            let escaped = p.display().to_string().replace('\\', "/");
            format!("1 ICON \"{escaped}\"\n")
        })
        .unwrap_or_default();

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:NO");
        println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}",
            manifest_path.display()
        );

        let rc_path = out_dir.join("start-version.rc");
        let res_path = out_dir.join("start-version.res");
        let rc_body = format!("{icon_line}{VERSION_RESOURCE_RC}\n");
        if fs::write(&rc_path, rc_body).is_ok() {
            let compiled = Command::new("rc.exe")
                .args(["/nologo", "/fo"])
                .arg(&res_path)
                .arg(&rc_path)
                .status();
            if matches!(compiled, Ok(st) if st.success()) && res_path.exists() {
                println!("cargo:rustc-link-arg-bins={}", res_path.display());
            }
        }
    } else if target_env == "gnu" {
        let manifest_escaped = manifest_path.display().to_string().replace('\\', "/");
        let combined_rc = format!("{icon_line}{VERSION_RESOURCE_RC}\n1 24 \"{manifest_escaped}\"\n");
        let rc_path = out_dir.join("start-gnu-resources.rc");
        let obj_path = out_dir.join("start-gnu-resources.o");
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
