#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

//! On-demand elevated worker binary entrypoint.
//!
//! Connects to an owner+admin-protected Named Pipe (`--pipe <path> [--parent-pid <pid>]`)
//! on Windows against [`win_platform::LiveWindowsBackend`], executes a single verified
//! transaction, flushes streamed [`ipc_contract::WorkerEvent`] frames, and terminates
//! immediately with zero background residency.

use std::io;
use std::process::ExitCode;

use elevated_worker::serve_single_framed_request;
use win_platform::SimulatedWindowsBackend;

fn parse_flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].as_str())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        println!(
            "elevated-worker {} (protocol v{})",
            env!("CARGO_PKG_VERSION"),
            ipc_contract::PROTOCOL_VERSION
        );
        return ExitCode::SUCCESS;
    }

    #[cfg(target_os = "windows")]
    if let Some(pipe_name) = parse_flag_value(&args, "--pipe") {
        let expected_parent_pid =
            parse_flag_value(&args, "--parent-pid").and_then(|s| s.parse::<u32>().ok());
        return match elevated_worker::serve_windows_named_pipe_session(
            pipe_name,
            expected_parent_pid,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("elevated-worker transaction aborted: {err}");
                ExitCode::from(1)
            }
        };
    }

    if args.iter().any(|arg| arg == "--stdio-sim") {
        let mut backend = SimulatedWindowsBackend::default_creator_workstation();
        if let Some(dir) = parse_flag_value(&args, "--journal-dir") {
            backend.journal_dir = Some(std::path::PathBuf::from(dir));
        }
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut reader = stdin.lock();
        let writer = stdout.lock();
        return match serve_single_framed_request(&mut backend, &mut reader, writer) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("elevated-worker transaction error: {err}");
                ExitCode::from(1)
            }
        };
    }

    let _ = parse_flag_value(&args, "--pipe");
    eprintln!(
        "elevated-worker requires an authenticated Named Pipe session (--pipe <path> --parent-pid <pid>) or --stdio-sim"
    );
    ExitCode::from(2)
}
