#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(target_os = "windows")]
fn parse_flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].as_str())
}

fn main() {
    #[cfg(target_os = "windows")]
    {
        let args: Vec<String> = std::env::args().collect();
        if args
            .iter()
            .any(|a| a == win_platform::ipc_pipe::INTERNAL_ELEVATED_WORKER_FLAG)
        {
            if let Some(pipe_name) = parse_flag_value(&args, "--pipe") {
                let parent_pid =
                    parse_flag_value(&args, "--parent-pid").and_then(|s| s.parse::<u32>().ok());
                if elevated_worker::serve_windows_named_pipe_session(pipe_name, parent_pid).is_err()
                {
                    std::process::exit(1);
                }
                return;
            }
            std::process::exit(2);
        }
    }

    #[cfg(feature = "tauri-runtime")]
    creator_pc_optimizer_tauri::run();
}
