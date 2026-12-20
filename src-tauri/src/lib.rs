#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

pub mod commands;

#[cfg(feature = "tauri-runtime")]
pub fn run() {
    use commands::{
        OptimizerState, execute_one_click, execute_selected, get_latest_comparison,
        get_latest_journal, list_journals, poll_live_telemetry, preview_filtered_plan,
        preview_plan, rollback_last, scan_system,
    };

    let app_result = tauri::Builder::default()
        .manage(OptimizerState::new_default())
        .invoke_handler(tauri::generate_handler![
            scan_system,
            poll_live_telemetry,
            preview_plan,
            preview_filtered_plan,
            execute_one_click,
            execute_selected,
            rollback_last,
            get_latest_journal,
            list_journals,
            get_latest_comparison,
        ])
        .run(tauri::generate_context!());

    if let Err(err) = app_result {
        eprintln!("Creator PC Optimizer Tauri runtime error: {err}");
    }
}
