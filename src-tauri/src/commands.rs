//! Unprivileged Tauri v2 frontend IPC command handlers delegating to
//! [`elevated_worker::coordinator::OptimizerCoordinator`].

use elevated_worker::coordinator::{
    ElevationStrategy, ExecutionResponse, OptimizerCoordinator, RollbackResponse,
    SystemScanResponse,
};
use ipc_contract::{BeforeAfterComparison, LiveTelemetrySample, RollbackJournal};
use rule_engine::hardware_match::{EvaluatedPlan, PlanFilter};
#[cfg(target_os = "windows")]
use win_platform::LiveWindowsBackend;
use win_platform::PlatformBackend;
#[cfg(not(target_os = "windows"))]
use win_platform::SimulatedWindowsBackend;
use win_platform::ipc_pipe::require_pinned_sha256_in_release;

#[cfg(target_os = "windows")]
pub type DefaultHostBackend = LiveWindowsBackend;
#[cfg(not(target_os = "windows"))]
pub type DefaultHostBackend = SimulatedWindowsBackend;

/// Compile-time pinned SHA-256 digest of the signed `elevated-worker.exe` sidecar binary.
pub const EXPECTED_SIDECAR_SHA256: Option<&'static str> = option_env!("CREATOR_OPT_WORKER_SHA256");

/// Resolves the sidecar SHA-256 pin for the current build profile, failing closed in release builds
/// (`not(debug_assertions)`) when strict external sidecar verification is required.
///
/// # Errors
/// Returns an error string when a release build lacks a valid 64-character SHA-256 sidecar pin.
pub fn verified_sidecar_pin_for_profile(
    expected: Option<&str>,
    is_debug_build: bool,
) -> Result<Option<&str>, String> {
    require_pinned_sha256_in_release(expected, is_debug_build).map_err(|err| err.to_string())
}

/// Thread-safe Tauri managed state wrapping [`OptimizerCoordinator`].
pub struct OptimizerState<B: PlatformBackend = DefaultHostBackend> {
    coordinator: OptimizerCoordinator<B>,
}

impl OptimizerState<DefaultHostBackend> {
    #[must_use]
    pub fn new_default() -> Self {
        #[cfg(target_os = "windows")]
        {
            Self {
                coordinator: OptimizerCoordinator::new(
                    LiveWindowsBackend::new(),
                    ElevationStrategy::SidecarOrSelf {
                        expected_sidecar_sha256: EXPECTED_SIDECAR_SHA256,
                        allow_portable_self_fallback: true,
                    },
                ),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            Self {
                coordinator: OptimizerCoordinator::new(
                    SimulatedWindowsBackend::default_creator_workstation(),
                    ElevationStrategy::InProcess,
                ),
            }
        }
    }
}

impl<B: PlatformBackend> OptimizerState<B> {
    pub fn with_backend(backend: B) -> Self {
        Self {
            coordinator: OptimizerCoordinator::new(backend, ElevationStrategy::InProcess),
        }
    }

    /// # Errors
    /// Returns an error string if hardware scanning fails.
    pub fn scan_system_inner(&self) -> Result<SystemScanResponse, String> {
        self.coordinator.scan_system()
    }

    /// # Errors
    /// Returns an error string if hardware or custom-age temp scanning fails.
    pub fn scan_system_with_age_inner(
        &self,
        min_temp_age_hours: Option<u32>,
    ) -> Result<SystemScanResponse, String> {
        self.coordinator.scan_system_with_temp_age(min_temp_age_hours)
    }

    /// # Errors
    /// Returns an error string if live telemetry sampling fails.
    pub fn poll_live_telemetry_inner(&self) -> Result<LiveTelemetrySample, String> {
        self.coordinator.poll_live_telemetry()
    }

    /// # Errors
    /// Returns an error string if plan preview evaluation fails.
    pub fn preview_plan_inner(&self) -> Result<EvaluatedPlan, String> {
        self.coordinator
            .preview_filtered_plan(&PlanFilter::default())
    }

    /// # Errors
    /// Returns an error string if filtered plan evaluation fails.
    pub fn preview_filtered_plan_inner(&self, filter: PlanFilter) -> Result<EvaluatedPlan, String> {
        self.coordinator.preview_filtered_plan(&filter)
    }

    /// # Errors
    /// Returns an error string if execution fails or no operations apply.
    pub fn execute_one_click_inner(&self) -> Result<ExecutionResponse, String> {
        self.coordinator.execute_filtered(&PlanFilter::default())
    }

    /// # Errors
    /// Returns an error string if filtered execution fails or no operations apply.
    pub fn execute_selected_inner(&self, filter: PlanFilter) -> Result<ExecutionResponse, String> {
        self.coordinator.execute_filtered(&filter)
    }

    /// # Errors
    /// Returns an error string if rollback fails or no active journal exists.
    pub fn rollback_last_inner(
        &self,
        explicit_tx_id: Option<String>,
    ) -> Result<RollbackResponse, String> {
        self.coordinator.rollback(explicit_tx_id)
    }

    /// # Errors
    /// Returns an error string if reading journals fails.
    pub fn get_latest_journal_inner(&self) -> Result<Option<RollbackJournal>, String> {
        self.coordinator.get_latest_journal()
    }

    /// # Errors
    /// Returns an error string if listing journals fails.
    pub fn list_journals_inner(&self) -> Result<Vec<RollbackJournal>, String> {
        self.coordinator.list_journals()
    }

    /// # Errors
    /// Returns an error string if reading comparisons fails.
    pub fn get_latest_comparison_inner(&self) -> Result<Option<BeforeAfterComparison>, String> {
        self.coordinator.get_latest_comparison()
    }
}

#[cfg(feature = "tauri-runtime")]
#[tauri::command]
pub fn scan_system(
    state: tauri::State<'_, OptimizerState>,
    min_temp_age_hours: Option<u32>,
) -> Result<SystemScanResponse, String> {
    state.scan_system_with_age_inner(min_temp_age_hours)
}

#[cfg(feature = "tauri-runtime")]
#[tauri::command]
pub fn poll_live_telemetry(
    state: tauri::State<'_, OptimizerState>,
) -> Result<LiveTelemetrySample, String> {
    state.poll_live_telemetry_inner()
}

#[cfg(feature = "tauri-runtime")]
#[tauri::command]
pub fn preview_plan(state: tauri::State<'_, OptimizerState>) -> Result<EvaluatedPlan, String> {
    state.preview_plan_inner()
}

#[cfg(feature = "tauri-runtime")]
#[tauri::command]
pub fn preview_filtered_plan(
    state: tauri::State<'_, OptimizerState>,
    filter: PlanFilter,
) -> Result<EvaluatedPlan, String> {
    state.preview_filtered_plan_inner(filter)
}

#[cfg(feature = "tauri-runtime")]
#[tauri::command]
pub fn execute_one_click(
    state: tauri::State<'_, OptimizerState>,
) -> Result<ExecutionResponse, String> {
    state.execute_one_click_inner()
}

#[cfg(feature = "tauri-runtime")]
#[tauri::command]
pub fn execute_selected(
    state: tauri::State<'_, OptimizerState>,
    filter: PlanFilter,
) -> Result<ExecutionResponse, String> {
    state.execute_selected_inner(filter)
}

#[cfg(feature = "tauri-runtime")]
#[tauri::command]
pub fn rollback_last(
    state: tauri::State<'_, OptimizerState>,
    tx_id: Option<String>,
) -> Result<RollbackResponse, String> {
    state.rollback_last_inner(tx_id)
}

#[cfg(feature = "tauri-runtime")]
#[tauri::command]
pub fn get_latest_journal(
    state: tauri::State<'_, OptimizerState>,
) -> Result<Option<RollbackJournal>, String> {
    state.get_latest_journal_inner()
}

#[cfg(feature = "tauri-runtime")]
#[tauri::command]
pub fn list_journals(
    state: tauri::State<'_, OptimizerState>,
) -> Result<Vec<RollbackJournal>, String> {
    state.list_journals_inner()
}

#[cfg(feature = "tauri-runtime")]
#[tauri::command]
pub fn get_latest_comparison(
    state: tauri::State<'_, OptimizerState>,
) -> Result<Option<BeforeAfterComparison>, String> {
    state.get_latest_comparison_inner()
}

#[cfg(not(feature = "tauri-runtime"))]
/// # Errors
/// Returns an error string if hardware scanning fails.
pub fn scan_system(
    state: &OptimizerState,
    min_temp_age_hours: Option<u32>,
) -> Result<SystemScanResponse, String> {
    state.scan_system_with_age_inner(min_temp_age_hours)
}

#[cfg(not(feature = "tauri-runtime"))]
/// # Errors
/// Returns an error string if live telemetry sampling fails.
pub fn poll_live_telemetry(state: &OptimizerState) -> Result<LiveTelemetrySample, String> {
    state.poll_live_telemetry_inner()
}

#[cfg(not(feature = "tauri-runtime"))]
/// # Errors
/// Returns an error string if plan preview evaluation fails.
pub fn preview_plan(state: &OptimizerState) -> Result<EvaluatedPlan, String> {
    state.preview_plan_inner()
}

#[cfg(not(feature = "tauri-runtime"))]
/// # Errors
/// Returns an error string if filtered plan evaluation fails.
pub fn preview_filtered_plan(
    state: &OptimizerState,
    filter: PlanFilter,
) -> Result<EvaluatedPlan, String> {
    state.preview_filtered_plan_inner(filter)
}

#[cfg(not(feature = "tauri-runtime"))]
/// # Errors
/// Returns an error string if execution fails.
pub fn execute_one_click(state: &OptimizerState) -> Result<ExecutionResponse, String> {
    state.execute_one_click_inner()
}

#[cfg(not(feature = "tauri-runtime"))]
/// # Errors
/// Returns an error string if filtered execution fails.
pub fn execute_selected(
    state: &OptimizerState,
    filter: PlanFilter,
) -> Result<ExecutionResponse, String> {
    state.execute_selected_inner(filter)
}

#[cfg(not(feature = "tauri-runtime"))]
/// # Errors
/// Returns an error string if rollback fails.
pub fn rollback_last(
    state: &OptimizerState,
    tx_id: Option<String>,
) -> Result<RollbackResponse, String> {
    state.rollback_last_inner(tx_id)
}

#[cfg(not(feature = "tauri-runtime"))]
/// # Errors
/// Returns an error string if reading journals fails.
pub fn get_latest_journal(state: &OptimizerState) -> Result<Option<RollbackJournal>, String> {
    state.get_latest_journal_inner()
}

#[cfg(not(feature = "tauri-runtime"))]
/// # Errors
/// Returns an error string if listing journals fails.
pub fn list_journals(state: &OptimizerState) -> Result<Vec<RollbackJournal>, String> {
    state.list_journals_inner()
}

#[cfg(not(feature = "tauri-runtime"))]
/// # Errors
/// Returns an error string if reading comparisons fails.
pub fn get_latest_comparison(state: &OptimizerState) -> Result<Option<BeforeAfterComparison>, String> {
    state.get_latest_comparison_inner()
}

#[cfg(test)]
mod tests {
    use ipc_contract::OptimizationPreset;
    use rule_engine::creator_fence::PreflightStatus;
    use rule_engine::hardware_match::BuildArchetype;
    use win_platform::SimulatedWindowsBackend;

    use super::*;

    #[test]
    fn tauri_commands_scan_build_summary_zero_uac_quick_and_full_rollback_across_restarts() {
        let journal_dir = std::env::temp_dir().join(format!(
            "creator_opt_tauri_cmd_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&journal_dir);

        let mut sim = SimulatedWindowsBackend::default_creator_workstation();
        sim.journal_dir = Some(journal_dir.clone());
        let state = OptimizerState::with_backend(sim.clone());

        let scan_val = state.scan_system_inner().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(scan_val.preflight, PreflightStatus::Clear);
        assert_eq!(
            scan_val.build_summary.archetype,
            BuildArchetype::AmdX3dCreatorRig
        );
        assert_eq!(scan_val.build_summary.zero_uac_action_count, 7);
        assert!(!scan_val.protection_badges.is_empty());

        let live = state
            .poll_live_telemetry_inner()
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(live.total_ram_mb, 65_536);

        // Execute zero-UAC preset first via `execute_selected_inner`:
        let quick_exec = state
            .execute_selected_inner(PlanFilter {
                preset: OptimizationPreset::QuickHygieneNoUac,
                ..PlanFilter::default()
            })
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(!quick_exec.used_elevation);
        assert_eq!(quick_exec.freed_bytes, 4_194_304);

        // Execute remaining hardware build tunes:
        let exec_val = state
            .execute_one_click_inner()
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(exec_val.comparison.after.actionable_issue_count, 0);
        let committed_tx = exec_val.tx_id;

        // Post-commit preview must be idempotent (0 remaining items).
        let after_preview = state
            .preview_plan_inner()
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(after_preview.execution_plan, None);

        let restarted_state = OptimizerState::with_backend(sim);
        let recovered = restarted_state.get_latest_journal_inner();
        assert_eq!(
            recovered.ok().flatten().map(|j| j.tx_id),
            Some(committed_tx.clone())
        );
        assert!(
            restarted_state
                .get_latest_comparison_inner()
                .ok()
                .flatten()
                .is_some()
        );

        let rb_val = restarted_state
            .rollback_last_inner(None)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(rb_val.tx_id, committed_tx);
        assert!(rb_val.restored_count >= 5);

        let _ = std::fs::remove_dir_all(&journal_dir);
    }

    #[test]
    fn sidecar_pin_verification_fails_closed_in_release_profile() {
        let err = verified_sidecar_pin_for_profile(None, false);
        assert!(err.is_err());
        assert!(
            err.err()
                .unwrap_or_default()
                .contains("release build missing compile-time CREATOR_OPT_WORKER_SHA256 pin")
        );

        assert_eq!(verified_sidecar_pin_for_profile(None, true), Ok(None));
        let valid_sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            verified_sidecar_pin_for_profile(Some(valid_sha), false),
            Ok(Some(valid_sha))
        );
    }

    #[test]
    fn exports_real_serde_json_wire_fixtures_when_env_requested() {
        let Ok(out_path) = std::env::var("CPO_EXPORT_WIRE_JSON") else {
            return;
        };
        let mut sim = SimulatedWindowsBackend::default_creator_workstation();
        let state = OptimizerState::with_backend(sim.clone());

        let scan_initial = state.scan_system_with_age_inner(Some(72)).unwrap_or_else(|e| panic!("{e}"));
        let plan_initial = state.preview_filtered_plan_inner(PlanFilter::default()).unwrap_or_else(|e| panic!("{e}"));
        let telemetry_initial = state.poll_live_telemetry_inner().unwrap_or_else(|e| panic!("{e}"));

        let exec_quick = state
            .execute_selected_inner(PlanFilter {
                preset: OptimizationPreset::QuickHygieneNoUac,
                ..PlanFilter::default()
            })
            .unwrap_or_else(|e| panic!("{e}"));
        let scan_after_quick = state.scan_system_with_age_inner(Some(72)).unwrap_or_else(|e| panic!("{e}"));
        let plan_after_quick = state.preview_filtered_plan_inner(PlanFilter::default()).unwrap_or_else(|e| panic!("{e}"));

        let exec_full = state.execute_one_click_inner().unwrap_or_else(|e| panic!("{e}"));
        let scan_after_full = state.scan_system_with_age_inner(Some(72)).unwrap_or_else(|e| panic!("{e}"));
        let plan_after_full = state.preview_filtered_plan_inner(PlanFilter::default()).unwrap_or_else(|e| panic!("{e}"));
        let rb_res = state.rollback_last_inner(None).unwrap_or_else(|e| panic!("{e}"));

        sim.hardware.running_processes.push("obs64.exe".to_string());
        sim.hardware.running_processes.push("CLIPStudioPaint.exe".to_string());
        let blocked_state = OptimizerState::with_backend(sim);
        let scan_blocked = blocked_state.scan_system_with_age_inner(Some(72)).unwrap_or_else(|e| panic!("{e}"));
        let plan_blocked = blocked_state.preview_filtered_plan_inner(PlanFilter::default()).unwrap_or_else(|e| panic!("{e}"));

        let bundle = serde_json::json!({
            "scan_initial": scan_initial,
            "plan_initial": plan_initial,
            "telemetry_initial": telemetry_initial,
            "exec_quick": exec_quick,
            "scan_after_quick": scan_after_quick,
            "plan_after_quick": plan_after_quick,
            "exec_full": exec_full,
            "scan_after_full": scan_after_full,
            "plan_after_full": plan_after_full,
            "rb_res": rb_res,
            "scan_blocked": scan_blocked,
            "plan_blocked": plan_blocked
        });
        assert!(std::fs::write(out_path, serde_json::to_vec_pretty(&bundle).unwrap_or_default()).is_ok());
    }
}
