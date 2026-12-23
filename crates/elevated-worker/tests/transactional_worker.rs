#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

use std::process::{Command, Stdio};

use elevated_worker::coordinator::{
    ElevationStrategy, OptimizerCoordinator, unify_journal_history,
};
use elevated_worker::{WorkerError, execute_request};
use ipc_contract::{
    ActionOp, ContractError, ExecutionPlan, JournalScope, OptimizationPreset, PROTOCOL_VERSION,
    RegHive, RollbackJournal, SafePowerProfile, UndoEntry, WorkerEvent, WorkerRequest,
    read_length_prefixed_frame, write_length_prefixed_frame,
};
use rule_engine::hardware_match::{BuildArchetype, PlanFilter, build_safe_execution_plan};
use win_platform::mutations::{
    REG_SUBKEY_GAME_CONFIG_STORE, REG_SUBKEY_GAMEDVR, REG_SUBKEY_GRAPHICS_DRIVERS,
    REG_SUBKEY_MEMORY_MANAGEMENT, REG_SUBKEY_POWER_THROTTLING, REG_VAL_APP_CAPTURE_ENABLED,
    REG_VAL_CLEAR_PAGEFILE_AT_SHUTDOWN, REG_VAL_DISABLE_PAGING_EXECUTIVE,
    REG_VAL_GAMEDVR_DXGI_HONOR_FSE, REG_VAL_GAMEDVR_ENABLED, REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE,
    REG_VAL_HISTORICAL_CAPTURE_ENABLED, REG_VAL_HWSCH_MODE, REG_VAL_LARGE_SYSTEM_CACHE,
    REG_VAL_POWER_THROTTLING_OFF, REG_VAL_TDR_LEVEL, read_journal_file,
};
use win_platform::simulated::{
    POWER_SCHEME_BALANCED_GUID, POWER_SCHEME_HIGH_PERF_GUID, POWER_SCHEME_SAVER_GUID,
    SimulatedTempFile,
};
use win_platform::{PlatformBackend as _, SimulatedWindowsBackend};

#[test]
fn integration_1_happy_path_commit_idempotency_and_manual_rollback_restores_initial_state() {
    let mut backend = SimulatedWindowsBackend::default_creator_workstation();
    let temp_journal_dir = std::env::temp_dir().join(format!(
        "creator_pc_opt_worker_it1_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_journal_dir);
    backend.journal_dir = Some(temp_journal_dir.clone());

    let initial_power_guid = backend.active_power_guid.clone();
    let initial_lspm_by_scheme = backend.pcie_lspm_ac_by_scheme.clone();
    let initial_hdd_by_scheme = backend.hdd_spindown_ac_by_scheme.clone();
    let initial_registry = backend.registry_dwords.clone();
    let initial_usb_suspend = backend.usb_hub_selective_suspend.clone();
    let initial_ssd_trim = backend.ssd_disable_delete_notify.clone();
    let initial_tcp = backend.tcp_autotuning_level.clone();
    let initial_mmcss = backend.hardware.mmcss_network_throttling_index;

    let evaluated = build_safe_execution_plan(&backend.hardware, "tx-happy-20261220");
    let plan = evaluated
        .execution_plan
        .unwrap_or_else(|| unreachable!("validated is_some"));

    let mut commit_events: Vec<WorkerEvent> = Vec::new();
    let commit_res = execute_request(
        &mut backend,
        WorkerRequest::ApplyPlan(plan),
        &mut commit_events,
    );
    assert_eq!(commit_res, Ok(()));

    let journal_event_pos = commit_events
        .iter()
        .position(|ev| matches!(ev, WorkerEvent::JournalPersisted { .. }));
    let first_step_pos = commit_events
        .iter()
        .position(|ev| matches!(ev, WorkerEvent::StepCompleted { index: 0, .. }));
    assert!(journal_event_pos < first_step_pos);

    let post_commit_hw = backend
        .probe_hardware_snapshot()
        .unwrap_or_else(|e| panic!("{e}"));
    let post_eval = build_safe_execution_plan(&post_commit_hw, "tx-idempotent-recheck");
    assert_eq!(
        post_eval.execution_plan, None,
        "after optimization commits, re-scanning must produce 0 remaining needed operations"
    );

    let mut rollback_events: Vec<WorkerEvent> = Vec::new();
    let rb_res = execute_request(
        &mut backend,
        WorkerRequest::RollbackTransaction {
            tx_id: "tx-happy-20261220".to_string(),
        },
        &mut rollback_events,
    );
    assert_eq!(rb_res, Ok(()));
    assert!(rollback_events.iter().any(|ev| matches!(
        ev,
        WorkerEvent::ManualRollbackCompleted { tx_id, restored_count }
            if tx_id == "tx-happy-20261220" && *restored_count >= 16
    )));

    let dup_rb = execute_request(
        &mut backend,
        WorkerRequest::RollbackTransaction {
            tx_id: "tx-happy-20261220".to_string(),
        },
        &mut rollback_events,
    );
    assert_eq!(
        dup_rb,
        Err(WorkerError::AlreadyRolledBack {
            tx_id: "tx-happy-20261220".to_string(),
        })
    );
    assert_eq!(backend.latest_rollback_journal(), Ok(None));

    assert_eq!(backend.active_power_guid, initial_power_guid);
    assert_eq!(backend.pcie_lspm_ac_by_scheme, initial_lspm_by_scheme);
    assert_eq!(backend.hdd_spindown_ac_by_scheme, initial_hdd_by_scheme);
    assert_eq!(backend.registry_dwords, initial_registry);
    assert_eq!(backend.usb_hub_selective_suspend, initial_usb_suspend);
    assert_eq!(backend.ssd_disable_delete_notify, initial_ssd_trim);
    assert_eq!(backend.tcp_autotuning_level, initial_tcp);
    assert_eq!(
        backend.hardware.mmcss_network_throttling_index,
        initial_mmcss
    );

    let _ = std::fs::remove_dir_all(&temp_journal_dir);
}

#[test]
fn integration_2_running_clip_studio_paint_at_worker_stage_aborts_with_zero_mutations() {
    let mut backend = SimulatedWindowsBackend::default_creator_workstation();

    let evaluated = build_safe_execution_plan(&backend.hardware, "tx-toctou-block");
    let plan = evaluated
        .execution_plan
        .unwrap_or_else(|| unreachable!("validated is_some"));

    backend.hardware.running_processes.push(
        r"C:\Program Files\CELSYS\CLIP STUDIO 1.5\CLIP STUDIO PAINT\CLIPStudioPaint.exe"
            .to_string(),
    );
    let snapshot_before = backend.clone();

    let mut events: Vec<WorkerEvent> = Vec::new();
    let res = execute_request(&mut backend, WorkerRequest::ApplyPlan(plan), &mut events);

    assert_eq!(
        res,
        Err(WorkerError::PreflightBlocked {
            running_creator_apps: vec!["CLIPStudioPaint.exe".to_string()],
        })
    );
    assert_eq!(backend.restore_points.len(), 0);
    assert_eq!(backend.journals.len(), 0);
    assert_eq!(backend.apply_call_count, 0);
    assert_eq!(backend, snapshot_before);
}

#[test]
fn integration_3_mid_transaction_error_on_step_3_rolls_back_steps_1_and_2_in_reverse_order() {
    let mut backend = SimulatedWindowsBackend::default_creator_workstation();

    let initial_power_guid = backend.active_power_guid.clone();
    let initial_lspm_by_scheme = backend.pcie_lspm_ac_by_scheme.clone();
    let initial_hdd_by_scheme = backend.hdd_spindown_ac_by_scheme.clone();
    let initial_registry = backend.registry_dwords.clone();
    let initial_ssd_trim = backend.ssd_disable_delete_notify.clone();
    let initial_tcp = backend.tcp_autotuning_level.clone();

    let plan = ExecutionPlan {
        protocol_version: PROTOCOL_VERSION,
        tx_id: "tx-mid-fail-step3".to_string(),
        operations: vec![
            ActionOp::ApplyPowerProfile {
                profile: SafePowerProfile::X3dBalancedKeepParking,
            },
            ActionOp::DisableGameDvrBackgroundCaptureOnly,
            ActionOp::EnableHagsForHighVramGpu,
            ActionOp::RepairTcpAutoTuningToNormal,
        ],
    };
    backend.fail_on_apply_call_index = Some(2);

    let mut events: Vec<WorkerEvent> = Vec::new();
    let res = execute_request(&mut backend, WorkerRequest::ApplyPlan(plan), &mut events);

    assert!(matches!(
        res,
        Err(WorkerError::StepFailedAndRolledBack { failed_step: 2, .. })
    ));
    assert_eq!(
        backend.rollback_trace,
        vec![
            UndoEntry::RegistryDword {
                hive: RegHive::Hkcu,
                subkey: REG_SUBKEY_GAME_CONFIG_STORE.to_string(),
                value_name: REG_VAL_GAMEDVR_ENABLED.to_string(),
                previous: Some(1),
            },
            UndoEntry::RegistryDword {
                hive: RegHive::Hkcu,
                subkey: REG_SUBKEY_GAMEDVR.to_string(),
                value_name: REG_VAL_HISTORICAL_CAPTURE_ENABLED.to_string(),
                previous: Some(1),
            },
            UndoEntry::RegistryDword {
                hive: RegHive::Hkcu,
                subkey: REG_SUBKEY_GAMEDVR.to_string(),
                value_name: REG_VAL_APP_CAPTURE_ENABLED.to_string(),
                previous: Some(1),
            },
            UndoEntry::PowerSchemeGuid {
                previous_guid: initial_power_guid.clone(),
                modified_scheme_guid: POWER_SCHEME_BALANCED_GUID.to_string(),
                previous_pcie_lspm_ac: Some(1),
            },
        ]
    );
    assert!(
        !backend.rollback_trace.iter().any(|entry| matches!(
            entry,
            UndoEntry::RegistryDword { subkey, value_name, .. }
                if subkey == REG_SUBKEY_GRAPHICS_DRIVERS && value_name == REG_VAL_HWSCH_MODE
        ))
    );

    assert_eq!(backend.active_power_guid, initial_power_guid);
    assert_eq!(backend.pcie_lspm_ac_by_scheme, initial_lspm_by_scheme);
    assert_eq!(backend.hdd_spindown_ac_by_scheme, initial_hdd_by_scheme);
    assert_eq!(backend.registry_dwords, initial_registry);
    assert_eq!(backend.ssd_disable_delete_notify, initial_ssd_trim);
    assert_eq!(backend.tcp_autotuning_level, initial_tcp);
}

#[test]
fn integration_4_compiled_elevated_worker_binary_subprocess_commits_and_rolls_back_over_framed_pipe() {
    let worker_bin = env!("CARGO_BIN_EXE_elevated-worker");
    let journal_dir = std::env::temp_dir().join(format!(
        "creator_pc_opt_worker_subproc_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&journal_dir);

    let sim_hw = SimulatedWindowsBackend::default_creator_workstation().hardware;
    let evaluated = build_safe_execution_plan(&sim_hw, "tx-subproc-1");
    let plan = evaluated
        .execution_plan
        .unwrap_or_else(|| unreachable!("expected plan"));

    let mut child = Command::new(worker_bin)
        .args(["--stdio-sim", "--journal-dir"])
        .arg(&journal_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed spawning elevated-worker binary: {e}"));

    if let Some(mut child_stdin) = child.stdin.take() {
        assert_eq!(
            write_length_prefixed_frame(&mut child_stdin, &WorkerRequest::ApplyPlan(plan)),
            Ok(())
        );
    }

    let mut apply_events = Vec::new();
    if let Some(mut child_stdout) = child.stdout.take() {
        loop {
            match read_length_prefixed_frame::<_, WorkerEvent>(&mut child_stdout) {
                Ok(ev) => apply_events.push(ev),
                Err(ContractError::Io(_)) => break,
                Err(other) => panic!("unexpected framing error: {other}"),
            }
        }
    }
    let exit_status = child.wait().unwrap_or_else(|e| panic!("wait failed: {e}"));
    assert!(exit_status.success());
    assert!(apply_events.iter().any(|ev| matches!(
        ev,
        WorkerEvent::TransactionCommitted { tx_id, freed_bytes }
            if tx_id == "tx-subproc-1" && *freed_bytes == 4_194_304
    )));

    let persisted = read_journal_file(&journal_dir, "tx-subproc-1");
    assert!(persisted.is_ok());

    let mut rb_child = Command::new(worker_bin)
        .args(["--stdio-sim", "--journal-dir"])
        .arg(&journal_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed spawning rollback worker: {e}"));

    if let Some(mut rb_stdin) = rb_child.stdin.take() {
        assert_eq!(
            write_length_prefixed_frame(
                &mut rb_stdin,
                &WorkerRequest::RollbackTransaction {
                    tx_id: "tx-subproc-1".to_string()
                }
            ),
            Ok(())
        );
    }

    let mut rb_events = Vec::new();
    if let Some(mut rb_stdout) = rb_child.stdout.take() {
        loop {
            match read_length_prefixed_frame::<_, WorkerEvent>(&mut rb_stdout) {
                Ok(ev) => rb_events.push(ev),
                Err(ContractError::Io(_)) => break,
                Err(other) => panic!("unexpected rollback framing error: {other}"),
            }
        }
    }
    let rb_status = rb_child
        .wait()
        .unwrap_or_else(|e| panic!("rollback wait failed: {e}"));
    assert!(rb_status.success());
    assert!(rb_events.iter().any(|ev| matches!(
        ev,
        WorkerEvent::ManualRollbackCompleted { tx_id, restored_count }
            if tx_id == "tx-subproc-1" && *restored_count >= 16
    )));

    let _ = std::fs::remove_dir_all(&journal_dir);
}

#[test]
fn integration_5_homogeneous_desktop_recovers_from_high_perf_to_natural_balanced_and_restores_exactly() {
    let mut backend = SimulatedWindowsBackend::default_creator_workstation();
    backend.hardware.cpu_model = "Intel(R) Core(TM) i7-11700 @ 2.50GHz".to_string();
    backend.hardware.cpu_topology = rule_engine::hardware_match::CpuTopology::HomogeneousDesktop;
    // Start trapped in meaningless High Performance (8c5e7fda-...)
    backend.active_power_guid = POWER_SCHEME_HIGH_PERF_GUID.to_string();
    backend.hardware.active_power_scheme_guid = Some(POWER_SCHEME_HIGH_PERF_GUID.to_string());

    let initial_lspm_map = backend.pcie_lspm_ac_by_scheme.clone();
    let initial_hdd_map = backend.hdd_spindown_ac_by_scheme.clone();

    let plan = ExecutionPlan {
        protocol_version: PROTOCOL_VERSION,
        tx_id: "tx-natural-balanced-guid".to_string(),
        operations: vec![
            ActionOp::ApplyPowerProfile {
                profile: SafePowerProfile::DesktopBalancedNatural,
            },
            ActionOp::ExtendHddSpinDownTimeout { minutes: 45 },
        ],
    };

    let mut events = Vec::new();
    assert_eq!(
        execute_request(&mut backend, WorkerRequest::ApplyPlan(plan), &mut events),
        Ok(())
    );
    assert_eq!(backend.active_power_guid, POWER_SCHEME_BALANCED_GUID);
    assert_eq!(
        backend
            .pcie_lspm_ac_by_scheme
            .get(POWER_SCHEME_BALANCED_GUID),
        Some(&0)
    );
    assert_eq!(
        backend
            .hdd_spindown_ac_by_scheme
            .get(POWER_SCHEME_BALANCED_GUID),
        Some(&2700)
    );

    let mut rb_events = Vec::new();
    assert_eq!(
        execute_request(
            &mut backend,
            WorkerRequest::RollbackTransaction {
                tx_id: "tx-natural-balanced-guid".to_string(),
            },
            &mut rb_events,
        ),
        Ok(())
    );
    assert_eq!(backend.active_power_guid, POWER_SCHEME_HIGH_PERF_GUID);
    assert_eq!(backend.pcie_lspm_ac_by_scheme, initial_lspm_map);
    assert_eq!(backend.hdd_spindown_ac_by_scheme, initial_hdd_map);
}

#[test]
fn integration_6_coordinator_populates_build_summary_and_zero_uac_quick_preset_clears_all_7_user_items() {
    let journal_dir = std::env::temp_dir().join(format!(
        "creator_pc_opt_coord_it6_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&journal_dir);

    let mut sim = SimulatedWindowsBackend::default_creator_workstation();
    sim.journal_dir = Some(journal_dir.clone());
    let coord = OptimizerCoordinator::new(sim, ElevationStrategy::InProcess);

    let initial_scan = coord.scan_system().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        initial_scan.build_summary.archetype,
        BuildArchetype::AmdX3dCreatorRig
    );
    assert_eq!(initial_scan.build_summary.zero_uac_action_count, 7);
    assert_eq!(initial_scan.build_summary.windows_default_action_count, 5);

    let quick_filter = PlanFilter {
        preset: OptimizationPreset::QuickHygieneNoUac,
        ..PlanFilter::default()
    };
    let quick_exec = coord
        .execute_filtered(&quick_filter)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(!quick_exec.used_elevation);
    assert_eq!(quick_exec.freed_bytes, 4_194_304);
    assert_eq!(
        quick_exec.comparison.before.active_windows_bottleneck_count(),
        5
    );
    assert_eq!(
        quick_exec.comparison.after.active_windows_bottleneck_count(),
        0
    );
    assert!(!quick_exec.comparison.before.game_mode_enabled);
    assert!(quick_exec.comparison.after.game_mode_enabled);
    assert_eq!(quick_exec.comparison.resolved_issue_count, 7);

    let full_exec = coord
        .execute_filtered(&PlanFilter::default())
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(full_exec.comparison.after.actionable_issue_count, 0);

    let third = coord.execute_filtered(&PlanFilter::default());
    assert!(third.is_err());

    let _ = std::fs::remove_dir_all(&journal_dir);
}

#[test]
fn integration_7_split_user_and_admin_ipc_unifies_journal_and_rolls_back_all_windows_defaults_and_system_ops() {
    let journal_dir = std::env::temp_dir().join(format!(
        "creator_pc_opt_coord_it7_split_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&journal_dir);

    let mut sim = SimulatedWindowsBackend::default_creator_workstation();
    sim.journal_dir = Some(journal_dir.clone());
    let coord = OptimizerCoordinator::new(sim, ElevationStrategy::SimulatedSplitIpc);

    let mixed_no_temp = PlanFilter {
        skip_keys: vec!["temp".to_string()],
        ..PlanFilter::default()
    };
    let exec = coord
        .execute_filtered(&mixed_no_temp)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(exec.used_elevation);
    let main_tx = exec.tx_id.clone();

    let listed = coord.list_journals().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].tx_id, main_tx);
    assert!(listed[0].entries.len() >= 18);

    // Run temp-only cleanup (`entries.is_empty()`): must NOT displace `main_tx` as latest active rollback journal!
    let temp_only_filter = PlanFilter {
        preset: OptimizationPreset::QuickHygieneNoUac,
        only_keys: vec!["temp".to_string()],
        ..PlanFilter::default()
    };
    let temp_exec = coord
        .execute_filtered(&temp_only_filter)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(!temp_exec.used_elevation);
    assert_eq!(temp_exec.freed_bytes, 4_194_304);

    let latest_active = coord
        .get_latest_journal()
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("expected active main_tx journal"));
    assert_eq!(latest_active.tx_id, main_tx);

    let rb = coord.rollback(None).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rb.tx_id, main_tx);
    assert!(
        rb.restored_count >= 18,
        "expected both admin and HKCU WindowsDefaults/GameMode entries restored, got {}",
        rb.restored_count
    );

    let post_rb_scan = coord.scan_system().unwrap_or_else(|e| panic!("{e}"));
    assert!(post_rb_scan.hardware.game_dvr_background_capture_enabled);
    assert!(post_rb_scan.hardware.background_uwp_apps_enabled);
    assert!(post_rb_scan.hardware.desktop_transparency_enabled);
    assert!(post_rb_scan.hardware.windows_tips_enabled);
    assert!(post_rb_scan.hardware.start_menu_web_search_enabled);
    assert!(!post_rb_scan.hardware.game_mode_enabled);
    assert_eq!(
        post_rb_scan.hardware.active_power_scheme_guid.as_deref(),
        Some(POWER_SCHEME_SAVER_GUID)
    );
    assert_eq!(post_rb_scan.latest_journal, None);

    let _ = std::fs::remove_dir_all(&journal_dir);
}

#[test]
fn integration_8_custom_24h_min_age_cleanup_succeeds_when_files_are_36h_old() {
    let mut sim = SimulatedWindowsBackend::default_creator_workstation();
    sim.temp_files = vec![SimulatedTempFile {
        path: r"C:\Users\Creator\AppData\Local\Temp\mid_age_shader_cache.tmp".to_string(),
        age_hours: 36,
        size_bytes: 8_388_608,
        is_locked: false,
        recycled: false,
    }];

    let coord = OptimizerCoordinator::new(sim, ElevationStrategy::InProcess);

    let default_scan = coord.scan_system().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(default_scan.cleanup_summary.safe_file_count, 0);

    let filter_24h = PlanFilter {
        preset: OptimizationPreset::QuickHygieneNoUac,
        only_keys: vec!["temp".to_string()],
        skip_keys: vec![],
        min_temp_age_hours: Some(24),
    };
    let preview = coord
        .preview_filtered_plan(&filter_24h)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(preview.execution_plan.is_some());

    let exec = coord
        .execute_filtered(&filter_24h)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(exec.freed_bytes, 8_388_608);
}


#[test]
fn integration_9_high_perf_with_hdd_zero_converges_to_zero_issues_in_single_pass_when_switching_to_balanced() {
    let mut sim = SimulatedWindowsBackend::default_creator_workstation();
    // Simulate a desktop starting on High Performance where High Performance has HDD idle = 0 (never),
    // while Balanced has Windows' default 1200s (20m). 1-click optimization must fix BOTH in 1 pass!
    sim.active_power_guid = POWER_SCHEME_HIGH_PERF_GUID.to_string();
    sim.hardware.active_power_scheme_guid = Some(POWER_SCHEME_HIGH_PERF_GUID.to_string());
    sim.hdd_spindown_ac_by_scheme
        .insert(POWER_SCHEME_HIGH_PERF_GUID.to_string(), 0);
    sim.hdd_spindown_ac_by_scheme
        .insert(POWER_SCHEME_BALANCED_GUID.to_string(), 1200);

    let coord = OptimizerCoordinator::new(sim, ElevationStrategy::InProcess);
    let exec = coord
        .execute_filtered(&PlanFilter::default())
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        exec.comparison.after.actionable_issue_count, 0,
        "single 1-click pass must converge straight to 0 remaining issues even across scheme switch"
    );

    // Also verify custom 24h scan_system_with_temp_age works directly:
    let scan_24 = coord
        .scan_system_with_temp_age(Some(24))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(scan_24.hardware.scanned_temp_min_age_hours, 24);
}

#[test]
fn integration_10_unify_journal_history_stays_active_when_either_split_side_still_pending() {
    let rolled_primary = RollbackJournal {
        tx_id: "tx-partial-1".to_string(),
        created_unix_sec: 1_796_900_000,
        restore_point_seq: Some(12),
        entries: vec![UndoEntry::TcpAutoTuningLevel {
            previous_level: "disabled".to_string(),
        }],
        rolled_back_unix_sec: Some(1_796_900_100),
        scope: JournalScope::SystemOnly,
        applied_operations: vec!["RepairTcpAutoTuningToNormal".to_string()],
        comparison: None,
    };
    let pending_usr = RollbackJournal {
        tx_id: "tx-partial-1-usr".to_string(),
        created_unix_sec: 1_796_900_000,
        restore_point_seq: None,
        entries: vec![UndoEntry::RegistryDword {
            hive: RegHive::Hkcu,
            subkey: REG_SUBKEY_GAMEDVR.to_string(),
            value_name: REG_VAL_APP_CAPTURE_ENABLED.to_string(),
            previous: Some(1),
        }],
        rolled_back_unix_sec: None,
        scope: JournalScope::UserOnly,
        applied_operations: vec!["DisableGameDvrBackgroundCaptureOnly".to_string()],
        comparison: None,
    };

    let unified = unify_journal_history(vec![rolled_primary, pending_usr]);
    assert_eq!(unified.len(), 1);
    assert!(
        unified[0].is_active(),
        "unified journal must stay active while companion user entries are still unrolled"
    );
    assert_eq!(unified[0].rolled_back_unix_sec, None);
}

#[test]
fn integration_11_admin_failure_before_user_ops_leaves_temp_files_and_hkcu_untouched() {
    let mut sim = SimulatedWindowsBackend::default_creator_workstation();
    // Fail the very first admin step (simulating UAC cancel / admin error).
    sim.fail_on_apply_call_index = Some(0);

    let coord = OptimizerCoordinator::new(sim, ElevationStrategy::SimulatedSplitIpc);
    let res = coord.execute_filtered(&PlanFilter::default());
    assert!(res.is_err());

    let after = coord.scan_system().unwrap_or_else(|e| panic!("{e}"));
    // Neither temp files nor HKCU settings should have been touched before admin step succeeded.
    assert_eq!(after.cleanup_summary.safe_file_count, 1);
    assert!(after.hardware.game_dvr_background_capture_enabled);
    assert!(after.hardware.background_uwp_apps_enabled);
    assert!(after.hardware.desktop_transparency_enabled);
    assert!(!after.hardware.game_mode_enabled);
}

#[test]
fn integration_12_counterproductive_registry_repairs_commit_idempotently_and_rollback_across_hklm_and_hkcu() {
    let journal_dir = std::env::temp_dir().join(format!(
        "creator_pc_opt_coord_it12_reg_repairs_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&journal_dir);

    let mut sim = SimulatedWindowsBackend::default_creator_workstation();
    sim.journal_dir = Some(journal_dir.clone());

    // Inject impaired values across all 4 counterproductive registry domains while leaving
    // `LargeSystemCache` at healthy default `0` so we verify untouched keys stay untouched.
    sim.registry_dwords.insert(
        (
            RegHive::Hklm,
            REG_SUBKEY_MEMORY_MANAGEMENT.to_string(),
            REG_VAL_DISABLE_PAGING_EXECUTIVE.to_string(),
        ),
        1,
    );
    sim.registry_dwords.insert(
        (
            RegHive::Hklm,
            REG_SUBKEY_MEMORY_MANAGEMENT.to_string(),
            REG_VAL_LARGE_SYSTEM_CACHE.to_string(),
        ),
        0,
    );
    sim.registry_dwords.insert(
        (
            RegHive::Hklm,
            REG_SUBKEY_MEMORY_MANAGEMENT.to_string(),
            REG_VAL_CLEAR_PAGEFILE_AT_SHUTDOWN.to_string(),
        ),
        1,
    );
    sim.registry_dwords.insert(
        (
            RegHive::Hklm,
            REG_SUBKEY_POWER_THROTTLING.to_string(),
            REG_VAL_POWER_THROTTLING_OFF.to_string(),
        ),
        1,
    );
    sim.registry_dwords.insert(
        (
            RegHive::Hklm,
            REG_SUBKEY_GRAPHICS_DRIVERS.to_string(),
            REG_VAL_TDR_LEVEL.to_string(),
        ),
        0,
    );
    sim.registry_dwords.insert(
        (
            RegHive::Hkcu,
            REG_SUBKEY_GAME_CONFIG_STORE.to_string(),
            REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE.to_string(),
        ),
        2,
    );
    sim.registry_dwords.insert(
        (
            RegHive::Hkcu,
            REG_SUBKEY_GAME_CONFIG_STORE.to_string(),
            REG_VAL_GAMEDVR_DXGI_HONOR_FSE.to_string(),
        ),
        1,
    );
    sim.hardware.memory_disable_paging_executive_enabled = true;
    sim.hardware.memory_large_system_cache_enabled = false;
    sim.hardware.memory_clear_pagefile_at_shutdown_enabled = true;
    sim.hardware.power_throttling_off_enabled = true;
    sim.hardware.gpu_tdr_level = Some(0);
    sim.hardware.fso_globally_disabled = true;

    let coord = OptimizerCoordinator::new(sim, ElevationStrategy::SimulatedSplitIpc);

    // 1. Zero-UAC repair of `fso` alone must succeed without elevation and rollback cleanly.
    let fso_only = PlanFilter {
        preset: OptimizationPreset::QuickHygieneNoUac,
        only_keys: vec!["fso".to_string()],
        ..PlanFilter::default()
    };
    let fso_exec = coord
        .execute_filtered(&fso_only)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(!fso_exec.used_elevation);
    assert_eq!(fso_exec.comparison.before.counterproductive_registry_issue_count, 4);
    assert_eq!(fso_exec.comparison.after.counterproductive_registry_issue_count, 3);
    assert!(!coord.scan_system().unwrap_or_else(|e| panic!("{e}")).hardware.fso_globally_disabled);

    let fso_rb = coord.rollback(None).unwrap_or_else(|e| panic!("{e}"));
    assert!(!fso_rb.used_elevation);
    assert_eq!(fso_rb.restored_count, 2);
    assert!(coord.scan_system().unwrap_or_else(|e| panic!("{e}")).hardware.fso_globally_disabled);

    // 2. Full repair across all 4 domains (`memory`, `powerthrottle`, `tdr`, `fso`) over split IPC.
    let reg_filter = PlanFilter {
        only_keys: vec![
            "memory".to_string(),
            "powerthrottle".to_string(),
            "tdr".to_string(),
            "fso".to_string(),
        ],
        ..PlanFilter::default()
    };
    let exec = coord
        .execute_filtered(&reg_filter)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(exec.used_elevation);
    assert_eq!(exec.comparison.before.counterproductive_registry_issue_count, 4);
    assert_eq!(exec.comparison.after.counterproductive_registry_issue_count, 0);
    assert!(exec.comparison.rows.iter().any(|r| r.key == "reg_repairs" && r.changed));

    // Only impaired keys are captured in the journal: 2 memory + 1 powerthrottle + 1 tdr + 2 fso = 6.
    let active_j = coord
        .get_latest_journal()
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("expected active repair journal"));
    assert_eq!(active_j.entries.len(), 6);
    assert!(
        !active_j.entries.iter().any(|e| matches!(
            e,
            UndoEntry::RegistryDword { value_name, .. } if value_name == REG_VAL_LARGE_SYSTEM_CACHE
        )),
        "already-default LargeSystemCache=0 must not be mutated or journaled"
    );

    // 3. Re-evaluating the same filter must be idempotent (0 remaining items).
    let recheck = coord
        .preview_filtered_plan(&reg_filter)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(recheck.execution_plan, None);

    // 4. Rolling back must restore all 6 entries across both HKLM and HKCU.
    let rb = coord.rollback(None).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rb.restored_count, 6);

    let after_rb = coord.scan_system().unwrap_or_else(|e| panic!("{e}"));
    assert!(after_rb.hardware.memory_disable_paging_executive_enabled);
    assert!(!after_rb.hardware.memory_large_system_cache_enabled);
    assert!(after_rb.hardware.memory_clear_pagefile_at_shutdown_enabled);
    assert!(after_rb.hardware.power_throttling_off_enabled);
    assert_eq!(after_rb.hardware.gpu_tdr_level, Some(0));
    assert!(after_rb.hardware.fso_globally_disabled);

    let _ = std::fs::remove_dir_all(&journal_dir);
}

#[test]
fn integration_13_reinstall_recovers_preexisting_legacy_and_split_journals_from_disk_and_rolls_back() {
    let journal_dir = std::env::temp_dir().join(format!(
        "creator_pc_opt_coord_it13_reinstall_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&journal_dir);
    std::fs::create_dir_all(&journal_dir).unwrap_or_else(|e| panic!("{e}"));

    // Part A: Pre-existing v1.0.0 journal written BEFORE this feature existed
    // (lacks `counterproductive_registry_issue_count` in `SystemBaselineSnapshot`).
    let legacy_tx = "tx-v100-preinstall-1";
    let legacy_json = r#"{
        "tx_id": "tx-v100-preinstall-1",
        "created_unix_sec": 1796875000,
        "restore_point_seq": 1001,
        "entries": [
            {
                "RegistryDword": {
                    "hive": "Hklm",
                    "subkey": "SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers",
                    "value_name": "HwSchMode",
                    "previous": 1
                }
            }
        ],
        "rolled_back_unix_sec": null,
        "scope": "system_only",
        "applied_operations": ["大容量GPU向けの描画スケジューリング（HAGS）を有効にする"],
        "comparison": {
            "tx_id": "tx-v100-preinstall-1",
            "freed_bytes": 0,
            "resolved_issue_count": 1,
            "before": {
                "captured_unix_sec": 1796874999,
                "active_power_scheme_guid": "381b4222-f694-41f0-9685-ff5bb260df2e",
                "active_pcie_lspm_ac": 0,
                "active_hdd_spindown_ac_seconds": 0,
                "game_dvr_enabled": false,
                "background_uwp_apps_enabled": false,
                "desktop_transparency_enabled": false,
                "windows_tips_enabled": false,
                "start_menu_web_search_enabled": false,
                "game_mode_enabled": true,
                "hags_enabled": false,
                "impaired_ssd_trim_count": 0,
                "pending_usb_selective_suspend_count": 0,
                "tcp_autotuning_level": "normal",
                "mmcss_network_throttling_index": null,
                "reclaimable_temp_bytes": 0,
                "reclaimable_temp_count": 0,
                "available_ram_mb": 44000,
                "total_ram_mb": 65536,
                "primary_disk_free_bytes": 800000000000,
                "actionable_issue_count": 1
            },
            "after": {
                "captured_unix_sec": 1796875001,
                "active_power_scheme_guid": "381b4222-f694-41f0-9685-ff5bb260df2e",
                "active_pcie_lspm_ac": 0,
                "active_hdd_spindown_ac_seconds": 0,
                "game_dvr_enabled": false,
                "background_uwp_apps_enabled": false,
                "desktop_transparency_enabled": false,
                "windows_tips_enabled": false,
                "start_menu_web_search_enabled": false,
                "game_mode_enabled": true,
                "hags_enabled": true,
                "impaired_ssd_trim_count": 0,
                "pending_usb_selective_suspend_count": 0,
                "tcp_autotuning_level": "normal",
                "mmcss_network_throttling_index": null,
                "reclaimable_temp_bytes": 0,
                "reclaimable_temp_count": 0,
                "available_ram_mb": 44000,
                "total_ram_mb": 65536,
                "primary_disk_free_bytes": 800000000000,
                "actionable_issue_count": 0
            },
            "rows": []
        }
    }"#;
    std::fs::write(journal_dir.join(format!("{legacy_tx}.json")), legacy_json)
        .unwrap_or_else(|e| panic!("{e}"));

    // Fresh "reinstalled" coordinator sees the pre-existing legacy journal and rolls it back.
    let mut legacy_sim = SimulatedWindowsBackend::default_creator_workstation();
    legacy_sim.journal_dir = Some(journal_dir.clone());
    legacy_sim.registry_dwords.insert(
        (
            RegHive::Hklm,
            REG_SUBKEY_GRAPHICS_DRIVERS.to_string(),
            REG_VAL_HWSCH_MODE.to_string(),
        ),
        2,
    );
    legacy_sim.hardware.gpu.hags_already_enabled = true;

    let reinstalled_legacy =
        OptimizerCoordinator::new(legacy_sim, ElevationStrategy::SimulatedSplitIpc);
    let scan_legacy = reinstalled_legacy
        .scan_system()
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        scan_legacy.latest_journal.as_ref().map(|j| j.tx_id.as_str()),
        Some(legacy_tx)
    );
    assert!(scan_legacy.latest_comparison.is_some());

    let rb_legacy = reinstalled_legacy
        .rollback(None)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rb_legacy.tx_id, legacy_tx);
    assert_eq!(rb_legacy.restored_count, 1);
    assert!(
        !reinstalled_legacy
            .scan_system()
            .unwrap_or_else(|e| panic!("{e}"))
            .hardware
            .gpu
            .hags_already_enabled
    );

    // Part B: Apply all 4 new registry repairs in Install #1, drop the coordinator completely
    // (simulating uninstall), then construct a brand-new coordinator (Install #2) reading only
    // the surviving journal directory and persisted OS state, and verify full rollback.
    let mut sim_install1 = SimulatedWindowsBackend::default_creator_workstation();
    sim_install1.journal_dir = Some(journal_dir.clone());
    sim_install1.registry_dwords.insert(
        (
            RegHive::Hklm,
            REG_SUBKEY_MEMORY_MANAGEMENT.to_string(),
            REG_VAL_DISABLE_PAGING_EXECUTIVE.to_string(),
        ),
        1,
    );
    sim_install1.registry_dwords.insert(
        (
            RegHive::Hklm,
            REG_SUBKEY_POWER_THROTTLING.to_string(),
            REG_VAL_POWER_THROTTLING_OFF.to_string(),
        ),
        1,
    );
    sim_install1.registry_dwords.insert(
        (
            RegHive::Hklm,
            REG_SUBKEY_GRAPHICS_DRIVERS.to_string(),
            REG_VAL_TDR_LEVEL.to_string(),
        ),
        0,
    );
    sim_install1.registry_dwords.insert(
        (
            RegHive::Hkcu,
            REG_SUBKEY_GAME_CONFIG_STORE.to_string(),
            REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE.to_string(),
        ),
        2,
    );
    sim_install1.hardware.memory_disable_paging_executive_enabled = true;
    sim_install1.hardware.power_throttling_off_enabled = true;
    sim_install1.hardware.gpu_tdr_level = Some(0);
    sim_install1.hardware.fso_globally_disabled = true;

    let reg_filter = PlanFilter {
        only_keys: vec![
            "memory".to_string(),
            "powerthrottle".to_string(),
            "tdr".to_string(),
            "fso".to_string(),
        ],
        ..PlanFilter::default()
    };

    let install1_tx = {
        let coord1 = OptimizerCoordinator::new(sim_install1, ElevationStrategy::SimulatedSplitIpc);
        let exec = coord1
            .execute_filtered(&reg_filter)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(exec.comparison.after.counterproductive_registry_issue_count, 0);
        exec.tx_id
    };
    // `coord1` is now dropped (simulating app uninstall). Construct a fresh backend representing
    // the already-repaired OS registry + surviving journal directory on disk, with zero in-memory journals.
    let mut sim_install2 = SimulatedWindowsBackend::default_creator_workstation();
    sim_install2.journal_dir = Some(journal_dir.clone());
    sim_install2.registry_dwords.insert(
        (
            RegHive::Hklm,
            REG_SUBKEY_MEMORY_MANAGEMENT.to_string(),
            REG_VAL_DISABLE_PAGING_EXECUTIVE.to_string(),
        ),
        0,
    );
    sim_install2.registry_dwords.insert(
        (
            RegHive::Hkcu,
            REG_SUBKEY_GAME_CONFIG_STORE.to_string(),
            REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE.to_string(),
        ),
        0,
    );
    sim_install2.hardware.memory_disable_paging_executive_enabled = false;
    sim_install2.hardware.power_throttling_off_enabled = false;
    sim_install2.hardware.gpu_tdr_level = None;
    sim_install2.hardware.fso_globally_disabled = false;

    let coord2 = OptimizerCoordinator::new(sim_install2, ElevationStrategy::SimulatedSplitIpc);
    let scan_after_reinstall = coord2.scan_system().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        scan_after_reinstall
            .latest_journal
            .as_ref()
            .map(|j| j.tx_id.as_str()),
        Some(install1_tx.as_str())
    );
    assert_eq!(
        scan_after_reinstall
            .latest_journal
            .as_ref()
            .map(|j| j.entries.len()),
        Some(4)
    );
    assert!(scan_after_reinstall.latest_comparison.is_some());

    let rb_reinstalled = coord2.rollback(None).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rb_reinstalled.tx_id, install1_tx);
    assert_eq!(rb_reinstalled.restored_count, 4);

    let after_rb = coord2.scan_system().unwrap_or_else(|e| panic!("{e}"));
    assert!(after_rb.hardware.memory_disable_paging_executive_enabled);
    assert!(after_rb.hardware.power_throttling_off_enabled);
    assert_eq!(after_rb.hardware.gpu_tdr_level, Some(0));
    assert!(after_rb.hardware.fso_globally_disabled);
    assert_eq!(after_rb.latest_journal, None);

    let _ = std::fs::remove_dir_all(&journal_dir);
}
