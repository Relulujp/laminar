//! Live Windows 10/11 [`PlatformBackend`] implementation (`LiveWindowsBackend`)
//! wiring real Win32 Registry, `GetSystemTimes` live CPU telemetry, `powrprof.dll`,
//! `srclient.dll`, `IFileOperation`, `%ProgramData%\Laminar\journals` (system),
//! and `%LOCALAPPDATA%\Laminar\journals` (zero-UAC user-only) atomic journal storage.

use std::path::PathBuf;

/// Returns the canonical system rollback journal directory (`%ProgramData%\Laminar\journals`).
#[must_use]
pub fn default_journal_directory() -> PathBuf {
    if let Some(prog_data) = std::env::var_os("ProgramData") {
        PathBuf::from(prog_data)
            .join("Laminar")
            .join("journals")
    } else {
        std::env::temp_dir()
            .join("Laminar")
            .join("journals")
    }
}

/// Returns the user-writable rollback journal directory (`%LOCALAPPDATA%\Laminar\journals`)
/// used for zero-UAC user-scoped operations.
#[must_use]
pub fn default_user_journal_directory() -> PathBuf {
    if let Some(local_appdata) = std::env::var_os("LOCALAPPDATA") {
        PathBuf::from(local_appdata)
            .join("Laminar")
            .join("journals")
    } else {
        std::env::temp_dir()
            .join("Laminar")
            .join("user-journals")
    }
}

#[cfg(target_os = "windows")]
mod imp {
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use ipc_contract::{
        ActionOp, BeforeAfterComparison, CleanupDisposition, CleanupScanSummary,
        JournalScope, LiveTelemetrySample, RegHive, RollbackJournal, SafePowerProfile,
        USER_SPLIT_TX_SUFFIX, UndoEntry,
        is_valid_usb_instance_id,
    };
    use rule_engine::creator_fence::check_preflight_processes;
    use rule_engine::hardware_match::{HardwareSnapshot, is_tcp_autotuning_unknown};

    use super::{default_journal_directory, default_user_journal_directory};
    use crate::mutations::{
        REG_SUBKEY_BACKGROUND_APPS, REG_SUBKEY_CONTENT_DELIVERY, REG_SUBKEY_EXPLORER_ADVANCED,
        REG_SUBKEY_FILESYSTEM, REG_SUBKEY_GAME_CONFIG_STORE, REG_SUBKEY_GAMEBAR,
        REG_SUBKEY_GAMEDVR, REG_SUBKEY_GRAPHICS_DRIVERS, REG_SUBKEY_MEMORY_MANAGEMENT,
        REG_SUBKEY_MMCSS_PROFILE, REG_SUBKEY_PERSONALIZE, REG_SUBKEY_POWER_THROTTLING,
        REG_SUBKEY_SEARCH, REG_VAL_ALLOW_AUTO_GAMEMODE, REG_VAL_APP_CAPTURE_ENABLED,
        REG_VAL_AUTO_GAMEMODE_ENABLED, REG_VAL_BG_APP_GLOBAL_TOGGLE, REG_VAL_BING_SEARCH_ENABLED,
        REG_VAL_CLEAR_PAGEFILE_AT_SHUTDOWN, REG_VAL_DISABLE_DELETE_NOTIFY,
        REG_VAL_DISABLE_PAGING_EXECUTIVE, REG_VAL_ENABLE_TRANSPARENCY,
        REG_VAL_GAMEDVR_DXGI_HONOR_FSE, REG_VAL_GAMEDVR_ENABLED,
        REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE, REG_VAL_GLOBAL_USER_DISABLED,
        REG_VAL_HISTORICAL_CAPTURE_ENABLED, REG_VAL_HWSCH_MODE, REG_VAL_LARGE_SYSTEM_CACHE,
        REG_VAL_NETWORK_THROTTLING_INDEX, REG_VAL_POWER_THROTTLING_OFF,
        REG_VAL_SHOW_SYNC_PROVIDER_NOTIFICATIONS, REG_VAL_SOFT_LANDING_ENABLED,
        REG_VAL_SYSTEM_PANE_SUGGESTIONS, REG_VAL_TDR_LEVEL, REG_VAL_TIPS_SUBSCRIBED_338389,
        find_latest_active_journal_in_dirs, list_journals_in_dirs,
        mark_journal_rolled_back_in_dirs, read_journal_from_dirs,
        win32::{
            GUID_DISK_IDLE_SETTING, GUID_DISK_SUBGROUP, GUID_PCIE_LSPM_SETTING,
            GUID_PCIEXPRESS_SUBGROUP, get_active_power_scheme_guid, read_power_ac_index,
            read_reg_bool_flag, read_reg_dword, reg_key_exists, run_netsh_tcp_hidden,
            set_active_power_scheme_guid, write_or_restore_reg_dword, write_power_ac_index,
            write_power_ac_index_with_commit,
        },
        write_journal_file_atomic,
    };
    use crate::probe::{
        scan_temp_roots,
        win32::{
            enumerate_running_processes, probe_live_hardware_snapshot_with_temp_roots,
            probe_system_drive_space, query_battery_state, query_memory_status_mb,
            query_tcp_autotuning_level_windows, windows_temp_roots_for_client,
        },
    };
    use crate::restore_point::win32::create_system_restore_point;
    use crate::safe_recycle::win32::{VerifiedRecycleCandidate, recycle_verified_files_batch};
    use crate::{OpOutcome, PlatformBackend, PlatformError};

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    impl FileTime {
        const fn to_u64(self) -> u64 {
            ((self.high as u64) << 32) | (self.low as u64)
        }
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemTimes(
            lp_idle_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
    }

    fn read_cpu_ticks() -> Option<(u64, u64)> {
        let mut idle = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        // SAFETY: Passes valid stack `FILETIME` pointers to `GetSystemTimes`.
        let ok = unsafe { GetSystemTimes(&raw mut idle, &raw mut kernel, &raw mut user) };
        if ok == 0 {
            return None;
        }
        let idle_ticks = idle.to_u64();
        let total_ticks = kernel.to_u64().saturating_add(user.to_u64());
        Some((idle_ticks, total_ticks))
    }

    /// Production Windows 10/11 execution backend implementing [`PlatformBackend`].
    #[derive(Debug, Clone)]
    pub struct LiveWindowsBackend {
        journal_dir: PathBuf,
        user_journal_dir: PathBuf,
        temp_roots: Vec<PathBuf>,
        prev_cpu_ticks: Option<(u64, u64)>,
    }

    impl Default for LiveWindowsBackend {
        fn default() -> Self {
            Self::new()
        }
    }

    impl LiveWindowsBackend {
        pub fn new() -> Self {
            Self::with_client_process_id(None)
        }

        pub fn with_client_process_id(parent_pid: Option<u32>) -> Self {
            Self {
                journal_dir: default_journal_directory(),
                user_journal_dir: default_user_journal_directory(),
                temp_roots: windows_temp_roots_for_client(parent_pid),
                prev_cpu_ticks: read_cpu_ticks(),
            }
        }

        pub fn journal_dir(&self) -> &PathBuf {
            &self.journal_dir
        }

        fn all_journal_dirs(&self) -> Vec<PathBuf> {
            if self.journal_dir == self.user_journal_dir {
                vec![self.journal_dir.clone()]
            } else {
                vec![self.journal_dir.clone(), self.user_journal_dir.clone()]
            }
        }

        fn sample_cpu_permille(&mut self) -> u32 {
            let Some((idle_now, total_now)) = read_cpu_ticks() else {
                return 0;
            };
            let permille = if let Some((idle_prev, total_prev)) = self.prev_cpu_ticks {
                let total_delta = total_now.saturating_sub(total_prev);
                let idle_delta = idle_now.saturating_sub(idle_prev);
                total_delta
                    .saturating_sub(idle_delta)
                    .saturating_mul(1000)
                    .checked_div(total_delta)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(0)
                    .min(1000)
            } else {
                0
            };
            self.prev_cpu_ticks = Some((idle_now, total_now));
            permille
        }

        fn capture_hkcu_dwords(
            pairs: &[(&str, &str)],
        ) -> Result<Vec<UndoEntry>, PlatformError> {
            let mut out = Vec::with_capacity(pairs.len());
            for &(subkey, value_name) in pairs {
                out.push(UndoEntry::RegistryDword {
                    hive: RegHive::Hkcu,
                    subkey: subkey.to_string(),
                    value_name: value_name.to_string(),
                    previous: read_reg_dword(RegHive::Hkcu, subkey, value_name)?,
                });
            }
            Ok(out)
        }

        fn verified_usb_device_params_subkey(
            hub_instance_id: &str,
        ) -> Result<String, PlatformError> {
            if !is_valid_usb_instance_id(hub_instance_id) {
                return Err(PlatformError::MutationFailed {
                    op_summary: format!("DisableUsbSelectiveSuspendOnAudioHub({hub_instance_id})"),
                    reason: "rejected invalid or shallow 2-segment USB hub identifier".to_string(),
                });
            }
            let trimmed = hub_instance_id.trim().trim_matches('\\');
            let parent_instance_subkey = format!(r"SYSTEM\CurrentControlSet\Enum\{trimmed}");
            if !reg_key_exists(RegHive::Hklm, &parent_instance_subkey) {
                return Err(PlatformError::MutationFailed {
                    op_summary: format!("DisableUsbSelectiveSuspendOnAudioHub({hub_instance_id})"),
                    reason: format!(
                        "PnP device instance key 'HKLM\\{parent_instance_subkey}' does not exist"
                    ),
                });
            }
            Ok(format!(r"{parent_instance_subkey}\Device Parameters"))
        }
    }

    impl PlatformBackend for LiveWindowsBackend {
        fn probe_running_processes(&self) -> Result<Vec<String>, PlatformError> {
            enumerate_running_processes()
        }

        fn probe_hardware_snapshot(&self) -> Result<HardwareSnapshot, PlatformError> {
            probe_live_hardware_snapshot_with_temp_roots(&self.temp_roots)
        }

        fn poll_live_telemetry(&mut self) -> Result<LiveTelemetrySample, PlatformError> {
            let cpu_usage_permille = self.sample_cpu_permille();
            let (total_ram_mb, available_ram_mb) = query_memory_status_mb();
            let used_ram_mb = total_ram_mb.saturating_sub(available_ram_mb);
            let memory_load_percent = used_ram_mb
                .saturating_mul(100)
                .checked_div(total_ram_mb)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let running = enumerate_running_processes()?;
            let preflight = check_preflight_processes(&running);
            let (_has_bat, on_battery) = query_battery_state();
            let active_power_scheme_guid = get_active_power_scheme_guid().ok();
            let active_pcie_lspm_ac = active_power_scheme_guid.as_deref().and_then(|guid| {
                read_power_ac_index(guid, &GUID_PCIEXPRESS_SUBGROUP, &GUID_PCIE_LSPM_SETTING).ok()
            });
            let (drive, free_b, total_b) = probe_system_drive_space();
            let sampled_unix_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));

            Ok(LiveTelemetrySample {
                sampled_unix_ms,
                cpu_usage_permille,
                total_ram_mb,
                used_ram_mb,
                available_ram_mb,
                memory_load_percent,
                primary_disk_drive: drive,
                primary_disk_free_bytes: free_b,
                primary_disk_total_bytes: total_b,
                active_power_scheme_guid,
                active_pcie_lspm_ac,
                on_battery,
                running_process_count: running.len(),
                blocking_creator_apps: preflight.blocking_apps().to_vec(),
            })
        }

        fn scan_temp_cleanup(
            &self,
            min_age_hours: u32,
        ) -> Result<CleanupScanSummary, PlatformError> {
            let (_raw, summary) = scan_temp_roots(&self.temp_roots, min_age_hours);
            Ok(summary)
        }

        fn latest_rollback_journal(&self) -> Result<Option<RollbackJournal>, PlatformError> {
            find_latest_active_journal_in_dirs(&self.all_journal_dirs())
        }

        fn list_rollback_journals(&self) -> Result<Vec<RollbackJournal>, PlatformError> {
            list_journals_in_dirs(&self.all_journal_dirs())
        }

        fn create_restore_point(&mut self, description: &str) -> Result<u64, PlatformError> {
            create_system_restore_point(description)
        }

        fn capture_undo_entries(&self, op: &ActionOp) -> Result<Vec<UndoEntry>, PlatformError> {
            self.capture_undo_entries_with_planned_scheme(op, None)
        }

        #[allow(clippy::too_many_lines)]
        fn capture_undo_entries_with_planned_scheme(
            &self,
            op: &ActionOp,
            planned_scheme_guid: Option<&str>,
        ) -> Result<Vec<UndoEntry>, PlatformError> {
            match op {
                ActionOp::ApplyPowerProfile { profile } => {
                    let prev_guid = get_active_power_scheme_guid()?;
                    let target_guid = profile.target_scheme_guid();
                    let prev_lspm = if *profile == SafePowerProfile::BatterySafeCreator {
                        None
                    } else {
                        read_power_ac_index(
                            target_guid,
                            &GUID_PCIEXPRESS_SUBGROUP,
                            &GUID_PCIE_LSPM_SETTING,
                        )
                        .ok()
                    };
                    Ok(vec![UndoEntry::PowerSchemeGuid {
                        previous_guid: prev_guid,
                        modified_scheme_guid: target_guid.to_string(),
                        previous_pcie_lspm_ac: prev_lspm,
                    }])
                }
                ActionOp::DisableGameDvrBackgroundCaptureOnly => Self::capture_hkcu_dwords(&[
                    (REG_SUBKEY_GAMEDVR, REG_VAL_APP_CAPTURE_ENABLED),
                    (REG_SUBKEY_GAMEDVR, REG_VAL_HISTORICAL_CAPTURE_ENABLED),
                    (REG_SUBKEY_GAME_CONFIG_STORE, REG_VAL_GAMEDVR_ENABLED),
                ]),
                ActionOp::DisableBackgroundUwpApps => Self::capture_hkcu_dwords(&[
                    (REG_SUBKEY_BACKGROUND_APPS, REG_VAL_GLOBAL_USER_DISABLED),
                    (REG_SUBKEY_SEARCH, REG_VAL_BG_APP_GLOBAL_TOGGLE),
                ]),
                ActionOp::DisableDesktopTransparencyBlur => Self::capture_hkcu_dwords(&[(
                    REG_SUBKEY_PERSONALIZE,
                    REG_VAL_ENABLE_TRANSPARENCY,
                )]),
                ActionOp::DisableWindowsTipsAndSuggestions => Self::capture_hkcu_dwords(&[
                    (REG_SUBKEY_CONTENT_DELIVERY, REG_VAL_SOFT_LANDING_ENABLED),
                    (REG_SUBKEY_CONTENT_DELIVERY, REG_VAL_TIPS_SUBSCRIBED_338389),
                    (REG_SUBKEY_CONTENT_DELIVERY, REG_VAL_SYSTEM_PANE_SUGGESTIONS),
                    (
                        REG_SUBKEY_EXPLORER_ADVANCED,
                        REG_VAL_SHOW_SYNC_PROVIDER_NOTIFICATIONS,
                    ),
                ]),
                ActionOp::DisableStartMenuWebSearch => {
                    Self::capture_hkcu_dwords(&[(REG_SUBKEY_SEARCH, REG_VAL_BING_SEARCH_ENABLED)])
                }
                ActionOp::EnsureWindowsGameModeEnabled => Self::capture_hkcu_dwords(&[
                    (REG_SUBKEY_GAMEBAR, REG_VAL_ALLOW_AUTO_GAMEMODE),
                    (REG_SUBKEY_GAMEBAR, REG_VAL_AUTO_GAMEMODE_ENABLED),
                ]),
                ActionOp::EnableHagsForHighVramGpu => Ok(vec![UndoEntry::RegistryDword {
                    hive: RegHive::Hklm,
                    subkey: REG_SUBKEY_GRAPHICS_DRIVERS.to_string(),
                    value_name: REG_VAL_HWSCH_MODE.to_string(),
                    previous: read_reg_dword(
                        RegHive::Hklm,
                        REG_SUBKEY_GRAPHICS_DRIVERS,
                        REG_VAL_HWSCH_MODE,
                    )?,
                }]),
                ActionOp::DisableUsbSelectiveSuspendOnAudioHub { hub_instance_id } => {
                    let subkey = Self::verified_usb_device_params_subkey(hub_instance_id)?;
                    let prev_enabled =
                        read_reg_bool_flag(RegHive::Hklm, &subkey, "SelectiveSuspendEnabled")?
                            .unwrap_or(true);
                    Ok(vec![UndoEntry::UsbHubSelectiveSuspend {
                        hub_instance_id: hub_instance_id.clone(),
                        previous_enabled: prev_enabled,
                    }])
                }
                ActionOp::RepairSsdTrim { drive_letter } => {
                    let prev = read_reg_dword(
                        RegHive::Hklm,
                        REG_SUBKEY_FILESYSTEM,
                        REG_VAL_DISABLE_DELETE_NOTIFY,
                    )?
                    .unwrap_or(1);
                    Ok(vec![UndoEntry::SsdTrimFlag {
                        drive_letter: *drive_letter,
                        previous_disable_delete_notify: prev,
                    }])
                }
                ActionOp::ExtendHddSpinDownTimeout { .. } => {
                    let effective_guid = match planned_scheme_guid {
                        Some(guid) => guid.to_string(),
                        None => get_active_power_scheme_guid()?,
                    };
                    let prev_sec = read_power_ac_index(
                        &effective_guid,
                        &GUID_DISK_SUBGROUP,
                        &GUID_DISK_IDLE_SETTING,
                    )
                    .unwrap_or(1200);
                    Ok(vec![UndoEntry::HddSpinDownSeconds {
                        scheme_guid: effective_guid,
                        previous_ac_seconds: prev_sec,
                    }])
                }
                ActionOp::SetMultimediaNetworkThrottling { .. } => {
                    Ok(vec![UndoEntry::RegistryDword {
                        hive: RegHive::Hklm,
                        subkey: REG_SUBKEY_MMCSS_PROFILE.to_string(),
                        value_name: REG_VAL_NETWORK_THROTTLING_INDEX.to_string(),
                        previous: read_reg_dword(
                            RegHive::Hklm,
                            REG_SUBKEY_MMCSS_PROFILE,
                            REG_VAL_NETWORK_THROTTLING_INDEX,
                        )?,
                    }])
                }
                ActionOp::RepairTcpAutoTuningToNormal => {
                    let current = query_tcp_autotuning_level_windows().ok_or_else(|| {
                        PlatformError::MutationFailed {
                            op_summary: "RepairTcpAutoTuningToNormal(capture_undo)".to_string(),
                            reason: "unable to determine current TCP Receive Window Auto-Tuning level for rollback journal".to_string(),
                        }
                    })?;
                    if is_tcp_autotuning_unknown(&current) {
                        return Err(PlatformError::MutationFailed {
                            op_summary: "RepairTcpAutoTuningToNormal(capture_undo)".to_string(),
                            reason: "current TCP Receive Window Auto-Tuning level is unknown"
                                .to_string(),
                        });
                    }
                    Ok(vec![UndoEntry::TcpAutoTuningLevel {
                        previous_level: current,
                    }])
                }
                ActionOp::RepairMemoryManagementDefaults => {
                    let mut out = Vec::new();
                    for val_name in [
                        REG_VAL_DISABLE_PAGING_EXECUTIVE,
                        REG_VAL_LARGE_SYSTEM_CACHE,
                        REG_VAL_CLEAR_PAGEFILE_AT_SHUTDOWN,
                    ] {
                        let prev =
                            read_reg_dword(RegHive::Hklm, REG_SUBKEY_MEMORY_MANAGEMENT, val_name)?;
                        if prev.is_some_and(|v| v != 0) {
                            out.push(UndoEntry::RegistryDword {
                                hive: RegHive::Hklm,
                                subkey: REG_SUBKEY_MEMORY_MANAGEMENT.to_string(),
                                value_name: val_name.to_string(),
                                previous: prev,
                            });
                        }
                    }
                    Ok(out)
                }
                ActionOp::RepairPowerThrottlingOverride => Ok(vec![UndoEntry::RegistryDword {
                    hive: RegHive::Hklm,
                    subkey: REG_SUBKEY_POWER_THROTTLING.to_string(),
                    value_name: REG_VAL_POWER_THROTTLING_OFF.to_string(),
                    previous: read_reg_dword(
                        RegHive::Hklm,
                        REG_SUBKEY_POWER_THROTTLING,
                        REG_VAL_POWER_THROTTLING_OFF,
                    )?,
                }]),
                ActionOp::RepairGpuTdrDisabled => Ok(vec![UndoEntry::RegistryDword {
                    hive: RegHive::Hklm,
                    subkey: REG_SUBKEY_GRAPHICS_DRIVERS.to_string(),
                    value_name: REG_VAL_TDR_LEVEL.to_string(),
                    previous: read_reg_dword(
                        RegHive::Hklm,
                        REG_SUBKEY_GRAPHICS_DRIVERS,
                        REG_VAL_TDR_LEVEL,
                    )?,
                }]),
                ActionOp::RepairFullscreenOptimizations => {
                    let mut out = Vec::new();
                    let fse_mode = read_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_GAME_CONFIG_STORE,
                        REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE,
                    )?;
                    if fse_mode == Some(2) {
                        out.push(UndoEntry::RegistryDword {
                            hive: RegHive::Hkcu,
                            subkey: REG_SUBKEY_GAME_CONFIG_STORE.to_string(),
                            value_name: REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE.to_string(),
                            previous: fse_mode,
                        });
                    }
                    let honor_fse = read_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_GAME_CONFIG_STORE,
                        REG_VAL_GAMEDVR_DXGI_HONOR_FSE,
                    )?;
                    if honor_fse == Some(1) {
                        out.push(UndoEntry::RegistryDword {
                            hive: RegHive::Hkcu,
                            subkey: REG_SUBKEY_GAME_CONFIG_STORE.to_string(),
                            value_name: REG_VAL_GAMEDVR_DXGI_HONOR_FSE.to_string(),
                            previous: honor_fse,
                        });
                    }
                    Ok(out)
                }
                ActionOp::CleanExpiredSafeTemp { .. } => Ok(Vec::new()),
            }
        }

        fn persist_journal_atomic(
            &mut self,
            journal: &RollbackJournal,
        ) -> Result<String, PlatformError> {
            if let Ok(path) = write_journal_file_atomic(&self.journal_dir, journal) {
                Ok(path.to_string_lossy().into_owned())
            } else {
                let path = write_journal_file_atomic(&self.user_journal_dir, journal)?;
                Ok(path.to_string_lossy().into_owned())
            }
        }

        fn persist_user_journal_atomic(
            &mut self,
            journal: &RollbackJournal,
        ) -> Result<String, PlatformError> {
            let path = write_journal_file_atomic(&self.user_journal_dir, journal)?;
            Ok(path.to_string_lossy().into_owned())
        }

        fn attach_journal_comparison(
            &mut self,
            tx_id: &str,
            comparison: &BeforeAfterComparison,
        ) -> Result<(), PlatformError> {
            let (parent_dir, mut journal) =
                read_journal_from_dirs(&self.all_journal_dirs(), tx_id)?;
            journal.comparison = Some(comparison.clone());
            if write_journal_file_atomic(&parent_dir, &journal).is_ok() {
                return Ok(());
            }
            // Non-elevated UI/CLI cannot rewrite `%ProgramData%`: store comparison on `<tx_id>-usr`
            // in `%LOCALAPPDATA%` so `unify_journal_history` merges it without shadowing `<tx_id>`.
            let base_id = tx_id.strip_suffix(USER_SPLIT_TX_SUFFIX).unwrap_or(tx_id);
            let companion_id = format!("{base_id}{USER_SPLIT_TX_SUFFIX}");
            let mut companion = read_journal_from_dirs(std::slice::from_ref(&self.user_journal_dir), &companion_id)
                .map(|(_, j)| j)
                .unwrap_or_else(|_| RollbackJournal {
                    tx_id: companion_id,
                    created_unix_sec: journal.created_unix_sec,
                    restore_point_seq: None,
                    entries: Vec::new(),
                    rolled_back_unix_sec: None,
                    scope: JournalScope::UserOnly,
                    applied_operations: Vec::new(),
                    comparison: None,
                });
            companion.comparison = Some(comparison.clone());
            let _ = write_journal_file_atomic(&self.user_journal_dir, &companion)?;
            Ok(())
        }

        fn load_journal(&self, tx_id: &str) -> Result<RollbackJournal, PlatformError> {
            let (_dir, journal) = read_journal_from_dirs(&self.all_journal_dirs(), tx_id)?;
            Ok(journal)
        }

        fn mark_journal_rolled_back(
            &mut self,
            tx_id: &str,
            rolled_back_unix_sec: u64,
        ) -> Result<(), PlatformError> {
            mark_journal_rolled_back_in_dirs(&self.all_journal_dirs(), tx_id, rolled_back_unix_sec)
        }

        #[allow(clippy::too_many_lines)]
        fn apply_operation(&mut self, op: &ActionOp) -> Result<OpOutcome, PlatformError> {
            match op {
                ActionOp::ApplyPowerProfile { profile } => {
                    let target_guid = profile.target_scheme_guid();
                    set_active_power_scheme_guid(target_guid)?;
                    if *profile != SafePowerProfile::BatterySafeCreator
                        && read_power_ac_index(
                            target_guid,
                            &GUID_PCIEXPRESS_SUBGROUP,
                            &GUID_PCIE_LSPM_SETTING,
                        )
                        .is_ok()
                    {
                        write_power_ac_index(
                            target_guid,
                            &GUID_PCIEXPRESS_SUBGROUP,
                            &GUID_PCIE_LSPM_SETTING,
                            0,
                        )?;
                    }
                    Ok(OpOutcome {
                        summary: format!("Activated natural Balanced power profile {profile:?}"),
                        freed_bytes: 0,
                    })
                }
                ActionOp::DisableGameDvrBackgroundCaptureOnly => {
                    write_or_restore_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_GAMEDVR,
                        REG_VAL_APP_CAPTURE_ENABLED,
                        Some(0),
                    )?;
                    write_or_restore_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_GAMEDVR,
                        REG_VAL_HISTORICAL_CAPTURE_ENABLED,
                        Some(0),
                    )?;
                    write_or_restore_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_GAME_CONFIG_STORE,
                        REG_VAL_GAMEDVR_ENABLED,
                        Some(0),
                    )?;
                    Ok(OpOutcome {
                        summary:
                            "Disabled Game DVR background capture while keeping Xbox Game Bar alive"
                                .to_string(),
                        freed_bytes: 0,
                    })
                }
                ActionOp::DisableBackgroundUwpApps => {
                    write_or_restore_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_BACKGROUND_APPS,
                        REG_VAL_GLOBAL_USER_DISABLED,
                        Some(1),
                    )?;
                    write_or_restore_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_SEARCH,
                        REG_VAL_BG_APP_GLOBAL_TOGGLE,
                        Some(0),
                    )?;
                    Ok(OpOutcome {
                        summary: "Disabled background execution of idle UWP Store apps".to_string(),
                        freed_bytes: 0,
                    })
                }
                ActionOp::DisableDesktopTransparencyBlur => {
                    write_or_restore_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_PERSONALIZE,
                        REG_VAL_ENABLE_TRANSPARENCY,
                        Some(0),
                    )?;
                    Ok(OpOutcome {
                        summary: "Disabled DWM desktop transparency blur overhead".to_string(),
                        freed_bytes: 0,
                    })
                }
                ActionOp::DisableWindowsTipsAndSuggestions => {
                    write_or_restore_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_CONTENT_DELIVERY,
                        REG_VAL_SOFT_LANDING_ENABLED,
                        Some(0),
                    )?;
                    write_or_restore_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_CONTENT_DELIVERY,
                        REG_VAL_TIPS_SUBSCRIBED_338389,
                        Some(0),
                    )?;
                    write_or_restore_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_CONTENT_DELIVERY,
                        REG_VAL_SYSTEM_PANE_SUGGESTIONS,
                        Some(0),
                    )?;
                    write_or_restore_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_EXPLORER_ADVANCED,
                        REG_VAL_SHOW_SYNC_PROVIDER_NOTIFICATIONS,
                        Some(0),
                    )?;
                    Ok(OpOutcome {
                        summary: "Disabled Windows Tips tracking and Explorer sync notifications"
                            .to_string(),
                        freed_bytes: 0,
                    })
                }
                ActionOp::DisableStartMenuWebSearch => {
                    write_or_restore_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_SEARCH,
                        REG_VAL_BING_SEARCH_ENABLED,
                        Some(0),
                    )?;
                    Ok(OpOutcome {
                        summary: "Disabled Start Menu Bing web search latency".to_string(),
                        freed_bytes: 0,
                    })
                }
                ActionOp::EnsureWindowsGameModeEnabled => {
                    write_or_restore_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_GAMEBAR,
                        REG_VAL_ALLOW_AUTO_GAMEMODE,
                        Some(1),
                    )?;
                    write_or_restore_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_GAMEBAR,
                        REG_VAL_AUTO_GAMEMODE_ENABLED,
                        Some(1),
                    )?;
                    Ok(OpOutcome {
                        summary: "Enabled official Windows Game Mode foreground scheduling"
                            .to_string(),
                        freed_bytes: 0,
                    })
                }
                ActionOp::EnableHagsForHighVramGpu => {
                    write_or_restore_reg_dword(
                        RegHive::Hklm,
                        REG_SUBKEY_GRAPHICS_DRIVERS,
                        REG_VAL_HWSCH_MODE,
                        Some(2),
                    )?;
                    Ok(OpOutcome {
                        summary:
                            "Enabled Hardware-Accelerated GPU Scheduling (HwSchMode=2; takes effect next reboot)"
                                .to_string(),
                        freed_bytes: 0,
                    })
                }
                ActionOp::DisableUsbSelectiveSuspendOnAudioHub { hub_instance_id } => {
                    let subkey = Self::verified_usb_device_params_subkey(hub_instance_id)?;
                    write_or_restore_reg_dword(
                        RegHive::Hklm,
                        &subkey,
                        "SelectiveSuspendEnabled",
                        Some(0),
                    )?;
                    Ok(OpOutcome {
                        summary: format!(
                            "Disabled USB selective suspend on verified audio/tablet device {hub_instance_id}"
                        ),
                        freed_bytes: 0,
                    })
                }
                ActionOp::RepairSsdTrim { drive_letter } => {
                    write_or_restore_reg_dword(
                        RegHive::Hklm,
                        REG_SUBKEY_FILESYSTEM,
                        REG_VAL_DISABLE_DELETE_NOTIFY,
                        Some(0),
                    )?;
                    Ok(OpOutcome {
                        summary: format!(
                            "Restored OS-wide NTFS SSD TRIM delete notifications (detected on {drive_letter}:)"
                        ),
                        freed_bytes: 0,
                    })
                }
                ActionOp::ExtendHddSpinDownTimeout { minutes } => {
                    let active_guid = get_active_power_scheme_guid()?;
                    let seconds = minutes.saturating_mul(60);
                    write_power_ac_index(
                        &active_guid,
                        &GUID_DISK_SUBGROUP,
                        &GUID_DISK_IDLE_SETTING,
                        seconds,
                    )?;
                    Ok(OpOutcome {
                        summary: format!("Extended AC HDD spin-down timeout to {minutes} minutes"),
                        freed_bytes: 0,
                    })
                }
                ActionOp::SetMultimediaNetworkThrottling { throttling_index } => {
                    write_or_restore_reg_dword(
                        RegHive::Hklm,
                        REG_SUBKEY_MMCSS_PROFILE,
                        REG_VAL_NETWORK_THROTTLING_INDEX,
                        Some(*throttling_index),
                    )?;
                    Ok(OpOutcome {
                        summary: format!(
                            "Repaired MMCSS NetworkThrottlingIndex to balanced value {throttling_index}"
                        ),
                        freed_bytes: 0,
                    })
                }
                ActionOp::RepairTcpAutoTuningToNormal => {
                    run_netsh_tcp_hidden(&["int", "tcp", "set", "global", "autotuninglevel=normal"])?;
                    Ok(OpOutcome {
                        summary: "Restored TCP Receive Window Auto-Tuning level to normal"
                            .to_string(),
                        freed_bytes: 0,
                    })
                }
                ActionOp::RepairMemoryManagementDefaults => {
                    for val_name in [
                        REG_VAL_DISABLE_PAGING_EXECUTIVE,
                        REG_VAL_LARGE_SYSTEM_CACHE,
                        REG_VAL_CLEAR_PAGEFILE_AT_SHUTDOWN,
                    ] {
                        let prev =
                            read_reg_dword(RegHive::Hklm, REG_SUBKEY_MEMORY_MANAGEMENT, val_name)?;
                        if prev.is_some_and(|v| v != 0) {
                            write_or_restore_reg_dword(
                                RegHive::Hklm,
                                REG_SUBKEY_MEMORY_MANAGEMENT,
                                val_name,
                                Some(0),
                            )?;
                        }
                    }
                    Ok(OpOutcome {
                        summary: "Restored impaired Memory Management registry flags to Windows default 0"
                            .to_string(),
                        freed_bytes: 0,
                    })
                }
                ActionOp::RepairPowerThrottlingOverride => {
                    write_or_restore_reg_dword(
                        RegHive::Hklm,
                        REG_SUBKEY_POWER_THROTTLING,
                        REG_VAL_POWER_THROTTLING_OFF,
                        None,
                    )?;
                    Ok(OpOutcome {
                        summary: "Removed PowerThrottlingOff override to restore Windows scheduler throttling"
                            .to_string(),
                        freed_bytes: 0,
                    })
                }
                ActionOp::RepairGpuTdrDisabled => {
                    write_or_restore_reg_dword(
                        RegHive::Hklm,
                        REG_SUBKEY_GRAPHICS_DRIVERS,
                        REG_VAL_TDR_LEVEL,
                        None,
                    )?;
                    Ok(OpOutcome {
                        summary: "Removed TdrLevel=0 override to restore GPU Timeout Detection and Recovery"
                            .to_string(),
                        freed_bytes: 0,
                    })
                }
                ActionOp::RepairFullscreenOptimizations => {
                    if read_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_GAME_CONFIG_STORE,
                        REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE,
                    )? == Some(2)
                    {
                        write_or_restore_reg_dword(
                            RegHive::Hkcu,
                            REG_SUBKEY_GAME_CONFIG_STORE,
                            REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE,
                            Some(0),
                        )?;
                    }
                    if read_reg_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_GAME_CONFIG_STORE,
                        REG_VAL_GAMEDVR_DXGI_HONOR_FSE,
                    )? == Some(1)
                    {
                        write_or_restore_reg_dword(
                            RegHive::Hkcu,
                            REG_SUBKEY_GAME_CONFIG_STORE,
                            REG_VAL_GAMEDVR_DXGI_HONOR_FSE,
                            Some(0),
                        )?;
                    }
                    Ok(OpOutcome {
                        summary: "Restored global Fullscreen Optimizations in GameConfigStore"
                            .to_string(),
                        freed_bytes: 0,
                    })
                }
                ActionOp::CleanExpiredSafeTemp { min_age_hours } => {
                    let freed = self.recycle_safe_temp_files(*min_age_hours)?;
                    Ok(OpOutcome {
                        summary: format!(
                            "Moved expired safe temp files (>={min_age_hours}h) to Windows Recycle Bin"
                        ),
                        freed_bytes: freed,
                    })
                }
            }
        }

        fn rollback_entry(&mut self, entry: &UndoEntry) -> Result<(), PlatformError> {
            match entry {
                UndoEntry::RegistryDword {
                    hive,
                    subkey,
                    value_name,
                    previous,
                } => write_or_restore_reg_dword(*hive, subkey, value_name, *previous),
                UndoEntry::PowerSchemeGuid {
                    previous_guid,
                    modified_scheme_guid,
                    previous_pcie_lspm_ac,
                } => {
                    if let Some(lspm) = previous_pcie_lspm_ac {
                        write_power_ac_index_with_commit(
                            modified_scheme_guid,
                            &GUID_PCIEXPRESS_SUBGROUP,
                            &GUID_PCIE_LSPM_SETTING,
                            *lspm,
                            false,
                        )?;
                    }
                    set_active_power_scheme_guid(previous_guid)
                }
                UndoEntry::HddSpinDownSeconds {
                    scheme_guid,
                    previous_ac_seconds,
                } => {
                    let is_currently_active = get_active_power_scheme_guid()
                        .ok()
                        .is_some_and(|cur| cur.eq_ignore_ascii_case(scheme_guid));
                    write_power_ac_index_with_commit(
                        scheme_guid,
                        &GUID_DISK_SUBGROUP,
                        &GUID_DISK_IDLE_SETTING,
                        *previous_ac_seconds,
                        is_currently_active,
                    )
                }
                UndoEntry::UsbHubSelectiveSuspend {
                    hub_instance_id,
                    previous_enabled,
                } => {
                    let subkey = Self::verified_usb_device_params_subkey(hub_instance_id)?;
                    let val = u32::from(*previous_enabled);
                    write_or_restore_reg_dword(
                        RegHive::Hklm,
                        &subkey,
                        "SelectiveSuspendEnabled",
                        Some(val),
                    )
                }
                UndoEntry::SsdTrimFlag {
                    previous_disable_delete_notify,
                    ..
                } => write_or_restore_reg_dword(
                    RegHive::Hklm,
                    REG_SUBKEY_FILESYSTEM,
                    REG_VAL_DISABLE_DELETE_NOTIFY,
                    Some(*previous_disable_delete_notify),
                ),
                UndoEntry::TcpAutoTuningLevel { previous_level } => {
                    let allowed = match previous_level.trim().to_ascii_lowercase().as_str() {
                        "disabled" => "disabled",
                        "highlyrestricted" => "highlyrestricted",
                        "restricted" => "restricted",
                        "experimental" => "experimental",
                        _ => "normal",
                    };
                    let flag = format!("autotuninglevel={allowed}");
                    run_netsh_tcp_hidden(&["int", "tcp", "set", "global", &flag])?;
                    Ok(())
                }
            }
        }

        fn recycle_safe_temp_files(&mut self, min_age_hours: u32) -> Result<u64, PlatformError> {
            let (raw_files, _) = scan_temp_roots(&self.temp_roots, min_age_hours);
            let candidates: Vec<VerifiedRecycleCandidate> = raw_files
                .into_iter()
                .filter(|f| f.disposition == CleanupDisposition::SafeToRecycle)
                .map(|f| VerifiedRecycleCandidate {
                    path: f.path,
                    age_hours: f.age_hours,
                    size_bytes: f.size_bytes,
                    is_locked: f.is_locked,
                })
                .collect();
            recycle_verified_files_batch(&candidates, min_age_hours)
        }
    }
}

#[cfg(target_os = "windows")]
pub use imp::LiveWindowsBackend;
