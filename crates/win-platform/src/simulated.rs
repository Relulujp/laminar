//! Deterministic cross-platform [`SimulatedWindowsBackend`] implementing [`PlatformBackend`]
//! for transactional commit, idempotency verification, preflight abort, Recycle Bin fence,
//! zero-UAC user-only runs, and fault-injected rollback tests.

use std::collections::BTreeMap;
use std::path::PathBuf;

use ipc_contract::{
    ActionOp, CleanupDisposition, CleanupScanSummary, RegHive, RollbackJournal, SafePowerProfile,
    TempFileEntry, UndoEntry, is_valid_usb_instance_id,
};
use rule_engine::creator_fence::{classify_cleanup_candidate, is_cleanup_candidate_safe};
use rule_engine::hardware_match::{
    CpuTopology, DEFAULT_SAFE_TEMP_MIN_AGE_HOURS, DiskKind, DiskProfile, GpuProfile,
    HardwareSnapshot, is_tcp_autotuning_unknown,
};

use crate::mutations::{
    REG_SUBKEY_BACKGROUND_APPS, REG_SUBKEY_CONTENT_DELIVERY, REG_SUBKEY_EXPLORER_ADVANCED,
    REG_SUBKEY_GAME_CONFIG_STORE, REG_SUBKEY_GAMEBAR, REG_SUBKEY_GAMEDVR,
    REG_SUBKEY_GRAPHICS_DRIVERS, REG_SUBKEY_MEMORY_MANAGEMENT, REG_SUBKEY_MMCSS_PROFILE,
    REG_SUBKEY_PERSONALIZE, REG_SUBKEY_POWER_THROTTLING, REG_SUBKEY_SEARCH,
    REG_VAL_ALLOW_AUTO_GAMEMODE, REG_VAL_APP_CAPTURE_ENABLED, REG_VAL_AUTO_GAMEMODE_ENABLED,
    REG_VAL_BG_APP_GLOBAL_TOGGLE, REG_VAL_BING_SEARCH_ENABLED, REG_VAL_CLEAR_PAGEFILE_AT_SHUTDOWN,
    REG_VAL_DISABLE_PAGING_EXECUTIVE, REG_VAL_ENABLE_TRANSPARENCY, REG_VAL_GAMEDVR_DXGI_HONOR_FSE,
    REG_VAL_GAMEDVR_ENABLED, REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE, REG_VAL_GLOBAL_USER_DISABLED,
    REG_VAL_HISTORICAL_CAPTURE_ENABLED, REG_VAL_HWSCH_MODE, REG_VAL_LARGE_SYSTEM_CACHE,
    REG_VAL_NETWORK_THROTTLING_INDEX, REG_VAL_POWER_THROTTLING_OFF,
    REG_VAL_SHOW_SYNC_PROVIDER_NOTIFICATIONS, REG_VAL_SOFT_LANDING_ENABLED,
    REG_VAL_SYSTEM_PANE_SUGGESTIONS, REG_VAL_TDR_LEVEL, REG_VAL_TIPS_SUBSCRIBED_338389,
    find_latest_journal_in_dir, list_journals_in_dirs, mark_journal_rolled_back_in_dirs,
    read_journal_file, select_latest_active_journal, write_journal_file_atomic,
};
use crate::{OpOutcome, PlatformBackend, PlatformError};

/// Canonical Windows Power Saver scheme GUID.
pub const POWER_SCHEME_SAVER_GUID: &str = "a1841308-3541-4fab-bc81-f71556f20b4a";
/// Canonical Windows Balanced scheme GUID (target natural boost scheme).
pub const POWER_SCHEME_BALANCED_GUID: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";
/// Canonical Windows High Performance scheme GUID (counterproductive 100%-min-clock scheme).
pub const POWER_SCHEME_HIGH_PERF_GUID: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";

/// Simulated candidate temporary file tracked by [`SimulatedWindowsBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatedTempFile {
    pub path: String,
    pub age_hours: u32,
    pub size_bytes: u64,
    pub is_locked: bool,
    pub recycled: bool,
}

/// Complete deterministic Windows state model supporting fault injection and rollback auditing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatedWindowsBackend {
    pub hardware: HardwareSnapshot,
    pub active_power_guid: String,
    pub pcie_lspm_ac_by_scheme: BTreeMap<String, u32>,
    pub hdd_spindown_ac_by_scheme: BTreeMap<String, u32>,
    pub registry_dwords: BTreeMap<(RegHive, String, String), u32>,
    pub usb_hub_selective_suspend: BTreeMap<String, bool>,
    pub ssd_disable_delete_notify: BTreeMap<char, u32>,
    pub tcp_autotuning_level: String,
    pub restore_points: Vec<(u64, String)>,
    pub next_restore_seq: u64,
    pub simulate_restore_point_error: Option<String>,
    pub journals: BTreeMap<String, RollbackJournal>,
    pub journal_dir: Option<PathBuf>,
    pub temp_files: Vec<SimulatedTempFile>,
    pub fail_on_apply_call_index: Option<usize>,
    pub apply_call_count: usize,
    pub rollback_trace: Vec<UndoEntry>,
}

impl SimulatedWindowsBackend {
    /// Constructs a rich default creator workstation (`Ryzen 9 7950X3D` + `16 GB` GPU on AC)
    /// pre-populated with reversible initial registry, Windows built-in performance drains,
    /// per-scheme power, 3-segment `PnP` USB, TRIM, MMCSS, TCP, and temp states.
    #[allow(clippy::too_many_lines)]
    #[must_use]
    pub fn default_creator_workstation() -> Self {
        let hub_id = r"USB\VID_056A&PID_0357\5&1A2B3C4D&0&2".to_string();
        let hardware = HardwareSnapshot {
            os_caption: "Windows 11 26H2 (Build 26300)".to_string(),
            cpu_model: "AMD Ryzen 9 7950X3D 16-Core Processor".to_string(),
            cpu_logical_cores: 32,
            cpu_topology: CpuTopology::AmdMultiCcdX3d,
            gpu: GpuProfile {
                name: "NVIDIA GeForce RTX 4080 SUPER".to_string(),
                vram_mb: 16_384,
                supports_hags: true,
                hags_already_enabled: false,
            },
            disks: vec![
                DiskProfile {
                    drive_letter: 'C',
                    kind: DiskKind::NvmeSsd,
                    trim_disabled: true,
                    total_bytes: 2_000_000_000_000,
                    free_bytes: 840_000_000_000,
                },
                DiskProfile {
                    drive_letter: 'D',
                    kind: DiskKind::SpinningHdd,
                    trim_disabled: false,
                    total_bytes: 4_000_000_000_000,
                    free_bytes: 2_600_000_000_000,
                },
            ],
            on_battery: false,
            has_battery: false,
            running_processes: vec!["explorer.exe".to_string()],
            active_services: vec![
                "WTabletServicePro".to_string(),
                "WcsPlugInService".to_string(),
                "Audiosrv".to_string(),
                "MMCSS".to_string(),
                "WinDefend".to_string(),
            ],
            usb_audio_hub_ids: vec![hub_id.clone()],
            has_asio_or_usb_audio: true,
            has_wacom_or_pen_tablet: true,
            has_custom_icc_profile: true,
            obs_installed: true,
            game_dvr_background_capture_enabled: true,
            background_uwp_apps_enabled: true,
            desktop_transparency_enabled: true,
            windows_tips_enabled: true,
            start_menu_web_search_enabled: true,
            game_mode_enabled: false,
            tcp_autotuning_level: "disabled".to_string(),
            mmcss_network_throttling_index: Some(0xFFFF_FFFF),
            memory_disable_paging_executive_enabled: false,
            memory_large_system_cache_enabled: false,
            memory_clear_pagefile_at_shutdown_enabled: false,
            power_throttling_off_enabled: false,
            gpu_tdr_level: None,
            fso_globally_disabled: false,
            active_power_scheme_guid: Some(POWER_SCHEME_SAVER_GUID.to_string()),
            active_pcie_lspm_ac: Some(2),
            active_hdd_spindown_ac_seconds: Some(300),
            total_ram_mb: 65_536,
            available_ram_mb: 44_032,
            has_scanned_temp: true,
            scanned_temp_min_age_hours: DEFAULT_SAFE_TEMP_MIN_AGE_HOURS,
            reclaimable_temp_count: 1,
            reclaimable_temp_bytes: 4_194_304,
        };

        let mut pcie_lspm_ac_by_scheme = BTreeMap::new();
        pcie_lspm_ac_by_scheme.insert(POWER_SCHEME_SAVER_GUID.to_string(), 2);
        pcie_lspm_ac_by_scheme.insert(POWER_SCHEME_BALANCED_GUID.to_string(), 1);
        pcie_lspm_ac_by_scheme.insert(POWER_SCHEME_HIGH_PERF_GUID.to_string(), 2);

        let mut hdd_spindown_ac_by_scheme = BTreeMap::new();
        hdd_spindown_ac_by_scheme.insert(POWER_SCHEME_SAVER_GUID.to_string(), 300);
        hdd_spindown_ac_by_scheme.insert(POWER_SCHEME_BALANCED_GUID.to_string(), 1200);
        hdd_spindown_ac_by_scheme.insert(POWER_SCHEME_HIGH_PERF_GUID.to_string(), 900);

        let mut registry_dwords = BTreeMap::new();
        for (hive, subkey, name, val) in [
            (RegHive::Hkcu, REG_SUBKEY_GAMEDVR, REG_VAL_APP_CAPTURE_ENABLED, 1),
            (
                RegHive::Hkcu,
                REG_SUBKEY_GAMEDVR,
                REG_VAL_HISTORICAL_CAPTURE_ENABLED,
                1,
            ),
            (
                RegHive::Hkcu,
                REG_SUBKEY_GAME_CONFIG_STORE,
                REG_VAL_GAMEDVR_ENABLED,
                1,
            ),
            (
                RegHive::Hkcu,
                REG_SUBKEY_BACKGROUND_APPS,
                REG_VAL_GLOBAL_USER_DISABLED,
                0,
            ),
            (
                RegHive::Hkcu,
                REG_SUBKEY_SEARCH,
                REG_VAL_BG_APP_GLOBAL_TOGGLE,
                1,
            ),
            (
                RegHive::Hkcu,
                REG_SUBKEY_PERSONALIZE,
                REG_VAL_ENABLE_TRANSPARENCY,
                1,
            ),
            (
                RegHive::Hkcu,
                REG_SUBKEY_CONTENT_DELIVERY,
                REG_VAL_SOFT_LANDING_ENABLED,
                1,
            ),
            (
                RegHive::Hkcu,
                REG_SUBKEY_CONTENT_DELIVERY,
                REG_VAL_TIPS_SUBSCRIBED_338389,
                1,
            ),
            (
                RegHive::Hkcu,
                REG_SUBKEY_CONTENT_DELIVERY,
                REG_VAL_SYSTEM_PANE_SUGGESTIONS,
                1,
            ),
            (
                RegHive::Hkcu,
                REG_SUBKEY_EXPLORER_ADVANCED,
                REG_VAL_SHOW_SYNC_PROVIDER_NOTIFICATIONS,
                1,
            ),
            (
                RegHive::Hkcu,
                REG_SUBKEY_SEARCH,
                REG_VAL_BING_SEARCH_ENABLED,
                1,
            ),
            (
                RegHive::Hkcu,
                REG_SUBKEY_GAMEBAR,
                REG_VAL_ALLOW_AUTO_GAMEMODE,
                0,
            ),
            (
                RegHive::Hkcu,
                REG_SUBKEY_GAMEBAR,
                REG_VAL_AUTO_GAMEMODE_ENABLED,
                0,
            ),
            (
                RegHive::Hklm,
                REG_SUBKEY_GRAPHICS_DRIVERS,
                REG_VAL_HWSCH_MODE,
                1,
            ),
            (
                RegHive::Hklm,
                REG_SUBKEY_MMCSS_PROFILE,
                REG_VAL_NETWORK_THROTTLING_INDEX,
                0xFFFF_FFFF,
            ),
        ] {
            registry_dwords.insert((hive, subkey.to_string(), name.to_string()), val);
        }

        let mut usb_hub_selective_suspend = BTreeMap::new();
        usb_hub_selective_suspend.insert(hub_id, true);

        let mut ssd_disable_delete_notify = BTreeMap::new();
        ssd_disable_delete_notify.insert('C', 1);

        let temp_files = vec![
            SimulatedTempFile {
                path: r"C:\Users\Creator\AppData\Local\Temp\expired_shader_chunk.tmp".to_string(),
                age_hours: 96,
                size_bytes: 4_194_304,
                is_locked: false,
                recycled: false,
            },
            SimulatedTempFile {
                path: r"C:\Users\Creator\AppData\Local\Temp\unsaved_illustration.clip".to_string(),
                age_hours: 120,
                size_bytes: 52_428_800,
                is_locked: false,
                recycled: false,
            },
            SimulatedTempFile {
                path: r"C:\Users\Creator\AppData\Roaming\obs-studio\logs\old.tmp".to_string(),
                age_hours: 200,
                size_bytes: 1_048_576,
                is_locked: false,
                recycled: false,
            },
            SimulatedTempFile {
                path: r"C:\Users\Creator\AppData\Local\Temp\locked_session.tmp".to_string(),
                age_hours: 120,
                size_bytes: 2_097_152,
                is_locked: true,
                recycled: false,
            },
        ];

        Self {
            hardware,
            active_power_guid: POWER_SCHEME_SAVER_GUID.to_string(),
            pcie_lspm_ac_by_scheme,
            hdd_spindown_ac_by_scheme,
            registry_dwords,
            usb_hub_selective_suspend,
            ssd_disable_delete_notify,
            tcp_autotuning_level: "disabled".to_string(),
            restore_points: Vec::new(),
            next_restore_seq: 1000,
            simulate_restore_point_error: None,
            journals: BTreeMap::new(),
            journal_dir: None,
            temp_files,
            fail_on_apply_call_index: None,
            apply_call_count: 0,
            rollback_trace: Vec::new(),
        }
    }

    #[must_use]
    pub fn active_pcie_lspm_ac(&self) -> Option<u32> {
        self.pcie_lspm_ac_by_scheme
            .get(&self.active_power_guid)
            .copied()
    }

    #[must_use]
    pub fn active_hdd_spindown_ac(&self) -> Option<u32> {
        if !self.hardware.on_battery
            && let Some(&balanced_sec) = self
                .hdd_spindown_ac_by_scheme
                .get(POWER_SCHEME_BALANCED_GUID)
        {
            return Some(balanced_sec);
        }
        self.hdd_spindown_ac_by_scheme
            .get(&self.active_power_guid)
            .copied()
    }

    fn read_dword(&self, hive: RegHive, subkey: &str, value_name: &str) -> Option<u32> {
        self.registry_dwords
            .get(&(hive, subkey.to_string(), value_name.to_string()))
            .copied()
    }

    fn write_dword(&mut self, hive: RegHive, subkey: &str, value_name: &str, value: Option<u32>) {
        let key = (hive, subkey.to_string(), value_name.to_string());
        match value {
            Some(v) => {
                self.registry_dwords.insert(key, v);
            }
            None => {
                self.registry_dwords.remove(&key);
            }
        }
    }

    fn capture_hkcu_dwords(&self, pairs: &[(&str, &str)]) -> Vec<UndoEntry> {
        pairs
            .iter()
            .map(|&(subkey, value_name)| UndoEntry::RegistryDword {
                hive: RegHive::Hkcu,
                subkey: subkey.to_string(),
                value_name: value_name.to_string(),
                previous: self.read_dword(RegHive::Hkcu, subkey, value_name),
            })
            .collect()
    }

    fn sync_hkcu_flags_from_registry(&mut self) {
        let a = self
            .read_dword(RegHive::Hkcu, REG_SUBKEY_GAMEDVR, REG_VAL_APP_CAPTURE_ENABLED)
            .unwrap_or(0);
        let h = self
            .read_dword(
                RegHive::Hkcu,
                REG_SUBKEY_GAMEDVR,
                REG_VAL_HISTORICAL_CAPTURE_ENABLED,
            )
            .unwrap_or(0);
        let g = self
            .read_dword(
                RegHive::Hkcu,
                REG_SUBKEY_GAME_CONFIG_STORE,
                REG_VAL_GAMEDVR_ENABLED,
            )
            .unwrap_or(0);
        self.hardware.game_dvr_background_capture_enabled = a != 0 || h != 0 || g != 0;

        let bg_disabled = self.read_dword(
            RegHive::Hkcu,
            REG_SUBKEY_BACKGROUND_APPS,
            REG_VAL_GLOBAL_USER_DISABLED,
        );
        let bg_toggle = self.read_dword(
            RegHive::Hkcu,
            REG_SUBKEY_SEARCH,
            REG_VAL_BG_APP_GLOBAL_TOGGLE,
        );
        self.hardware.background_uwp_apps_enabled =
            bg_disabled != Some(1) || bg_toggle == Some(1);

        self.hardware.desktop_transparency_enabled = self
            .read_dword(
                RegHive::Hkcu,
                REG_SUBKEY_PERSONALIZE,
                REG_VAL_ENABLE_TRANSPARENCY,
            )
            .unwrap_or(1)
            != 0;

        let s1 = self
            .read_dword(
                RegHive::Hkcu,
                REG_SUBKEY_CONTENT_DELIVERY,
                REG_VAL_SOFT_LANDING_ENABLED,
            )
            .unwrap_or(1);
        let s2 = self
            .read_dword(
                RegHive::Hkcu,
                REG_SUBKEY_CONTENT_DELIVERY,
                REG_VAL_TIPS_SUBSCRIBED_338389,
            )
            .unwrap_or(1);
        let s3 = self
            .read_dword(
                RegHive::Hkcu,
                REG_SUBKEY_CONTENT_DELIVERY,
                REG_VAL_SYSTEM_PANE_SUGGESTIONS,
            )
            .unwrap_or(1);
        let s4 = self
            .read_dword(
                RegHive::Hkcu,
                REG_SUBKEY_EXPLORER_ADVANCED,
                REG_VAL_SHOW_SYNC_PROVIDER_NOTIFICATIONS,
            )
            .unwrap_or(1);
        self.hardware.windows_tips_enabled = s1 != 0 || s2 != 0 || s3 != 0 || s4 != 0;

        self.hardware.start_menu_web_search_enabled = self.read_dword(
            RegHive::Hkcu,
            REG_SUBKEY_SEARCH,
            REG_VAL_BING_SEARCH_ENABLED,
        ) != Some(0);

        let gm1 = self
            .read_dword(
                RegHive::Hkcu,
                REG_SUBKEY_GAMEBAR,
                REG_VAL_ALLOW_AUTO_GAMEMODE,
            )
            .unwrap_or(1);
        let gm2 = self
            .read_dword(
                RegHive::Hkcu,
                REG_SUBKEY_GAMEBAR,
                REG_VAL_AUTO_GAMEMODE_ENABLED,
            )
            .unwrap_or(1);
        self.hardware.game_mode_enabled = gm1 != 0 && gm2 != 0;

        let fse_mode = self.read_dword(
            RegHive::Hkcu,
            REG_SUBKEY_GAME_CONFIG_STORE,
            REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE,
        );
        let honor_fse = self.read_dword(
            RegHive::Hkcu,
            REG_SUBKEY_GAME_CONFIG_STORE,
            REG_VAL_GAMEDVR_DXGI_HONOR_FSE,
        );
        self.hardware.fso_globally_disabled = fse_mode == Some(2) || honor_fse == Some(1);
    }

    fn sync_hklm_repair_flags_from_registry(&mut self) {
        self.hardware.memory_disable_paging_executive_enabled = self
            .read_dword(
                RegHive::Hklm,
                REG_SUBKEY_MEMORY_MANAGEMENT,
                REG_VAL_DISABLE_PAGING_EXECUTIVE,
            )
            .unwrap_or(0)
            != 0;
        self.hardware.memory_large_system_cache_enabled = self
            .read_dword(
                RegHive::Hklm,
                REG_SUBKEY_MEMORY_MANAGEMENT,
                REG_VAL_LARGE_SYSTEM_CACHE,
            )
            .unwrap_or(0)
            != 0;
        self.hardware.memory_clear_pagefile_at_shutdown_enabled = self
            .read_dword(
                RegHive::Hklm,
                REG_SUBKEY_MEMORY_MANAGEMENT,
                REG_VAL_CLEAR_PAGEFILE_AT_SHUTDOWN,
            )
            .unwrap_or(0)
            != 0;
        self.hardware.power_throttling_off_enabled = self
            .read_dword(
                RegHive::Hklm,
                REG_SUBKEY_POWER_THROTTLING,
                REG_VAL_POWER_THROTTLING_OFF,
            )
            .unwrap_or(0)
            != 0;
        self.hardware.gpu_tdr_level = self.read_dword(
            RegHive::Hklm,
            REG_SUBKEY_GRAPHICS_DRIVERS,
            REG_VAL_TDR_LEVEL,
        );
    }

    fn refresh_hardware_view(&self) -> HardwareSnapshot {
        let mut snap = self.hardware.clone();
        snap.active_power_scheme_guid = Some(self.active_power_guid.clone());
        snap.active_pcie_lspm_ac = self.active_pcie_lspm_ac();
        snap.active_hdd_spindown_ac_seconds = self.active_hdd_spindown_ac();
        snap.tcp_autotuning_level = self.tcp_autotuning_level.clone();
        snap.usb_audio_hub_ids = self
            .usb_hub_selective_suspend
            .iter()
            .filter_map(|(id, &enabled)| if enabled { Some(id.clone()) } else { None })
            .collect();

        if let Ok(temp) = self.scan_temp_cleanup(DEFAULT_SAFE_TEMP_MIN_AGE_HOURS) {
            snap.has_scanned_temp = true;
            snap.scanned_temp_min_age_hours = DEFAULT_SAFE_TEMP_MIN_AGE_HOURS;
            snap.reclaimable_temp_count = temp.safe_file_count;
            snap.reclaimable_temp_bytes = temp.reclaimable_bytes;
        }
        snap
    }
}

impl PlatformBackend for SimulatedWindowsBackend {
    fn probe_running_processes(&self) -> Result<Vec<String>, PlatformError> {
        Ok(self.hardware.running_processes.clone())
    }

    fn probe_hardware_snapshot(&self) -> Result<HardwareSnapshot, PlatformError> {
        Ok(self.refresh_hardware_view())
    }

    fn scan_temp_cleanup(&self, min_age_hours: u32) -> Result<CleanupScanSummary, PlatformError> {
        let mut summary = CleanupScanSummary::default();
        for file in &self.temp_files {
            if file.recycled {
                continue;
            }
            let disposition = classify_cleanup_candidate(
                &file.path,
                file.age_hours,
                min_age_hours,
                file.is_locked,
            );
            match &disposition {
                CleanupDisposition::SafeToRecycle => {
                    summary.safe_file_count = summary.safe_file_count.saturating_add(1);
                    summary.reclaimable_bytes =
                        summary.reclaimable_bytes.saturating_add(file.size_bytes);
                }
                CleanupDisposition::Protected { .. } => {
                    summary.protected_file_count = summary.protected_file_count.saturating_add(1);
                    summary.protected_bytes =
                        summary.protected_bytes.saturating_add(file.size_bytes);
                }
            }
            summary.entries.push(TempFileEntry {
                path: file.path.clone(),
                size_bytes: file.size_bytes,
                age_hours: file.age_hours,
                is_locked: file.is_locked,
                disposition,
            });
        }
        Ok(summary)
    }

    fn latest_rollback_journal(&self) -> Result<Option<RollbackJournal>, PlatformError> {
        if let Some(dir) = &self.journal_dir {
            return find_latest_journal_in_dir(dir);
        }
        let ordered = self.list_rollback_journals()?;
        Ok(select_latest_active_journal(&ordered))
    }

    fn list_rollback_journals(&self) -> Result<Vec<RollbackJournal>, PlatformError> {
        if let Some(dir) = &self.journal_dir {
            return list_journals_in_dirs(std::slice::from_ref(dir));
        }
        let mut list: Vec<RollbackJournal> = self.journals.values().cloned().collect();
        list.sort_by(|a, b| (b.created_unix_sec, &b.tx_id).cmp(&(a.created_unix_sec, &a.tx_id)));
        Ok(list)
    }

    fn create_restore_point(&mut self, description: &str) -> Result<u64, PlatformError> {
        if let Some(ref reason) = self.simulate_restore_point_error {
            return Err(PlatformError::RestorePointFailed(reason.clone()));
        }
        let seq = self.next_restore_seq;
        self.next_restore_seq = self.next_restore_seq.saturating_add(1);
        self.restore_points.push((seq, description.to_string()));
        Ok(seq)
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
        let entries = match op {
            ActionOp::ApplyPowerProfile { profile } => {
                let target_guid = profile.target_scheme_guid();
                let prev_lspm = if *profile == SafePowerProfile::BatterySafeCreator {
                    None
                } else {
                    self.pcie_lspm_ac_by_scheme.get(target_guid).copied()
                };
                vec![UndoEntry::PowerSchemeGuid {
                    previous_guid: self.active_power_guid.clone(),
                    modified_scheme_guid: target_guid.to_string(),
                    previous_pcie_lspm_ac: prev_lspm,
                }]
            }
            ActionOp::DisableGameDvrBackgroundCaptureOnly => self.capture_hkcu_dwords(&[
                (REG_SUBKEY_GAMEDVR, REG_VAL_APP_CAPTURE_ENABLED),
                (REG_SUBKEY_GAMEDVR, REG_VAL_HISTORICAL_CAPTURE_ENABLED),
                (REG_SUBKEY_GAME_CONFIG_STORE, REG_VAL_GAMEDVR_ENABLED),
            ]),
            ActionOp::DisableBackgroundUwpApps => self.capture_hkcu_dwords(&[
                (REG_SUBKEY_BACKGROUND_APPS, REG_VAL_GLOBAL_USER_DISABLED),
                (REG_SUBKEY_SEARCH, REG_VAL_BG_APP_GLOBAL_TOGGLE),
            ]),
            ActionOp::DisableDesktopTransparencyBlur => self.capture_hkcu_dwords(&[(
                REG_SUBKEY_PERSONALIZE,
                REG_VAL_ENABLE_TRANSPARENCY,
            )]),
            ActionOp::DisableWindowsTipsAndSuggestions => self.capture_hkcu_dwords(&[
                (REG_SUBKEY_CONTENT_DELIVERY, REG_VAL_SOFT_LANDING_ENABLED),
                (REG_SUBKEY_CONTENT_DELIVERY, REG_VAL_TIPS_SUBSCRIBED_338389),
                (REG_SUBKEY_CONTENT_DELIVERY, REG_VAL_SYSTEM_PANE_SUGGESTIONS),
                (
                    REG_SUBKEY_EXPLORER_ADVANCED,
                    REG_VAL_SHOW_SYNC_PROVIDER_NOTIFICATIONS,
                ),
            ]),
            ActionOp::DisableStartMenuWebSearch => {
                self.capture_hkcu_dwords(&[(REG_SUBKEY_SEARCH, REG_VAL_BING_SEARCH_ENABLED)])
            }
            ActionOp::EnsureWindowsGameModeEnabled => self.capture_hkcu_dwords(&[
                (REG_SUBKEY_GAMEBAR, REG_VAL_ALLOW_AUTO_GAMEMODE),
                (REG_SUBKEY_GAMEBAR, REG_VAL_AUTO_GAMEMODE_ENABLED),
            ]),
            ActionOp::EnableHagsForHighVramGpu => vec![UndoEntry::RegistryDword {
                hive: RegHive::Hklm,
                subkey: REG_SUBKEY_GRAPHICS_DRIVERS.to_string(),
                value_name: REG_VAL_HWSCH_MODE.to_string(),
                previous: self.read_dword(
                    RegHive::Hklm,
                    REG_SUBKEY_GRAPHICS_DRIVERS,
                    REG_VAL_HWSCH_MODE,
                ),
            }],
            ActionOp::DisableUsbSelectiveSuspendOnAudioHub { hub_instance_id } => {
                if !is_valid_usb_instance_id(hub_instance_id) {
                    return Err(PlatformError::MutationFailed {
                        op_summary: format!(
                            "DisableUsbSelectiveSuspendOnAudioHub({hub_instance_id})"
                        ),
                        reason: "invalid 3-segment USB PnP device instance identifier".to_string(),
                    });
                }
                let Some(&prev) = self.usb_hub_selective_suspend.get(hub_instance_id) else {
                    return Err(PlatformError::MutationFailed {
                        op_summary: format!(
                            "DisableUsbSelectiveSuspendOnAudioHub({hub_instance_id})"
                        ),
                        reason: "PnP USB device instance key does not exist".to_string(),
                    });
                };
                vec![UndoEntry::UsbHubSelectiveSuspend {
                    hub_instance_id: hub_instance_id.clone(),
                    previous_enabled: prev,
                }]
            }
            ActionOp::RepairSsdTrim { drive_letter } => {
                let prev = self
                    .ssd_disable_delete_notify
                    .get(drive_letter)
                    .copied()
                    .unwrap_or(1);
                vec![UndoEntry::SsdTrimFlag {
                    drive_letter: *drive_letter,
                    previous_disable_delete_notify: prev,
                }]
            }
            ActionOp::ExtendHddSpinDownTimeout { .. } => {
                let effective_guid =
                    planned_scheme_guid.map_or_else(|| self.active_power_guid.clone(), str::to_string);
                let prev_sec = self
                    .hdd_spindown_ac_by_scheme
                    .get(&effective_guid)
                    .copied()
                    .unwrap_or(1200);
                vec![UndoEntry::HddSpinDownSeconds {
                    scheme_guid: effective_guid,
                    previous_ac_seconds: prev_sec,
                }]
            }
            ActionOp::SetMultimediaNetworkThrottling { .. } => vec![UndoEntry::RegistryDword {
                hive: RegHive::Hklm,
                subkey: REG_SUBKEY_MMCSS_PROFILE.to_string(),
                value_name: REG_VAL_NETWORK_THROTTLING_INDEX.to_string(),
                previous: self.read_dword(
                    RegHive::Hklm,
                    REG_SUBKEY_MMCSS_PROFILE,
                    REG_VAL_NETWORK_THROTTLING_INDEX,
                ),
            }],
            ActionOp::RepairTcpAutoTuningToNormal => {
                if is_tcp_autotuning_unknown(&self.tcp_autotuning_level) {
                    return Err(PlatformError::MutationFailed {
                        op_summary: "RepairTcpAutoTuningToNormal(capture_undo)".to_string(),
                        reason: "current TCP Receive Window Auto-Tuning level is unknown"
                            .to_string(),
                    });
                }
                vec![UndoEntry::TcpAutoTuningLevel {
                    previous_level: self.tcp_autotuning_level.clone(),
                }]
            }
            ActionOp::RepairMemoryManagementDefaults => {
                let mut out = Vec::new();
                for val_name in [
                    REG_VAL_DISABLE_PAGING_EXECUTIVE,
                    REG_VAL_LARGE_SYSTEM_CACHE,
                    REG_VAL_CLEAR_PAGEFILE_AT_SHUTDOWN,
                ] {
                    let prev =
                        self.read_dword(RegHive::Hklm, REG_SUBKEY_MEMORY_MANAGEMENT, val_name);
                    if prev.is_some_and(|v| v != 0) {
                        out.push(UndoEntry::RegistryDword {
                            hive: RegHive::Hklm,
                            subkey: REG_SUBKEY_MEMORY_MANAGEMENT.to_string(),
                            value_name: val_name.to_string(),
                            previous: prev,
                        });
                    }
                }
                out
            }
            ActionOp::RepairPowerThrottlingOverride => vec![UndoEntry::RegistryDword {
                hive: RegHive::Hklm,
                subkey: REG_SUBKEY_POWER_THROTTLING.to_string(),
                value_name: REG_VAL_POWER_THROTTLING_OFF.to_string(),
                previous: self.read_dword(
                    RegHive::Hklm,
                    REG_SUBKEY_POWER_THROTTLING,
                    REG_VAL_POWER_THROTTLING_OFF,
                ),
            }],
            ActionOp::RepairGpuTdrDisabled => vec![UndoEntry::RegistryDword {
                hive: RegHive::Hklm,
                subkey: REG_SUBKEY_GRAPHICS_DRIVERS.to_string(),
                value_name: REG_VAL_TDR_LEVEL.to_string(),
                previous: self.read_dword(
                    RegHive::Hklm,
                    REG_SUBKEY_GRAPHICS_DRIVERS,
                    REG_VAL_TDR_LEVEL,
                ),
            }],
            ActionOp::RepairFullscreenOptimizations => {
                let mut out = Vec::new();
                let fse_mode = self.read_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_GAME_CONFIG_STORE,
                    REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE,
                );
                if fse_mode == Some(2) {
                    out.push(UndoEntry::RegistryDword {
                        hive: RegHive::Hkcu,
                        subkey: REG_SUBKEY_GAME_CONFIG_STORE.to_string(),
                        value_name: REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE.to_string(),
                        previous: fse_mode,
                    });
                }
                let honor_fse = self.read_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_GAME_CONFIG_STORE,
                    REG_VAL_GAMEDVR_DXGI_HONOR_FSE,
                );
                if honor_fse == Some(1) {
                    out.push(UndoEntry::RegistryDword {
                        hive: RegHive::Hkcu,
                        subkey: REG_SUBKEY_GAME_CONFIG_STORE.to_string(),
                        value_name: REG_VAL_GAMEDVR_DXGI_HONOR_FSE.to_string(),
                        previous: honor_fse,
                    });
                }
                out
            }
            ActionOp::CleanExpiredSafeTemp { .. } => Vec::new(),
        };
        Ok(entries)
    }

    fn persist_journal_atomic(
        &mut self,
        journal: &RollbackJournal,
    ) -> Result<String, PlatformError> {
        let path_str = if let Some(dir) = &self.journal_dir {
            let written = write_journal_file_atomic(dir, journal)?;
            written.to_string_lossy().into_owned()
        } else {
            format!(
                r"C:\ProgramData\Laminar\journals\{}.json",
                journal.tx_id
            )
        };
        self.journals.insert(journal.tx_id.clone(), journal.clone());
        Ok(path_str)
    }

    fn load_journal(&self, tx_id: &str) -> Result<RollbackJournal, PlatformError> {
        if let Some(dir) = &self.journal_dir {
            return read_journal_file(dir, tx_id);
        }
        self.journals
            .get(tx_id)
            .cloned()
            .ok_or_else(|| PlatformError::JournalNotFound(tx_id.to_string()))
    }

    fn mark_journal_rolled_back(
        &mut self,
        tx_id: &str,
        rolled_back_unix_sec: u64,
    ) -> Result<(), PlatformError> {
        if let Some(dir) = &self.journal_dir {
            mark_journal_rolled_back_in_dirs(
                std::slice::from_ref(dir),
                tx_id,
                rolled_back_unix_sec,
            )?;
        }
        if let Some(j) = self.journals.get_mut(tx_id) {
            j.rolled_back_unix_sec = Some(rolled_back_unix_sec);
            return Ok(());
        }
        if self.journal_dir.is_some() {
            Ok(())
        } else {
            Err(PlatformError::JournalNotFound(tx_id.to_string()))
        }
    }

    #[allow(clippy::too_many_lines)]
    fn apply_operation(&mut self, op: &ActionOp) -> Result<OpOutcome, PlatformError> {
        let current_idx = self.apply_call_count;
        self.apply_call_count = self.apply_call_count.saturating_add(1);

        if self.fail_on_apply_call_index == Some(current_idx) {
            return Err(PlatformError::MutationFailed {
                op_summary: op.label(),
                reason: format!("simulated mid-transaction failure at step index {current_idx}"),
            });
        }

        match op {
            ActionOp::ApplyPowerProfile { profile } => {
                let target_guid = profile.target_scheme_guid().to_string();
                self.active_power_guid = target_guid.clone();
                if *profile != SafePowerProfile::BatterySafeCreator {
                    self.pcie_lspm_ac_by_scheme.insert(target_guid.clone(), 0);
                }
                self.hardware.active_power_scheme_guid = Some(target_guid);
                self.hardware.active_pcie_lspm_ac = self.active_pcie_lspm_ac();
                self.hardware.active_hdd_spindown_ac_seconds = self.active_hdd_spindown_ac();
                Ok(OpOutcome {
                    summary: format!("Activated natural Balanced power profile {profile:?}"),
                    freed_bytes: 0,
                })
            }
            ActionOp::DisableGameDvrBackgroundCaptureOnly => {
                self.write_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_GAMEDVR,
                    REG_VAL_APP_CAPTURE_ENABLED,
                    Some(0),
                );
                self.write_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_GAMEDVR,
                    REG_VAL_HISTORICAL_CAPTURE_ENABLED,
                    Some(0),
                );
                self.write_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_GAME_CONFIG_STORE,
                    REG_VAL_GAMEDVR_ENABLED,
                    Some(0),
                );
                self.sync_hkcu_flags_from_registry();
                Ok(OpOutcome {
                    summary: "Disabled Game DVR background capture while keeping Game Bar active"
                        .to_string(),
                    freed_bytes: 0,
                })
            }
            ActionOp::DisableBackgroundUwpApps => {
                self.write_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_BACKGROUND_APPS,
                    REG_VAL_GLOBAL_USER_DISABLED,
                    Some(1),
                );
                self.write_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_SEARCH,
                    REG_VAL_BG_APP_GLOBAL_TOGGLE,
                    Some(0),
                );
                self.sync_hkcu_flags_from_registry();
                Ok(OpOutcome {
                    summary: "Disabled background execution of idle UWP Store apps".to_string(),
                    freed_bytes: 0,
                })
            }
            ActionOp::DisableDesktopTransparencyBlur => {
                self.write_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_PERSONALIZE,
                    REG_VAL_ENABLE_TRANSPARENCY,
                    Some(0),
                );
                self.sync_hkcu_flags_from_registry();
                Ok(OpOutcome {
                    summary: "Disabled DWM desktop transparency blur overhead".to_string(),
                    freed_bytes: 0,
                })
            }
            ActionOp::DisableWindowsTipsAndSuggestions => {
                self.write_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_CONTENT_DELIVERY,
                    REG_VAL_SOFT_LANDING_ENABLED,
                    Some(0),
                );
                self.write_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_CONTENT_DELIVERY,
                    REG_VAL_TIPS_SUBSCRIBED_338389,
                    Some(0),
                );
                self.write_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_CONTENT_DELIVERY,
                    REG_VAL_SYSTEM_PANE_SUGGESTIONS,
                    Some(0),
                );
                self.write_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_EXPLORER_ADVANCED,
                    REG_VAL_SHOW_SYNC_PROVIDER_NOTIFICATIONS,
                    Some(0),
                );
                self.sync_hkcu_flags_from_registry();
                Ok(OpOutcome {
                    summary: "Disabled Windows Tips tracking and Explorer sync notifications"
                        .to_string(),
                    freed_bytes: 0,
                })
            }
            ActionOp::DisableStartMenuWebSearch => {
                self.write_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_SEARCH,
                    REG_VAL_BING_SEARCH_ENABLED,
                    Some(0),
                );
                self.sync_hkcu_flags_from_registry();
                Ok(OpOutcome {
                    summary: "Disabled Start Menu Bing web search latency".to_string(),
                    freed_bytes: 0,
                })
            }
            ActionOp::EnsureWindowsGameModeEnabled => {
                self.write_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_GAMEBAR,
                    REG_VAL_ALLOW_AUTO_GAMEMODE,
                    Some(1),
                );
                self.write_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_GAMEBAR,
                    REG_VAL_AUTO_GAMEMODE_ENABLED,
                    Some(1),
                );
                self.sync_hkcu_flags_from_registry();
                Ok(OpOutcome {
                    summary: "Enabled official Windows Game Mode foreground scheduling".to_string(),
                    freed_bytes: 0,
                })
            }
            ActionOp::EnableHagsForHighVramGpu => {
                self.write_dword(
                    RegHive::Hklm,
                    REG_SUBKEY_GRAPHICS_DRIVERS,
                    REG_VAL_HWSCH_MODE,
                    Some(2),
                );
                self.hardware.gpu.hags_already_enabled = true;
                Ok(OpOutcome {
                    summary: "Enabled Hardware-Accelerated GPU Scheduling (HwSchMode=2)"
                        .to_string(),
                    freed_bytes: 0,
                })
            }
            ActionOp::DisableUsbSelectiveSuspendOnAudioHub { hub_instance_id } => {
                if !is_valid_usb_instance_id(hub_instance_id)
                    || !self.usb_hub_selective_suspend.contains_key(hub_instance_id)
                {
                    return Err(PlatformError::MutationFailed {
                        op_summary: format!(
                            "DisableUsbSelectiveSuspendOnAudioHub({hub_instance_id})"
                        ),
                        reason: "PnP USB device instance key does not exist".to_string(),
                    });
                }
                self.usb_hub_selective_suspend
                    .insert(hub_instance_id.clone(), false);
                self.hardware
                    .usb_audio_hub_ids
                    .retain(|id| !id.eq_ignore_ascii_case(hub_instance_id));
                Ok(OpOutcome {
                    summary: format!(
                        "Disabled USB selective suspend on PnP device {hub_instance_id}"
                    ),
                    freed_bytes: 0,
                })
            }
            ActionOp::RepairSsdTrim { drive_letter } => {
                self.ssd_disable_delete_notify.insert(*drive_letter, 0);
                for val in self.ssd_disable_delete_notify.values_mut() {
                    *val = 0;
                }
                for disk in &mut self.hardware.disks {
                    if matches!(disk.kind, DiskKind::NvmeSsd | DiskKind::SataSsd) {
                        disk.trim_disabled = false;
                    }
                }
                Ok(OpOutcome {
                    summary: format!(
                        "Re-enabled OS-wide NTFS/NVMe TRIM (triggered by volume {drive_letter}:)"
                    ),
                    freed_bytes: 0,
                })
            }
            ActionOp::ExtendHddSpinDownTimeout { minutes } => {
                let seconds = minutes.saturating_mul(60);
                self.hdd_spindown_ac_by_scheme
                    .insert(self.active_power_guid.clone(), seconds);
                self.hardware.active_hdd_spindown_ac_seconds = Some(seconds);
                Ok(OpOutcome {
                    summary: format!("Extended AC spinning HDD idle timeout to {minutes} minutes"),
                    freed_bytes: 0,
                })
            }
            ActionOp::SetMultimediaNetworkThrottling { throttling_index } => {
                self.write_dword(
                    RegHive::Hklm,
                    REG_SUBKEY_MMCSS_PROFILE,
                    REG_VAL_NETWORK_THROTTLING_INDEX,
                    Some(*throttling_index),
                );
                self.hardware.mmcss_network_throttling_index = Some(*throttling_index);
                Ok(OpOutcome {
                    summary: format!(
                        "Repaired MMCSS NetworkThrottlingIndex to {throttling_index}"
                    ),
                    freed_bytes: 0,
                })
            }
            ActionOp::RepairTcpAutoTuningToNormal => {
                self.tcp_autotuning_level = "normal".to_string();
                self.hardware.tcp_autotuning_level = "normal".to_string();
                Ok(OpOutcome {
                    summary: "Restored TCP Receive Window Auto-Tuning level to normal".to_string(),
                    freed_bytes: 0,
                })
            }
            ActionOp::RepairMemoryManagementDefaults => {
                for val_name in [
                    REG_VAL_DISABLE_PAGING_EXECUTIVE,
                    REG_VAL_LARGE_SYSTEM_CACHE,
                    REG_VAL_CLEAR_PAGEFILE_AT_SHUTDOWN,
                ] {
                    if self
                        .read_dword(RegHive::Hklm, REG_SUBKEY_MEMORY_MANAGEMENT, val_name)
                        .is_some_and(|v| v != 0)
                    {
                        self.write_dword(
                            RegHive::Hklm,
                            REG_SUBKEY_MEMORY_MANAGEMENT,
                            val_name,
                            Some(0),
                        );
                    }
                }
                self.sync_hklm_repair_flags_from_registry();
                Ok(OpOutcome {
                    summary: "Restored impaired Memory Management registry flags to Windows default 0"
                        .to_string(),
                    freed_bytes: 0,
                })
            }
            ActionOp::RepairPowerThrottlingOverride => {
                self.write_dword(
                    RegHive::Hklm,
                    REG_SUBKEY_POWER_THROTTLING,
                    REG_VAL_POWER_THROTTLING_OFF,
                    None,
                );
                self.sync_hklm_repair_flags_from_registry();
                Ok(OpOutcome {
                    summary: "Removed PowerThrottlingOff override to restore Windows scheduler throttling"
                        .to_string(),
                    freed_bytes: 0,
                })
            }
            ActionOp::RepairGpuTdrDisabled => {
                self.write_dword(
                    RegHive::Hklm,
                    REG_SUBKEY_GRAPHICS_DRIVERS,
                    REG_VAL_TDR_LEVEL,
                    None,
                );
                self.sync_hklm_repair_flags_from_registry();
                Ok(OpOutcome {
                    summary: "Removed TdrLevel=0 override to restore GPU Timeout Detection and Recovery"
                        .to_string(),
                    freed_bytes: 0,
                })
            }
            ActionOp::RepairFullscreenOptimizations => {
                if self.read_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_GAME_CONFIG_STORE,
                    REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE,
                ) == Some(2)
                {
                    self.write_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_GAME_CONFIG_STORE,
                        REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE,
                        Some(0),
                    );
                }
                if self.read_dword(
                    RegHive::Hkcu,
                    REG_SUBKEY_GAME_CONFIG_STORE,
                    REG_VAL_GAMEDVR_DXGI_HONOR_FSE,
                ) == Some(1)
                {
                    self.write_dword(
                        RegHive::Hkcu,
                        REG_SUBKEY_GAME_CONFIG_STORE,
                        REG_VAL_GAMEDVR_DXGI_HONOR_FSE,
                        Some(0),
                    );
                }
                self.sync_hkcu_flags_from_registry();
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
                        "Recycled expired safe temp files (>={min_age_hours}h) via Recycle Bin"
                    ),
                    freed_bytes: freed,
                })
            }
        }
    }

    fn rollback_entry(&mut self, entry: &UndoEntry) -> Result<(), PlatformError> {
        self.rollback_trace.push(entry.clone());
        match entry {
            UndoEntry::RegistryDword {
                hive,
                subkey,
                value_name,
                previous,
            } => {
                self.write_dword(*hive, subkey, value_name, *previous);
                if *hive == RegHive::Hkcu {
                    self.sync_hkcu_flags_from_registry();
                }
                if subkey == REG_SUBKEY_GRAPHICS_DRIVERS && value_name == REG_VAL_HWSCH_MODE {
                    self.hardware.gpu.hags_already_enabled = previous == &Some(2);
                }
                if subkey == REG_SUBKEY_MMCSS_PROFILE
                    && value_name == REG_VAL_NETWORK_THROTTLING_INDEX
                {
                    self.hardware.mmcss_network_throttling_index = *previous;
                }
                if *hive == RegHive::Hklm {
                    self.sync_hklm_repair_flags_from_registry();
                }
                Ok(())
            }
            UndoEntry::PowerSchemeGuid {
                previous_guid,
                modified_scheme_guid,
                previous_pcie_lspm_ac,
            } => {
                if let Some(lspm) = previous_pcie_lspm_ac {
                    self.pcie_lspm_ac_by_scheme
                        .insert(modified_scheme_guid.clone(), *lspm);
                }
                self.active_power_guid = previous_guid.clone();
                self.hardware.active_power_scheme_guid = Some(previous_guid.clone());
                self.hardware.active_pcie_lspm_ac = self.active_pcie_lspm_ac();
                self.hardware.active_hdd_spindown_ac_seconds = self.active_hdd_spindown_ac();
                Ok(())
            }
            UndoEntry::HddSpinDownSeconds {
                scheme_guid,
                previous_ac_seconds,
            } => {
                self.hdd_spindown_ac_by_scheme
                    .insert(scheme_guid.clone(), *previous_ac_seconds);
                self.hardware.active_hdd_spindown_ac_seconds = self.active_hdd_spindown_ac();
                Ok(())
            }
            UndoEntry::UsbHubSelectiveSuspend {
                hub_instance_id,
                previous_enabled,
            } => {
                self.usb_hub_selective_suspend
                    .insert(hub_instance_id.clone(), *previous_enabled);
                if *previous_enabled
                    && !self
                        .hardware
                        .usb_audio_hub_ids
                        .iter()
                        .any(|x| x.eq_ignore_ascii_case(hub_instance_id))
                {
                    self.hardware.usb_audio_hub_ids.push(hub_instance_id.clone());
                }
                Ok(())
            }
            UndoEntry::SsdTrimFlag {
                drive_letter,
                previous_disable_delete_notify,
            } => {
                self.ssd_disable_delete_notify
                    .insert(*drive_letter, *previous_disable_delete_notify);
                for val in self.ssd_disable_delete_notify.values_mut() {
                    *val = *previous_disable_delete_notify;
                }
                for disk in &mut self.hardware.disks {
                    if matches!(disk.kind, DiskKind::NvmeSsd | DiskKind::SataSsd) {
                        disk.trim_disabled = *previous_disable_delete_notify != 0;
                    }
                }
                Ok(())
            }
            UndoEntry::TcpAutoTuningLevel { previous_level } => {
                self.tcp_autotuning_level = previous_level.clone();
                self.hardware.tcp_autotuning_level = previous_level.clone();
                Ok(())
            }
        }
    }

    fn recycle_safe_temp_files(&mut self, min_age_hours: u32) -> Result<u64, PlatformError> {
        let mut freed_bytes: u64 = 0;
        for file in &mut self.temp_files {
            if !file.recycled
                && is_cleanup_candidate_safe(
                    &file.path,
                    file.age_hours,
                    min_age_hours,
                    file.is_locked,
                )
            {
                file.recycled = true;
                freed_bytes = freed_bytes.saturating_add(file.size_bytes);
            }
        }
        let remaining_safe = self
            .temp_files
            .iter()
            .filter(|f| {
                !f.recycled
                    && is_cleanup_candidate_safe(
                        &f.path,
                        f.age_hours,
                        DEFAULT_SAFE_TEMP_MIN_AGE_HOURS,
                        f.is_locked,
                    )
            })
            .count();
        self.hardware.reclaimable_temp_count = remaining_safe;
        if remaining_safe == 0 {
            self.hardware.reclaimable_temp_bytes = 0;
        }
        Ok(freed_bytes)
    }
}
