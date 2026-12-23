#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

//! Deterministic rule engine, PC build profiler, and 4-layer creator protection fence for
//! `laminar`.

pub mod creator_fence;
pub mod hardware_match;

#[cfg(test)]
mod tests {
    use ipc_contract::{
        ActionOp, NATURAL_BALANCED_SCHEME_GUID, OptimizationPreset, SafePowerProfile,
    };

    use crate::creator_fence::{
        PreflightStatus, allow_operation, check_preflight_processes, is_cleanup_candidate_safe,
        is_service_protected,
    };
    use crate::hardware_match::{
        BuildArchetype, CpuTopology, DEFAULT_CREATOR_MMCSS_THROTTLING_INDEX,
        DEFAULT_SAFE_TEMP_MIN_AGE_HOURS, DiskKind, DiskProfile, GpuProfile, HardwareSnapshot,
        PlanFilter, ReadinessLevel, build_filtered_execution_plan, build_safe_execution_plan,
        evaluate_readiness, synthesize_build_summary,
    };

    fn ryzen_x3d_creator_workstation() -> HardwareSnapshot {
        HardwareSnapshot {
            os_caption: "Windows 11 26H2 (Build 26300)".to_string(),
            cpu_model: "AMD Ryzen 9 7950X3D 16-Core Processor".to_string(),
            cpu_logical_cores: 32,
            cpu_topology: CpuTopology::AmdMultiCcdX3d,
            gpu: GpuProfile {
                name: "NVIDIA GeForce RTX 4060".to_string(),
                vram_mb: 8_192,
                supports_hags: true,
                hags_already_enabled: false,
            },
            disks: vec![
                DiskProfile {
                    drive_letter: 'C',
                    kind: DiskKind::NvmeSsd,
                    trim_disabled: true,
                    total_bytes: 2_000_000_000_000,
                    free_bytes: 800_000_000_000,
                },
                DiskProfile {
                    drive_letter: 'D',
                    kind: DiskKind::SpinningHdd,
                    trim_disabled: false,
                    total_bytes: 4_000_000_000_000,
                    free_bytes: 2_500_000_000_000,
                },
            ],
            on_battery: false,
            has_battery: false,
            running_processes: vec!["explorer.exe".to_string(), "discord.exe".to_string()],
            active_services: vec![
                "WTabletServicePro".to_string(),
                "WcsPlugInService".to_string(),
                "Audiosrv".to_string(),
                "MMCSS".to_string(),
                "WinDefend".to_string(),
            ],
            usb_audio_hub_ids: vec![r"USB\VID_056A&PID_0357\5&1A2B3C4D&0&2".to_string()],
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
            active_power_scheme_guid: Some("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c".to_string()),
            active_pcie_lspm_ac: Some(2),
            active_hdd_spindown_ac_seconds: Some(1200),
            total_ram_mb: 65_536,
            available_ram_mb: 42_000,
            has_scanned_temp: true,
            scanned_temp_min_age_hours: DEFAULT_SAFE_TEMP_MIN_AGE_HOURS,
            reclaimable_temp_count: 2,
            reclaimable_temp_bytes: 4_194_304,
        }
    }

    #[test]
    fn scenario_a_ryzen_7950x3d_8gb_gpu_build_summary_and_natural_plan() {
        let snapshot = ryzen_x3d_creator_workstation();

        for svc in &snapshot.active_services {
            assert!(
                is_service_protected(svc),
                "expected creator/security service {svc} to be protected"
            );
        }
        assert!(allow_operation(&ActionOp::EnableHagsForHighVramGpu, &snapshot).is_err());

        let summary = synthesize_build_summary(&snapshot);
        assert_eq!(summary.archetype, BuildArchetype::AmdX3dCreatorRig);
        assert_eq!(summary.cleanup_action_count, 1);
        assert_eq!(summary.windows_default_action_count, 5);
        assert_eq!(summary.zero_uac_action_count, 7);

        let evaluated = build_safe_execution_plan(&snapshot, "tx-x3d-1");
        assert_eq!(evaluated.preflight, PreflightStatus::Clear);
        assert!(evaluated.requires_elevation);
        let plan = evaluated
            .execution_plan
            .unwrap_or_else(|| unreachable!("checked is_some"));

        assert!(plan.operations.contains(&ActionOp::ApplyPowerProfile {
            profile: SafePowerProfile::X3dBalancedKeepParking,
        }));
        assert!(plan.operations.contains(&ActionOp::EnsureWindowsGameModeEnabled));
        assert!(plan.operations.contains(&ActionOp::DisableGameDvrBackgroundCaptureOnly));
        assert!(plan.operations.contains(&ActionOp::DisableBackgroundUwpApps));
        assert!(plan.operations.contains(&ActionOp::DisableDesktopTransparencyBlur));
        assert!(plan.operations.contains(&ActionOp::DisableWindowsTipsAndSuggestions));
        assert!(plan.operations.contains(&ActionOp::DisableStartMenuWebSearch));
        assert!(
            !plan
                .operations
                .contains(&ActionOp::EnableHagsForHighVramGpu)
        );
        assert!(plan.operations.contains(
            &ActionOp::SetMultimediaNetworkThrottling {
                throttling_index: DEFAULT_CREATOR_MMCSS_THROTTLING_INDEX
            }
        ));
    }

    #[test]
    fn scenario_b_homogeneous_desktop_recovers_from_meaningless_high_performance_to_natural_balanced() {
        let snapshot = HardwareSnapshot {
            os_caption: "Windows 11 26H2 (Build 26300)".to_string(),
            cpu_model: "Intel(R) Core(TM) i7-11700 @ 2.50GHz".to_string(),
            cpu_logical_cores: 16,
            cpu_topology: CpuTopology::HomogeneousDesktop,
            gpu: GpuProfile {
                name: "NVIDIA GeForce RTX 3070".to_string(),
                vram_mb: 8_192,
                supports_hags: true,
                hags_already_enabled: false,
            },
            disks: vec![DiskProfile {
                drive_letter: 'C',
                kind: DiskKind::NvmeSsd,
                trim_disabled: false,
                total_bytes: 1_000_000_000_000,
                free_bytes: 680_000_000_000,
            }],
            on_battery: false,
            has_battery: false,
            running_processes: vec!["explorer.exe".to_string()],
            active_services: vec!["WinDefend".to_string()],
            usb_audio_hub_ids: vec![],
            has_asio_or_usb_audio: false,
            has_wacom_or_pen_tablet: false,
            has_custom_icc_profile: false,
            obs_installed: false,
            game_dvr_background_capture_enabled: true,
            background_uwp_apps_enabled: true,
            desktop_transparency_enabled: false,
            windows_tips_enabled: true,
            start_menu_web_search_enabled: false,
            game_mode_enabled: true,
            tcp_autotuning_level: "normal".to_string(),
            mmcss_network_throttling_index: None,
            memory_disable_paging_executive_enabled: false,
            memory_large_system_cache_enabled: false,
            memory_clear_pagefile_at_shutdown_enabled: false,
            power_throttling_off_enabled: false,
            gpu_tdr_level: None,
            fso_globally_disabled: false,
            active_power_scheme_guid: Some("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c".to_string()),
            active_pcie_lspm_ac: Some(0),
            active_hdd_spindown_ac_seconds: None,
            total_ram_mb: 32_768,
            available_ram_mb: 24_000,
            has_scanned_temp: true,
            scanned_temp_min_age_hours: 72,
            reclaimable_temp_count: 0,
            reclaimable_temp_bytes: 0,
        };

        let summary = synthesize_build_summary(&snapshot);
        assert_eq!(summary.archetype, BuildArchetype::DesktopBalancedRig);

        let evaluated = build_safe_execution_plan(&snapshot, "tx-i7-11700");
        let plan = evaluated
            .execution_plan
            .unwrap_or_else(|| unreachable!("expected plan"));
        assert!(plan.operations.contains(&ActionOp::ApplyPowerProfile {
            profile: SafePowerProfile::DesktopBalancedNatural,
        }));
        assert_eq!(
            SafePowerProfile::DesktopBalancedNatural.target_scheme_guid(),
            NATURAL_BALANCED_SCHEME_GUID
        );
        assert!(!plan.operations.contains(&ActionOp::EnableHagsForHighVramGpu));
    }

    #[test]
    fn scenario_c_intel_hybrid_16gb_gpu_allows_hags_and_preserves_healthy_defaults() {
        let snapshot = HardwareSnapshot {
            os_caption: "Windows 11 26H2".to_string(),
            cpu_model: "Intel Core i9-14900K".to_string(),
            cpu_logical_cores: 32,
            cpu_topology: CpuTopology::IntelHybridPe,
            gpu: GpuProfile {
                name: "NVIDIA GeForce RTX 4080 SUPER".to_string(),
                vram_mb: 16_384,
                supports_hags: true,
                hags_already_enabled: false,
            },
            disks: vec![DiskProfile {
                drive_letter: 'C',
                kind: DiskKind::NvmeSsd,
                trim_disabled: false,
                total_bytes: 2_000_000_000_000,
                free_bytes: 1_200_000_000_000,
            }],
            on_battery: false,
            has_battery: false,
            running_processes: vec!["explorer.exe".to_string()],
            active_services: vec!["FontCache".to_string(), "PaceLicenseDServices".to_string()],
            usb_audio_hub_ids: vec![],
            has_asio_or_usb_audio: false,
            has_wacom_or_pen_tablet: false,
            has_custom_icc_profile: true,
            obs_installed: true,
            game_dvr_background_capture_enabled: true,
            background_uwp_apps_enabled: false,
            desktop_transparency_enabled: false,
            windows_tips_enabled: false,
            start_menu_web_search_enabled: false,
            game_mode_enabled: true,
            tcp_autotuning_level: "normal".to_string(),
            mmcss_network_throttling_index: None,
            memory_disable_paging_executive_enabled: false,
            memory_large_system_cache_enabled: false,
            memory_clear_pagefile_at_shutdown_enabled: false,
            power_throttling_off_enabled: false,
            gpu_tdr_level: None,
            fso_globally_disabled: false,
            active_power_scheme_guid: Some(NATURAL_BALANCED_SCHEME_GUID.to_string()),
            active_pcie_lspm_ac: Some(1),
            active_hdd_spindown_ac_seconds: None,
            total_ram_mb: 65_536,
            available_ram_mb: 48_000,
            has_scanned_temp: true,
            scanned_temp_min_age_hours: 72,
            reclaimable_temp_count: 0,
            reclaimable_temp_bytes: 0,
        };

        let summary = synthesize_build_summary(&snapshot);
        assert_eq!(summary.archetype, BuildArchetype::IntelHybridHighVramRig);

        let evaluated = build_safe_execution_plan(&snapshot, "tx-intel-2");
        let plan = evaluated
            .execution_plan
            .unwrap_or_else(|| unreachable!("checked is_some"));

        assert!(plan.operations.contains(&ActionOp::ApplyPowerProfile {
            profile: SafePowerProfile::HybridBalancedNatural,
        }));
        assert!(plan.operations.contains(&ActionOp::EnableHagsForHighVramGpu));
        assert!(
            !plan
                .operations
                .iter()
                .any(|op| matches!(op, ActionOp::SetMultimediaNetworkThrottling { .. }))
        );
    }

    #[test]
    fn scenario_d_battery_laptop_skips_ac_overrides_and_keeps_safe_zero_uac_optimizations() {
        let snapshot = HardwareSnapshot {
            os_caption: "Windows 11 26H2".to_string(),
            cpu_model: "Intel Core Ultra 9 185H".to_string(),
            cpu_logical_cores: 22,
            cpu_topology: CpuTopology::IntelHybridPe,
            gpu: GpuProfile {
                name: "NVIDIA GeForce RTX 4080 Laptop GPU".to_string(),
                vram_mb: 12_288,
                supports_hags: true,
                hags_already_enabled: false,
            },
            disks: vec![DiskProfile {
                drive_letter: 'C',
                kind: DiskKind::NvmeSsd,
                trim_disabled: false,
                total_bytes: 1_000_000_000_000,
                free_bytes: 500_000_000_000,
            }],
            on_battery: true,
            has_battery: true,
            running_processes: vec!["explorer.exe".to_string()],
            active_services: vec!["TabletInputService".to_string()],
            usb_audio_hub_ids: vec![r"USB\ROOT_HUB30\PORTABLE_AUDIO".to_string()],
            has_asio_or_usb_audio: true,
            has_wacom_or_pen_tablet: true,
            has_custom_icc_profile: false,
            obs_installed: false,
            game_dvr_background_capture_enabled: true,
            background_uwp_apps_enabled: true,
            desktop_transparency_enabled: true,
            windows_tips_enabled: false,
            start_menu_web_search_enabled: false,
            game_mode_enabled: true,
            tcp_autotuning_level: "normal".to_string(),
            mmcss_network_throttling_index: None,
            memory_disable_paging_executive_enabled: false,
            memory_large_system_cache_enabled: false,
            memory_clear_pagefile_at_shutdown_enabled: false,
            power_throttling_off_enabled: false,
            gpu_tdr_level: None,
            fso_globally_disabled: false,
            active_power_scheme_guid: Some(NATURAL_BALANCED_SCHEME_GUID.to_string()),
            active_pcie_lspm_ac: None,
            active_hdd_spindown_ac_seconds: Some(600),
            total_ram_mb: 32_768,
            available_ram_mb: 20_000,
            has_scanned_temp: true,
            scanned_temp_min_age_hours: 72,
            reclaimable_temp_count: 1,
            reclaimable_temp_bytes: 10_485_760,
        };

        let summary = synthesize_build_summary(&snapshot);
        assert_eq!(summary.archetype, BuildArchetype::MobileCreatorLaptop);

        let evaluated = build_safe_execution_plan(&snapshot, "tx-laptop-3");
        assert!(!evaluated.requires_elevation);
        let plan = evaluated
            .execution_plan
            .unwrap_or_else(|| unreachable!("checked is_some"));
        assert!(!plan.operations.contains(&ActionOp::EnableHagsForHighVramGpu));
        assert!(plan.operations.contains(&ActionOp::DisableBackgroundUwpApps));
        assert!(plan.operations.contains(&ActionOp::DisableDesktopTransparencyBlur));
    }

    #[test]
    fn scenario_e_preflight_and_file_fence_and_idempotency() {
        let mut snapshot = ryzen_x3d_creator_workstation();
        snapshot.running_processes = vec![
            r"C:\Program Files\obs-studio\bin\64bit\obs64.exe".to_string(),
            r"C:\Program Files\Live2D Cubism 5.1\CubismEditor5.exe".to_string(),
        ];
        assert!(check_preflight_processes(&snapshot.running_processes).is_blocked());
        assert_eq!(build_safe_execution_plan(&snapshot, "tx-block").execution_plan, None);

        assert!(!is_cleanup_candidate_safe(
            r"C:\Users\Creator\AppData\Local\Temp\avatar_model.cmo3.tmp",
            120,
            72,
            false
        ));
        assert!(is_cleanup_candidate_safe(
            r"C:\Users\Creator\AppData\Local\Temp\expired_installer_chunk.tmp",
            73,
            72,
            false
        ));

        let healthy = HardwareSnapshot {
            os_caption: "Windows 11 26H2".to_string(),
            cpu_model: "AMD Ryzen 9 7950X3D".to_string(),
            cpu_logical_cores: 32,
            cpu_topology: CpuTopology::AmdMultiCcdX3d,
            gpu: GpuProfile {
                name: "NVIDIA GeForce RTX 4080 SUPER".to_string(),
                vram_mb: 16_384,
                supports_hags: true,
                hags_already_enabled: true,
            },
            disks: vec![DiskProfile {
                drive_letter: 'C',
                kind: DiskKind::NvmeSsd,
                trim_disabled: false,
                total_bytes: 2_000_000_000_000,
                free_bytes: 900_000_000_000,
            }],
            on_battery: false,
            has_battery: false,
            running_processes: vec!["explorer.exe".to_string()],
            active_services: vec!["Audiosrv".to_string(), "WinDefend".to_string()],
            usb_audio_hub_ids: vec![],
            has_asio_or_usb_audio: true,
            has_wacom_or_pen_tablet: true,
            has_custom_icc_profile: true,
            obs_installed: true,
            game_dvr_background_capture_enabled: false,
            background_uwp_apps_enabled: false,
            desktop_transparency_enabled: false,
            windows_tips_enabled: false,
            start_menu_web_search_enabled: false,
            game_mode_enabled: true,
            tcp_autotuning_level: "normal".to_string(),
            mmcss_network_throttling_index: None,
            memory_disable_paging_executive_enabled: false,
            memory_large_system_cache_enabled: false,
            memory_clear_pagefile_at_shutdown_enabled: false,
            power_throttling_off_enabled: false,
            gpu_tdr_level: None,
            fso_globally_disabled: false,
            active_power_scheme_guid: Some(NATURAL_BALANCED_SCHEME_GUID.to_string()),
            active_pcie_lspm_ac: Some(0),
            active_hdd_spindown_ac_seconds: Some(0),
            total_ram_mb: 65_536,
            available_ram_mb: 48_000,
            has_scanned_temp: true,
            scanned_temp_min_age_hours: 72,
            reclaimable_temp_count: 0,
            reclaimable_temp_bytes: 0,
        };
        let ev = build_safe_execution_plan(&healthy, "tx-healthy");
        assert_eq!(ev.execution_plan, None);
        assert_eq!(evaluate_readiness(&healthy).level, ReadinessLevel::Ready);
    }

    #[test]
    fn scenario_f_quick_no_uac_and_windows_defaults_presets_filter_accurately() {
        let snapshot = ryzen_x3d_creator_workstation();
        let quick = build_filtered_execution_plan(
            &snapshot,
            "tx-quick",
            &PlanFilter {
                preset: OptimizationPreset::QuickHygieneNoUac,
                min_temp_age_hours: Some(48),
                ..PlanFilter::default()
            },
        );
        assert!(!quick.requires_elevation);
        let quick_ops = quick
            .execution_plan
            .unwrap_or_else(|| unreachable!("expected quick plan"))
            .operations;
        assert_eq!(quick_ops.len(), 7);
        assert!(quick_ops.iter().all(|op| !op.requires_elevation()));

        let win_only = build_filtered_execution_plan(
            &snapshot,
            "tx-win",
            &PlanFilter {
                preset: OptimizationPreset::WindowsDefaultsOnly,
                ..PlanFilter::default()
            },
        );
        assert!(!win_only.requires_elevation);
        let win_ops = win_only
            .execution_plan
            .unwrap_or_else(|| unreachable!("expected win plan"))
            .operations;
        assert_eq!(win_ops.len(), 5);
    }

    #[test]
    fn scenario_g_counterproductive_registry_repairs_trigger_only_when_impaired_and_fso_stays_zero_uac() {
        let mut healthy = ryzen_x3d_creator_workstation();
        healthy.game_dvr_background_capture_enabled = false;
        healthy.background_uwp_apps_enabled = false;
        healthy.desktop_transparency_enabled = false;
        healthy.windows_tips_enabled = false;
        healthy.start_menu_web_search_enabled = false;
        healthy.game_mode_enabled = true;
        healthy.tcp_autotuning_level = "normal".to_string();
        healthy.mmcss_network_throttling_index = None;
        healthy.active_power_scheme_guid = Some(NATURAL_BALANCED_SCHEME_GUID.to_string());
        healthy.active_pcie_lspm_ac = Some(0);
        healthy.active_hdd_spindown_ac_seconds = Some(0);
        healthy.usb_audio_hub_ids.clear();
        healthy.disks[0].trim_disabled = false;
        healthy.reclaimable_temp_count = 0;
        healthy.reclaimable_temp_bytes = 0;

        // Healthy defaults must NOT propose any of the 4 registry repairs.
        assert_eq!(build_safe_execution_plan(&healthy, "tx-reg-healthy").execution_plan, None);
        assert!(allow_operation(&ActionOp::RepairMemoryManagementDefaults, &healthy).is_err());
        assert!(allow_operation(&ActionOp::RepairPowerThrottlingOverride, &healthy).is_err());
        assert!(allow_operation(&ActionOp::RepairGpuTdrDisabled, &healthy).is_err());
        assert!(allow_operation(&ActionOp::RepairFullscreenOptimizations, &healthy).is_err());

        // Non-zero TdrLevel (e.g. default 3) must remain untouched.
        healthy.gpu_tdr_level = Some(3);
        assert!(allow_operation(&ActionOp::RepairGpuTdrDisabled, &healthy).is_err());

        // Inject all 4 counterproductive registry states.
        let mut impaired = healthy;
        impaired.memory_disable_paging_executive_enabled = true;
        impaired.power_throttling_off_enabled = true;
        impaired.gpu_tdr_level = Some(0);
        impaired.fso_globally_disabled = true;

        let evaluated = build_safe_execution_plan(&impaired, "tx-reg-impaired");
        assert!(evaluated.requires_elevation);
        let ops = evaluated
            .execution_plan
            .unwrap_or_else(|| unreachable!("expected repair plan"))
            .operations;
        assert_eq!(ops.len(), 4);
        assert!(ops.contains(&ActionOp::RepairMemoryManagementDefaults));
        assert!(ops.contains(&ActionOp::RepairPowerThrottlingOverride));
        assert!(ops.contains(&ActionOp::RepairGpuTdrDisabled));
        assert!(ops.contains(&ActionOp::RepairFullscreenOptimizations));

        // Zero-UAC preset must include FSO repair without requiring elevation.
        let quick = build_filtered_execution_plan(
            &impaired,
            "tx-reg-fso-only",
            &PlanFilter {
                preset: OptimizationPreset::QuickHygieneNoUac,
                ..PlanFilter::default()
            },
        );
        assert!(!quick.requires_elevation);
        let quick_ops = quick
            .execution_plan
            .unwrap_or_else(|| unreachable!("expected FSO quick plan"))
            .operations;
        assert_eq!(quick_ops, vec![ActionOp::RepairFullscreenOptimizations]);
    }
}
