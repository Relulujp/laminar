//! Four-layer creator safety fence protecting active production processes,
//! hardware/tablet/color/audio Windows services, creative project extensions,
//! application profile/login/plugin directories, and Windows Security non-interference.

use ipc_contract::{ActionOp, CleanupDisposition, SafePowerProfile};
use serde::{Deserialize, Serialize};

use crate::hardware_match::{
    CpuTopology, DiskKind, HardwareSnapshot, is_gpu_tdr_disabled, is_hdd_spindown_already_optimal,
    is_memory_management_impaired, is_mmcss_throttling_impaired, is_power_profile_already_optimal,
    is_tcp_autotuning_impaired, is_tcp_autotuning_unknown,
};

/// Minimum GPU VRAM (12 GiB = 12,288 MiB) required before enabling HAGS safely
/// alongside OBS/VTuber/3D concurrent GPU workloads.
pub const MIN_HAGS_SAFE_VRAM_MB: u64 = 12_288;

/// Minimum cleanup age floor (24 hours) preventing removal of active session scratch data.
pub const MIN_SAFE_TEMP_AGE_HOURS: u32 = 24;

/// Layer 1: Active creator processes that block maintenance execution until closed.
pub const PROTECTED_RUNNING_PROCESSES: &[&str] = &[
    "obs64.exe",
    "streamlabs obs.exe",
    "vtube studio.exe",
    "warudo.exe",
    "vmagicmirror.exe",
    "animazedesktop.exe",
    "clipstudiopaint.exe",
    "clipstudio.exe",
    "photoshop.exe",
    "illustrator.exe",
    "afterfx.exe",
    "adobe premiere pro.exe",
    "audition.exe",
    "resolve.exe",
    "blender.exe",
    "unity.exe",
    "live2d_cubism.exe",
    "cubismeditor5.exe",
    "cubismeditor4.exe",
    "sai2.exe",
    "krita.exe",
    "cubase13.exe",
    "cubase14.exe",
    "studio one.exe",
    "reaper.exe",
    "fl64.exe",
    "ableton live 12 suite.exe",
    "ableton live 11 suite.exe",
    "voicemeeter.exe",
    "voicemeeterpro.exe",
    "voicemeeter8x64.exe",
    "wavelink.exe",
    "syncroom.exe",
];

/// Layer 2: Pen tablet, ICC color management, font cache, DRM/iLok, cloud sync,
/// ASIO/MMCSS audio, and Windows Defender / Security services that are never touched.
pub const PROTECTED_SERVICES: &[&str] = &[
    "WTabletServicePro",
    "WTService",
    "PentabletService",
    "HuionTablet",
    "TabletInputService",
    "WcsPlugInService",
    "FontCache",
    "AGSService",
    "PaceLicenseDServices",
    "Audiosrv",
    "AudioEndpointBuilder",
    "MMCSS",
    "WaveLinkSE",
    "WinDefend",
    "SecurityHealthService",
    "mpssvc",
];

/// Layer 3: Creative project, illustration, rig, timeline, DAW, and lossless audio extensions.
pub const PROTECTED_CREATOR_EXTENSIONS: &[&str] = &[
    "clip", "lip", "cmc", "psd", "psb", "ai", "prproj", "aep", "blend", "blend1", "kra", "sai2",
    "live2d", "cmo3", "can3", "als", "cpr", "rpp", "flp", "wav", "flac", "icc", "icm",
];

/// Layer 4: Application data, brush/material libraries, VST3 plugins, and browser session paths.
pub const PROTECTED_PATH_SEGMENTS: &[&str] = &[
    "obs-studio",
    "celsys",
    "celsysuserdata",
    "adobe",
    "blender foundation",
    "live2d",
    "vst3",
    "steinberg",
    "vtube studio",
    "elgato",
    "vb-audio",
    "wacom",
    "cookies",
    "local storage",
    "indexeddb",
];

/// Critical OS directories that are never valid temporary cleanup candidates.
const PROTECTED_SYSTEM_SEGMENTS: &[&str] = &[
    "system32",
    "syswow64",
    "program files",
    "program files (x86)",
    "winsxs",
];

/// Structured UI badge summarizing an active creator or security protection boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionBadge {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub targets: String,
    pub description: String,
}

/// Outcome of checking running processes against [`PROTECTED_RUNNING_PROCESSES`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreflightStatus {
    Clear,
    Blocked { running_creator_apps: Vec<String> },
}

impl PreflightStatus {
    #[must_use]
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked { .. })
    }

    #[must_use]
    pub fn blocking_apps(&self) -> &[String] {
        match self {
            Self::Clear => &[],
            Self::Blocked {
                running_creator_apps,
            } => running_creator_apps,
        }
    }
}

/// Checks running executable names or full paths against [`PROTECTED_RUNNING_PROCESSES`].
#[must_use]
pub fn check_preflight_processes<S: AsRef<str>>(running_processes: &[S]) -> PreflightStatus {
    let mut detected = Vec::new();
    for entry in running_processes {
        let raw = entry.as_ref().trim();
        if raw.is_empty() {
            continue;
        }
        let basename = raw.rsplit(['\\', '/']).next().unwrap_or(raw).trim();
        let lowered = basename.to_ascii_lowercase();
        if PROTECTED_RUNNING_PROCESSES.contains(&lowered.as_str())
            && !detected
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(basename))
        {
            detected.push(basename.to_string());
        }
    }

    if detected.is_empty() {
        PreflightStatus::Clear
    } else {
        PreflightStatus::Blocked {
            running_creator_apps: detected,
        }
    }
}

/// Returns `true` when `service_name` belongs to [`PROTECTED_SERVICES`].
#[must_use]
pub fn is_service_protected(service_name: &str) -> bool {
    let candidate = service_name.trim();
    PROTECTED_SERVICES
        .iter()
        .any(|protected| protected.eq_ignore_ascii_case(candidate))
}

/// Classifies a candidate temporary file under the 4-layer Creator Fence, returning
/// [`CleanupDisposition::SafeToRecycle`] or the exact rule ID that protected the file.
#[must_use]
pub fn classify_cleanup_candidate(
    path_str: &str,
    age_hours: u32,
    min_age_hours: u32,
    is_locked: bool,
) -> CleanupDisposition {
    if is_locked {
        return CleanupDisposition::Protected {
            rule: "LOCKED_ACTIVE_FILE".to_string(),
        };
    }
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        return CleanupDisposition::Protected {
            rule: "INVALID_EMPTY_PATH".to_string(),
        };
    }

    let normalized_lower = trimmed.replace('\\', "/").to_ascii_lowercase();
    let segments: Vec<&str> = normalized_lower
        .split('/')
        .map(str::trim)
        .filter(|seg| !seg.is_empty())
        .collect();
    if segments.is_empty() {
        return CleanupDisposition::Protected {
            rule: "INVALID_EMPTY_PATH".to_string(),
        };
    }

    for segment in &segments {
        if *segment == ".." {
            return CleanupDisposition::Protected {
                rule: "PATH_TRAVERSAL_GUARD".to_string(),
            };
        }
        if PROTECTED_SYSTEM_SEGMENTS.contains(segment) {
            return CleanupDisposition::Protected {
                rule: "PROTECTED_SYSTEM_PATH".to_string(),
            };
        }
        for protected_seg in PROTECTED_PATH_SEGMENTS {
            if *segment == *protected_seg || segment.contains(protected_seg) {
                return CleanupDisposition::Protected {
                    rule: "PROTECTED_CREATOR_APP_DIR".to_string(),
                };
            }
        }
    }

    let Some(filename) = segments.last().copied() else {
        return CleanupDisposition::Protected {
            rule: "INVALID_EMPTY_PATH".to_string(),
        };
    };

    let parts: Vec<&str> = filename.split('.').collect();
    if parts.len() < 2 || parts[0].is_empty() {
        return CleanupDisposition::Protected {
            rule: "NO_EXTENSION_SAFETY_SKIP".to_string(),
        };
    }
    for token in &parts[1..] {
        if PROTECTED_CREATOR_EXTENSIONS.contains(token) {
            return CleanupDisposition::Protected {
                rule: "PROTECTED_CREATOR_EXTENSION".to_string(),
            };
        }
    }

    let effective_min_age = min_age_hours.max(MIN_SAFE_TEMP_AGE_HOURS);
    if min_age_hours < MIN_SAFE_TEMP_AGE_HOURS || age_hours < effective_min_age {
        return CleanupDisposition::Protected {
            rule: "RECENT_SESSION_SCRATCH".to_string(),
        };
    }

    CleanupDisposition::SafeToRecycle
}

/// Evaluates whether a candidate temporary file is safe to recycle.
#[must_use]
pub fn is_cleanup_candidate_safe(
    path_str: &str,
    age_hours: u32,
    min_age_hours: u32,
    is_locked: bool,
) -> bool {
    classify_cleanup_candidate(path_str, age_hours, min_age_hours, is_locked)
        == CleanupDisposition::SafeToRecycle
}

/// Synthesizes UI [`ProtectionBadge`] records reflecting Windows Security harmony,
/// natural CPU boost policy, and detected creator peripherals.
#[must_use]
pub fn synthesize_protection_badges(snapshot: &HardwareSnapshot) -> Vec<ProtectionBadge> {
    let mut badges = vec![
        ProtectionBadge {
            id: "security_harmony".to_string(),
            rule_id: "PROTECT_WINDOWS_SECURITY_HARMONY".to_string(),
            title: "Windows セキュリティ・Defender 非干渉保証".to_string(),
            targets: "Microsoft Defender, SmartScreen, メモリ整合性(HVCI), Policies領域, UCPD保護領域".to_string(),
            description: "セキュリティ機能やグループポリシー領域には一切触れず、PowerShell隠し実行も行わず、Windows公式APIとエクスプローラーのごみ箱機能のみを使用する。".to_string(),
        },
        ProtectionBadge {
            id: "natural_boost".to_string(),
            rule_id: "PROTECT_NATURAL_BALANCED_BOOST".to_string(),
            title: "無意味な高パフォーマンス固定を排除".to_string(),
            targets: "CPPC2 / Speed Shift 自動ブースト, アイドル省電力 C-State".to_string(),
            description: "待機時の発熱と騒音が増えるだけの『高パフォーマンス・究極のパフォーマンス』固定を避け、標準バランスからCPU本来の自動ブーストを引き出す。".to_string(),
        },
    ];

    match snapshot.cpu_topology {
        CpuTopology::AmdMultiCcdX3d => badges.push(ProtectionBadge {
            id: "x3d".to_string(),
            rule_id: "PROTECT_X3D_CORE_PARKING".to_string(),
            title: "3D V-Cache コアパーキング保護".to_string(),
            targets: "AMD 3D V-Cache Optimizer, Xbox Game Bar 本体, Game Mode".to_string(),
            description: "非V-Cache CCDへのスレッド漏出を防ぐためコアパーキングとGame Bar本体を維持し、裏録画だけを止める。".to_string(),
        }),
        CpuTopology::IntelHybridPe => badges.push(ProtectionBadge {
            id: "thread_director".to_string(),
            rule_id: "PROTECT_THREAD_DIRECTOR".to_string(),
            title: "Intel Thread Director (P/Eコア) 保護".to_string(),
            targets: "Heterogeneous Scheduler Policy, P/E Core QoS".to_string(),
            description: "裏の処理をEコアへ逃がすWindows標準スケジューラを活かし、Pコアを前景アプリへ集中させる。".to_string(),
        }),
        CpuTopology::HomogeneousDesktop => {}
    }

    if snapshot.on_battery || snapshot.has_battery {
        badges.push(ProtectionBadge {
            id: "battery".to_string(),
            rule_id: "PROTECT_LAPTOP_DC_THERMAL".to_string(),
            title: "ノートPC バッテリー・発熱保護".to_string(),
            targets: "DC Power Settings, Modern Standby (S0ix)".to_string(),
            description: "モバイル筐体の高温化とバッテリー急減を防ぐため、バッテリー駆動時はAC向け省電力解除をすべて自動スキップする。".to_string(),
        });
    }

    if snapshot.has_wacom_or_pen_tablet {
        badges.push(ProtectionBadge {
            id: "tablet".to_string(),
            rule_id: "PROTECT_TABLET_AND_INK".to_string(),
            title: "液タブ・ペン入力ドライバ保護".to_string(),
            targets: "WTabletServicePro, PentabletService, HuionTablet, TabletInputService".to_string(),
            description: "ペンタブレット常駐ドライバと筆圧サービスを保護し、描画中の筆圧切れを防ぐ。".to_string(),
        });
    }

    if snapshot.has_asio_or_usb_audio {
        badges.push(ProtectionBadge {
            id: "asio".to_string(),
            rule_id: "PROTECT_ASIO_VIRTUAL_AUDIO".to_string(),
            title: "ASIO・音響ルーティング保護".to_string(),
            targets: "Audiosrv, MMCSS, ASIO Drivers, VoiceMeeter, VB-CABLE, WaveLink".to_string(),
            description: "音声サービスと仮想ミキサーを維持したまま、対象USB音響機器の省電力瞬断のみを防ぐ。".to_string(),
        });
    }

    if snapshot.has_custom_icc_profile {
        badges.push(ProtectionBadge {
            id: "icc".to_string(),
            rule_id: "PROTECT_ICC_COLOR_SYSTEM".to_string(),
            title: "モニター色管理 (ICC・フォント) 保護".to_string(),
            targets: "WcsPlugInService, FontCache, ClearType, Display ICC Profile".to_string(),
            description: "文字の滑らかさ（ClearType）やモニターの色プロファイル、フォントキャッシュには一切手を加えない。".to_string(),
        });
    }

    badges.push(ProtectionBadge {
        id: "assets".to_string(),
        rule_id: "PROTECT_CREATOR_STORAGE_AND_AUTH".to_string(),
        title: "制作ファイル・ログイン状態の永久保護".to_string(),
        targets: "obs-studio, CELSYS, Live2D, Adobe, Blender, VST3, Browser Cookies, .clip/.cmo3/.psd/.blend".to_string(),
        description: "制作データ、ブラシ設定、配信ソフトのシーン、ブラウザのログインCookieはお掃除対象から永久に除外する。".to_string(),
    });

    badges
}

/// Final safety veto gate deciding whether an [`ActionOp`] is safe and necessary for `snapshot`.
///
/// # Errors
/// Returns `Err(reason)` explaining why the operation was vetoed or skipped when not applicable.
#[allow(clippy::too_many_lines)]
pub fn allow_operation(op: &ActionOp, snapshot: &HardwareSnapshot) -> Result<(), String> {
    if let Err(err) = op.validate() {
        return Err(format!("invalid operation parameters: {err}"));
    }

    match op {
        ActionOp::ApplyPowerProfile { profile } => {
            if snapshot.on_battery && *profile != SafePowerProfile::BatterySafeCreator {
                return Err(format!(
                    "power profile {profile:?} vetoed while running on battery power"
                ));
            }
            if !snapshot.on_battery {
                match (snapshot.cpu_topology, profile) {
                    (
                        CpuTopology::AmdMultiCcdX3d,
                        SafePowerProfile::DesktopBalancedNatural
                        | SafePowerProfile::HybridBalancedNatural,
                    ) => {
                        return Err(
                            "power profile vetoed on AMD Multi-CCD X3D CPU to preserve 3D V-Cache CCD core parking"
                                .to_string(),
                        );
                    }
                    (
                        CpuTopology::IntelHybridPe,
                        SafePowerProfile::DesktopBalancedNatural
                        | SafePowerProfile::X3dBalancedKeepParking,
                    ) => {
                        return Err(
                            "power profile vetoed on Intel Hybrid P/E CPU to preserve Thread Director scheduling"
                                .to_string(),
                        );
                    }
                    (
                        CpuTopology::HomogeneousDesktop,
                        SafePowerProfile::X3dBalancedKeepParking
                        | SafePowerProfile::HybridBalancedNatural,
                    ) => {
                        return Err(
                            "topology-specific hybrid/X3D profile vetoed on homogeneous desktop CPU"
                                .to_string(),
                        );
                    }
                    _ => {}
                }
            }
            if is_power_profile_already_optimal(snapshot, *profile) {
                return Err(
                    "active power scheme GUID (Balanced) and PCIe Link State Power Management are already optimal"
                        .to_string(),
                );
            }
            Ok(())
        }

        ActionOp::DisableGameDvrBackgroundCaptureOnly => {
            if !snapshot.game_dvr_background_capture_enabled {
                return Err("Game DVR background capture is already disabled".to_string());
            }
            Ok(())
        }

        ActionOp::DisableBackgroundUwpApps => {
            if !snapshot.background_uwp_apps_enabled {
                return Err("Background UWP apps are already disabled".to_string());
            }
            Ok(())
        }

        ActionOp::DisableDesktopTransparencyBlur => {
            if !snapshot.desktop_transparency_enabled {
                return Err("Desktop transparency blur is already disabled".to_string());
            }
            Ok(())
        }

        ActionOp::DisableWindowsTipsAndSuggestions => {
            if !snapshot.windows_tips_enabled {
                return Err("Windows tips and suggestions are already disabled".to_string());
            }
            Ok(())
        }

        ActionOp::DisableStartMenuWebSearch => {
            if !snapshot.start_menu_web_search_enabled {
                return Err("Start menu Bing web search is already disabled".to_string());
            }
            Ok(())
        }

        ActionOp::EnsureWindowsGameModeEnabled => {
            if snapshot.game_mode_enabled {
                return Err("Windows Game Mode is already enabled".to_string());
            }
            Ok(())
        }

        ActionOp::EnableHagsForHighVramGpu => {
            if snapshot.on_battery {
                return Err("バッテリー駆動中のため、消費電力が増えやすいGPU描画スケジューリング（HAGS）変更を見送った。".to_string());
            }
            if !snapshot.gpu.supports_hags {
                return Err(format!(
                    "GPU '{}' driver does not report WDDM HAGS support",
                    snapshot.gpu.name
                ));
            }
            if snapshot.gpu.hags_already_enabled {
                return Err("HAGS is already enabled on this GPU".to_string());
            }
            if snapshot.gpu.vram_mb < MIN_HAGS_SAFE_VRAM_MB {
                return Err(format!(
                    "{}（VRAM {} MiB）はゲームや配信ソフト併用時のVRAM不足を防ぐ安全基準（{} MiB以上）に満たないため、HAGS強制オンを行わず保護した。",
                    snapshot.gpu.name, snapshot.gpu.vram_mb, MIN_HAGS_SAFE_VRAM_MB
                ));
            }
            Ok(())
        }

        ActionOp::DisableUsbSelectiveSuspendOnAudioHub { hub_instance_id } => {
            if snapshot.on_battery {
                return Err(
                    "バッテリー駆動中のため、USB機器の省電力維持を優先して変更を見送った。"
                        .to_string(),
                );
            }
            let verified = snapshot
                .usb_audio_hub_ids
                .iter()
                .any(|known| known.eq_ignore_ascii_case(hub_instance_id));
            if !verified {
                return Err(format!(
                    "USB device instance '{hub_instance_id}' is already configured or not a verified external audio/pen-tablet device"
                ));
            }
            Ok(())
        }

        ActionOp::RepairSsdTrim { drive_letter } => {
            let Some(disk) = snapshot
                .disks
                .iter()
                .find(|d| d.drive_letter.eq_ignore_ascii_case(drive_letter))
            else {
                return Err(format!("drive {drive_letter}: not present in hardware snapshot"));
            };
            match disk.kind {
                DiskKind::NvmeSsd | DiskKind::SataSsd => {
                    if !disk.trim_disabled {
                        return Err(format!(
                            "SSD TRIM is already enabled on drive {drive_letter}:"
                        ));
                    }
                    Ok(())
                }
                DiskKind::SpinningHdd => Err(format!(
                    "RepairSsdTrim vetoed on spinning HDD drive {drive_letter}:"
                )),
            }
        }

        ActionOp::ExtendHddSpinDownTimeout { minutes } => {
            if snapshot.on_battery {
                return Err(
                    "バッテリー駆動中のため、HDDスリープ待機時間の延長を見送った。"
                        .to_string(),
                );
            }
            if !(15..=120).contains(minutes) {
                return Err(format!(
                    "HDD spin-down timeout {minutes} minutes is outside creator range 15..=120"
                ));
            }
            let has_hdd = snapshot
                .disks
                .iter()
                .any(|d| d.kind == DiskKind::SpinningHdd);
            if !has_hdd {
                return Err("no spinning HDD detected in system".to_string());
            }
            if is_hdd_spindown_already_optimal(snapshot, *minutes) {
                return Err(
                    "AC HDD spin-down timeout is already disabled (0 = never) or >= target threshold"
                        .to_string(),
                );
            }
            Ok(())
        }

        ActionOp::SetMultimediaNetworkThrottling { throttling_index } => {
            if snapshot.on_battery {
                return Err(
                    "MMCSS network throttling override vetoed while running on battery power"
                        .to_string(),
                );
            }
            if *throttling_index == u32::MAX && snapshot.has_asio_or_usb_audio {
                return Err(
                    "disabling MMCSS throttling (0xFFFFFFFF) vetoed to protect real-time ASIO/USB audio scheduling"
                        .to_string(),
                );
            }
            if !(10..=70).contains(throttling_index) {
                return Err(format!(
                    "MMCSS network throttling index {throttling_index} is outside safe creator repair range 10..=70"
                ));
            }
            if !is_mmcss_throttling_impaired(snapshot.mmcss_network_throttling_index) {
                return Err(
                    "MMCSS NetworkThrottlingIndex is unmodified or already within healthy range (10..=70)"
                        .to_string(),
                );
            }
            Ok(())
        }

        ActionOp::RepairTcpAutoTuningToNormal => {
            if snapshot
                .tcp_autotuning_level
                .trim()
                .eq_ignore_ascii_case("normal")
            {
                return Err("TCP Receive Window Auto-Tuning is already set to normal".to_string());
            }
            if is_tcp_autotuning_unknown(&snapshot.tcp_autotuning_level) {
                return Err(
                    "TCP Receive Window Auto-Tuning state is unknown; refusing blind mutation without a verified rollback baseline"
                        .to_string(),
                );
            }
            if !is_tcp_autotuning_impaired(&snapshot.tcp_autotuning_level) {
                return Err(format!(
                    "TCP Receive Window Auto-Tuning level '{}' is not an impaired state requiring repair",
                    snapshot.tcp_autotuning_level.trim()
                ));
            }
            Ok(())
        }

        ActionOp::RepairMemoryManagementDefaults => {
            if !is_memory_management_impaired(snapshot) {
                return Err(
                    "Memory Management registry flags are already at Windows defaults".to_string(),
                );
            }
            Ok(())
        }

        ActionOp::RepairPowerThrottlingOverride => {
            if !snapshot.power_throttling_off_enabled {
                return Err(
                    "PowerThrottlingOff override is not active; Windows scheduler throttling is healthy"
                        .to_string(),
                );
            }
            Ok(())
        }

        ActionOp::RepairGpuTdrDisabled => {
            if !is_gpu_tdr_disabled(snapshot.gpu_tdr_level) {
                return Err(
                    "GPU Timeout Detection and Recovery (TDR) is not disabled (TdrLevel != 0)"
                        .to_string(),
                );
            }
            Ok(())
        }

        ActionOp::RepairFullscreenOptimizations => {
            if !snapshot.fso_globally_disabled {
                return Err(
                    "Fullscreen Optimizations are not globally disabled in GameConfigStore"
                        .to_string(),
                );
            }
            Ok(())
        }

        ActionOp::CleanExpiredSafeTemp { min_age_hours } => {
            if *min_age_hours < MIN_SAFE_TEMP_AGE_HOURS {
                return Err(format!(
                    "temp cleanup minimum age {min_age_hours}h is below {MIN_SAFE_TEMP_AGE_HOURS}h safety floor"
                ));
            }
            if snapshot.is_temp_confirmed_empty_for_age(*min_age_hours) {
                return Err("no expired unlocked temporary files require cleanup".to_string());
            }
            Ok(())
        }
    }
}
