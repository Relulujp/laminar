//! Hardware topology matching, beginner-friendly PC build classification,
//! natural Balanced boost tuning, Windows default bottleneck disablers,
//! and pre-session readiness assessment.

use ipc_contract::{
    ActionCategory, ActionOp, ExecutionPlan, OptimizationPreset, PROTOCOL_VERSION,
    SafePowerProfile,
};
use serde::{Deserialize, Serialize};

use crate::creator_fence::{
    MIN_HAGS_SAFE_VRAM_MB, MIN_SAFE_TEMP_AGE_HOURS, PreflightStatus, allow_operation,
    check_preflight_processes,
};

/// Default safe temp age threshold (72 hours) for expired scratch cleanup.
pub const DEFAULT_SAFE_TEMP_MIN_AGE_HOURS: u32 = 72;

/// Balanced MMCSS network throttling index (30 packets/ms) used strictly to repair
/// systems damaged by aggressive third-party tweakers (`0xFFFFFFFF` or `< 10` / `> 70`).
pub const DEFAULT_CREATOR_MMCSS_THROTTLING_INDEX: u32 = 30;

/// Default HDD spin-down timeout (30 minutes) preventing timeline scrubbing stalls on AC power.
pub const DEFAULT_HDD_SPINDOWN_MINUTES: u32 = 30;

/// Low scratch/recording disk free-space warning threshold (20 GiB).
pub const LOW_DISK_FREE_WARNING_BYTES: u64 = 20 * 1024 * 1024 * 1024;

const fn default_true() -> bool {
    true
}

/// Detected CPU core topology determining scheduler-safe natural power profile selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CpuTopology {
    IntelHybridPe,
    AmdMultiCcdX3d,
    HomogeneousDesktop,
}

/// GPU capability and VRAM profile probed from WDDM/DXGI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuProfile {
    pub name: String,
    pub vram_mb: u64,
    pub supports_hags: bool,
    pub hags_already_enabled: bool,
}

/// Physical storage media classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiskKind {
    NvmeSsd,
    SataSsd,
    SpinningHdd,
}

impl DiskKind {
    #[must_use]
    pub const fn label_ja(self) -> &'static str {
        match self {
            Self::NvmeSsd => "NVMe SSD",
            Self::SataSsd => "SATA SSD",
            Self::SpinningHdd => "HDD",
        }
    }
}

/// Per-volume storage health, capacity, and TRIM state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskProfile {
    pub drive_letter: char,
    pub kind: DiskKind,
    pub trim_disabled: bool,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default)]
    pub free_bytes: u64,
}

/// High-level PC build classification presented in plain Japanese so any user
/// immediately understands their hardware and why specific natural optimizations were chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildArchetype {
    AmdX3dCreatorRig,
    IntelHybridHighVramRig,
    IntelHybridBalancedRig,
    DesktopHighVramRig,
    DesktopBalancedRig,
    MobileCreatorLaptop,
}

impl BuildArchetype {
    #[must_use]
    pub const fn label_ja(self) -> &'static str {
        match self {
            Self::AmdX3dCreatorRig => "AMD 3D V-Cache 配信・ゲーム向けデスクトップ",
            Self::IntelHybridHighVramRig => "Intel P/Eコア + 大容量GPU 制作・ゲームPC",
            Self::IntelHybridBalancedRig => "Intel P/Eコア バランス型デスクトップ (GPUメモリ保護)",
            Self::DesktopHighVramRig => "大容量GPU搭載 ハイエンド制作・ゲームPC",
            Self::DesktopBalancedRig => "標準デスクトップPC (GPUメモリ保護・自然ブースト)",
            Self::MobileCreatorLaptop => "発熱・バッテリー保護 ノートPC",
        }
    }
}

/// At-a-glance plain-Japanese PC build summary and pillar counts shared by CLI and GUI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcBuildSummary {
    pub archetype: BuildArchetype,
    pub headline_ja: String,
    pub os_line_ja: String,
    pub cpu_line_ja: String,
    pub gpu_line_ja: String,
    pub memory_storage_line_ja: String,
    pub peripherals_line_ja: String,
    pub natural_policy_ja: String,
    pub security_note_ja: String,
    pub cleanup_action_count: usize,
    pub windows_default_action_count: usize,
    pub natural_build_action_count: usize,
    pub zero_uac_action_count: usize,
}

/// Immutable point-in-time hardware, peripheral, Windows settings, memory, storage, and process snapshot.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareSnapshot {
    #[serde(default)]
    pub os_caption: String,
    pub cpu_model: String,
    #[serde(default)]
    pub cpu_logical_cores: u32,
    pub cpu_topology: CpuTopology,
    pub gpu: GpuProfile,
    pub disks: Vec<DiskProfile>,
    pub on_battery: bool,
    pub has_battery: bool,
    pub running_processes: Vec<String>,
    pub active_services: Vec<String>,
    pub usb_audio_hub_ids: Vec<String>,
    pub has_asio_or_usb_audio: bool,
    pub has_wacom_or_pen_tablet: bool,
    pub has_custom_icc_profile: bool,
    pub obs_installed: bool,
    pub game_dvr_background_capture_enabled: bool,
    #[serde(default)]
    pub background_uwp_apps_enabled: bool,
    #[serde(default)]
    pub desktop_transparency_enabled: bool,
    #[serde(default)]
    pub windows_tips_enabled: bool,
    #[serde(default)]
    pub start_menu_web_search_enabled: bool,
    #[serde(default = "default_true")]
    pub game_mode_enabled: bool,
    pub tcp_autotuning_level: String,
    /// Probed `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\NetworkThrottlingIndex`.
    /// `None` indicates the unmodified Windows default (`10` packets/ms).
    #[serde(default)]
    pub mmcss_network_throttling_index: Option<u32>,
    /// `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\DisablePagingExecutive != 0`.
    #[serde(default)]
    pub memory_disable_paging_executive_enabled: bool,
    /// `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\LargeSystemCache != 0`.
    #[serde(default)]
    pub memory_large_system_cache_enabled: bool,
    /// `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\ClearPageFileAtShutdown != 0`.
    #[serde(default)]
    pub memory_clear_pagefile_at_shutdown_enabled: bool,
    /// `HKLM\SYSTEM\CurrentControlSet\Control\Power\PowerThrottling\PowerThrottlingOff != 0`.
    #[serde(default)]
    pub power_throttling_off_enabled: bool,
    /// Probed `HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\TdrLevel`.
    /// `None` indicates unmodified Windows default (`3` = `TdrLevelRecover`). `Some(0)` disables GPU recovery.
    #[serde(default)]
    pub gpu_tdr_level: Option<u32>,
    /// `HKCU\System\GameConfigStore` global Fullscreen Optimizations disable (`GameDVR_FSEBehaviorMode == 2`
    /// or `GameDVR_DXGIHonorFSEWindowsCompatible == 1`).
    #[serde(default)]
    pub fso_globally_disabled: bool,
    /// Currently active Windows power scheme GUID when probed.
    #[serde(default)]
    pub active_power_scheme_guid: Option<String>,
    /// AC `PCIe` Link State Power Management index on the active/target scheme (`0` = Off).
    #[serde(default)]
    pub active_pcie_lspm_ac: Option<u32>,
    /// AC hard disk idle power-down timeout in seconds (`0` = Never turn off).
    #[serde(default)]
    pub active_hdd_spindown_ac_seconds: Option<u32>,
    /// Total installed physical RAM in MiB (`0` when unprobed).
    #[serde(default)]
    pub total_ram_mb: u64,
    /// Currently available physical RAM in MiB (`0` when unprobed).
    #[serde(default)]
    pub available_ram_mb: u64,
    /// Whether `reclaimable_temp_count` reflects a completed temp directory scan.
    #[serde(default)]
    pub has_scanned_temp: bool,
    /// Minimum age threshold (in hours) used when `reclaimable_temp_count` was probed (`0` = default 72h).
    #[serde(default)]
    pub scanned_temp_min_age_hours: u32,
    /// Number of safe expired temporary files discovered during scan.
    #[serde(default)]
    pub reclaimable_temp_count: usize,
    /// Total bytes reclaimable by moving expired safe temp files to the Recycle Bin.
    #[serde(default)]
    pub reclaimable_temp_bytes: u64,
}

impl HardwareSnapshot {
    /// Returns `true` when a completed temp scan proves zero reclaimable files exist at or above
    /// `requested_min_age_hours`.
    #[must_use]
    pub const fn is_temp_confirmed_empty_for_age(&self, requested_min_age_hours: u32) -> bool {
        if !self.has_scanned_temp || self.reclaimable_temp_count > 0 {
            return false;
        }
        let scanned_floor = if self.scanned_temp_min_age_hours == 0 {
            DEFAULT_SAFE_TEMP_MIN_AGE_HOURS
        } else {
            self.scanned_temp_min_age_hours
        };
        requested_min_age_hours >= scanned_floor
    }
}

/// Optional user-selected filtering rules applied when constructing an [`EvaluatedPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PlanFilter {
    #[serde(default)]
    pub preset: OptimizationPreset,
    /// Optional whitelist of action `short_key()` or `selection_id()` tokens.
    #[serde(default)]
    pub only_keys: Vec<String>,
    /// Optional blacklist of action `short_key()` or `selection_id()` tokens.
    #[serde(default)]
    pub skip_keys: Vec<String>,
    /// Optional override for `CleanExpiredSafeTemp` minimum age in hours (`>= 24`).
    #[serde(default)]
    pub min_temp_age_hours: Option<u32>,
}

impl PlanFilter {
    /// Returns `true` when `op` passes preset, `--only`, and `--skip` filters.
    #[must_use]
    pub fn matches(&self, op: &ActionOp) -> bool {
        if !self.preset.includes_op(op) {
            return false;
        }
        let short = op.short_key();
        let sel_id = op.selection_id();

        if !self.only_keys.is_empty() {
            let allowed = self.only_keys.iter().any(|k| {
                let t = k.trim();
                t.eq_ignore_ascii_case(short) || t.eq_ignore_ascii_case(&sel_id)
            });
            if !allowed {
                return false;
            }
        }

        let skipped = self.skip_keys.iter().any(|k| {
            let t = k.trim();
            t.eq_ignore_ascii_case(short) || t.eq_ignore_ascii_case(&sel_id)
        });
        !skipped
    }
}

/// Result of evaluating a [`HardwareSnapshot`] through proposal and creator safety vetoes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluatedPlan {
    pub preflight: PreflightStatus,
    pub execution_plan: Option<ExecutionPlan>,
    pub skipped_reasons: Vec<String>,
    /// Whether executing `execution_plan` requires UAC Administrator elevation.
    #[serde(default)]
    pub requires_elevation: bool,
}

/// Overall creator pre-session readiness classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessLevel {
    Ready,
    ActionRecommended,
    BlockedByCreatorApps,
}

/// Severity of a single pre-session readiness advisory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisorySeverity {
    Healthy,
    Notice,
    Warning,
}

/// Concrete diagnostic advisory surfaced before streaming, recording, or rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessAdvisory {
    pub code: String,
    pub severity: AdvisorySeverity,
    pub message: String,
}

/// Pre-session readiness summary combining OS config health, disk headroom, RAM pressure, and preflight state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessReport {
    pub level: ReadinessLevel,
    pub actionable_count: usize,
    pub requires_elevation: bool,
    pub advisories: Vec<ReadinessAdvisory>,
}

/// Classifies the scanned PC into an easy-to-understand [`BuildArchetype`].
#[must_use]
pub const fn classify_build_archetype(snapshot: &HardwareSnapshot) -> BuildArchetype {
    if snapshot.on_battery || snapshot.has_battery {
        return BuildArchetype::MobileCreatorLaptop;
    }
    let high_vram = snapshot.gpu.vram_mb >= MIN_HAGS_SAFE_VRAM_MB;
    match (snapshot.cpu_topology, high_vram) {
        (CpuTopology::AmdMultiCcdX3d, _) => BuildArchetype::AmdX3dCreatorRig,
        (CpuTopology::IntelHybridPe, true) => BuildArchetype::IntelHybridHighVramRig,
        (CpuTopology::IntelHybridPe, false) => BuildArchetype::IntelHybridBalancedRig,
        (CpuTopology::HomogeneousDesktop, true) => BuildArchetype::DesktopHighVramRig,
        (CpuTopology::HomogeneousDesktop, false) => BuildArchetype::DesktopBalancedRig,
    }
}

/// Synthesizes a beginner-readable [`PcBuildSummary`] explaining the detected PC build
/// and its matched natural optimization strategy.
#[allow(clippy::cast_precision_loss)]
#[must_use]
pub fn synthesize_build_summary(snapshot: &HardwareSnapshot) -> PcBuildSummary {
    let archetype = classify_build_archetype(snapshot);
    let summary_filter = PlanFilter {
        min_temp_age_hours: if snapshot.scanned_temp_min_age_hours >= MIN_SAFE_TEMP_AGE_HOURS {
            Some(snapshot.scanned_temp_min_age_hours)
        } else {
            None
        },
        ..PlanFilter::default()
    };
    let eval = build_filtered_execution_plan(snapshot, "tx-build-summary", &summary_filter);
    let ops = eval
        .execution_plan
        .as_ref()
        .map_or(&[][..], |p| p.operations.as_slice());

    let cleanup_action_count = ops
        .iter()
        .filter(|op| op.category() == ActionCategory::Cleanup)
        .count();
    let windows_default_action_count = ops
        .iter()
        .filter(|op| op.category() == ActionCategory::WindowsDefaults)
        .count();
    let natural_build_action_count = ops
        .iter()
        .filter(|op| op.category() == ActionCategory::NaturalBuildTune)
        .count();
    let zero_uac_action_count = ops.iter().filter(|op| !op.requires_elevation()).count();

    let os_line_ja = if snapshot.os_caption.trim().is_empty() {
        "Windows 10 / 11 (x86_64)".to_string()
    } else {
        snapshot.os_caption.clone()
    };

    let topo_ja = match snapshot.cpu_topology {
        CpuTopology::AmdMultiCcdX3d => "3D V-Cache 構成",
        CpuTopology::IntelHybridPe => "Pコア + Eコア ハイブリッド構成",
        CpuTopology::HomogeneousDesktop => "均一コア構成",
    };
    let core_note = if snapshot.cpu_logical_cores > 0 {
        format!(" / {}スレッド", snapshot.cpu_logical_cores)
    } else {
        String::new()
    };
    let cpu_line_ja = format!("{} ({}{})", snapshot.cpu_model, topo_ja, core_note);

    let vram_gib = (snapshot.gpu.vram_mb as f64) / 1024.0;
    let vram_note = if snapshot.gpu.vram_mb >= MIN_HAGS_SAFE_VRAM_MB {
        "大容量VRAM / HAGS適合"
    } else {
        "配信・アプリ併用を優先してVRAM保護"
    };
    let gpu_line_ja = format!("{} ({:.1} GiB / {})", snapshot.gpu.name, vram_gib, vram_note);

    let ram_gib = if snapshot.total_ram_mb > 0 {
        format!("メモリ {:.0} GiB", (snapshot.total_ram_mb as f64) / 1024.0)
    } else {
        "メモリ診断済".to_string()
    };
    let disk_parts: Vec<String> = snapshot
        .disks
        .iter()
        .map(|d| format!("{}: {}", d.drive_letter, d.kind.label_ja()))
        .collect();
    let disk_str = if disk_parts.is_empty() {
        "内蔵ストレージ".to_string()
    } else {
        disk_parts.join(" + ")
    };
    let memory_storage_line_ja = format!("{ram_gib} / {disk_str}");

    let mut periphs = Vec::new();
    if snapshot.obs_installed {
        periphs.push("OBS配信環境");
    }
    if snapshot.has_asio_or_usb_audio {
        periphs.push("USB音響・ASIO");
    }
    if snapshot.has_wacom_or_pen_tablet {
        periphs.push("ペンタブレット");
    }
    if snapshot.has_custom_icc_profile {
        periphs.push("カラープロファイル");
    }
    let peripherals_line_ja = if periphs.is_empty() {
        "標準デスクトップ周辺構成（制作ファイル保護有効）".to_string()
    } else {
        format!("{} を自動保護中", periphs.join(" / "))
    };

    let natural_policy_ja = match archetype {
        BuildArchetype::AmdX3dCreatorRig => {
            "発熱が増えるだけの高パフォーマンス固定は使わず、3D V-Cacheの本来の性能が出る『標準バランス + ゲームモード維持』のまま、裏録画やWindowsの不要な常駐負荷だけをオフにする。".to_string()
        }
        BuildArchetype::IntelHybridHighVramRig => {
            "裏の処理をEコアへ自然に逃がす『標準バランス』を維持しつつ、12 GiB超の大容量GPUを活かすHAGS有効化とWindowsの不要な裏動作オフを組み合わせる。".to_string()
        }
        BuildArchetype::IntelHybridBalancedRig => {
            "Intel P/Eコアの自動振り分けが効く『標準バランス』を保ち、GPUメモリ不足を防ぐためHAGSはあえて触らず、Windows標準の裏録画・ぼかし描画・常駐負荷を軽くする。".to_string()
        }
        BuildArchetype::DesktopHighVramRig => {
            "無意味な常時最大クロック固定を避けてCPU本来の自動ブーストが効く『標準バランス + PCIe省電力スパイク解除』に整え、大容量GPUのHAGSとWindows軽量化を適用する。".to_string()
        }
        BuildArchetype::DesktopBalancedRig => {
            "待機時の熱とファン音が増えるだけの高パフォーマンス固定を避けて『標準バランス』の自動ブーストを活かし、8〜10 GiB帯のGPUメモリを守りながらWindowsの裏負荷と不要ファイルを整理する。".to_string()
        }
        BuildArchetype::MobileCreatorLaptop => {
            "ノートPCの発熱とバッテリー急減を招く無理な電源変更はすべて避け、管理者許可なしで安全に効くWindowsの裏負荷オフと古い一時ファイルのお掃除を中心に整える。".to_string()
        }
    };

    let security_note_ja =
        "Windows Defender・メモリ整合性・ポリシー領域は一切変更せず、PowerShell等の隠しスクリプト起動も行わないためセキュリティ機能と競合しない。"
            .to_string();

    PcBuildSummary {
        archetype,
        headline_ja: archetype.label_ja().to_string(),
        os_line_ja,
        cpu_line_ja,
        gpu_line_ja,
        memory_storage_line_ja,
        peripherals_line_ja,
        natural_policy_ja,
        security_note_ja,
        cleanup_action_count,
        windows_default_action_count,
        natural_build_action_count,
        zero_uac_action_count,
    }
}

/// Returns `true` when the active power scheme (`Balanced`) and AC `PCIe` LSPM setting already match `profile`.
#[must_use]
pub fn is_power_profile_already_optimal(
    snapshot: &HardwareSnapshot,
    profile: SafePowerProfile,
) -> bool {
    let Some(ref current_guid) = snapshot.active_power_scheme_guid else {
        return false;
    };
    if !current_guid
        .trim()
        .eq_ignore_ascii_case(profile.target_scheme_guid())
    {
        return false;
    }
    if profile == SafePowerProfile::BatterySafeCreator {
        return true;
    }
    snapshot.active_pcie_lspm_ac == Some(0)
}

/// Returns `true` when AC HDD idle spin-down is already disabled (`0` = never turn off)
/// or set to at least `target_minutes * 60` seconds.
#[must_use]
pub const fn is_hdd_spindown_already_optimal(
    snapshot: &HardwareSnapshot,
    target_minutes: u32,
) -> bool {
    let Some(sec) = snapshot.active_hdd_spindown_ac_seconds else {
        return false;
    };
    let target_sec = target_minutes.saturating_mul(60);
    sec == 0 || sec >= target_sec
}

/// Returns `true` when `tcp_autotuning_level` is a known impaired value (`disabled`,
/// `highlyrestricted`, or `restricted`) caused by legacy tweakers or misconfiguration.
#[must_use]
pub fn is_tcp_autotuning_impaired(level: &str) -> bool {
    matches!(
        level.trim().to_ascii_lowercase().as_str(),
        "disabled" | "highlyrestricted" | "restricted"
    )
}

/// Returns `true` when `tcp_autotuning_level` could not be determined (`""` or `"unknown"`).
#[must_use]
pub fn is_tcp_autotuning_unknown(level: &str) -> bool {
    let normalized = level.trim();
    normalized.is_empty() || normalized.eq_ignore_ascii_case("unknown")
}

/// Returns `true` when `NetworkThrottlingIndex` was altered outside the healthy Windows/creator
/// range (`10..=70`). `None` (unmodified Windows default `10`) is healthy and never touched.
#[must_use]
pub const fn is_mmcss_throttling_impaired(current: Option<u32>) -> bool {
    match current {
        None => false,
        Some(val) => val < 10 || val > 70,
    }
}

/// Returns `true` when any counterproductive `Memory Management` registry override is active.
#[must_use]
pub const fn is_memory_management_impaired(snapshot: &HardwareSnapshot) -> bool {
    snapshot.memory_disable_paging_executive_enabled
        || snapshot.memory_large_system_cache_enabled
        || snapshot.memory_clear_pagefile_at_shutdown_enabled
}

/// Returns `true` when GPU Timeout Detection and Recovery (`TdrLevel`) is explicitly disabled (`0`).
#[must_use]
pub const fn is_gpu_tdr_disabled(tdr_level: Option<u32>) -> bool {
    matches!(tdr_level, Some(0))
}

/// Counts active counterproductive registry overrides across the 4 repair domains
/// (`memory`, `powerthrottle`, `tdr`, `fso`).
#[must_use]
pub const fn count_counterproductive_registry_issues(snapshot: &HardwareSnapshot) -> usize {
    (is_memory_management_impaired(snapshot) as usize)
        + (snapshot.power_throttling_off_enabled as usize)
        + (is_gpu_tdr_disabled(snapshot.gpu_tdr_level) as usize)
        + (snapshot.fso_globally_disabled as usize)
}

/// Selects the topology- and battery-appropriate natural [`SafePowerProfile`] for `snapshot`.
#[must_use]
pub const fn recommended_power_profile(snapshot: &HardwareSnapshot) -> SafePowerProfile {
    if snapshot.on_battery {
        SafePowerProfile::BatterySafeCreator
    } else {
        match snapshot.cpu_topology {
            CpuTopology::IntelHybridPe => SafePowerProfile::HybridBalancedNatural,
            CpuTopology::AmdMultiCcdX3d => SafePowerProfile::X3dBalancedKeepParking,
            CpuTopology::HomogeneousDesktop => SafePowerProfile::DesktopBalancedNatural,
        }
    }
}

/// Proposes candidate [`ActionOp`] mutations tailored to `snapshot` prior to veto filtering.
#[must_use]
pub fn propose_hardware_ops(snapshot: &HardwareSnapshot) -> Vec<ActionOp> {
    propose_hardware_ops_with_temp_age(snapshot, DEFAULT_SAFE_TEMP_MIN_AGE_HOURS)
}

/// Proposes candidate [`ActionOp`] mutations with a configurable minimum temp age threshold.
#[must_use]
pub fn propose_hardware_ops_with_temp_age(
    snapshot: &HardwareSnapshot,
    min_temp_age_hours: u32,
) -> Vec<ActionOp> {
    let mut proposals = Vec::new();

    // Pillar 1: Safe Recycle-Bin cleanup (Zero-UAC).
    let effective_age = min_temp_age_hours.max(MIN_SAFE_TEMP_AGE_HOURS);
    if !snapshot.is_temp_confirmed_empty_for_age(effective_age) {
        proposals.push(ActionOp::CleanExpiredSafeTemp {
            min_age_hours: effective_age,
        });
    }

    // Pillar 2: Windows built-in default performance drains (100% Zero-UAC HKCU user preferences).
    if snapshot.game_dvr_background_capture_enabled {
        proposals.push(ActionOp::DisableGameDvrBackgroundCaptureOnly);
    }
    if snapshot.background_uwp_apps_enabled {
        proposals.push(ActionOp::DisableBackgroundUwpApps);
    }
    if snapshot.desktop_transparency_enabled {
        proposals.push(ActionOp::DisableDesktopTransparencyBlur);
    }
    if snapshot.windows_tips_enabled {
        proposals.push(ActionOp::DisableWindowsTipsAndSuggestions);
    }
    if snapshot.start_menu_web_search_enabled {
        proposals.push(ActionOp::DisableStartMenuWebSearch);
    }

    // Pillar 3: Build-matched natural performance tuning (Game Mode Zero-UAC + on-demand hardware repairs).
    if !snapshot.game_mode_enabled {
        proposals.push(ActionOp::EnsureWindowsGameModeEnabled);
    }

    let profile = recommended_power_profile(snapshot);
    if !is_power_profile_already_optimal(snapshot, profile) {
        proposals.push(ActionOp::ApplyPowerProfile { profile });
    }

    if snapshot.gpu.supports_hags && !snapshot.gpu.hags_already_enabled {
        proposals.push(ActionOp::EnableHagsForHighVramGpu);
    }

    for hub_id in &snapshot.usb_audio_hub_ids {
        proposals.push(ActionOp::DisableUsbSelectiveSuspendOnAudioHub {
            hub_instance_id: hub_id.clone(),
        });
    }

    if let Some(first_impaired_ssd) = snapshot.disks.iter().find(|disk| {
        matches!(disk.kind, DiskKind::NvmeSsd | DiskKind::SataSsd) && disk.trim_disabled
    }) {
        proposals.push(ActionOp::RepairSsdTrim {
            drive_letter: first_impaired_ssd.drive_letter.to_ascii_uppercase(),
        });
    }

    if snapshot
        .disks
        .iter()
        .any(|disk| disk.kind == DiskKind::SpinningHdd)
        && !is_hdd_spindown_already_optimal(snapshot, DEFAULT_HDD_SPINDOWN_MINUTES)
    {
        proposals.push(ActionOp::ExtendHddSpinDownTimeout {
            minutes: DEFAULT_HDD_SPINDOWN_MINUTES,
        });
    }

    if !snapshot.on_battery && is_mmcss_throttling_impaired(snapshot.mmcss_network_throttling_index)
    {
        proposals.push(ActionOp::SetMultimediaNetworkThrottling {
            throttling_index: DEFAULT_CREATOR_MMCSS_THROTTLING_INDEX,
        });
    }

    if is_tcp_autotuning_impaired(&snapshot.tcp_autotuning_level) {
        proposals.push(ActionOp::RepairTcpAutoTuningToNormal);
    }

    if is_memory_management_impaired(snapshot) {
        proposals.push(ActionOp::RepairMemoryManagementDefaults);
    }

    if snapshot.power_throttling_off_enabled {
        proposals.push(ActionOp::RepairPowerThrottlingOverride);
    }

    if is_gpu_tdr_disabled(snapshot.gpu_tdr_level) {
        proposals.push(ActionOp::RepairGpuTdrDisabled);
    }

    if snapshot.fso_globally_disabled {
        proposals.push(ActionOp::RepairFullscreenOptimizations);
    }

    proposals
}

/// Evaluates preflight status, filters proposed operations through [`allow_operation`],
/// and produces an [`EvaluatedPlan`] ready for inspection or execution.
#[must_use]
pub fn build_safe_execution_plan(
    snapshot: &HardwareSnapshot,
    tx_id: impl Into<String>,
) -> EvaluatedPlan {
    build_filtered_execution_plan(snapshot, tx_id, &PlanFilter::default())
}

/// Evaluates preflight status, applies `filter` (preset, `--only`, `--skip`, custom temp age),
/// and validates every remaining operation against [`allow_operation`].
#[must_use]
pub fn build_filtered_execution_plan(
    snapshot: &HardwareSnapshot,
    tx_id: impl Into<String>,
    filter: &PlanFilter,
) -> EvaluatedPlan {
    let preflight = check_preflight_processes(&snapshot.running_processes);
    let temp_age = filter
        .min_temp_age_hours
        .unwrap_or(DEFAULT_SAFE_TEMP_MIN_AGE_HOURS);
    let effective_temp_age = temp_age.max(MIN_SAFE_TEMP_AGE_HOURS);
    let candidates = propose_hardware_ops_with_temp_age(snapshot, temp_age);

    let mut approved_ops = Vec::new();
    let mut skipped_reasons = Vec::new();

    let profile = recommended_power_profile(snapshot);
    if is_power_profile_already_optimal(snapshot, profile) {
        skipped_reasons.push(format!(
            "電源設定（{}）はすでに自然な最適状態のため変更しない。",
            profile.label_ja()
        ));
    }
    if snapshot
        .disks
        .iter()
        .any(|d| d.kind == DiskKind::SpinningHdd)
        && is_hdd_spindown_already_optimal(snapshot, DEFAULT_HDD_SPINDOWN_MINUTES)
    {
        skipped_reasons.push(
            "データ用HDDの自動スリープ待機時間はすでに30分以上（または回転維持）のため変更しない。"
                .to_string(),
        );
    }
    if snapshot.is_temp_confirmed_empty_for_age(effective_temp_age) {
        skipped_reasons.push(
            "対象期間を超えた不要な一時ファイルは 0 件のため、ファイル移動は行わない。".to_string(),
        );
    }
    if !is_mmcss_throttling_impaired(snapshot.mmcss_network_throttling_index) {
        skipped_reasons.push(
            "音声・通信バランス値（MMCSS）はWindows標準の健全値のため変更せず保護する。"
                .to_string(),
        );
    }
    if snapshot.has_custom_icc_profile {
        skipped_reasons.push(
            "モニターのカラープロファイル（ICC）および文字描画（ClearType）は色味保護のため一切変更しない。"
                .to_string(),
        );
    }

    for op in candidates {
        if !filter.matches(&op) {
            skipped_reasons.push(format!(
                "「{}」は現在の選択条件から除外されている。",
                op.title_ja()
            ));
            continue;
        }
        match allow_operation(&op, snapshot) {
            Ok(()) => approved_ops.push(op),
            Err(reason) => skipped_reasons.push(reason),
        }
    }

    if is_tcp_autotuning_unknown(&snapshot.tcp_autotuning_level) {
        skipped_reasons.push(
            "TCP自動チューニングの現在値を安全に取得できなかったため、復元不能な変更を避けて見送った。"
                .to_string(),
        );
    }

    let requires_elevation = approved_ops.iter().any(ActionOp::requires_elevation);
    let execution_plan = if preflight.is_blocked() || approved_ops.is_empty() {
        None
    } else {
        Some(ExecutionPlan {
            protocol_version: PROTOCOL_VERSION,
            tx_id: tx_id.into(),
            operations: approved_ops,
        })
    };

    EvaluatedPlan {
        preflight,
        execution_plan,
        skipped_reasons,
        requires_elevation,
    }
}

/// Evaluates pre-session readiness for streaming, gaming, illustration, or everyday PC use.
#[allow(clippy::cast_precision_loss)]
#[must_use]
pub fn evaluate_readiness(snapshot: &HardwareSnapshot) -> ReadinessReport {
    let evaluated = build_safe_execution_plan(snapshot, "tx-readiness-check");
    let actionable_count = evaluated
        .execution_plan
        .as_ref()
        .map_or(0, |p| p.operations.len());
    let mut advisories = Vec::new();

    if let PreflightStatus::Blocked {
        ref running_creator_apps,
    } = evaluated.preflight
    {
        advisories.push(ReadinessAdvisory {
            code: "PREFLIGHT_ACTIVE_CREATOR_APPS".to_string(),
            severity: AdvisorySeverity::Warning,
            message: format!(
                "作業中の制作・配信ソフトを守るため設定変更を一時ロックしている: {}",
                running_creator_apps.join(", ")
            ),
        });
    }

    for disk in &snapshot.disks {
        if disk.total_bytes > 0 && disk.free_bytes < LOW_DISK_FREE_WARNING_BYTES {
            let free_gib = (disk.free_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
            advisories.push(ReadinessAdvisory {
                code: format!("LOW_DISK_SPACE_{}", disk.drive_letter),
                severity: AdvisorySeverity::Warning,
                message: format!(
                    "ドライブ {}: の空き容量が {:.1} GiB まで減っており、保存や録画が止まるおそれがある",
                    disk.drive_letter, free_gib
                ),
            });
        }
    }

    if snapshot.total_ram_mb > 0 {
        let avail_pct = snapshot
            .available_ram_mb
            .saturating_mul(100)
            .checked_div(snapshot.total_ram_mb)
            .unwrap_or(100);
        if avail_pct < 15 {
            advisories.push(ReadinessAdvisory {
                code: "HIGH_MEMORY_PRESSURE".to_string(),
                severity: AdvisorySeverity::Warning,
                message: format!(
                    "空きメモリが {} MiB (残り {}%) と少ないため、開いている不要なブラウザタブの整理を推奨する",
                    snapshot.available_ram_mb, avail_pct
                ),
            });
        }
    }

    if snapshot.reclaimable_temp_bytes >= 1024 * 1024 * 1024 {
        let gib = (snapshot.reclaimable_temp_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
        advisories.push(ReadinessAdvisory {
            code: "RECLAIMABLE_TEMP_OVER_1GIB".to_string(),
            severity: AdvisorySeverity::Notice,
            message: format!(
                "古い一時ファイル・クラッシュ記録 {:.2} GiB ({} 件) を管理者許可なしでごみ箱へ整理できる",
                gib, snapshot.reclaimable_temp_count
            ),
        });
    }

    let level = if evaluated.preflight.is_blocked() {
        ReadinessLevel::BlockedByCreatorApps
    } else if actionable_count > 0
        || advisories
            .iter()
            .any(|a| a.severity == AdvisorySeverity::Warning)
    {
        ReadinessLevel::ActionRecommended
    } else {
        advisories.push(ReadinessAdvisory {
            code: "ALL_SYSTEMS_HEALTHY".to_string(),
            severity: AdvisorySeverity::Healthy,
            message: "電源・Windows負荷設定・GPU・ストレージ・一時領域すべて健全な状態に整っている"
                .to_string(),
        });
        ReadinessLevel::Ready
    };

    ReadinessReport {
        level,
        actionable_count,
        requires_elevation: evaluated.requires_elevation,
        advisories,
    }
}
