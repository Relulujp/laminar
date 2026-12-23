//! Shared transaction coordinator, PC build profiler bridge, before/after comparison
//! builder, unified journal view merger, and privilege dispatcher used by `optimizer-cli` (`start.exe`)
//! and `src-tauri`.

use std::collections::BTreeMap;
use std::sync::Mutex;

use ipc_contract::{
    ActionOp, BeforeAfterComparison, CleanupScanSummary, ComparisonMetricRow, ExecutionPlan,
    JournalScope, LiveTelemetrySample, NATURAL_BALANCED_SCHEME_GUID, PROTOCOL_VERSION,
    RollbackJournal, SystemBaselineSnapshot, USER_SPLIT_TX_SUFFIX, WorkerEvent, WorkerRequest,
};
use rule_engine::creator_fence::{
    PreflightStatus, ProtectionBadge, check_preflight_processes, synthesize_protection_badges,
};
use rule_engine::hardware_match::{
    DEFAULT_SAFE_TEMP_MIN_AGE_HOURS, DiskKind, EvaluatedPlan, HardwareSnapshot, PcBuildSummary,
    PlanFilter, ReadinessReport, build_filtered_execution_plan, build_safe_execution_plan,
    count_counterproductive_registry_issues, evaluate_readiness, synthesize_build_summary,
};
use serde::{Deserialize, Serialize};
use win_platform::PlatformBackend;

use crate::{current_unix_seconds, execute_request};

/// Strategy used when an operation requires Administrator elevation on Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevationStrategy {
    /// Execute directly in-process (used for `SimulatedWindowsBackend` tests or already-elevated sessions).
    InProcess,
    /// Cross-platform simulation of split user (`<tx_id>-usr`) + elevated (`<tx_id>`) execution.
    SimulatedSplitIpc,
    /// Self-elevate the running single-file executable (`start.exe --internal-elevated-worker`).
    SelfElevateCurrentExe,
    /// Launch a pinned `elevated-worker.exe` sidecar (falling back to self-elevation only in unpinned portable builds when allowed).
    SidecarOrSelf {
        expected_sidecar_sha256: Option<&'static str>,
        allow_portable_self_fallback: bool,
    },
}

/// Complete read-only system diagnostic response shared by CLI and Tauri UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemScanResponse {
    pub hardware: HardwareSnapshot,
    pub build_summary: PcBuildSummary,
    pub preflight: PreflightStatus,
    pub readiness: ReadinessReport,
    pub protection_badges: Vec<ProtectionBadge>,
    pub cleanup_summary: CleanupScanSummary,
    pub last_committed_tx_id: Option<String>,
    pub latest_journal: Option<RollbackJournal>,
    pub journal_history: Vec<RollbackJournal>,
    pub latest_comparison: Option<BeforeAfterComparison>,
}

/// Result returned after committing a full or user-selected optimization plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionResponse {
    pub tx_id: String,
    pub freed_bytes: u64,
    pub used_elevation: bool,
    pub events: Vec<WorkerEvent>,
    pub journal: Option<RollbackJournal>,
    pub comparison: BeforeAfterComparison,
}

/// Result returned after rolling back a committed transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackResponse {
    pub tx_id: String,
    pub restored_count: usize,
    pub used_elevation: bool,
    pub events: Vec<WorkerEvent>,
}

fn format_power_guid_ja(guid: Option<&str>, lspm_ac: Option<u32>, on_battery: bool) -> String {
    let scheme_name = match guid.map(str::trim) {
        Some(g) if g.eq_ignore_ascii_case(NATURAL_BALANCED_SCHEME_GUID) => {
            "標準バランス (自然ブースト)"
        }
        Some(g) if g.eq_ignore_ascii_case("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c") => {
            "高パフォーマンス (待機発熱過多)"
        }
        Some(g) if g.eq_ignore_ascii_case("e9a42b02-d5df-448d-aa00-03f14749eb61") => {
            "究極のパフォーマンス (待機発熱過多)"
        }
        Some(g) if g.eq_ignore_ascii_case("a1841308-3541-4fab-bc81-f71556f20b4a") => {
            "省電力 (性能制限)"
        }
        Some(other) => other,
        None => "未取得",
    };
    if on_battery {
        return format!("{scheme_name} / バッテリー駆動");
    }
    let lspm_str = match lspm_ac {
        Some(0) => "PCIe省電力オフ",
        Some(1) => "PCIe省電力:中",
        Some(2) => "PCIe省電力:最大",
        Some(v) => return format!("{scheme_name} (PCIe:{v})"),
        None => "PCIe標準",
    };
    format!("{scheme_name} / {lspm_str}")
}

#[allow(clippy::cast_precision_loss)]
fn format_bytes_gib_or_mib(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GiB", (bytes as f64) / (1024.0 * 1024.0 * 1024.0))
    } else {
        format!("{:.1} MiB", (bytes as f64) / (1024.0 * 1024.0))
    }
}

fn format_windows_drains_ja(snap: &SystemBaselineSnapshot) -> String {
    let count = snap.active_windows_bottleneck_count();
    if count == 0 {
        return "すべてオフ (0 件)".to_string();
    }
    let mut names = Vec::with_capacity(5);
    if snap.game_dvr_enabled {
        names.push("裏録画");
    }
    if snap.background_uwp_apps_enabled {
        names.push("裏アプリ");
    }
    if snap.desktop_transparency_enabled {
        names.push("透明ぼかし");
    }
    if snap.windows_tips_enabled {
        names.push("おすすめ通知");
    }
    if snap.start_menu_web_search_enabled {
        names.push("Web検索");
    }
    format!("負荷設定 {count} 件オン ({})", names.join("・"))
}

/// Merges paired split `<tx_id>` (system) and `<tx_id>-usr` (user-context) journals into a single
/// logical [`RollbackJournal`] per user transaction so CLI and UI never expose internal `-usr` splits.
#[must_use]
pub fn unify_journal_history(raw_journals: Vec<RollbackJournal>) -> Vec<RollbackJournal> {
    let mut primaries: BTreeMap<String, RollbackJournal> = BTreeMap::new();
    let mut companions: BTreeMap<String, RollbackJournal> = BTreeMap::new();

    for j in raw_journals {
        if j.is_internal_companion() {
            companions.insert(j.primary_tx_id().to_string(), j);
        } else {
            primaries.insert(j.tx_id.clone(), j);
        }
    }

    for (base_tx, usr_j) in companions {
        if let Some(primary) = primaries.get_mut(&base_tx) {
            let primary_pending =
                primary.rolled_back_unix_sec.is_none() && !primary.entries.is_empty();
            let usr_pending =
                usr_j.rolled_back_unix_sec.is_none() && !usr_j.entries.is_empty();

            let mut combined_entries = usr_j.entries;
            combined_entries.extend(primary.entries.clone());
            primary.entries = combined_entries;

            let mut combined_ops = usr_j.applied_operations;
            combined_ops.extend(primary.applied_operations.clone());
            primary.applied_operations = combined_ops;

            primary.scope = JournalScope::SystemAndUser;
            if primary.comparison.is_none() {
                primary.comparison = usr_j.comparison;
            }
            if primary_pending || usr_pending {
                primary.rolled_back_unix_sec = None;
            }
        } else {
            primaries.insert(usr_j.tx_id.clone(), usr_j);
        }
    }

    let mut out: Vec<RollbackJournal> = primaries.into_values().collect();
    out.sort_by(|a, b| (b.created_unix_sec, &b.tx_id).cmp(&(a.created_unix_sec, &a.tx_id)));
    out
}

/// Captures a deterministic [`SystemBaselineSnapshot`] from a probed [`HardwareSnapshot`].
#[must_use]
pub fn snapshot_baseline(hardware: &HardwareSnapshot) -> SystemBaselineSnapshot {
    let eval = build_safe_execution_plan(hardware, "tx-baseline");
    let actionable_issue_count = eval
        .execution_plan
        .as_ref()
        .map_or(0, |p| p.operations.len());
    let impaired_ssd_trim_count = hardware
        .disks
        .iter()
        .filter(|d| matches!(d.kind, DiskKind::NvmeSsd | DiskKind::SataSsd) && d.trim_disabled)
        .count();
    let primary_disk_free_bytes = hardware.disks.first().map_or(0, |d| d.free_bytes);

    SystemBaselineSnapshot {
        captured_unix_sec: current_unix_seconds(),
        active_power_scheme_guid: hardware.active_power_scheme_guid.clone(),
        active_pcie_lspm_ac: hardware.active_pcie_lspm_ac,
        active_hdd_spindown_ac_seconds: hardware.active_hdd_spindown_ac_seconds,
        game_dvr_enabled: hardware.game_dvr_background_capture_enabled,
        background_uwp_apps_enabled: hardware.background_uwp_apps_enabled,
        desktop_transparency_enabled: hardware.desktop_transparency_enabled,
        windows_tips_enabled: hardware.windows_tips_enabled,
        start_menu_web_search_enabled: hardware.start_menu_web_search_enabled,
        game_mode_enabled: hardware.game_mode_enabled,
        hags_enabled: hardware.gpu.hags_already_enabled,
        impaired_ssd_trim_count,
        pending_usb_selective_suspend_count: hardware.usb_audio_hub_ids.len(),
        tcp_autotuning_level: hardware.tcp_autotuning_level.clone(),
        mmcss_network_throttling_index: hardware.mmcss_network_throttling_index,
        counterproductive_registry_issue_count: count_counterproductive_registry_issues(hardware),
        reclaimable_temp_bytes: hardware.reclaimable_temp_bytes,
        reclaimable_temp_count: hardware.reclaimable_temp_count,
        available_ram_mb: hardware.available_ram_mb,
        total_ram_mb: hardware.total_ram_mb,
        primary_disk_free_bytes,
        actionable_issue_count,
    }
}

/// Computes a measured [`BeforeAfterComparison`] from two real [`SystemBaselineSnapshot`] states.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn build_before_after_comparison(
    tx_id: &str,
    freed_bytes: u64,
    on_battery: bool,
    before: SystemBaselineSnapshot,
    after: SystemBaselineSnapshot,
) -> BeforeAfterComparison {
    let mut rows = Vec::with_capacity(10);

    // 1. Natural Balanced Power Scheme & PCIe LSPM
    let p_before = format_power_guid_ja(
        before.active_power_scheme_guid.as_deref(),
        before.active_pcie_lspm_ac,
        on_battery,
    );
    let p_after = format_power_guid_ja(
        after.active_power_scheme_guid.as_deref(),
        after.active_pcie_lspm_ac,
        on_battery,
    );
    let p_changed = p_before != p_after;
    rows.push(ComparisonMetricRow {
        key: "power".to_string(),
        label: "電源プラン・自然ブースト".to_string(),
        before_value: p_before,
        after_value: p_after,
        delta_summary: if p_changed {
            "無理な高クロック固定を避け自然な自動ブーストへ調整".to_string()
        } else {
            "自然なバランス状態を維持".to_string()
        },
        changed: p_changed,
    });

    // 2. Windows Built-In Performance-Draining Settings (5 HKCU zero-UAC settings)
    let drains_before = before.active_windows_bottleneck_count();
    let drains_after = after.active_windows_bottleneck_count();
    let drains_changed = drains_before != drains_after;
    rows.push(ComparisonMetricRow {
        key: "win_defaults".to_string(),
        label: "重くなりがちなWindows標準設定".to_string(),
        before_value: format_windows_drains_ja(&before),
        after_value: format_windows_drains_ja(&after),
        delta_summary: if drains_before > drains_after {
            format!(
                "-{} 件の裏動作・描画負荷をオフ (管理者許可不要)",
                drains_before - drains_after
            )
        } else {
            "変更なし".to_string()
        },
        changed: drains_changed,
    });

    // 3. Official Windows Game Mode
    let gm_changed = before.game_mode_enabled != after.game_mode_enabled;
    rows.push(ComparisonMetricRow {
        key: "gamemode".to_string(),
        label: "Windows ゲームモード連携".to_string(),
        before_value: if before.game_mode_enabled {
            "有効 (前景アプリ優先)".to_string()
        } else {
            "無効".to_string()
        },
        after_value: if after.game_mode_enabled {
            "有効 (前景アプリ優先)".to_string()
        } else {
            "無効".to_string()
        },
        delta_summary: if gm_changed {
            "3D V-Cache・P/Eコアの自然な割り当てを有効化".to_string()
        } else {
            "健全維持".to_string()
        },
        changed: gm_changed,
    });

    // 4. GPU HAGS
    let hags_changed = before.hags_enabled != after.hags_enabled;
    rows.push(ComparisonMetricRow {
        key: "hags".to_string(),
        label: "大容量GPU描画分担 (HAGS)".to_string(),
        before_value: if before.hags_enabled {
            "有効".to_string()
        } else {
            "無効".to_string()
        },
        after_value: if after.hags_enabled {
            "有効 (再起動後反映)".to_string()
        } else {
            "無効 (GPUメモリ保護維持)".to_string()
        },
        delta_summary: if hags_changed {
            "余裕のあるGPUへ描画準備を分担".to_string()
        } else {
            "ビルド基準どおり維持".to_string()
        },
        changed: hags_changed,
    });

    // 5. USB Audio / Pen-Tablet Selective Suspend
    let usb_changed =
        before.pending_usb_selective_suspend_count != after.pending_usb_selective_suspend_count;
    rows.push(ComparisonMetricRow {
        key: "usb".to_string(),
        label: "USB音響・ペンタブ省電力切断".to_string(),
        before_value: if before.pending_usb_selective_suspend_count > 0 {
            format!(
                "省電力切断あり ({} 機器)",
                before.pending_usb_selective_suspend_count
            )
        } else {
            "保護済 (0 機器)".to_string()
        },
        after_value: if after.pending_usb_selective_suspend_count > 0 {
            format!(
                "未解除 ({} 機器)",
                after.pending_usb_selective_suspend_count
            )
        } else {
            "全対象機器で自動切断オフ".to_string()
        },
        delta_summary: if usb_changed {
            format!(
                "{} 機器の音飛び・ペン復帰遅れ要因を解消",
                before
                    .pending_usb_selective_suspend_count
                    .saturating_sub(after.pending_usb_selective_suspend_count)
            )
        } else {
            "健全維持".to_string()
        },
        changed: usb_changed,
    });

    // 6. SSD TRIM & HDD Spin-Down
    let trim_changed = before.impaired_ssd_trim_count != after.impaired_ssd_trim_count
        || before.active_hdd_spindown_ac_seconds != after.active_hdd_spindown_ac_seconds;
    let fmt_storage = |trim_cnt: usize, hdd_sec: Option<u32>| -> String {
        let t = if trim_cnt == 0 {
            "TRIM有効"
        } else {
            "TRIM無効"
        };
        let h = match hdd_sec {
            Some(0) => "HDD常時回転".to_string(),
            Some(s) => format!("HDD待機{}分", s / 60),
            None => "SSD単体".to_string(),
        };
        format!("{t} / {h}")
    };
    rows.push(ComparisonMetricRow {
        key: "storage".to_string(),
        label: "SSD速度維持 (TRIM)・HDD待機".to_string(),
        before_value: fmt_storage(
            before.impaired_ssd_trim_count,
            before.active_hdd_spindown_ac_seconds,
        ),
        after_value: fmt_storage(
            after.impaired_ssd_trim_count,
            after.active_hdd_spindown_ac_seconds,
        ),
        delta_summary: if trim_changed {
            "書き込み速度低下とHDD再開待ちのフリーズを予防".to_string()
        } else {
            "健全維持".to_string()
        },
        changed: trim_changed,
    });

    // 7. TCP Auto-Tuning & MMCSS
    let fmt_net = |tcp: &str, mmcss: Option<u32>| -> String {
        let m = match mmcss {
            None => "MMCSS標準(10)".to_string(),
            Some(0xFFFF_FFFF) => "MMCSS無制限(不安定)".to_string(),
            Some(v) => format!("MMCSS({v})"),
        };
        format!("TCP:{tcp} / {m}")
    };
    let net_before = fmt_net(
        &before.tcp_autotuning_level,
        before.mmcss_network_throttling_index,
    );
    let net_after = fmt_net(
        &after.tcp_autotuning_level,
        after.mmcss_network_throttling_index,
    );
    let net_changed = net_before != net_after;
    rows.push(ComparisonMetricRow {
        key: "network".to_string(),
        label: "通信自動調整・音声割り込み保護".to_string(),
        before_value: net_before,
        after_value: net_after,
        delta_summary: if net_changed {
            "制限された通信速度と音声割り込みバランスを修復".to_string()
        } else {
            "Windows標準の健全値を維持".to_string()
        },
        changed: net_changed,
    });

    // 7b. Counterproductive Registry Overrides (Memory Management / PowerThrottling / TDR / FSO)
    let reg_before = before.counterproductive_registry_issue_count;
    let reg_after = after.counterproductive_registry_issue_count;
    let reg_changed = reg_before != reg_after;
    rows.push(ComparisonMetricRow {
        key: "reg_repairs".to_string(),
        label: "逆効果レジストリ設定の修復".to_string(),
        before_value: if reg_before > 0 {
            format!("逆効果設定 {reg_before} 件あり")
        } else {
            "健全 (0 件)".to_string()
        },
        after_value: if reg_after > 0 {
            format!("未修復 {reg_after} 件")
        } else {
            "Windows標準へ修復済 (0 件)".to_string()
        },
        delta_summary: if reg_before > reg_after {
            format!(
                "-{} 件の逆効果レジストリ設定を標準へ修復",
                reg_before - reg_after
            )
        } else {
            "Windows標準の健全値を維持".to_string()
        },
        changed: reg_changed,
    });

    // 8. Reclaimable Temp Storage
    let effective_freed = freed_bytes.max(
        before
            .reclaimable_temp_bytes
            .saturating_sub(after.reclaimable_temp_bytes),
    );
    let temp_changed =
        effective_freed > 0 || before.reclaimable_temp_count != after.reclaimable_temp_count;
    rows.push(ComparisonMetricRow {
        key: "temp".to_string(),
        label: "古い一時ファイル・クラッシュ記録".to_string(),
        before_value: format!(
            "{} ({} 件)",
            format_bytes_gib_or_mib(before.reclaimable_temp_bytes),
            before.reclaimable_temp_count
        ),
        after_value: format!(
            "{} ({} 件)",
            format_bytes_gib_or_mib(after.reclaimable_temp_bytes),
            after.reclaimable_temp_count
        ),
        delta_summary: if effective_freed > 0 {
            format!("-{} ごみ箱へ移動", format_bytes_gib_or_mib(effective_freed))
        } else {
            "移動対象なし".to_string()
        },
        changed: temp_changed,
    });

    // 9. Total Remaining Actionable Issues
    let resolved_issue_count = before
        .actionable_issue_count
        .saturating_sub(after.actionable_issue_count);
    rows.push(ComparisonMetricRow {
        key: "issues".to_string(),
        label: "残りのおすすめ最適化項目数".to_string(),
        before_value: format!("{} 項目", before.actionable_issue_count),
        after_value: format!("{} 項目", after.actionable_issue_count),
        delta_summary: if resolved_issue_count > 0 {
            format!("-{resolved_issue_count} 項目を最適化")
        } else {
            "全項目健全".to_string()
        },
        changed: resolved_issue_count > 0,
    });

    BeforeAfterComparison {
        tx_id: tx_id.to_string(),
        freed_bytes: effective_freed,
        resolved_issue_count,
        before,
        after,
        rows,
    }
}

/// Thread-safe application coordinator driving scans, live telemetry, selective execution,
/// user/admin split elevation, before/after comparison, and multi-journal rollback.
pub struct OptimizerCoordinator<B: PlatformBackend> {
    backend: Mutex<B>,
    next_tx_counter: Mutex<u64>,
    last_committed_tx_id: Mutex<Option<String>>,
    last_comparison: Mutex<Option<BeforeAfterComparison>>,
    elevation_strategy: ElevationStrategy,
}

impl<B: PlatformBackend> OptimizerCoordinator<B> {
    pub fn new(backend: B, elevation_strategy: ElevationStrategy) -> Self {
        let unified = backend
            .list_rollback_journals()
            .map(unify_journal_history)
            .unwrap_or_default();
        let latest_active = unified.iter().find(|j| j.is_active()).cloned();
        let recovered_cmp = latest_active
            .as_ref()
            .and_then(|j| j.comparison.clone())
            .or_else(|| unified.into_iter().find_map(|j| j.comparison));
        let recovered_tx = latest_active.map(|j| j.tx_id);

        Self {
            backend: Mutex::new(backend),
            next_tx_counter: Mutex::new(1),
            last_committed_tx_id: Mutex::new(recovered_tx),
            last_comparison: Mutex::new(recovered_cmp),
            elevation_strategy,
        }
    }

    fn allocate_tx_id(&self) -> Result<String, String> {
        let mut guard = self
            .next_tx_counter
            .lock()
            .map_err(|_| "transaction counter mutex poisoned".to_string())?;
        let current = *guard;
        *guard = current.saturating_add(1);
        let unix_sec = current_unix_seconds();
        Ok(format!("tx-{unix_sec}-{current}"))
    }

    /// Polls lightweight live telemetry (`< 2 ms` on Windows, zero subprocesses).
    ///
    /// # Errors
    /// Returns an error string if the backend lock or telemetry probe fails.
    pub fn poll_live_telemetry(&self) -> Result<LiveTelemetrySample, String> {
        let mut guard = self
            .backend
            .lock()
            .map_err(|_| "platform backend mutex poisoned".to_string())?;
        guard.poll_live_telemetry().map_err(|err| err.to_string())
    }

    /// Runs a read-only hardware, PC build summary, preflight, temp-fence, and unified journal scan.
    ///
    /// # Errors
    /// Returns an error string if any hardware or journal query fails.
    pub fn scan_system(&self) -> Result<SystemScanResponse, String> {
        self.scan_system_with_temp_age(None)
    }

    fn probe_snapshot_with_temp_age(
        backend: &B,
        min_temp_age_hours: u32,
    ) -> Result<(HardwareSnapshot, CleanupScanSummary), String> {
        let effective_age = min_temp_age_hours.max(24);
        let mut hardware = backend
            .probe_hardware_snapshot()
            .map_err(|err| err.to_string())?;
        hardware.running_processes = backend
            .probe_running_processes()
            .map_err(|err| err.to_string())?;
        let cleanup_summary = backend
            .scan_temp_cleanup(effective_age)
            .map_err(|err| err.to_string())?;
        hardware.has_scanned_temp = true;
        hardware.scanned_temp_min_age_hours = effective_age;
        hardware.reclaimable_temp_count = cleanup_summary.safe_file_count;
        hardware.reclaimable_temp_bytes = cleanup_summary.reclaimable_bytes;
        Ok((hardware, cleanup_summary))
    }

    /// Runs a read-only hardware, PC build summary, preflight, custom-age temp-fence, and unified journal scan.
    ///
    /// # Errors
    /// Returns an error string if any hardware or journal query fails.
    pub fn scan_system_with_temp_age(
        &self,
        min_temp_age_hours: Option<u32>,
    ) -> Result<SystemScanResponse, String> {
        let effective_age = min_temp_age_hours
            .unwrap_or(DEFAULT_SAFE_TEMP_MIN_AGE_HOURS)
            .max(24);
        let guard = self
            .backend
            .lock()
            .map_err(|_| "platform backend mutex poisoned".to_string())?;
        let (hardware, cleanup_summary) =
            Self::probe_snapshot_with_temp_age(&*guard, effective_age)?;

        let build_summary = synthesize_build_summary(&hardware);
        let preflight = check_preflight_processes(&hardware.running_processes);
        let readiness = evaluate_readiness(&hardware);
        let protection_badges = synthesize_protection_badges(&hardware);

        let raw_journals = guard
            .list_rollback_journals()
            .map_err(|err| err.to_string())?;
        let journal_history = unify_journal_history(raw_journals);
        let latest_journal = journal_history.iter().find(|j| j.is_active()).cloned();

        let mut last_tx_guard = self
            .last_committed_tx_id
            .lock()
            .map_err(|_| "last transaction mutex poisoned".to_string())?;
        *last_tx_guard = latest_journal.as_ref().map(|j| j.tx_id.clone());
        let last_committed_tx_id = last_tx_guard.clone();

        let latest_comparison = self
            .last_comparison
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .or_else(|| journal_history.iter().find_map(|j| j.comparison.clone()));

        Ok(SystemScanResponse {
            hardware,
            build_summary,
            preflight,
            readiness,
            protection_badges,
            cleanup_summary,
            last_committed_tx_id,
            latest_journal,
            journal_history,
            latest_comparison,
        })
    }

    /// Evaluates `filter` against current hardware without performing any mutation.
    ///
    /// # Errors
    /// Returns an error string if hardware or custom-age temp scanning fails.
    pub fn preview_filtered_plan(&self, filter: &PlanFilter) -> Result<EvaluatedPlan, String> {
        let scan = self.scan_system_with_temp_age(filter.min_temp_age_hours)?;
        let tx_num = self
            .next_tx_counter
            .lock()
            .map(|n| *n)
            .map_err(|_| "transaction counter mutex poisoned".to_string())?;
        Ok(build_filtered_execution_plan(
            &scan.hardware,
            format!("tx-plan-{tx_num}"),
            filter,
        ))
    }

    /// Lists unified rollback journals newest-first (merging paired `<tx_id>` and `<tx_id>-usr` splits).
    ///
    /// # Errors
    /// Returns an error string if reading the journal directories fails.
    pub fn list_journals(&self) -> Result<Vec<RollbackJournal>, String> {
        let guard = self
            .backend
            .lock()
            .map_err(|_| "platform backend mutex poisoned".to_string())?;
        let raw = guard
            .list_rollback_journals()
            .map_err(|err| err.to_string())?;
        Ok(unify_journal_history(raw))
    }

    /// Returns the most recent active (un-rolled-back, non-empty) unified [`RollbackJournal`].
    ///
    /// # Errors
    /// Returns an error string if reading the journal directories fails.
    pub fn get_latest_journal(&self) -> Result<Option<RollbackJournal>, String> {
        let unified = self.list_journals()?;
        Ok(unified.into_iter().find(RollbackJournal::is_active))
    }

    /// Returns the most recently recorded [`BeforeAfterComparison`].
    ///
    /// # Errors
    /// Returns an error string if journal lookup fails.
    pub fn get_latest_comparison(&self) -> Result<Option<BeforeAfterComparison>, String> {
        if let Some(cached) = self
            .last_comparison
            .lock()
            .map_err(|_| "comparison mutex poisoned".to_string())?
            .clone()
        {
            return Ok(Some(cached));
        }
        let journals = self.list_journals()?;
        Ok(journals.into_iter().find_map(|j| j.comparison))
    }

    #[cfg(target_os = "windows")]
    fn dispatch_elevated_windows(
        &self,
        session_id: &str,
        request: &WorkerRequest,
    ) -> Result<Vec<WorkerEvent>, String> {
        use win_platform::ipc_pipe::{
            require_pinned_sha256_in_release,
            win32::{
                execute_request_via_elevated_sidecar, execute_request_via_self_elevated_current_exe,
            },
        };

        match self.elevation_strategy {
            ElevationStrategy::InProcess | ElevationStrategy::SimulatedSplitIpc => {
                Err("internal error: simulated strategy should not enter Windows IPC dispatch"
                    .to_string())
            }
            ElevationStrategy::SelfElevateCurrentExe => {
                execute_request_via_self_elevated_current_exe(session_id, request)
                    .map_err(|err| err.to_string())
            }
            ElevationStrategy::SidecarOrSelf {
                expected_sidecar_sha256,
                allow_portable_self_fallback,
            } => {
                let current_exe = std::env::current_exe()
                    .map_err(|e| format!("failed resolving current executable path: {e}"))?;
                let install_dir = current_exe
                    .parent()
                    .ok_or_else(|| "executable has no parent directory".to_string())?;
                let sidecar_candidates = [
                    install_dir.join("elevated-worker.exe"),
                    install_dir.join("elevated-worker-x86_64-pc-windows-msvc.exe"),
                    install_dir.join("binaries").join("elevated-worker.exe"),
                    install_dir
                        .join("binaries")
                        .join("elevated-worker-x86_64-pc-windows-msvc.exe"),
                ];
                if let Some(sidecar_path) = sidecar_candidates.iter().find(|p| p.exists()) {
                    let verified_pin = require_pinned_sha256_in_release(
                        expected_sidecar_sha256,
                        cfg!(debug_assertions),
                    )
                    .map_err(|e| e.to_string())?;
                    return execute_request_via_elevated_sidecar(
                        sidecar_path,
                        verified_pin,
                        session_id,
                        request,
                    )
                    .map_err(|err| err.to_string());
                }

                if allow_portable_self_fallback {
                    execute_request_via_self_elevated_current_exe(session_id, request)
                        .map_err(|err| err.to_string())
                } else {
                    Err(format!(
                        "elevated-worker.exe not found in '{}'",
                        install_dir.display()
                    ))
                }
            }
        }
    }

    fn should_use_out_of_process_elevation(&self, needs_admin: bool) -> bool {
        if !needs_admin {
            return false;
        }
        match self.elevation_strategy {
            ElevationStrategy::InProcess => false,
            ElevationStrategy::SimulatedSplitIpc => true,
            ElevationStrategy::SelfElevateCurrentExe | ElevationStrategy::SidecarOrSelf { .. } => {
                #[cfg(target_os = "windows")]
                {
                    !win_platform::ipc_pipe::win32::is_current_process_elevated()
                }
                #[cfg(not(target_os = "windows"))]
                {
                    false
                }
            }
        }
    }

    fn dispatch_elevated_or_sim(
        &self,
        backend_guard: &mut B,
        session_id: &str,
        request: WorkerRequest,
    ) -> Result<Vec<WorkerEvent>, String> {
        if self.elevation_strategy == ElevationStrategy::SimulatedSplitIpc {
            let mut evs = Vec::new();
            execute_request(backend_guard, request, &mut evs).map_err(|e| e.to_string())?;
            return Ok(evs);
        }
        #[cfg(target_os = "windows")]
        {
            let _ = backend_guard;
            self.dispatch_elevated_windows(session_id, &request)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = session_id;
            let mut evs = Vec::new();
            execute_request(backend_guard, request, &mut evs).map_err(|e| e.to_string())?;
            Ok(evs)
        }
    }

    fn verify_worker_events(events: &[WorkerEvent], expect_rollback: bool) -> Result<(), String> {
        let mut saw_expected_completion = false;
        for ev in events {
            match ev {
                WorkerEvent::PreflightBlocked {
                    running_creator_apps,
                } => {
                    return Err(format!(
                        "制作・配信ソフトが稼働中のため安全のため処理を中断した: {}",
                        running_creator_apps.join(", ")
                    ));
                }
                WorkerEvent::RolledBackOnError {
                    failed_step,
                    reason,
                } => {
                    return Err(format!(
                        "ステップ {failed_step} でエラーが発生したため ({reason})、それ以前の変更をすべて元の状態へ自動復元した"
                    ));
                }
                WorkerEvent::TransactionCommitted { .. } if !expect_rollback => {
                    saw_expected_completion = true;
                }
                WorkerEvent::ManualRollbackCompleted { .. } if expect_rollback => {
                    saw_expected_completion = true;
                }
                _ => {}
            }
        }
        if !saw_expected_completion {
            return Err("ワーカーが正常完了イベントを返さず終了したため処理を中断した".to_string());
        }
        Ok(())
    }

    /// Executes an optimization transaction matching `filter` (or all recommended items when `filter` is default).
    ///
    /// User-scoped operations (`HKCU` Windows bottleneck disablers, Game Mode, and Recycle-Bin temp cleanup)
    /// run in the caller's own unprivileged user token so zero-UAC plans never trigger an elevation prompt
    /// and cross-account UAC never writes to the wrong user's `HKCU`.
    ///
    /// # Errors
    /// Returns an error string if preflight blocks execution, no items match, or execution fails (after automatic rollback).
    #[allow(clippy::too_many_lines)]
    pub fn execute_filtered(&self, filter: &PlanFilter) -> Result<ExecutionResponse, String> {
        let tx_id = self.allocate_tx_id()?;
        let mut backend_guard = self
            .backend
            .lock()
            .map_err(|_| "platform backend mutex poisoned".to_string())?;

        let temp_age = filter
            .min_temp_age_hours
            .unwrap_or(DEFAULT_SAFE_TEMP_MIN_AGE_HOURS);

        let (before_hw, _) = Self::probe_snapshot_with_temp_age(&*backend_guard, temp_age)?;

        let before_baseline = snapshot_baseline(&before_hw);
        let evaluated = build_filtered_execution_plan(&before_hw, tx_id.clone(), filter);
        if let PreflightStatus::Blocked {
            running_creator_apps,
        } = evaluated.preflight
        {
            return Err(format!(
                "作業データの破損を防ぐため、実行前に稼働中の制作・配信ソフトを終了してほしい: {}",
                running_creator_apps.join(", ")
            ));
        }

        let Some(plan) = evaluated.execution_plan else {
            return Err(
                "選択された範囲で追加の最適化が必要な項目はない（すでに最適な状態）".to_string(),
            );
        };

        let needs_admin = plan.requires_elevation();
        let use_ipc_elevation = self.should_use_out_of_process_elevation(needs_admin);
        let mut combined_events: Vec<WorkerEvent> = Vec::new();

        if use_ipc_elevation {
            let (admin_ops, user_ops): (Vec<ActionOp>, Vec<ActionOp>) = plan
                .operations
                .iter()
                .cloned()
                .partition(ActionOp::requires_elevation);

            // Run elevated system operations first so UAC cancellation or admin failure
            // never mutates HKCU settings or recycles temp files prematurely.
            if !admin_ops.is_empty() {
                let admin_plan = ExecutionPlan {
                    protocol_version: PROTOCOL_VERSION,
                    tx_id: tx_id.clone(),
                    operations: admin_ops,
                };
                let admin_events = self.dispatch_elevated_or_sim(
                    &mut backend_guard,
                    &tx_id,
                    WorkerRequest::ApplyPlan(admin_plan),
                )?;
                Self::verify_worker_events(&admin_events, false)?;
                combined_events.extend(admin_events);
            }

            if !user_ops.is_empty() {
                let user_tx = format!("{tx_id}{USER_SPLIT_TX_SUFFIX}");
                let user_plan = ExecutionPlan {
                    protocol_version: PROTOCOL_VERSION,
                    tx_id: user_tx,
                    operations: user_ops,
                };
                let mut user_events = Vec::new();
                if let Err(err) = execute_request(
                    &mut *backend_guard,
                    WorkerRequest::ApplyPlan(user_plan),
                    &mut user_events,
                )
                .map_err(|e| e.to_string())
                .and_then(|()| Self::verify_worker_events(&user_events, false))
                {
                    let rb_session = format!("rb-{tx_id}");
                    let _ = self.dispatch_elevated_or_sim(
                        &mut backend_guard,
                        &rb_session,
                        WorkerRequest::RollbackTransaction {
                            tx_id: tx_id.clone(),
                        },
                    );
                    return Err(err);
                }
                combined_events.extend(user_events);
            }
        } else {
            execute_request(
                &mut *backend_guard,
                WorkerRequest::ApplyPlan(plan),
                &mut combined_events,
            )
            .map_err(|err| err.to_string())?;
            Self::verify_worker_events(&combined_events, false)?;
        }

        let freed_bytes: u64 = combined_events
            .iter()
            .filter_map(|ev| match ev {
                WorkerEvent::TransactionCommitted { freed_bytes, .. } => Some(*freed_bytes),
                _ => None,
            })
            .sum();

        let (after_hw, _) = Self::probe_snapshot_with_temp_age(&*backend_guard, temp_age)?;

        let after_baseline = snapshot_baseline(&after_hw);
        let comparison = build_before_after_comparison(
            &tx_id,
            freed_bytes,
            after_hw.on_battery,
            before_baseline,
            after_baseline,
        );

        let _ = backend_guard.attach_journal_comparison(&tx_id, &comparison);
        let unified_journals = backend_guard
            .list_rollback_journals()
            .map(unify_journal_history)
            .unwrap_or_default();
        let journal = unified_journals
            .iter()
            .find(|j| j.tx_id == tx_id)
            .cloned()
            .or_else(|| unified_journals.iter().find(|j| j.is_active()).cloned());
        let next_active_tx = unified_journals
            .iter()
            .find(|j| j.is_active())
            .map(|j| j.tx_id.clone());

        if let Ok(mut last_tx) = self.last_committed_tx_id.lock() {
            *last_tx = next_active_tx;
        }
        if let Ok(mut last_cmp) = self.last_comparison.lock() {
            *last_cmp = Some(comparison.clone());
        }

        Ok(ExecutionResponse {
            tx_id,
            freed_bytes,
            used_elevation: use_ipc_elevation,
            events: combined_events,
            journal,
            comparison,
        })
    }

    /// Rolls back either `explicit_tx_id` or the latest active committed transaction,
    /// restoring both elevated system entries and paired user-context (`-usr`) entries atomically.
    ///
    /// # Errors
    /// Returns an error string if no active reversible journal exists or restoration fails.
    pub fn rollback(&self, explicit_tx_id: Option<String>) -> Result<RollbackResponse, String> {
        let mut backend_guard = self
            .backend
            .lock()
            .map_err(|_| "platform backend mutex poisoned".to_string())?;

        let raw_journals = backend_guard
            .list_rollback_journals()
            .map_err(|e| e.to_string())?;
        let unified = unify_journal_history(raw_journals);

        let requested_id = match explicit_tx_id {
            Some(id) if !id.trim().is_empty() => id.trim().to_string(),
            _ => {
                let in_mem = self
                    .last_committed_tx_id
                    .lock()
                    .map_err(|_| "last transaction mutex poisoned".to_string())?
                    .clone();
                match in_mem.filter(|id| unified.iter().any(|j| j.tx_id == *id && j.is_active())) {
                    Some(id) => id,
                    None => unified
                        .iter()
                        .find(|j| j.is_active())
                        .map(|j| j.tx_id.clone())
                        .ok_or_else(|| {
                            "元に戻せる未復元の設定変更記録がまだない".to_string()
                        })?,
                }
            }
        };

        let base_tx_id = requested_id
            .strip_suffix(USER_SPLIT_TX_SUFFIX)
            .unwrap_or(&requested_id)
            .to_string();
        let paired_user_tx = format!("{base_tx_id}{USER_SPLIT_TX_SUFFIX}");

        let primary_journal = backend_guard.load_journal(&base_tx_id).ok();
        let companion_journal = backend_guard.load_journal(&paired_user_tx).ok();

        if primary_journal.is_none() && companion_journal.is_none() {
            return Err(format!(
                "指定された履歴 '{requested_id}' の記録ファイルが見つからない"
            ));
        }

        let any_unrolled = primary_journal
            .as_ref()
            .is_some_and(|j| j.rolled_back_unix_sec.is_none())
            || companion_journal
                .as_ref()
                .is_some_and(|j| j.rolled_back_unix_sec.is_none());
        if !any_unrolled {
            return Err(format!(
                "履歴 '{base_tx_id}' はすでに元の設定へ復元されている"
            ));
        }

        let total_entries = primary_journal.as_ref().map_or(0, |j| j.entries.len())
            + companion_journal.as_ref().map_or(0, |j| j.entries.len());
        if total_entries == 0 {
            return Err(format!(
                "履歴 '{base_tx_id}' は一時ファイルのごみ箱移動のみのため設定復元項目はない（移動したファイルはWindowsのごみ箱から戻せる）"
            ));
        }

        let mut events: Vec<WorkerEvent> = Vec::new();
        let mut used_elevation = false;

        if let Some(ref primary) = primary_journal
            && primary.rolled_back_unix_sec.is_none()
        {
            let needs_admin = primary.requires_elevation_for_rollback();
            let use_ipc = self.should_use_out_of_process_elevation(needs_admin);
            used_elevation |= use_ipc;

            let req = WorkerRequest::RollbackTransaction {
                tx_id: base_tx_id.clone(),
            };
            let primary_events = if use_ipc {
                let rb_session = format!("rb-{base_tx_id}");
                self.dispatch_elevated_or_sim(&mut backend_guard, &rb_session, req)?
            } else {
                let mut evs = Vec::new();
                execute_request(&mut *backend_guard, req, &mut evs)
                    .map_err(|err| err.to_string())?;
                evs
            };
            Self::verify_worker_events(&primary_events, true)?;
            events.extend(primary_events);
        }

        if let Some(ref usr_journal) = companion_journal
            && usr_journal.rolled_back_unix_sec.is_none()
        {
            let mut usr_events = Vec::new();
            execute_request(
                &mut *backend_guard,
                WorkerRequest::RollbackTransaction {
                    tx_id: paired_user_tx,
                },
                &mut usr_events,
            )
            .map_err(|err| err.to_string())?;
            Self::verify_worker_events(&usr_events, true)?;
            events.extend(usr_events);
        }

        let restored_count: usize = events
            .iter()
            .filter_map(|ev| match ev {
                WorkerEvent::ManualRollbackCompleted { restored_count, .. } => {
                    Some(*restored_count)
                }
                _ => None,
            })
            .sum();

        let next_active = backend_guard
            .list_rollback_journals()
            .ok()
            .map(unify_journal_history)
            .and_then(|list| list.into_iter().find(RollbackJournal::is_active))
            .map(|j| j.tx_id);
        if let Ok(mut last_tx) = self.last_committed_tx_id.lock() {
            *last_tx = next_active;
        }

        Ok(RollbackResponse {
            tx_id: base_tx_id,
            restored_count,
            used_elevation,
            events,
        })
    }
}

#[cfg(test)]
mod tests {
    use ipc_contract::WorkerEvent;
    use win_platform::SimulatedWindowsBackend;

    use super::OptimizerCoordinator;

    #[test]
    fn verify_worker_events_rejects_missing_terminal_completion_event() {
        assert!(
            OptimizerCoordinator::<SimulatedWindowsBackend>::verify_worker_events(&[], false)
                .is_err()
        );
        assert!(
            OptimizerCoordinator::<SimulatedWindowsBackend>::verify_worker_events(&[], true)
                .is_err()
        );
        assert!(
            OptimizerCoordinator::<SimulatedWindowsBackend>::verify_worker_events(
                &[WorkerEvent::TransactionCommitted {
                    tx_id: "tx-1".to_string(),
                    freed_bytes: 0,
                }],
                false
            )
            .is_ok()
        );
        assert!(
            OptimizerCoordinator::<SimulatedWindowsBackend>::verify_worker_events(
                &[WorkerEvent::ManualRollbackCompleted {
                    tx_id: "tx-1".to_string(),
                    restored_count: 1,
                }],
                true
            )
            .is_ok()
        );
    }
}
