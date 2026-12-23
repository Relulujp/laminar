#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

//! Closed-schema IPC protocol, beginner-friendly action classification, and shared
//! telemetry/comparison contracts between the unprivileged UI/CLI process and the
//! on-demand elevated Windows worker binary.
//!
//! Arbitrary registry keys, `SOFTWARE\Policies` hijacks, Windows Security / Defender edits,
//! shell command strings, and arbitrary filesystem deletion paths are structurally
//! unrepresentable in [`ActionOp`].

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Wire protocol version shared between the unprivileged client and elevated worker.
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum serialized IPC frame size (256 KiB) to prevent allocation abuse.
pub const MAX_IPC_FRAME_BYTES: usize = 256 * 1024;

/// Suffix identifying an internal user-context split companion journal (`<tx_id>-usr`).
pub const USER_SPLIT_TX_SUFFIX: &str = "-usr";

/// Canonical Windows Balanced power scheme GUID (`381b4222-f694-41f0-9685-ff5bb260df2e`).
///
/// Modern AMD Ryzen (`CPPC2` / `3D V-Cache`) and Intel (`Speed Shift EPP` / `Thread Director`)
/// processors boost single- and multi-core clocks naturally from `Balanced` while allowing
/// idle cores to enter deep C-states instead of pinning 100% minimum clock heat.
pub const NATURAL_BALANCED_SCHEME_GUID: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";

/// Canonical short action keys accepted by CLI `--only`/`--skip` and UI checkboxes.
pub const KNOWN_ACTION_KEYS: &[&str] = &[
    "temp",
    "gamedvr",
    "bgapps",
    "transparency",
    "tips",
    "websearch",
    "gamemode",
    "power",
    "hags",
    "usb",
    "trim",
    "hdd",
    "mmcss",
    "tcp",
    "memory",
    "powerthrottle",
    "tdr",
    "fso",
];

/// Validation and framing errors for IPC messages.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ContractError {
    #[error("unsupported IPC protocol version {actual} (expected {expected})")]
    UnsupportedProtocolVersion { expected: u32, actual: u32 },

    #[error("transaction identifier must contain 1..=64 ASCII alphanumeric, hyphen, or underscore characters")]
    InvalidTransactionId,

    #[error("execution plan must contain at least one operation")]
    EmptyExecutionPlan,

    #[error("invalid drive letter '{0}': expected ASCII uppercase A..=Z")]
    InvalidDriveLetter(char),

    #[error("invalid USB PnP device instance identifier: expected 3-segment USB\\<HardwareId>\\<InstanceId>")]
    InvalidUsbHubInstanceId,

    #[error("HDD spin-down timeout {0} minutes is outside safe range 1..=240")]
    InvalidSpinDownMinutes(u32),

    #[error("safe temp cleanup minimum age {0} hours must be at least 24 hours")]
    UnsafeCleanupAgeHours(u32),

    #[error("IPC frame size {0} bytes exceeds limit of {MAX_IPC_FRAME_BYTES} bytes")]
    FrameTooLarge(usize),

    #[error("JSON serialization failure: {0}")]
    Serialization(String),

    #[error("I/O framing failure: {0}")]
    Io(String),
}

/// Top-level command sent from the unprivileged client to the elevated worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkerRequest {
    ApplyPlan(ExecutionPlan),
    RollbackTransaction { tx_id: String },
}

/// Validated batch of closed-enum operations bound to a single transaction ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPlan {
    pub protocol_version: u32,
    pub tx_id: String,
    pub operations: Vec<ActionOp>,
}

impl ExecutionPlan {
    /// Validates protocol version, transaction ID syntax, and operation bounds.
    ///
    /// # Errors
    /// Returns [`ContractError`] if the protocol version, transaction ID, or any operation parameter is invalid.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(ContractError::UnsupportedProtocolVersion {
                expected: PROTOCOL_VERSION,
                actual: self.protocol_version,
            });
        }
        validate_tx_id(&self.tx_id)?;
        if self.operations.is_empty() {
            return Err(ContractError::EmptyExecutionPlan);
        }
        for op in &self.operations {
            op.validate()?;
        }
        Ok(())
    }

    /// Returns `true` when at least one operation in this plan requires Administrator elevation.
    #[must_use]
    pub fn requires_elevation(&self) -> bool {
        self.operations.iter().any(ActionOp::requires_elevation)
    }
}

/// Validates that a transaction ID is safe for use as a journal filename stem.
///
/// # Errors
/// Returns [`ContractError::InvalidTransactionId`] when `tx_id` is empty, exceeds 64 bytes, or contains unsafe characters.
pub fn validate_tx_id(tx_id: &str) -> Result<(), ContractError> {
    let len = tx_id.len();
    if (1..=64).contains(&len)
        && tx_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Ok(())
    } else {
        Err(ContractError::InvalidTransactionId)
    }
}

/// Validates a full `PnP` USB device instance path (`USB\<HardwareId>\<InstanceId>`).
#[must_use]
pub fn is_valid_usb_instance_id(hub_instance_id: &str) -> bool {
    let trimmed = hub_instance_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 200
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.chars().any(char::is_control)
    {
        return false;
    }

    let segments: Vec<&str> = trimmed.split('\\').collect();
    if segments.len() < 3 {
        return false;
    }
    if !segments[0].eq_ignore_ascii_case("USB") {
        return false;
    }
    segments
        .iter()
        .all(|seg| !seg.is_empty() && seg.trim() == *seg)
}

/// Natural CPU-topology-aware power profiles that avoid counterproductive
/// "High / Ultimate Performance" 100%-minimum-clock heat lock-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SafePowerProfile {
    #[serde(alias = "HybridBalancedHighPerf")]
    HybridBalancedNatural,
    X3dBalancedKeepParking,
    #[serde(alias = "DesktopSustainedPerf")]
    DesktopBalancedNatural,
    BatterySafeCreator,
}

impl SafePowerProfile {
    /// Canonical Windows power scheme GUID mapped to this natural profile.
    ///
    /// Every profile anchors on Windows `Balanced` (`381b4222-f694-41f0-9685-ff5bb260df2e`)
    /// so `CPPC2` / `Speed Shift EPP` autonomous hardware boost, idle C-states, `3D V-Cache`
    /// CCD parking, and `Intel Thread Director` work without idle thermal waste.
    #[must_use]
    pub const fn target_scheme_guid(self) -> &'static str {
        let _ = self;
        NATURAL_BALANCED_SCHEME_GUID
    }

    /// Concise plain-Japanese profile label.
    #[must_use]
    pub const fn label_ja(self) -> &'static str {
        match self {
            Self::HybridBalancedNatural => "P/Eコア適合 標準バランス (PCIe省電力スパイク解除)",
            Self::X3dBalancedKeepParking => "3D V-Cache適合 標準バランス (PCIe省電力スパイク解除)",
            Self::DesktopBalancedNatural => "自然ブースト 標準バランス (無理な高クロック固定を解除)",
            Self::BatterySafeCreator => "ノート熱保護 標準バランス (バッテリー省電力を維持)",
        }
    }
}

/// High-level user-facing optimization pillar for simplified UI grouping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionCategory {
    Cleanup,
    WindowsDefaults,
    NaturalBuildTune,
}

impl ActionCategory {
    #[must_use]
    pub const fn label_ja(self) -> &'static str {
        match self {
            Self::Cleanup => "不要ファイルの安全お掃除",
            Self::WindowsDefaults => "重くなりがちなWindows標準設定のオフ",
            Self::NaturalBuildTune => "PCビルドに合わせた自然な性能引き出し",
        }
    }
}

/// Preset optimization modes shared across the CLI and Tauri desktop UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptimizationPreset {
    /// All safe natural build tunes, Windows bottleneck disablers, and Recycle-Bin cleanup.
    #[default]
    RecommendedAll,
    /// Strictly zero-UAC user-context actions (`HKCU` Windows settings + Game Mode + Recycle-Bin cleanup).
    QuickHygieneNoUac,
    /// Strictly Windows built-in performance-draining default settings (`gamedvr`, `bgapps`, `transparency`, `tips`, `websearch`).
    WindowsDefaultsOnly,
    /// Strictly hardware/build-matched natural tuning (`gamemode`, `power`, `hags`, `usb`, `trim`, `hdd`, `mmcss`, `tcp`).
    NaturalBuildOnly,
    /// Streaming, OBS, ASIO, and real-time latency repairs without disk/temp batch.
    StreamAndAudio,
    /// Storage health and expired temp cleanup (`trim`, `hdd`, `temp`).
    StorageHealth,
}

impl OptimizationPreset {
    /// Parses a CLI or UI preset name into an [`OptimizationPreset`].
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" | "full" | "recommended" | "recommended_all" | "auto" => {
                Some(Self::RecommendedAll)
            }
            "quick" | "clean-quick" | "user" | "user-only" | "no-uac" | "quick_hygiene_no_uac" => {
                Some(Self::QuickHygieneNoUac)
            }
            "windows" | "debloat" | "win-defaults" | "windows_defaults_only" => {
                Some(Self::WindowsDefaultsOnly)
            }
            "build" | "natural" | "hardware" | "natural_build_only" => {
                Some(Self::NaturalBuildOnly)
            }
            "stream" | "audio" | "stream-audio" | "stream_and_audio" => Some(Self::StreamAndAudio),
            "storage" | "disk" | "storage_health" => Some(Self::StorageHealth),
            _ => None,
        }
    }

    /// Returns `true` when `op` belongs to this preset.
    #[must_use]
    pub const fn includes_op(self, op: &ActionOp) -> bool {
        match self {
            Self::RecommendedAll => true,
            Self::QuickHygieneNoUac => !op.requires_elevation(),
            Self::WindowsDefaultsOnly => matches!(op.category(), ActionCategory::WindowsDefaults),
            Self::NaturalBuildOnly => matches!(op.category(), ActionCategory::NaturalBuildTune),
            Self::StreamAndAudio => matches!(
                op,
                ActionOp::ApplyPowerProfile { .. }
                    | ActionOp::EnsureWindowsGameModeEnabled
                    | ActionOp::DisableGameDvrBackgroundCaptureOnly
                    | ActionOp::DisableBackgroundUwpApps
                    | ActionOp::DisableDesktopTransparencyBlur
                    | ActionOp::EnableHagsForHighVramGpu
                    | ActionOp::DisableUsbSelectiveSuspendOnAudioHub { .. }
                    | ActionOp::SetMultimediaNetworkThrottling { .. }
                    | ActionOp::RepairTcpAutoTuningToNormal
                    | ActionOp::RepairMemoryManagementDefaults
                    | ActionOp::RepairPowerThrottlingOverride
                    | ActionOp::RepairGpuTdrDisabled
                    | ActionOp::RepairFullscreenOptimizations
            ),
            Self::StorageHealth => matches!(
                op,
                ActionOp::RepairSsdTrim { .. }
                    | ActionOp::ExtendHddSpinDownTimeout { .. }
                    | ActionOp::CleanExpiredSafeTemp { .. }
            ),
        }
    }

    /// Concise Japanese preset name.
    #[must_use]
    pub const fn label_ja(self) -> &'static str {
        match self {
            Self::RecommendedAll => "おすすめ一括",
            Self::QuickHygieneNoUac => "管理者許可なしで整理・軽量化",
            Self::WindowsDefaultsOnly => "Windows負荷設定オフのみ",
            Self::NaturalBuildOnly => "ビルド適合チューンのみ",
            Self::StreamAndAudio => "配信・音声優先",
            Self::StorageHealth => "ストレージ保守・お掃除",
        }
    }
}

/// Closed enumeration of permitted system maintenance, Windows default de-throttling,
/// and natural hardware tuning mutations.
///
/// Never exposes raw registry paths, `SOFTWARE\Policies` keys, security service controls,
/// or arbitrary directory paths over IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionOp {
    CleanExpiredSafeTemp { min_age_hours: u32 },
    DisableGameDvrBackgroundCaptureOnly,
    DisableBackgroundUwpApps,
    DisableDesktopTransparencyBlur,
    DisableWindowsTipsAndSuggestions,
    DisableStartMenuWebSearch,
    EnsureWindowsGameModeEnabled,
    ApplyPowerProfile { profile: SafePowerProfile },
    EnableHagsForHighVramGpu,
    DisableUsbSelectiveSuspendOnAudioHub { hub_instance_id: String },
    RepairSsdTrim { drive_letter: char },
    ExtendHddSpinDownTimeout { minutes: u32 },
    SetMultimediaNetworkThrottling { throttling_index: u32 },
    RepairTcpAutoTuningToNormal,
    RepairMemoryManagementDefaults,
    RepairPowerThrottlingOverride,
    RepairGpuTdrDisabled,
    RepairFullscreenOptimizations,
}

impl ActionOp {
    /// Stable short identifier used for `--only` / `--skip` CLI flags and selective UI execution.
    #[must_use]
    pub const fn short_key(&self) -> &'static str {
        match self {
            Self::CleanExpiredSafeTemp { .. } => "temp",
            Self::DisableGameDvrBackgroundCaptureOnly => "gamedvr",
            Self::DisableBackgroundUwpApps => "bgapps",
            Self::DisableDesktopTransparencyBlur => "transparency",
            Self::DisableWindowsTipsAndSuggestions => "tips",
            Self::DisableStartMenuWebSearch => "websearch",
            Self::EnsureWindowsGameModeEnabled => "gamemode",
            Self::ApplyPowerProfile { .. } => "power",
            Self::EnableHagsForHighVramGpu => "hags",
            Self::DisableUsbSelectiveSuspendOnAudioHub { .. } => "usb",
            Self::RepairSsdTrim { .. } => "trim",
            Self::ExtendHddSpinDownTimeout { .. } => "hdd",
            Self::SetMultimediaNetworkThrottling { .. } => "mmcss",
            Self::RepairTcpAutoTuningToNormal => "tcp",
            Self::RepairMemoryManagementDefaults => "memory",
            Self::RepairPowerThrottlingOverride => "powerthrottle",
            Self::RepairGpuTdrDisabled => "tdr",
            Self::RepairFullscreenOptimizations => "fso",
        }
    }

    /// Returns the high-level user-facing pillar this operation belongs to.
    #[must_use]
    pub const fn category(&self) -> ActionCategory {
        match self {
            Self::CleanExpiredSafeTemp { .. } => ActionCategory::Cleanup,
            Self::DisableGameDvrBackgroundCaptureOnly
            | Self::DisableBackgroundUwpApps
            | Self::DisableDesktopTransparencyBlur
            | Self::DisableWindowsTipsAndSuggestions
            | Self::DisableStartMenuWebSearch => ActionCategory::WindowsDefaults,
            Self::EnsureWindowsGameModeEnabled
            | Self::ApplyPowerProfile { .. }
            | Self::EnableHagsForHighVramGpu
            | Self::DisableUsbSelectiveSuspendOnAudioHub { .. }
            | Self::RepairSsdTrim { .. }
            | Self::ExtendHddSpinDownTimeout { .. }
            | Self::SetMultimediaNetworkThrottling { .. }
            | Self::RepairTcpAutoTuningToNormal
            | Self::RepairMemoryManagementDefaults
            | Self::RepairPowerThrottlingOverride
            | Self::RepairGpuTdrDisabled
            | Self::RepairFullscreenOptimizations => ActionCategory::NaturalBuildTune,
        }
    }

    /// Unique selection identifier distinguishing multi-instance ops (such as multiple USB hubs).
    #[must_use]
    pub fn selection_id(&self) -> String {
        match self {
            Self::DisableUsbSelectiveSuspendOnAudioHub { hub_instance_id } => {
                format!("usb:{}", hub_instance_id.to_ascii_lowercase())
            }
            _ => self.short_key().to_string(),
        }
    }

    /// Returns `true` when this mutation requires Administrator (`HKLM`, `powrprof`, `netsh`)
    /// privileges, and `false` when it runs safely in the current user's unprivileged token (`HKCU` / Explorer COM).
    #[must_use]
    pub const fn requires_elevation(&self) -> bool {
        !matches!(
            self,
            Self::CleanExpiredSafeTemp { .. }
                | Self::DisableGameDvrBackgroundCaptureOnly
                | Self::DisableBackgroundUwpApps
                | Self::DisableDesktopTransparencyBlur
                | Self::DisableWindowsTipsAndSuggestions
                | Self::DisableStartMenuWebSearch
                | Self::EnsureWindowsGameModeEnabled
                | Self::RepairFullscreenOptimizations
        )
    }

    /// Beginner-friendly Japanese operation title shared by CLI and GUI.
    #[must_use]
    pub fn title_ja(&self) -> String {
        match self {
            Self::CleanExpiredSafeTemp { min_age_hours } => {
                let days = (*min_age_hours) / 24;
                if days >= 1 && (*min_age_hours) % 24 == 0 {
                    format!("{days}日以上使われていない一時ファイル・クラッシュ記録をごみ箱へ移動")
                } else {
                    format!("{min_age_hours}時間超の古い一時ファイルをごみ箱へ移動")
                }
            }
            Self::DisableGameDvrBackgroundCaptureOnly => {
                "Windowsの自動ゲーム裏録画（Game DVR）をオフにする".to_string()
            }
            Self::DisableBackgroundUwpApps => {
                "使っていない標準ストアアプリの裏動作をオフにする".to_string()
            }
            Self::DisableDesktopTransparencyBlur => {
                "ウィンドウ背景の透明ぼかし描画（DWM負荷）をオフにする".to_string()
            }
            Self::DisableWindowsTipsAndSuggestions => {
                "Windowsのおすすめ通知・ヒント診断の裏動作をオフにする".to_string()
            }
            Self::DisableStartMenuWebSearch => {
                "スタートメニュー検索時のBing Web通信をオフにする".to_string()
            }
            Self::EnsureWindowsGameModeEnabled => {
                "Windows ゲームモードを有効化して前景アプリへの自動最適化を活かす".to_string()
            }
            Self::ApplyPowerProfile { profile } => {
                format!("電源設定を自然な自動ブースト構成へ整える（{}）", profile.label_ja())
            }
            Self::EnableHagsForHighVramGpu => {
                "大容量GPU向けの描画スケジューリング（HAGS）を有効にする".to_string()
            }
            Self::DisableUsbSelectiveSuspendOnAudioHub { hub_instance_id } => {
                format!("音響・ペンタブUSB機器の自動省電力切断をオフにする（{hub_instance_id}）")
            }
            Self::RepairSsdTrim { drive_letter } => {
                format!("無効になっていたSSDの速度維持機能（TRIM）を戻す（{drive_letter}:）")
            }
            Self::ExtendHddSpinDownTimeout { minutes } => {
                format!("データ用HDDの自動スリープ待機時間を延ばす（{minutes}分）")
            }
            Self::SetMultimediaNetworkThrottling { throttling_index } => {
                format!(
                    "外部ツールで崩れた音声・通信バランス値（MMCSS）を安全な値へ修復（{throttling_index}）"
                )
            }
            Self::RepairTcpAutoTuningToNormal => {
                "制限されていた通信速度の自動調整（TCP自動チューニング）を標準へ戻す".to_string()
            }
            Self::RepairMemoryManagementDefaults => {
                "メモリ圧迫や終了遅延を招く逆効果なメモリ管理設定を標準へ戻す".to_string()
            }
            Self::RepairPowerThrottlingOverride => {
                "CPUコア振り分けを妨げる電力スロットリング強制無効化を解除する".to_string()
            }
            Self::RepairGpuTdrDisabled => {
                "無効化されていたGPUハング自動復旧（TDR）を標準へ戻す".to_string()
            }
            Self::RepairFullscreenOptimizations => {
                "一括無効化されていたフルスクリーン最適化（FSO）を標準へ戻す".to_string()
            }
        }
    }

    /// Plain-language 1-sentence benefit explanation requiring zero PC knowledge.
    #[must_use]
    pub const fn plain_benefit_ja(&self) -> &'static str {
        match self {
            Self::CleanExpiredSafeTemp { .. } => {
                "制作データやログイン情報を避けて不要な一時ファイルだけをごみ箱へ移し、万一必要でもエクスプローラーから戻せる。"
            }
            Self::DisableGameDvrBackgroundCaptureOnly => {
                "ゲームや配信をしていない時まで裏でGPU録画が回り続けるのを防ぎ、Game Bar本体はそのまま残す。"
            }
            Self::DisableBackgroundUwpApps => {
                "開いていない天気やニュース等の標準アプリが裏でメモリとCPUを消費するのを抑える。"
            }
            Self::DisableDesktopTransparencyBlur => {
                "文字の滑らかさや色味は一切変えず、デスクトップの半透明ぼかし計算によるGPU負荷とカクつきを減らす。"
            }
            Self::DisableWindowsTipsAndSuggestions => {
                "作業中の通知ポップアップと使用状況の常時ヒント判定を止め、バックグラウンド負荷を減らす。"
            }
            Self::DisableStartMenuWebSearch => {
                "アプリを探すたびにネット検索が走ってスタートメニューが重くなるのを防ぎ、PC内検索を素早くする。"
            }
            Self::EnsureWindowsGameModeEnabled => {
                "3D V-CacheやP/EコアCPUが本来の設計どおり動くよう支援し、作業中の自動再起動通知も抑える。"
            }
            Self::ApplyPowerProfile { .. } => {
                "発熱と騒音が増えるだけの無意味な高クロック固定を避け、控えめな待機電力と瞬発ブーストを両立する標準バランスへ整える。"
            }
            Self::EnableHagsForHighVramGpu => {
                "12 GiB以上の余裕があるGPUでのみCPUの描画準備負担をGPUへ分担し、再起動後に反映される。"
            }
            Self::DisableUsbSelectiveSuspendOnAudioHub { .. } => {
                "オーディオインターフェースの音飛びや液タブのペン復帰遅れの原因になるUSB省電力切断だけを防ぐ。"
            }
            Self::RepairSsdTrim { .. } => {
                "SSDの書き込み速度低下を防ぐWindows標準の空き領域整理通知（TRIM）を正常な有効状態へ戻す。"
            }
            Self::ExtendHddSpinDownTimeout { .. } => {
                "保存用HDDが頻繁に回転停止してファイルを開くたびに数秒固まる現象を和らげる。"
            }
            Self::SetMultimediaNetworkThrottling { .. } => {
                "無理な高速化ツールが壊した通信割り込み上限を整え、音声の途切れやノイズを防ぐ。"
            }
            Self::RepairTcpAutoTuningToNormal => {
                "Windows本来の通信ウィンドウ自動調整（normal）へ戻し、配信や大容量ダウンロードの速度低下を直す。"
            }
            Self::RepairMemoryManagementDefaults => {
                "DisablePagingExecutive・LargeSystemCache・ClearPageFileAtShutdown の逆効果な強制値を0へ戻し、RAM圧迫やシャットダウン遅延を防ぐ。"
            }
            Self::RepairPowerThrottlingOverride => {
                "PowerThrottlingOff の強制無効を解除し、Intel P/Eコアの自動振り分けと省電力オフロードを正常に戻す。"
            }
            Self::RepairGpuTdrDisabled => {
                "TdrLevel = 0 を解除し、GPUドライバが一時停止した際にPC全体が復旧不能なフリーズへ陥るのを防ぐ。"
            }
            Self::RepairFullscreenOptimizations => {
                "旧世代のフルスクリーン最適化一括無効を解除し、Windows 11の低遅延表示やAlt+Tab切り替えを正常化する。"
            }
        }
    }

    /// Checks structural parameter invariants before an operation enters execution.
    ///
    /// # Errors
    /// Returns [`ContractError`] when an operation parameter violates safety bounds.
    pub fn validate(&self) -> Result<(), ContractError> {
        match self {
            Self::ApplyPowerProfile { .. }
            | Self::DisableGameDvrBackgroundCaptureOnly
            | Self::DisableBackgroundUwpApps
            | Self::DisableDesktopTransparencyBlur
            | Self::DisableWindowsTipsAndSuggestions
            | Self::DisableStartMenuWebSearch
            | Self::EnsureWindowsGameModeEnabled
            | Self::EnableHagsForHighVramGpu
            | Self::SetMultimediaNetworkThrottling { .. }
            | Self::RepairTcpAutoTuningToNormal
            | Self::RepairMemoryManagementDefaults
            | Self::RepairPowerThrottlingOverride
            | Self::RepairGpuTdrDisabled
            | Self::RepairFullscreenOptimizations => Ok(()),
            Self::DisableUsbSelectiveSuspendOnAudioHub { hub_instance_id } => {
                if is_valid_usb_instance_id(hub_instance_id) {
                    Ok(())
                } else {
                    Err(ContractError::InvalidUsbHubInstanceId)
                }
            }
            Self::RepairSsdTrim { drive_letter } => {
                if drive_letter.is_ascii_uppercase() {
                    Ok(())
                } else {
                    Err(ContractError::InvalidDriveLetter(*drive_letter))
                }
            }
            Self::ExtendHddSpinDownTimeout { minutes } => {
                if (1..=240).contains(minutes) {
                    Ok(())
                } else {
                    Err(ContractError::InvalidSpinDownMinutes(*minutes))
                }
            }
            Self::CleanExpiredSafeTemp { min_age_hours } => {
                if *min_age_hours >= 24 {
                    Ok(())
                } else {
                    Err(ContractError::UnsafeCleanupAgeHours(*min_age_hours))
                }
            }
        }
    }

    /// Concise technical identifier for audit logs and rollback journals.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::CleanExpiredSafeTemp { min_age_hours } => {
                format!("CleanExpiredSafeTemp(>={min_age_hours}h)")
            }
            Self::DisableGameDvrBackgroundCaptureOnly => {
                "DisableGameDvrBackgroundCaptureOnly".to_string()
            }
            Self::DisableBackgroundUwpApps => "DisableBackgroundUwpApps".to_string(),
            Self::DisableDesktopTransparencyBlur => "DisableDesktopTransparencyBlur".to_string(),
            Self::DisableWindowsTipsAndSuggestions => {
                "DisableWindowsTipsAndSuggestions".to_string()
            }
            Self::DisableStartMenuWebSearch => "DisableStartMenuWebSearch".to_string(),
            Self::EnsureWindowsGameModeEnabled => "EnsureWindowsGameModeEnabled".to_string(),
            Self::ApplyPowerProfile { profile } => format!("ApplyPowerProfile({profile:?})"),
            Self::EnableHagsForHighVramGpu => "EnableHagsForHighVramGpu".to_string(),
            Self::DisableUsbSelectiveSuspendOnAudioHub { hub_instance_id } => {
                format!("DisableUsbSelectiveSuspendOnAudioHub({hub_instance_id})")
            }
            Self::RepairSsdTrim { drive_letter } => format!("RepairSsdTrim({drive_letter}:)"),
            Self::ExtendHddSpinDownTimeout { minutes } => {
                format!("ExtendHddSpinDownTimeout({minutes}m)")
            }
            Self::SetMultimediaNetworkThrottling { throttling_index } => {
                format!("SetMultimediaNetworkThrottling({throttling_index})")
            }
            Self::RepairTcpAutoTuningToNormal => "RepairTcpAutoTuningToNormal".to_string(),
            Self::RepairMemoryManagementDefaults => "RepairMemoryManagementDefaults".to_string(),
            Self::RepairPowerThrottlingOverride => "RepairPowerThrottlingOverride".to_string(),
            Self::RepairGpuTdrDisabled => "RepairGpuTdrDisabled".to_string(),
            Self::RepairFullscreenOptimizations => "RepairFullscreenOptimizations".to_string(),
        }
    }
}

/// Classification of a scanned temporary file candidate under the 4-layer Creator Fence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CleanupDisposition {
    SafeToRecycle,
    Protected { rule: String },
}

/// Read-only inspection record for a single candidate file in temporary storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TempFileEntry {
    pub path: String,
    pub size_bytes: u64,
    pub age_hours: u32,
    pub is_locked: bool,
    pub disposition: CleanupDisposition,
}

/// Aggregated read-only scan summary of reclaimable vs protected files in temp scopes.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CleanupScanSummary {
    pub reclaimable_bytes: u64,
    pub protected_bytes: u64,
    pub safe_file_count: usize,
    pub protected_file_count: usize,
    pub entries: Vec<TempFileEntry>,
}

/// Lightweight real-time telemetry sample polled without spawning subprocesses (`< 2 ms` on Windows).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveTelemetrySample {
    pub sampled_unix_ms: u64,
    /// CPU busy utilization in permille (`0..=1000`, e.g. `245` = `24.5%`).
    pub cpu_usage_permille: u32,
    pub total_ram_mb: u64,
    pub used_ram_mb: u64,
    pub available_ram_mb: u64,
    pub memory_load_percent: u32,
    pub primary_disk_drive: char,
    pub primary_disk_free_bytes: u64,
    pub primary_disk_total_bytes: u64,
    pub active_power_scheme_guid: Option<String>,
    pub active_pcie_lspm_ac: Option<u32>,
    pub on_battery: bool,
    pub running_process_count: usize,
    pub blocking_creator_apps: Vec<String>,
}

/// Point-in-time system configuration and resource baseline captured before and after optimization.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemBaselineSnapshot {
    pub captured_unix_sec: u64,
    pub active_power_scheme_guid: Option<String>,
    pub active_pcie_lspm_ac: Option<u32>,
    pub active_hdd_spindown_ac_seconds: Option<u32>,
    pub game_dvr_enabled: bool,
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
    pub hags_enabled: bool,
    pub impaired_ssd_trim_count: usize,
    pub pending_usb_selective_suspend_count: usize,
    pub tcp_autotuning_level: String,
    pub mmcss_network_throttling_index: Option<u32>,
    #[serde(default)]
    pub counterproductive_registry_issue_count: usize,
    pub reclaimable_temp_bytes: u64,
    pub reclaimable_temp_count: usize,
    pub available_ram_mb: u64,
    pub total_ram_mb: u64,
    pub primary_disk_free_bytes: u64,
    pub actionable_issue_count: usize,
}

const fn default_true() -> bool {
    true
}

impl SystemBaselineSnapshot {
    /// Counts how many Windows built-in performance-draining settings are currently active.
    #[must_use]
    pub const fn active_windows_bottleneck_count(&self) -> usize {
        (self.game_dvr_enabled as usize)
            + (self.background_uwp_apps_enabled as usize)
            + (self.desktop_transparency_enabled as usize)
            + (self.windows_tips_enabled as usize)
            + (self.start_menu_web_search_enabled as usize)
    }
}

/// Single measured row inside a [`BeforeAfterComparison`] report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparisonMetricRow {
    pub key: String,
    pub label: String,
    pub before_value: String,
    pub after_value: String,
    pub delta_summary: String,
    pub changed: bool,
}

/// Measured before-and-after comparison bound to a committed transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeforeAfterComparison {
    pub tx_id: String,
    pub freed_bytes: u64,
    pub resolved_issue_count: usize,
    pub before: SystemBaselineSnapshot,
    pub after: SystemBaselineSnapshot,
    pub rows: Vec<ComparisonMetricRow>,
}

/// Supported Windows Registry root hives for reversible DWORD snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RegHive {
    Hkcu,
    Hklm,
}

/// Privilege scope recorded for a persisted [`RollbackJournal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalScope {
    #[default]
    SystemAndUser,
    UserOnly,
    SystemOnly,
}

/// Write-ahead rollback journal persisted atomically before any mutation runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackJournal {
    pub tx_id: String,
    pub created_unix_sec: u64,
    pub restore_point_seq: Option<u64>,
    pub entries: Vec<UndoEntry>,
    /// Unix timestamp recorded once this journal has been rolled back, preventing duplicate restores.
    #[serde(default)]
    pub rolled_back_unix_sec: Option<u64>,
    /// Execution privilege scope of the committed transaction.
    #[serde(default)]
    pub scope: JournalScope,
    /// Human-readable operation labels committed in this transaction.
    #[serde(default)]
    pub applied_operations: Vec<String>,
    /// Optional measured before/after comparison snapshot persisted after commit.
    #[serde(default)]
    pub comparison: Option<BeforeAfterComparison>,
}

impl RollbackJournal {
    /// Returns `true` when this journal has reversible entries that have not yet been rolled back.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.rolled_back_unix_sec.is_none() && !self.entries.is_empty()
    }

    /// Returns `true` when this journal is an internal user-context split companion (`<tx_id>-usr`).
    #[must_use]
    pub fn is_internal_companion(&self) -> bool {
        self.tx_id.ends_with(USER_SPLIT_TX_SUFFIX)
    }

    /// Returns the base transaction ID with any `-usr` split suffix stripped.
    #[must_use]
    pub fn primary_tx_id(&self) -> &str {
        self.tx_id
            .strip_suffix(USER_SPLIT_TX_SUFFIX)
            .unwrap_or(&self.tx_id)
    }

    /// Returns `true` when rolling back this journal requires Administrator privileges.
    #[must_use]
    pub fn requires_elevation_for_rollback(&self) -> bool {
        self.entries.iter().any(UndoEntry::requires_elevation)
    }
}

/// Exact pre-mutation state snapshot allowing deterministic reverse restoration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UndoEntry {
    RegistryDword {
        hive: RegHive,
        subkey: String,
        value_name: String,
        previous: Option<u32>,
    },
    PowerSchemeGuid {
        previous_guid: String,
        modified_scheme_guid: String,
        previous_pcie_lspm_ac: Option<u32>,
    },
    HddSpinDownSeconds {
        scheme_guid: String,
        previous_ac_seconds: u32,
    },
    UsbHubSelectiveSuspend {
        hub_instance_id: String,
        previous_enabled: bool,
    },
    SsdTrimFlag {
        drive_letter: char,
        previous_disable_delete_notify: u32,
    },
    TcpAutoTuningLevel {
        previous_level: String,
    },
}

impl UndoEntry {
    /// Returns `true` when restoring this undo entry requires Administrator privileges.
    #[must_use]
    pub const fn requires_elevation(&self) -> bool {
        !matches!(
            self,
            Self::RegistryDword {
                hive: RegHive::Hkcu,
                ..
            }
        )
    }
}

/// Structured progress, audit, and completion events emitted by the worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkerEvent {
    PreflightBlocked {
        running_creator_apps: Vec<String>,
    },
    RestorePointCreated {
        sequence_number: u64,
    },
    RestorePointSkipped {
        reason: String,
    },
    JournalPersisted {
        path: String,
    },
    StepCompleted {
        index: usize,
        total: usize,
        summary: String,
    },
    TransactionCommitted {
        tx_id: String,
        freed_bytes: u64,
    },
    RolledBackOnError {
        failed_step: usize,
        reason: String,
    },
    ManualRollbackCompleted {
        tx_id: String,
        restored_count: usize,
    },
}

/// Serializes any IPC value into compact UTF-8 JSON bytes.
///
/// # Errors
/// Returns [`ContractError`] if serialization fails or exceeds [`MAX_IPC_FRAME_BYTES`].
pub fn to_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ContractError> {
    let bytes =
        serde_json::to_vec(value).map_err(|err| ContractError::Serialization(err.to_string()))?;
    if bytes.len() > MAX_IPC_FRAME_BYTES {
        return Err(ContractError::FrameTooLarge(bytes.len()));
    }
    Ok(bytes)
}

/// Deserializes an IPC value from UTF-8 JSON bytes with size bounds enforcement.
///
/// # Errors
/// Returns [`ContractError`] if `bytes` exceeds [`MAX_IPC_FRAME_BYTES`] or fails JSON decoding.
pub fn from_json_bytes<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, ContractError> {
    if bytes.len() > MAX_IPC_FRAME_BYTES {
        return Err(ContractError::FrameTooLarge(bytes.len()));
    }
    serde_json::from_slice(bytes).map_err(|err| ContractError::Serialization(err.to_string()))
}

/// Writes a 4-byte little-endian length-prefixed JSON frame onto a byte stream.
///
/// # Errors
/// Returns [`ContractError`] if serialization or stream writing fails.
pub fn write_length_prefixed_frame<W: Write, T: Serialize>(
    writer: &mut W,
    message: &T,
) -> Result<(), ContractError> {
    let payload = to_json_bytes(message)?;
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| ContractError::FrameTooLarge(payload.len()))?;
    writer
        .write_all(&len_u32.to_le_bytes())
        .map_err(|err| ContractError::Io(err.to_string()))?;
    writer
        .write_all(&payload)
        .map_err(|err| ContractError::Io(err.to_string()))?;
    writer
        .flush()
        .map_err(|err| ContractError::Io(err.to_string()))?;
    Ok(())
}

/// Reads a 4-byte little-endian length-prefixed JSON frame from a byte stream.
///
/// # Errors
/// Returns [`ContractError`] if reading fails, the frame exceeds [`MAX_IPC_FRAME_BYTES`], or JSON decoding fails.
pub fn read_length_prefixed_frame<R: Read, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<T, ContractError> {
    let mut header = [0_u8; 4];
    reader
        .read_exact(&mut header)
        .map_err(|err| ContractError::Io(err.to_string()))?;
    let frame_len = u32::from_le_bytes(header) as usize;
    if frame_len > MAX_IPC_FRAME_BYTES {
        return Err(ContractError::FrameTooLarge(frame_len));
    }
    let mut buf = vec![0_u8; frame_len];
    reader
        .read_exact(&mut buf)
        .map_err(|err| ContractError::Io(err.to_string()))?;
    from_json_bytes(&buf)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn sample_plan() -> ExecutionPlan {
        ExecutionPlan {
            protocol_version: PROTOCOL_VERSION,
            tx_id: "tx-20261220-1".to_string(),
            operations: vec![
                ActionOp::ApplyPowerProfile {
                    profile: SafePowerProfile::X3dBalancedKeepParking,
                },
                ActionOp::EnsureWindowsGameModeEnabled,
                ActionOp::DisableGameDvrBackgroundCaptureOnly,
                ActionOp::DisableBackgroundUwpApps,
                ActionOp::DisableDesktopTransparencyBlur,
                ActionOp::DisableWindowsTipsAndSuggestions,
                ActionOp::DisableStartMenuWebSearch,
                ActionOp::EnableHagsForHighVramGpu,
                ActionOp::DisableUsbSelectiveSuspendOnAudioHub {
                    hub_instance_id: r"USB\ROOT_HUB30\4&22A1B3C&0&0".to_string(),
                },
                ActionOp::RepairSsdTrim { drive_letter: 'C' },
                ActionOp::ExtendHddSpinDownTimeout { minutes: 30 },
                ActionOp::SetMultimediaNetworkThrottling {
                    throttling_index: 30,
                },
                ActionOp::RepairTcpAutoTuningToNormal,
                ActionOp::RepairMemoryManagementDefaults,
                ActionOp::RepairPowerThrottlingOverride,
                ActionOp::RepairGpuTdrDisabled,
                ActionOp::RepairFullscreenOptimizations,
                ActionOp::CleanExpiredSafeTemp { min_age_hours: 72 },
            ],
        }
    }

    #[test]
    fn natural_power_profiles_never_force_high_or_ultimate_performance_scheme() {
        for profile in [
            SafePowerProfile::HybridBalancedNatural,
            SafePowerProfile::X3dBalancedKeepParking,
            SafePowerProfile::DesktopBalancedNatural,
            SafePowerProfile::BatterySafeCreator,
        ] {
            assert_eq!(profile.target_scheme_guid(), NATURAL_BALANCED_SCHEME_GUID);
        }

        // Legacy v0.2 serialized profile names deserialize seamlessly via serde aliases.
        let legacy: Result<SafePowerProfile, _> = serde_json::from_str("\"DesktopSustainedPerf\"");
        assert_eq!(legacy.ok(), Some(SafePowerProfile::DesktopBalancedNatural));
    }

    #[test]
    fn execution_plan_validates_and_zero_uac_user_ops_require_no_elevation() {
        let plan = sample_plan();
        assert_eq!(plan.validate(), Ok(()));
        assert!(plan.requires_elevation());

        let user_only_plan = ExecutionPlan {
            protocol_version: PROTOCOL_VERSION,
            tx_id: "tx-user-only-1".to_string(),
            operations: vec![
                ActionOp::CleanExpiredSafeTemp { min_age_hours: 72 },
                ActionOp::DisableGameDvrBackgroundCaptureOnly,
                ActionOp::DisableBackgroundUwpApps,
                ActionOp::DisableDesktopTransparencyBlur,
                ActionOp::DisableWindowsTipsAndSuggestions,
                ActionOp::DisableStartMenuWebSearch,
                ActionOp::EnsureWindowsGameModeEnabled,
                ActionOp::RepairFullscreenOptimizations,
            ],
        };
        assert!(!user_only_plan.requires_elevation());
        assert!(
            user_only_plan
                .operations
                .iter()
                .all(|op| OptimizationPreset::QuickHygieneNoUac.includes_op(op))
        );

        let req = WorkerRequest::ApplyPlan(plan);
        let encoded = to_json_bytes(&req).unwrap_or_default();
        let decoded: Result<WorkerRequest, _> = from_json_bytes(&encoded);
        assert_eq!(decoded, Ok(req));
    }

    #[test]
    fn rollback_journal_and_events_round_trip_via_length_framed_pipe() {
        let journal = RollbackJournal {
            tx_id: "tx-20261220-1".to_string(),
            created_unix_sec: 1_796_875_200,
            restore_point_seq: Some(42),
            entries: vec![
                UndoEntry::RegistryDword {
                    hive: RegHive::Hkcu,
                    subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR".to_string(),
                    value_name: "AppCaptureEnabled".to_string(),
                    previous: Some(1),
                },
                UndoEntry::PowerSchemeGuid {
                    previous_guid: "a1841308-3541-4fab-bc81-f71556f20b4a".to_string(),
                    modified_scheme_guid: NATURAL_BALANCED_SCHEME_GUID.to_string(),
                    previous_pcie_lspm_ac: Some(1),
                },
            ],
            rolled_back_unix_sec: None,
            scope: JournalScope::SystemAndUser,
            applied_operations: vec!["DisableGameDvrBackgroundCaptureOnly".to_string()],
            comparison: None,
        };
        assert!(journal.is_active());
        assert!(!journal.is_internal_companion());
        assert_eq!(journal.primary_tx_id(), "tx-20261220-1");
        assert!(journal.requires_elevation_for_rollback());

        let mut pipe_buf = Vec::new();
        assert_eq!(write_length_prefixed_frame(&mut pipe_buf, &journal), Ok(()));

        let events = vec![
            WorkerEvent::PreflightBlocked {
                running_creator_apps: vec!["obs64.exe".to_string()],
            },
            WorkerEvent::RestorePointCreated {
                sequence_number: 42,
            },
            WorkerEvent::RestorePointSkipped {
                reason: "ERROR_SERVICE_DISABLED (1058)".to_string(),
            },
            WorkerEvent::JournalPersisted {
                path: r"C:\ProgramData\Laminar\journals\tx-20261220-1.json".to_string(),
            },
            WorkerEvent::StepCompleted {
                index: 0,
                total: 3,
                summary: "Applied X3D balanced profile".to_string(),
            },
            WorkerEvent::TransactionCommitted {
                tx_id: "tx-20261220-1".to_string(),
                freed_bytes: 1_048_576,
            },
            WorkerEvent::RolledBackOnError {
                failed_step: 2,
                reason: "simulated failure".to_string(),
            },
            WorkerEvent::ManualRollbackCompleted {
                tx_id: "tx-20261220-1".to_string(),
                restored_count: 2,
            },
        ];
        for ev in &events {
            assert_eq!(write_length_prefixed_frame(&mut pipe_buf, ev), Ok(()));
        }

        let mut cursor = Cursor::new(pipe_buf);
        let decoded_journal: Result<RollbackJournal, _> = read_length_prefixed_frame(&mut cursor);
        assert_eq!(decoded_journal, Ok(journal));

        for expected_ev in events {
            let decoded_ev: Result<WorkerEvent, _> = read_length_prefixed_frame(&mut cursor);
            assert_eq!(decoded_ev, Ok(expected_ev));
        }
    }

    #[test]
    fn legacy_v1_journal_json_without_new_optional_fields_deserializes_cleanly() {
        let legacy_json = br#"{
            "tx_id": "tx-legacy-1",
            "created_unix_sec": 1796875000,
            "restore_point_seq": null,
            "entries": [
                {
                    "RegistryDword": {
                        "hive": "Hkcu",
                        "subkey": "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\GameDVR",
                        "value_name": "AppCaptureEnabled",
                        "previous": 1
                    }
                }
            ]
        }"#;
        let parsed: Result<RollbackJournal, _> = from_json_bytes(legacy_json);
        assert!(parsed.is_ok());
        let j = parsed.unwrap_or_else(|e| panic!("{e}"));
        assert!(j.is_active());
        assert!(!j.requires_elevation_for_rollback());
        assert_eq!(j.rolled_back_unix_sec, None);
        assert_eq!(j.comparison, None);
    }

    #[test]
    fn rejects_protocol_mismatch_and_unsafe_parameters() {
        let mut bad_proto = sample_plan();
        bad_proto.protocol_version = 99;
        assert_eq!(
            bad_proto.validate(),
            Err(ContractError::UnsupportedProtocolVersion {
                expected: PROTOCOL_VERSION,
                actual: 99
            })
        );

        let mut bad_tx = sample_plan();
        bad_tx.tx_id = "../escape".to_string();
        assert_eq!(bad_tx.validate(), Err(ContractError::InvalidTransactionId));

        assert_eq!(
            ActionOp::RepairSsdTrim { drive_letter: 'c' }.validate(),
            Err(ContractError::InvalidDriveLetter('c'))
        );
        assert_eq!(
            ActionOp::CleanExpiredSafeTemp { min_age_hours: 12 }.validate(),
            Err(ContractError::UnsafeCleanupAgeHours(12))
        );
        assert_eq!(
            ActionOp::DisableUsbSelectiveSuspendOnAudioHub {
                hub_instance_id: "../bad".to_string()
            }
            .validate(),
            Err(ContractError::InvalidUsbHubInstanceId)
        );
    }

    #[test]
    fn usb_instance_id_validation_rejects_shallow_2_segment_keys_and_accepts_3_segment_pnp_paths() {
        assert!(!is_valid_usb_instance_id(r"USB\VID_056A&PID_0357"));
        assert!(!is_valid_usb_instance_id(r"USB\VID_056A&PID_0357\"));
        assert!(!is_valid_usb_instance_id(r"USB\\5&1A2B3C4D&0&2"));
        assert!(!is_valid_usb_instance_id(
            r"PCI\VEN_10DE&DEV_2684\4&11223344&0&0008"
        ));
        assert!(!is_valid_usb_instance_id(r"USB\VID_056A&PID_0357\..\Evil"));
        assert!(!is_valid_usb_instance_id(
            r"USB/VID_056A&PID_0357/5&1A2B3C4D&0&2"
        ));
        assert!(is_valid_usb_instance_id(
            r"USB\VID_056A&PID_0357\5&1A2B3C4D&0&2"
        ));
    }
}
