//! Hardware, OS build, peripheral, power, storage, memory, Windows settings, temp-scope, and process probing boundary.

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use ipc_contract::{CleanupDisposition, CleanupScanSummary, TempFileEntry};
use rule_engine::creator_fence::classify_cleanup_candidate;
use rule_engine::hardware_match::CpuTopology;

/// Maximum directory recursion depth when scanning `%TEMP%`, `CrashDumps`, `WER`, and UWP `TempState`.
pub const MAX_TEMP_SCAN_DEPTH: usize = 3;

/// Per-root scanned file ceiling ensuring one busy temp directory never starves `CrashDumps` or `WER`.
pub const MAX_FILES_PER_TEMP_ROOT: usize = 4_000;

/// Total scanned file ceiling across all temporary roots.
pub const MAX_TOTAL_SCANNED_FILES: usize = 12_000;

/// Maximum entries included in [`CleanupScanSummary::entries`] (sorted largest space-hogs first).
pub const MAX_SUMMARY_PREVIEW_ENTRIES: usize = 64;

/// Maximum number of UWP `AppData\Local\Packages\*\TempState` directories added per scan.
pub const MAX_UWP_TEMPSTATE_ROOTS: usize = 32;

/// Formats an accurate human-readable Windows 10 vs Windows 11 caption from `CurrentBuildNumber`
/// (`>= 22000` => Windows 11, avoiding Microsoft's legacy `"Windows 10"` `ProductName` compatibility string).
#[must_use]
pub fn format_windows_os_caption(
    current_build_str: Option<&str>,
    display_version: Option<&str>,
) -> String {
    let build_num = current_build_str
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let family = if build_num >= 22_000 {
        "Windows 11"
    } else if build_num >= 10_240 {
        "Windows 10"
    } else {
        "Windows"
    };
    let ver = display_version.map(str::trim).unwrap_or("");
    match (!ver.is_empty(), build_num > 0) {
        (true, true) => format!("{family} {ver} (Build {build_num})"),
        (true, false) => format!("{family} {ver}"),
        (false, true) => format!("{family} (Build {build_num})"),
        (false, false) => "Windows 10 / 11".to_string(),
    }
}

fn has_known_intel_hybrid_sku_token(upper_model: &str) -> bool {
    const HYBRID_MODEL_PREFIXES: &[&str] = &[
        "I9-12", "I7-12", "I5-12600K", "I5-12600KF", "I5-12500H", "I5-12450H", "I5-1240P",
        "I9-13", "I7-13", "I5-136", "I5-135", "I5-134", "I9-14", "I7-14", "I5-146", "I5-145",
        "I5-144",
    ];
    if upper_model.contains("CORE ULTRA") || upper_model.contains("CORE(TM) ULTRA") {
        return true;
    }
    HYBRID_MODEL_PREFIXES
        .iter()
        .any(|prefix| upper_model.contains(prefix))
}

/// Classifies CPU scheduler topology from `GetLogicalProcessorInformationEx` (`has_efficiency_cores`)
/// and model branding without false-positive substring matches on non-hybrid processors.
#[must_use]
pub fn classify_cpu_topology(cpu_model: &str, has_efficiency_cores: bool) -> CpuTopology {
    let upper = cpu_model.to_ascii_uppercase();
    if upper.contains("X3D") {
        return CpuTopology::AmdMultiCcdX3d;
    }
    if has_efficiency_cores || (upper.contains("INTEL") && has_known_intel_hybrid_sku_token(&upper))
    {
        return CpuTopology::IntelHybridPe;
    }
    CpuTopology::HomogeneousDesktop
}

/// Decodes raw Windows console output bytes resiliently across UTF-8 and Japanese CP932/Shift-JIS.
#[must_use]
pub fn decode_console_stdout_lossy(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if let Ok(utf8) = std::str::from_utf8(raw) {
        return utf8.to_string();
    }

    #[cfg(target_os = "windows")]
    {
        const CP932_AUTOTUNING_SIGNATURE: &[u8] =
            b"\x8e\xa9\x93\xae\x83\x60\x83\x85\x81\x5b\x83\x6a\x83\x93\x83\x4f";
        if raw
            .windows(CP932_AUTOTUNING_SIGNATURE.len())
            .any(|w| w == CP932_AUTOTUNING_SIGNATURE)
            && let Some(decoded) = crate::mutations::win32::decode_console_bytes_cp932_windows(raw)
        {
            return decoded;
        }
        crate::mutations::win32::decode_console_bytes_windows(raw)
    }

    #[cfg(not(target_os = "windows"))]
    {
        const CP932_TOKENS: &[(&[u8], &str)] = &[
            (
                b"\x8e\xa9\x93\xae\x83\x60\x83\x85\x81\x5b\x83\x6a\x83\x93\x83\x4f",
                "自動チューニング",
            ),
            (
                b"\x8d\x82\x93\x78\x90\xa7\x8c\xc0\x95\x74\x82\xab",
                "高度制限付き",
            ),
            (b"\x90\xa7\x8c\xc0\x95\x74\x82\xab", "制限付き"),
            (b"\x92\xca\x8f\xed", "通常"),
            (b"\x96\xb3\x8c\xf8", "無効"),
            (b"\x8e\x8e\x8c\xb1\x93\x49", "試験的"),
        ];

        let mut translated: Vec<u8> = Vec::with_capacity(raw.len());
        let mut idx = 0usize;
        while idx < raw.len() {
            let mut matched = false;
            for &(pat, replacement) in CP932_TOKENS {
                if raw[idx..].starts_with(pat) {
                    translated.extend_from_slice(replacement.as_bytes());
                    idx += pat.len();
                    matched = true;
                    break;
                }
            }
            if !matched {
                translated.push(raw[idx]);
                idx += 1;
            }
        }
        String::from_utf8_lossy(&translated).into_owned()
    }
}

/// Normalizes canonical English, localized Japanese, and numeric TCP auto-tuning tokens.
#[must_use]
pub fn normalize_autotuning_token(
    raw_token: &str,
    allow_numeric_cim: bool,
) -> Option<&'static str> {
    let trimmed = raw_token.trim();
    if trimmed.is_empty() {
        return None;
    }
    let compact = trimmed.to_ascii_lowercase().replace([' ', '_', '-'], "");
    match compact.as_str() {
        "normal" => return Some("normal"),
        "disabled" => return Some("disabled"),
        "highlyrestricted" => return Some("highlyrestricted"),
        "restricted" => return Some("restricted"),
        "experimental" => return Some("experimental"),
        "0" if allow_numeric_cim => return Some("disabled"),
        "1" if allow_numeric_cim => return Some("highlyrestricted"),
        "2" if allow_numeric_cim => return Some("restricted"),
        "3" if allow_numeric_cim => return Some("normal"),
        "4" if allow_numeric_cim => return Some("experimental"),
        _ => {}
    }

    match trimmed {
        "通常" => Some("normal"),
        "無効" => Some("disabled"),
        "高度制限付き" | "高度な制限付き" => Some("highlyrestricted"),
        "制限付き" => Some("restricted"),
        "試験的" => Some("experimental"),
        _ => None,
    }
}

fn split_netsh_key_value(line: &str) -> Option<(&str, &str)> {
    line.split_once(':').or_else(|| line.split_once('：'))
}

fn is_autotuning_label(lhs: &str) -> bool {
    let lower = lhs.to_ascii_lowercase();
    lower.contains("auto-tuning level")
        || lower.contains("autotuninglevel")
        || lower.contains("auto tuning level")
        || lower.contains("auto-tuning")
        || lower.contains("autotuning")
        || lhs.contains("自動チューニング")
}

/// Parses `netsh int tcp show global` output for `Receive Window Auto-Tuning Level` across locales.
#[must_use]
pub fn parse_netsh_autotuning_level(netsh_stdout: &str) -> Option<String> {
    for line in netsh_stdout.lines() {
        let Some((lhs, rhs)) = split_netsh_key_value(line) else {
            continue;
        };
        if is_autotuning_label(lhs) {
            return normalize_autotuning_token(rhs, false).map(str::to_string);
        }
    }

    for line in netsh_stdout.lines() {
        let Some((_, rhs)) = split_netsh_key_value(line) else {
            continue;
        };
        if let Some(canonical) = normalize_autotuning_token(rhs, false)
            && matches!(
                canonical,
                "normal" | "highlyrestricted" | "restricted" | "experimental"
            )
        {
            return Some(canonical.to_string());
        }
    }

    None
}

/// Appends bounded UWP `<LocalAppData>\Packages\*\TempState` directories to `roots`.
pub fn append_uwp_tempstate_roots(local_appdata: &Path, roots: &mut Vec<PathBuf>) {
    let packages_dir = local_appdata.join("Packages");
    let Ok(entries) = fs::read_dir(packages_dir) else {
        return;
    };
    let mut added = 0usize;
    for entry in entries.flatten() {
        if added >= MAX_UWP_TEMPSTATE_ROOTS {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let temp_state = entry.path().join("TempState");
        if temp_state.is_dir() && !roots.contains(&temp_state) {
            roots.push(temp_state);
            added += 1;
        }
    }
}

/// Computes safe user-scoped cleanup roots (`Temp`, `CrashDumps`, `WER` archives, and UWP `TempState`)
/// under `<UserProfile>\AppData\Local` when those directories exist on disk.
#[must_use]
pub fn temp_roots_for_user_profile(profile_dir: &Path) -> Vec<PathBuf> {
    let local_appdata = profile_dir.join("AppData").join("Local");
    let candidates = [
        local_appdata.join("Temp"),
        local_appdata.join("CrashDumps"),
        local_appdata
            .join("Microsoft")
            .join("Windows")
            .join("WER")
            .join("ReportArchive"),
        local_appdata
            .join("Microsoft")
            .join("Windows")
            .join("WER")
            .join("ReportQueue"),
    ];
    let mut roots: Vec<PathBuf> = candidates.into_iter().filter(|p| p.exists()).collect();
    append_uwp_tempstate_roots(&local_appdata, &mut roots);
    roots
}

/// Scanned raw file metadata collected from real temporary directories on disk.
#[derive(Debug, Clone)]
pub struct ScannedDiskTempFile {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub age_hours: u32,
    pub is_locked: bool,
    pub disposition: CleanupDisposition,
}

fn check_file_locked(path: &Path) -> bool {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(0);
    }
    opts.open(path).is_err()
}

fn walk_temp_dir_bounded(
    dir: &Path,
    depth: usize,
    min_age_hours: u32,
    now: SystemTime,
    root_cap: usize,
    out: &mut Vec<ScannedDiskTempFile>,
) {
    if depth > MAX_TEMP_SCAN_DEPTH || out.len() >= root_cap {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry_res in entries {
        if out.len() >= root_cap {
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            walk_temp_dir_bounded(&path, depth + 1, min_age_hours, now, root_cap, out);
        } else if ft.is_file() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let age_hours = meta
                .modified()
                .ok()
                .and_then(|mtime| now.duration_since(mtime).ok())
                .map_or(0, |dur| u32::try_from(dur.as_secs() / 3600).unwrap_or(u32::MAX));
            let is_locked = check_file_locked(&path);
            let path_str = path.to_string_lossy();
            let disposition =
                classify_cleanup_candidate(&path_str, age_hours, min_age_hours, is_locked);
            out.push(ScannedDiskTempFile {
                path,
                size_bytes: meta.len(),
                age_hours,
                is_locked,
                disposition,
            });
        }
    }
}

/// Scans `roots` fairly without following symlinks and returns both the raw file list and a
/// summary sorted with largest reclaimable files first.
#[must_use]
pub fn scan_temp_roots(
    roots: &[PathBuf],
    min_age_hours: u32,
) -> (Vec<ScannedDiskTempFile>, CleanupScanSummary) {
    let now = SystemTime::now();
    let mut raw_files = Vec::new();
    for root in roots {
        if raw_files.len() >= MAX_TOTAL_SCANNED_FILES {
            break;
        }
        if root.exists() {
            let root_cap =
                (raw_files.len() + MAX_FILES_PER_TEMP_ROOT).min(MAX_TOTAL_SCANNED_FILES);
            walk_temp_dir_bounded(root, 0, min_age_hours, now, root_cap, &mut raw_files);
        }
    }

    raw_files.sort_by(|a, b| {
        let a_safe = matches!(a.disposition, CleanupDisposition::SafeToRecycle);
        let b_safe = matches!(b.disposition, CleanupDisposition::SafeToRecycle);
        b_safe
            .cmp(&a_safe)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
    });

    let mut summary = CleanupScanSummary::default();
    for item in &raw_files {
        match &item.disposition {
            CleanupDisposition::SafeToRecycle => {
                summary.safe_file_count = summary.safe_file_count.saturating_add(1);
                summary.reclaimable_bytes =
                    summary.reclaimable_bytes.saturating_add(item.size_bytes);
            }
            CleanupDisposition::Protected { .. } => {
                summary.protected_file_count = summary.protected_file_count.saturating_add(1);
                summary.protected_bytes = summary.protected_bytes.saturating_add(item.size_bytes);
            }
        }
        if summary.entries.len() < MAX_SUMMARY_PREVIEW_ENTRIES {
            summary.entries.push(TempFileEntry {
                path: item.path.to_string_lossy().into_owned(),
                size_bytes: item.size_bytes,
                age_hours: item.age_hours,
                is_locked: item.is_locked,
                disposition: item.disposition.clone(),
            });
        }
    }

    (raw_files, summary)
}

#[cfg(target_os = "windows")]
pub mod win32 {
    //! Native Windows hardware, OS version, & user-preference probes (zero PowerShell/WMIC/CMD).

    use std::ffi::{OsStr, c_void};
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr;

    use ipc_contract::{NATURAL_BALANCED_SCHEME_GUID, RegHive, is_valid_usb_instance_id};
    use rule_engine::creator_fence::PROTECTED_SERVICES;
    use rule_engine::hardware_match::{
        DEFAULT_SAFE_TEMP_MIN_AGE_HOURS, DiskKind, DiskProfile, GpuProfile, HardwareSnapshot,
    };

    use super::{
        append_uwp_tempstate_roots, classify_cpu_topology, format_windows_os_caption,
        parse_netsh_autotuning_level, scan_temp_roots, temp_roots_for_user_profile,
    };
    use crate::PlatformError;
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
        win32::{
            GUID_DISK_IDLE_SETTING, GUID_DISK_SUBGROUP, GUID_PCIE_LSPM_SETTING,
            GUID_PCIEXPRESS_SUBGROUP, enum_reg_subkeys, get_active_power_scheme_guid,
            read_power_ac_index, read_reg_bool_flag, read_reg_dword, read_reg_string,
            reg_key_exists, run_netsh_tcp_hidden,
        },
    };

    type Handle = *mut c_void;
    type HResult = i32;

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const INVALID_HANDLE_VALUE: isize = -1;
    const MAX_PATH: usize = 260;
    const RELATION_PROCESSOR_CORE: u32 = 0;
    const DRIVE_FIXED: u32 = 3;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    const PROPERTY_STANDARD_QUERY: u32 = 0;
    const STORAGE_ADAPTER_PROPERTY: u32 = 1;
    const STORAGE_DEVICE_SEEK_PENALTY_PROPERTY: u32 = 7;
    const BUS_TYPE_NVME: u8 = 17;
    const DXGI_ADAPTER_FLAG_SOFTWARE: u32 = 2;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TOKEN_QUERY: u32 = 0x0008;

    const CREATOR_USB_VIDS: &[&str] = &[
        "VID_056A", "VID_256C", "VID_28BD", "VID_0499", "VID_1235", "VID_0FD9", "VID_0582",
        "VID_0763", "VID_194F", "VID_201A", "VID_1397", "VID_0944",
    ];
    const PEN_TABLET_USB_VIDS: &[&str] = &["VID_056A", "VID_256C", "VID_28BD"];

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    static IID_IDXGI_FACTORY1: Guid = Guid {
        data1: 0x770a_ae78,
        data2: 0xf26f,
        data3: 0x4dba,
        data4: [0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87],
    };

    #[repr(C)]
    struct Luid {
        low_part: u32,
        high_part: i32,
    }

    #[repr(C)]
    struct DxgiAdapterDesc1 {
        description: [u16; 128],
        vendor_id: u32,
        device_id: u32,
        sub_sys_id: u32,
        revision: u32,
        dedicated_video_memory: usize,
        dedicated_system_memory: usize,
        shared_system_memory: usize,
        adapter_luid: Luid,
        flags: u32,
    }

    #[repr(C)]
    struct IUnknownVtbl {
        query_interface: *const c_void,
        add_ref: *const c_void,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    #[repr(C)]
    struct IDXGIAdapter1 {
        lp_vtbl: *const IDXGIAdapter1Vtbl,
    }

    #[repr(C)]
    struct IDXGIAdapter1Vtbl {
        base: IUnknownVtbl,
        set_private_data: *const c_void,
        set_private_data_interface: *const c_void,
        get_private_data: *const c_void,
        get_parent: *const c_void,
        enum_outputs: *const c_void,
        get_desc: *const c_void,
        check_interface_support: *const c_void,
        get_desc1:
            unsafe extern "system" fn(*mut IDXGIAdapter1, *mut DxgiAdapterDesc1) -> HResult,
    }

    #[repr(C)]
    struct IDXGIFactory1 {
        lp_vtbl: *const IDXGIFactory1Vtbl,
    }

    #[repr(C)]
    struct IDXGIFactory1Vtbl {
        base: IUnknownVtbl,
        set_private_data: *const c_void,
        set_private_data_interface: *const c_void,
        get_private_data: *const c_void,
        get_parent: *const c_void,
        enum_adapters: *const c_void,
        make_window_association: *const c_void,
        get_window_association: *const c_void,
        create_swap_chain: *const c_void,
        create_software_adapter: *const c_void,
        enum_adapters1: unsafe extern "system" fn(
            *mut IDXGIFactory1,
            u32,
            *mut *mut IDXGIAdapter1,
        ) -> HResult,
        is_current: *const c_void,
    }

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; MAX_PATH],
    }

    #[repr(C)]
    struct SystemPowerStatus {
        ac_line_status: u8,
        battery_flag: u8,
        battery_life_percent: u8,
        system_status_flag: u8,
        battery_life_time: u32,
        battery_full_life_time: u32,
    }

    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[repr(C)]
    struct StoragePropertyQuery {
        property_id: u32,
        query_type: u32,
        additional_parameters: [u8; 4],
    }

    #[repr(C)]
    struct StorageAdapterDescriptorHeader {
        version: u32,
        size: u32,
        maximum_transfer_length: u32,
        maximum_physical_pages: u32,
        alignment_mask: u32,
        adapter_uses_pio: u8,
        adapter_scans_down: u8,
        command_queueing: u8,
        accelerated_transfer: u8,
        bus_type: u8,
        bus_major_version: u16,
        bus_minor_version: u16,
    }

    #[repr(C)]
    struct DeviceSeekPenaltyDescriptor {
        version: u32,
        size: u32,
        incurs_seek_penalty: u8,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> Handle;
        fn Process32FirstW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> Handle;
        fn CloseHandle(h_object: Handle) -> i32;
        fn GetSystemPowerStatus(lp_system_power_status: *mut SystemPowerStatus) -> i32;
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        fn GetLogicalProcessorInformationEx(
            relationship_type: u32,
            buffer: *mut u8,
            returned_length: *mut u32,
        ) -> i32;
        fn GetLogicalDrives() -> u32;
        fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
        fn GetDiskFreeSpaceExW(
            lp_directory_name: *const u16,
            lp_free_bytes_available_to_caller: *mut u64,
            lp_total_number_of_bytes: *mut u64,
            lp_total_number_of_free_bytes: *mut u64,
        ) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: Handle,
        ) -> Handle;
        fn DeviceIoControl(
            h_device: Handle,
            dw_io_control_code: u32,
            lp_in_buffer: *const c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn GetLastError() -> u32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: Handle,
            desired_access: u32,
            token_handle: *mut Handle,
        ) -> i32;
    }

    #[link(name = "userenv")]
    unsafe extern "system" {
        fn GetUserProfileDirectoryW(
            h_token: Handle,
            lp_profile_dir: *mut u16,
            lpcch_size: *mut u32,
        ) -> i32;
    }

    #[link(name = "dxgi")]
    unsafe extern "system" {
        fn CreateDXGIFactory1(riid: *const Guid, pp_factory: *mut *mut c_void) -> HResult;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// Queries installed and currently available physical RAM in MiB via `GlobalMemoryStatusEx`.
    pub fn query_memory_status_mb() -> (u64, u64) {
        let mut mem = MemoryStatusEx {
            dw_length: u32::try_from(std::mem::size_of::<MemoryStatusEx>()).unwrap_or(64),
            dw_memory_load: 0,
            ull_total_phys: 0,
            ull_avail_phys: 0,
            ull_total_page_file: 0,
            ull_avail_page_file: 0,
            ull_total_virtual: 0,
            ull_avail_virtual: 0,
            ull_avail_extended_virtual: 0,
        };
        // SAFETY: `mem.dw_length` is initialized to the size of `MEMORYSTATUSEX`.
        let ok = unsafe { GlobalMemoryStatusEx(&raw mut mem) };
        if ok == 0 {
            return (0, 0);
        }
        (
            mem.ull_total_phys / (1024 * 1024),
            mem.ull_avail_phys / (1024 * 1024),
        )
    }

    fn query_volume_capacity_bytes(root_w: &[u16]) -> (u64, u64) {
        let mut caller_free: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        // SAFETY: `root_w` is NUL-terminated UTF-16 drive root (`C:\`) and pointers are stack u64s.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                root_w.as_ptr(),
                &raw mut caller_free,
                &raw mut total_bytes,
                &raw mut total_free,
            )
        };
        if ok == 0 {
            (0, 0)
        } else {
            (total_bytes, caller_free)
        }
    }

    /// Queries the current TCP Receive Window Auto-Tuning level without spawning PowerShell.
    pub fn query_tcp_autotuning_level_windows() -> Option<String> {
        run_netsh_tcp_hidden(&["int", "tcp", "show", "global"])
            .ok()
            .and_then(|out| parse_netsh_autotuning_level(&out))
    }

    /// Enumerates active process executable names via `CreateToolhelp32Snapshot`.
    pub fn enumerate_running_processes() -> Result<Vec<String>, PlatformError> {
        // SAFETY: `TH32CS_SNAPPROCESS` takes a point-in-time kernel process list snapshot.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if (snapshot as isize) == INVALID_HANDLE_VALUE || snapshot.is_null() {
            // SAFETY: Reads thread-local Win32 error code.
            let code = unsafe { GetLastError() };
            return Err(PlatformError::UnsupportedPlatform(format!(
                "CreateToolhelp32Snapshot failed with Win32 code {code}"
            )));
        }

        let mut entry = ProcessEntry32W {
            dw_size: u32::try_from(std::mem::size_of::<ProcessEntry32W>()).unwrap_or(556),
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 0,
            th32_parent_process_id: 0,
            pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0_u16; MAX_PATH],
        };

        let mut names = Vec::new();
        // SAFETY: `snapshot` is a valid Toolhelp handle and `entry.dw_size` is initialized.
        let mut has_entry = unsafe { Process32FirstW(snapshot, &raw mut entry) };
        while has_entry != 0 {
            let nul_pos = entry
                .sz_exe_file
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(MAX_PATH);
            let exe = String::from_utf16_lossy(&entry.sz_exe_file[..nul_pos]);
            if !exe.is_empty() {
                names.push(exe);
            }
            // SAFETY: Advances to next process entry in `snapshot`.
            has_entry = unsafe { Process32NextW(snapshot, &raw mut entry) };
        }

        // SAFETY: Closes Toolhelp snapshot handle.
        unsafe {
            let _ = CloseHandle(snapshot);
        }
        Ok(names)
    }

    /// Returns `(has_battery, on_battery)` via `GetSystemPowerStatus`.
    pub fn query_battery_state() -> (bool, bool) {
        let mut status = SystemPowerStatus {
            ac_line_status: 1,
            battery_flag: 128,
            battery_life_percent: 255,
            system_status_flag: 0,
            battery_life_time: u32::MAX,
            battery_full_life_time: u32::MAX,
        };
        // SAFETY: `status` points to stack-allocated `SYSTEM_POWER_STATUS`.
        let ok = unsafe { GetSystemPowerStatus(&raw mut status) };
        if ok == 0 {
            return (false, false);
        }
        let has_battery = (status.battery_flag & 128) == 0 && status.battery_flag != 255;
        let on_battery = has_battery && status.ac_line_status == 0;
        (has_battery, on_battery)
    }

    /// Detects heterogeneous P/E core presence via `GetLogicalProcessorInformationEx` (`EfficiencyClass`).
    pub fn detect_heterogeneous_efficiency_cores() -> bool {
        let mut len: u32 = 0;
        // SAFETY: First call queries required buffer size for `RelationProcessorCore`.
        let _ = unsafe {
            GetLogicalProcessorInformationEx(RELATION_PROCESSOR_CORE, ptr::null_mut(), &raw mut len)
        };
        if len == 0 || len > 256 * 1024 {
            return false;
        }
        let mut buf = vec![0_u8; len as usize];
        // SAFETY: `buf` is allocated to `len` bytes.
        let ok = unsafe {
            GetLogicalProcessorInformationEx(
                RELATION_PROCESSOR_CORE,
                buf.as_mut_ptr(),
                &raw mut len,
            )
        };
        if ok == 0 {
            return false;
        }

        let mut offset = 0usize;
        let total = (len as usize).min(buf.len());
        let mut saw_zero = false;
        let mut saw_nonzero = false;

        while offset + 12 <= total {
            let rel = u32::from_le_bytes([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
            ]);
            let entry_size = u32::from_le_bytes([
                buf[offset + 4],
                buf[offset + 5],
                buf[offset + 6],
                buf[offset + 7],
            ]) as usize;
            if entry_size < 12 || offset + entry_size > total {
                break;
            }
            if rel == RELATION_PROCESSOR_CORE {
                let efficiency_class = buf[offset + 9];
                if efficiency_class == 0 {
                    saw_zero = true;
                } else {
                    saw_nonzero = true;
                }
            }
            offset += entry_size;
        }
        saw_zero && saw_nonzero
    }

    /// Queries the primary hardware GPU description and dedicated VRAM (MiB) via DXGI 1.1.
    pub fn probe_primary_gpu_dxgi() -> GpuProfile {
        let hags_dword = read_reg_dword(
            RegHive::Hklm,
            REG_SUBKEY_GRAPHICS_DRIVERS,
            REG_VAL_HWSCH_MODE,
        )
        .ok()
        .flatten();
        let hags_already_enabled = hags_dword == Some(2);
        let reg_supports_hags = matches!(hags_dword, Some(1 | 2));

        let mut raw_factory: *mut c_void = ptr::null_mut();
        // SAFETY: Requests `IDXGIFactory1` interface from `dxgi.dll`.
        let hr = unsafe { CreateDXGIFactory1(&raw const IID_IDXGI_FACTORY1, &raw mut raw_factory) };
        if hr < 0 || raw_factory.is_null() {
            return GpuProfile {
                name: "Windows Display Adapter".to_string(),
                vram_mb: 0,
                supports_hags: reg_supports_hags,
                hags_already_enabled,
            };
        }
        let factory = raw_factory.cast::<IDXGIFactory1>();

        let mut best_name = String::from("Windows Display Adapter");
        let mut best_vram_bytes: usize = 0;

        for idx in 0..8u32 {
            let mut adapter: *mut IDXGIAdapter1 = ptr::null_mut();
            // SAFETY: Enumerates hardware adapters until `DXGI_ERROR_NOT_FOUND`.
            let enum_hr =
                unsafe { ((*(*factory).lp_vtbl).enum_adapters1)(factory, idx, &raw mut adapter) };
            if enum_hr < 0 || adapter.is_null() {
                break;
            }

            let mut desc = DxgiAdapterDesc1 {
                description: [0_u16; 128],
                vendor_id: 0,
                device_id: 0,
                sub_sys_id: 0,
                revision: 0,
                dedicated_video_memory: 0,
                dedicated_system_memory: 0,
                shared_system_memory: 0,
                adapter_luid: Luid {
                    low_part: 0,
                    high_part: 0,
                },
                flags: 0,
            };

            // SAFETY: Reads `DXGI_ADAPTER_DESC1` and releases `IDXGIAdapter1`.
            let desc_hr = unsafe {
                let r = ((*(*adapter).lp_vtbl).get_desc1)(adapter, &raw mut desc);
                ((*(*adapter).lp_vtbl).base.release)(adapter.cast());
                r
            };
            if desc_hr >= 0
                && (desc.flags & DXGI_ADAPTER_FLAG_SOFTWARE) == 0
                && desc.dedicated_video_memory >= best_vram_bytes
            {
                best_vram_bytes = desc.dedicated_video_memory;
                let nul = desc
                    .description
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(desc.description.len());
                let parsed = String::from_utf16_lossy(&desc.description[..nul])
                    .trim()
                    .to_string();
                if !parsed.is_empty() {
                    best_name = parsed;
                }
            }
        }

        // SAFETY: Releases `IDXGIFactory1`.
        unsafe {
            ((*(*factory).lp_vtbl).base.release)(factory.cast());
        }

        let vram_mb = (best_vram_bytes as u64) / (1024 * 1024);
        let supports_hags = reg_supports_hags || vram_mb >= 4_096;

        GpuProfile {
            name: best_name,
            vram_mb,
            supports_hags,
            hags_already_enabled,
        }
    }

    fn classify_volume_disk_kind(drive_letter: char) -> DiskKind {
        let vol_path = to_wide(&format!(r"\\.\{drive_letter}:"));
        // SAFETY: `dwDesiredAccess = 0` allows unprivileged `asInvoker` callers to query storage descriptors.
        let handle = unsafe {
            CreateFileW(
                vol_path.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if (handle as isize) == INVALID_HANDLE_VALUE || handle.is_null() {
            return DiskKind::SataSsd;
        }

        let adapter_query = StoragePropertyQuery {
            property_id: STORAGE_ADAPTER_PROPERTY,
            query_type: PROPERTY_STANDARD_QUERY,
            additional_parameters: [0; 4],
        };
        let mut adapter_buf = [0_u8; 64];
        let mut bytes_ret: u32 = 0;
        // SAFETY: Queries `STORAGE_ADAPTER_DESCRIPTOR` into 64-byte buffer.
        let adapter_ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&raw const adapter_query).cast::<c_void>(),
                u32::try_from(std::mem::size_of::<StoragePropertyQuery>()).unwrap_or(12),
                adapter_buf.as_mut_ptr().cast::<c_void>(),
                u32::try_from(adapter_buf.len()).unwrap_or(64),
                &raw mut bytes_ret,
                ptr::null_mut(),
            )
        };
        if adapter_ok != 0
            && (bytes_ret as usize) >= std::mem::size_of::<StorageAdapterDescriptorHeader>()
        {
            // SAFETY: `read_unaligned` safely reads `StorageAdapterDescriptorHeader` from `[u8; 64]`.
            let bus_type = unsafe {
                ptr::read_unaligned(adapter_buf.as_ptr().cast::<StorageAdapterDescriptorHeader>())
                    .bus_type
            };
            if bus_type == BUS_TYPE_NVME {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return DiskKind::NvmeSsd;
            }
        }

        let seek_query = StoragePropertyQuery {
            property_id: STORAGE_DEVICE_SEEK_PENALTY_PROPERTY,
            query_type: PROPERTY_STANDARD_QUERY,
            additional_parameters: [0; 4],
        };
        let mut seek_desc = DeviceSeekPenaltyDescriptor {
            version: 0,
            size: 0,
            incurs_seek_penalty: 0,
        };
        bytes_ret = 0;
        // SAFETY: Queries `DEVICE_SEEK_PENALTY_DESCRIPTOR`.
        let seek_ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&raw const seek_query).cast::<c_void>(),
                u32::try_from(std::mem::size_of::<StoragePropertyQuery>()).unwrap_or(12),
                (&raw mut seek_desc).cast::<c_void>(),
                u32::try_from(std::mem::size_of::<DeviceSeekPenaltyDescriptor>()).unwrap_or(12),
                &raw mut bytes_ret,
                ptr::null_mut(),
            )
        };
        unsafe {
            let _ = CloseHandle(handle);
        }

        if seek_ok != 0 && seek_desc.incurs_seek_penalty != 0 {
            DiskKind::SpinningHdd
        } else {
            DiskKind::SataSsd
        }
    }

    /// Queries only the system drive free/total bytes via `GetDiskFreeSpaceExW` without opening
    /// raw disk handles or sending storage IOCTLs (prevents waking sleeping HDDs during live polling).
    pub fn probe_system_drive_space() -> (char, u64, u64) {
        let letter = std::env::var("SystemDrive")
            .ok()
            .and_then(|s| s.chars().next())
            .filter(char::is_ascii_alphabetic)
            .map_or('C', |c| c.to_ascii_uppercase());
        let root = to_wide(&format!(r"{letter}:\"));
        let (total_bytes, free_bytes) = query_volume_capacity_bytes(&root);
        (letter, free_bytes, total_bytes)
    }

    /// Probes fixed logical volumes, capacity, and `NVMe` / SATA SSD / Spinning HDD media class + TRIM status.
    pub fn probe_fixed_disks() -> Vec<DiskProfile> {
        let trim_disabled = read_reg_dword(
            RegHive::Hklm,
            REG_SUBKEY_FILESYSTEM,
            REG_VAL_DISABLE_DELETE_NOTIFY,
        )
        .ok()
        .flatten()
        .unwrap_or(0)
            != 0;

        // SAFETY: Bitmask of mounted logical drives A..=Z.
        let mask = unsafe { GetLogicalDrives() };
        let mut disks = Vec::new();
        for bit in 0..26u8 {
            if (mask & (1_u32 << bit)) == 0 {
                continue;
            }
            let letter = char::from(b'A' + bit);
            let root = to_wide(&format!(r"{letter}:\"));
            // SAFETY: Checks whether volume is a fixed local disk.
            let dtype = unsafe { GetDriveTypeW(root.as_ptr()) };
            if dtype != DRIVE_FIXED {
                continue;
            }
            let kind = classify_volume_disk_kind(letter);
            let (total_bytes, free_bytes) = query_volume_capacity_bytes(&root);
            disks.push(DiskProfile {
                drive_letter: letter,
                kind,
                trim_disabled: matches!(kind, DiskKind::NvmeSsd | DiskKind::SataSsd)
                    && trim_disabled,
                total_bytes,
                free_bytes,
            });
        }
        disks
    }

    fn detect_creator_peripherals_and_services() -> (
        Vec<String>,
        Vec<String>,
        bool,
        bool,
        bool,
        bool,
    ) {
        let mut active_services = Vec::new();
        for &svc in PROTECTED_SERVICES {
            let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{svc}");
            if let Ok(Some(start_mode)) = read_reg_dword(RegHive::Hklm, &subkey, "Start")
                && start_mode <= 3
            {
                active_services.push(svc.to_string());
            }
        }

        let mut has_wacom_or_pen_tablet = active_services.iter().any(|s| {
            matches!(
                s.as_str(),
                "WTabletServicePro" | "WTService" | "PentabletService" | "HuionTablet"
            )
        });

        let mut has_asio_or_usb_audio = active_services.iter().any(|s| s == "WaveLinkSE")
            || !enum_reg_subkeys(RegHive::Hklm, r"SOFTWARE\ASIO").is_empty()
            || read_reg_string(RegHive::Hklm, r"SOFTWARE\ASIO", "").is_some()
            || PathBuf::from(r"C:\Program Files\VB\CABLE").exists()
            || PathBuf::from(r"C:\Program Files (x86)\VB\Voicemeeter").exists();

        let mut usb_audio_hub_ids: Vec<String> = Vec::new();
        let usb_root = r"SYSTEM\CurrentControlSet\Enum\USB";
        for hw_id in enum_reg_subkeys(RegHive::Hklm, usb_root) {
            let hw_upper = hw_id.to_ascii_uppercase();
            if !CREATOR_USB_VIDS.iter().any(|vid| hw_upper.contains(vid)) {
                continue;
            }
            let is_tablet_vid = PEN_TABLET_USB_VIDS
                .iter()
                .any(|vid| hw_upper.contains(vid));

            let hw_subkey = format!(r"{usb_root}\{hw_id}");
            for instance_id in enum_reg_subkeys(RegHive::Hklm, &hw_subkey) {
                let dev_params_subkey = format!(r"{hw_subkey}\{instance_id}\Device Parameters");
                if !reg_key_exists(RegHive::Hklm, &dev_params_subkey) {
                    continue;
                }
                if is_tablet_vid {
                    has_wacom_or_pen_tablet = true;
                } else {
                    has_asio_or_usb_audio = true;
                }

                let current_ss =
                    read_reg_bool_flag(RegHive::Hklm, &dev_params_subkey, "SelectiveSuspendEnabled")
                        .ok()
                        .flatten();
                if current_ss == Some(false) {
                    continue;
                }

                let full_instance_id = format!(r"USB\{hw_id}\{instance_id}");
                if usb_audio_hub_ids.len() < 8
                    && is_valid_usb_instance_id(&full_instance_id)
                    && !usb_audio_hub_ids
                        .iter()
                        .any(|existing| existing.eq_ignore_ascii_case(&full_instance_id))
                {
                    usb_audio_hub_ids.push(full_instance_id);
                }
            }
        }

        let color_dir = PathBuf::from(r"C:\Windows\System32\spool\drivers\color");
        let has_custom_icc_profile = fs::read_dir(&color_dir).is_ok_and(|entries| {
            entries.filter_map(Result::ok).any(|e| {
                let path = e.path();
                let is_icc = path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("icc") || ext.eq_ignore_ascii_case("icm")
                    });
                let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                is_icc && !name.starts_with("srgb") && !name.starts_with("rsrgb")
            })
        });

        let obs_installed = std::env::var_os("APPDATA")
            .is_some_and(|p| PathBuf::from(p).join("obs-studio").exists())
            || PathBuf::from(r"C:\Program Files\obs-studio").exists();

        (
            active_services,
            usb_audio_hub_ids,
            has_asio_or_usb_audio,
            has_wacom_or_pen_tablet,
            has_custom_icc_profile,
            obs_installed,
        )
    }

    /// Collects a complete live [`HardwareSnapshot`] from the local Windows workstation.
    #[allow(clippy::too_many_lines)]
    pub fn probe_live_hardware_snapshot_with_temp_roots(
        temp_roots: &[PathBuf],
    ) -> Result<HardwareSnapshot, PlatformError> {
        let running_processes = enumerate_running_processes()?;

        let os_ver_subkey = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        let build_str = read_reg_string(RegHive::Hklm, os_ver_subkey, "CurrentBuildNumber");
        let disp_ver = read_reg_string(RegHive::Hklm, os_ver_subkey, "DisplayVersion");
        let os_caption = format_windows_os_caption(build_str.as_deref(), disp_ver.as_deref());

        let cpu_model = read_reg_string(
            RegHive::Hklm,
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            "ProcessorNameString",
        )
        .unwrap_or_else(|| "Windows x86_64 Processor".to_string());
        let cpu_logical_cores = std::thread::available_parallelism()
            .map(|n| u32::try_from(n.get()).unwrap_or(0))
            .unwrap_or(0);
        let has_e_cores = detect_heterogeneous_efficiency_cores();
        let cpu_topology = classify_cpu_topology(&cpu_model, has_e_cores);
        let gpu = probe_primary_gpu_dxgi();
        let disks = probe_fixed_disks();
        let (has_battery, on_battery) = query_battery_state();
        let (total_ram_mb, available_ram_mb) = query_memory_status_mb();

        let (
            active_services,
            usb_audio_hub_ids,
            has_asio_or_usb_audio,
            has_wacom_or_pen_tablet,
            has_custom_icc_profile,
            obs_installed,
        ) = detect_creator_peripherals_and_services();

        let app_cap = read_reg_dword(
            RegHive::Hkcu,
            REG_SUBKEY_GAMEDVR,
            REG_VAL_APP_CAPTURE_ENABLED,
        )
        .ok()
        .flatten()
        .unwrap_or(0);
        let hist_cap = read_reg_dword(
            RegHive::Hkcu,
            REG_SUBKEY_GAMEDVR,
            REG_VAL_HISTORICAL_CAPTURE_ENABLED,
        )
        .ok()
        .flatten()
        .unwrap_or(0);
        let store_cap = read_reg_dword(
            RegHive::Hkcu,
            REG_SUBKEY_GAME_CONFIG_STORE,
            REG_VAL_GAMEDVR_ENABLED,
        )
        .ok()
        .flatten()
        .unwrap_or(0);
        let game_dvr_background_capture_enabled = app_cap != 0 || hist_cap != 0 || store_cap != 0;

        let global_bg_disabled = read_reg_dword(
            RegHive::Hkcu,
            REG_SUBKEY_BACKGROUND_APPS,
            REG_VAL_GLOBAL_USER_DISABLED,
        )
        .ok()
        .flatten();
        let search_bg_toggle = read_reg_dword(
            RegHive::Hkcu,
            REG_SUBKEY_SEARCH,
            REG_VAL_BG_APP_GLOBAL_TOGGLE,
        )
        .ok()
        .flatten();
        let background_uwp_apps_enabled =
            global_bg_disabled != Some(1) || search_bg_toggle == Some(1);

        let transparency_val = read_reg_dword(
            RegHive::Hkcu,
            REG_SUBKEY_PERSONALIZE,
            REG_VAL_ENABLE_TRANSPARENCY,
        )
        .ok()
        .flatten();
        let desktop_transparency_enabled = transparency_val.unwrap_or(1) != 0;

        let soft_landing = read_reg_dword(
            RegHive::Hkcu,
            REG_SUBKEY_CONTENT_DELIVERY,
            REG_VAL_SOFT_LANDING_ENABLED,
        )
        .ok()
        .flatten()
        .unwrap_or(1);
        let tips_sub = read_reg_dword(
            RegHive::Hkcu,
            REG_SUBKEY_CONTENT_DELIVERY,
            REG_VAL_TIPS_SUBSCRIBED_338389,
        )
        .ok()
        .flatten()
        .unwrap_or(1);
        let sys_pane = read_reg_dword(
            RegHive::Hkcu,
            REG_SUBKEY_CONTENT_DELIVERY,
            REG_VAL_SYSTEM_PANE_SUGGESTIONS,
        )
        .ok()
        .flatten()
        .unwrap_or(1);
        let sync_notif = read_reg_dword(
            RegHive::Hkcu,
            REG_SUBKEY_EXPLORER_ADVANCED,
            REG_VAL_SHOW_SYNC_PROVIDER_NOTIFICATIONS,
        )
        .ok()
        .flatten()
        .unwrap_or(1);
        let windows_tips_enabled =
            soft_landing != 0 || tips_sub != 0 || sys_pane != 0 || sync_notif != 0;

        let bing_search = read_reg_dword(
            RegHive::Hkcu,
            REG_SUBKEY_SEARCH,
            REG_VAL_BING_SEARCH_ENABLED,
        )
        .ok()
        .flatten();
        let start_menu_web_search_enabled = bing_search != Some(0);

        let allow_gm = read_reg_dword(
            RegHive::Hkcu,
            REG_SUBKEY_GAMEBAR,
            REG_VAL_ALLOW_AUTO_GAMEMODE,
        )
        .ok()
        .flatten()
        .unwrap_or(1);
        let auto_gm = read_reg_dword(
            RegHive::Hkcu,
            REG_SUBKEY_GAMEBAR,
            REG_VAL_AUTO_GAMEMODE_ENABLED,
        )
        .ok()
        .flatten()
        .unwrap_or(1);
        let game_mode_enabled = allow_gm != 0 && auto_gm != 0;

        let tcp_autotuning_level =
            query_tcp_autotuning_level_windows().unwrap_or_else(|| "unknown".to_string());

        let mmcss_network_throttling_index = read_reg_dword(
            RegHive::Hklm,
            REG_SUBKEY_MMCSS_PROFILE,
            REG_VAL_NETWORK_THROTTLING_INDEX,
        )
        .ok()
        .flatten();

        let memory_disable_paging_executive_enabled = read_reg_dword(
            RegHive::Hklm,
            REG_SUBKEY_MEMORY_MANAGEMENT,
            REG_VAL_DISABLE_PAGING_EXECUTIVE,
        )
        .ok()
        .flatten()
        .unwrap_or(0)
            != 0;
        let memory_large_system_cache_enabled = read_reg_dword(
            RegHive::Hklm,
            REG_SUBKEY_MEMORY_MANAGEMENT,
            REG_VAL_LARGE_SYSTEM_CACHE,
        )
        .ok()
        .flatten()
        .unwrap_or(0)
            != 0;
        let memory_clear_pagefile_at_shutdown_enabled = read_reg_dword(
            RegHive::Hklm,
            REG_SUBKEY_MEMORY_MANAGEMENT,
            REG_VAL_CLEAR_PAGEFILE_AT_SHUTDOWN,
        )
        .ok()
        .flatten()
        .unwrap_or(0)
            != 0;

        let power_throttling_off_enabled = read_reg_dword(
            RegHive::Hklm,
            REG_SUBKEY_POWER_THROTTLING,
            REG_VAL_POWER_THROTTLING_OFF,
        )
        .ok()
        .flatten()
        .unwrap_or(0)
            != 0;

        let gpu_tdr_level = read_reg_dword(
            RegHive::Hklm,
            REG_SUBKEY_GRAPHICS_DRIVERS,
            REG_VAL_TDR_LEVEL,
        )
        .ok()
        .flatten();

        let fse_behavior_mode = read_reg_dword(
            RegHive::Hkcu,
            REG_SUBKEY_GAME_CONFIG_STORE,
            REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE,
        )
        .ok()
        .flatten();
        let dxgi_honor_fse = read_reg_dword(
            RegHive::Hkcu,
            REG_SUBKEY_GAME_CONFIG_STORE,
            REG_VAL_GAMEDVR_DXGI_HONOR_FSE,
        )
        .ok()
        .flatten();
        let fso_globally_disabled = fse_behavior_mode == Some(2) || dxgi_honor_fse == Some(1);

        let active_power_scheme_guid = get_active_power_scheme_guid().ok();
        let active_pcie_lspm_ac = active_power_scheme_guid.as_deref().and_then(|guid| {
            read_power_ac_index(guid, &GUID_PCIEXPRESS_SUBGROUP, &GUID_PCIE_LSPM_SETTING).ok()
        });
        let effective_hdd_scheme_guid = if on_battery {
            active_power_scheme_guid.as_deref()
        } else {
            Some(NATURAL_BALANCED_SCHEME_GUID)
        };
        let active_hdd_spindown_ac_seconds = effective_hdd_scheme_guid
            .and_then(|guid| {
                read_power_ac_index(guid, &GUID_DISK_SUBGROUP, &GUID_DISK_IDLE_SETTING).ok()
            })
            .or_else(|| {
                active_power_scheme_guid.as_deref().and_then(|guid| {
                    read_power_ac_index(guid, &GUID_DISK_SUBGROUP, &GUID_DISK_IDLE_SETTING).ok()
                })
            });

        let (_raw_temp, temp_summary) =
            scan_temp_roots(temp_roots, DEFAULT_SAFE_TEMP_MIN_AGE_HOURS);

        Ok(HardwareSnapshot {
            os_caption,
            cpu_model,
            cpu_logical_cores,
            cpu_topology,
            gpu,
            disks,
            on_battery,
            has_battery,
            running_processes,
            active_services,
            usb_audio_hub_ids,
            has_asio_or_usb_audio,
            has_wacom_or_pen_tablet,
            has_custom_icc_profile,
            obs_installed,
            game_dvr_background_capture_enabled,
            background_uwp_apps_enabled,
            desktop_transparency_enabled,
            windows_tips_enabled,
            start_menu_web_search_enabled,
            game_mode_enabled,
            tcp_autotuning_level,
            mmcss_network_throttling_index,
            memory_disable_paging_executive_enabled,
            memory_large_system_cache_enabled,
            memory_clear_pagefile_at_shutdown_enabled,
            power_throttling_off_enabled,
            gpu_tdr_level,
            fso_globally_disabled,
            active_power_scheme_guid,
            active_pcie_lspm_ac,
            active_hdd_spindown_ac_seconds,
            total_ram_mb,
            available_ram_mb,
            has_scanned_temp: true,
            scanned_temp_min_age_hours: DEFAULT_SAFE_TEMP_MIN_AGE_HOURS,
            reclaimable_temp_count: temp_summary.safe_file_count,
            reclaimable_temp_bytes: temp_summary.reclaimable_bytes,
        })
    }

    /// Collects a complete live [`HardwareSnapshot`] using default user temporary roots.
    pub fn probe_live_hardware_snapshot() -> Result<HardwareSnapshot, PlatformError> {
        let roots = default_windows_temp_roots();
        probe_live_hardware_snapshot_with_temp_roots(&roots)
    }

    /// Returns canonical temporary directories (`Temp`, `CrashDumps`, `WER`, UWP `TempState`) for the current user.
    pub fn default_windows_temp_roots() -> Vec<PathBuf> {
        let mut roots = vec![std::env::temp_dir()];
        if let Some(local_appdata) = std::env::var_os("LOCALAPPDATA") {
            let base = PathBuf::from(local_appdata);
            for extra in [
                base.join("CrashDumps"),
                base.join("Microsoft")
                    .join("Windows")
                    .join("WER")
                    .join("ReportArchive"),
                base.join("Microsoft")
                    .join("Windows")
                    .join("WER")
                    .join("ReportQueue"),
            ] {
                if extra.exists() && !roots.contains(&extra) {
                    roots.push(extra);
                }
            }
            append_uwp_tempstate_roots(&base, &mut roots);
        }
        roots
    }

    /// Resolves `<UserProfile>\AppData\Local\{Temp,CrashDumps,WER,Packages\*\TempState}` for `client_pid`.
    pub fn resolve_client_process_temp_roots(client_pid: u32) -> Option<Vec<PathBuf>> {
        if client_pid == 0 {
            return None;
        }
        // SAFETY: Requests minimal `PROCESS_QUERY_LIMITED_INFORMATION` handle to inspect process token.
        let proc_handle =
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, client_pid) };
        if proc_handle.is_null() {
            return None;
        }

        let mut token_handle: Handle = ptr::null_mut();
        // SAFETY: Opens `TOKEN_QUERY` handle for `proc_handle`.
        let tok_ok = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &raw mut token_handle) };
        // SAFETY: Process handle is no longer needed after opening token.
        unsafe {
            let _ = CloseHandle(proc_handle);
        }
        if tok_ok == 0 || token_handle.is_null() {
            return None;
        }

        let mut cch_len: u32 = 0;
        // SAFETY: First call queries required UTF-16 buffer length.
        let _ =
            unsafe { GetUserProfileDirectoryW(token_handle, ptr::null_mut(), &raw mut cch_len) };
        if cch_len == 0 || cch_len > 4096 {
            unsafe {
                let _ = CloseHandle(token_handle);
            }
            return None;
        }

        let mut wide_buf = vec![0_u16; cch_len as usize];
        // SAFETY: `wide_buf` is allocated to `cch_len` UTF-16 code units.
        let dir_ok = unsafe {
            GetUserProfileDirectoryW(token_handle, wide_buf.as_mut_ptr(), &raw mut cch_len)
        };
        unsafe {
            let _ = CloseHandle(token_handle);
        }
        if dir_ok == 0 {
            return None;
        }

        let nul_pos = wide_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(wide_buf.len());
        let profile_path = String::from_utf16_lossy(&wide_buf[..nul_pos])
            .trim()
            .to_string();
        if profile_path.is_empty() {
            return None;
        }

        let roots = temp_roots_for_user_profile(Path::new(&profile_path));
        if roots.is_empty() { None } else { Some(roots) }
    }

    /// Resolves temp cleanup roots for `parent_pid` when elevated across accounts.
    pub fn windows_temp_roots_for_client(parent_pid: Option<u32>) -> Vec<PathBuf> {
        if let Some(pid) = parent_pid
            && let Some(roots) = resolve_client_process_temp_roots(pid)
        {
            return roots;
        }
        default_windows_temp_roots()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn formats_windows_11_vs_windows_10_accurately_from_build_number() {
        assert_eq!(
            format_windows_os_caption(Some("26300"), Some("26H2")),
            "Windows 11 26H2 (Build 26300)"
        );
        assert_eq!(
            format_windows_os_caption(Some("22631"), Some("23H2")),
            "Windows 11 23H2 (Build 22631)"
        );
        assert_eq!(
            format_windows_os_caption(Some("19045"), Some("22H2")),
            "Windows 10 22H2 (Build 19045)"
        );
    }

    #[test]
    fn classifies_x3d_hybrid_and_homogeneous_cpus_without_substring_false_positives() {
        assert_eq!(
            classify_cpu_topology("AMD Ryzen 9 7950X3D 16-Core Processor", false),
            CpuTopology::AmdMultiCcdX3d
        );
        assert_eq!(
            classify_cpu_topology("Intel(R) Core(TM) i9-14900K", true),
            CpuTopology::IntelHybridPe
        );
        assert_eq!(
            classify_cpu_topology("Intel(R) Core(TM) Ultra 7 155H", false),
            CpuTopology::IntelHybridPe
        );
        assert_eq!(
            classify_cpu_topology("Intel(R) Core(TM) i7-11700 @ 2.50GHz", false),
            CpuTopology::HomogeneousDesktop
        );
        assert_eq!(
            classify_cpu_topology("12th Gen Intel(R) Core(TM) i5-12400", false),
            CpuTopology::HomogeneousDesktop
        );
    }

    #[test]
    fn parses_english_japanese_utf8_and_cp932_autotuning_outputs() {
        let english_netsh = "Receive Window Auto-Tuning Level    : disabled\r\n";
        assert_eq!(
            parse_netsh_autotuning_level(english_netsh),
            Some("disabled".to_string())
        );

        let japanese_localized_value =
            "受信ウィンドウ自動チューニング レベル : 高度制限付き\r\n";
        assert_eq!(
            parse_netsh_autotuning_level(japanese_localized_value),
            Some("highlyrestricted".to_string())
        );

        let mut cp932_bytes: Vec<u8> = Vec::new();
        cp932_bytes.extend_from_slice(
            b"\x8e\xf3\x90\x4d\x83\x45\x83\x42\x83\x93\x83\x68\x83\x45\x8e\xa9\x93\xae\x83\x60\x83\x85\x81\x5b\x83\x6a\x83\x93\x83\x4f : disabled\r\n",
        );
        let decoded_cp932 = decode_console_stdout_lossy(&cp932_bytes);
        assert_eq!(
            parse_netsh_autotuning_level(&decoded_cp932),
            Some("disabled".to_string())
        );
    }

    #[test]
    fn resolves_temp_crashdumps_wer_and_uwp_tempstate_roots_from_user_profile_directory() {
        let fake_profile =
            std::env::temp_dir().join(format!("creator_opt_profile_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&fake_profile);
        let local = fake_profile.join("AppData").join("Local");
        let temp_sub = local.join("Temp");
        let dumps_sub = local.join("CrashDumps");
        let uwp_temp = local
            .join("Packages")
            .join("Microsoft.BingWeather_8wekyb3d8bbwe")
            .join("TempState");
        assert!(fs::create_dir_all(&temp_sub).is_ok());
        assert!(fs::create_dir_all(&dumps_sub).is_ok());
        assert!(fs::create_dir_all(&uwp_temp).is_ok());

        let roots = temp_roots_for_user_profile(&fake_profile);
        assert_eq!(roots, vec![temp_sub, dumps_sub, uwp_temp]);

        let _ = fs::remove_dir_all(&fake_profile);
    }

    #[test]
    fn scan_temp_roots_protects_creator_files_and_recent_files_on_disk() {
        let test_root = std::env::temp_dir().join(format!(
            "creator_opt_temp_scan_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&test_root);
        assert!(fs::create_dir_all(&test_root).is_ok());

        let clip_file = test_root.join("draft_canvas.clip");
        let recent_tmp = test_root.join("fresh_chunk.tmp");
        if let Ok(mut f) = fs::File::create(&clip_file) {
            let _ = f.write_all(&[0_u8; 2048]);
        }
        if let Ok(mut f) = fs::File::create(&recent_tmp) {
            let _ = f.write_all(&[0_u8; 1024]);
        }

        let (_raw, summary) = scan_temp_roots(std::slice::from_ref(&test_root), 72);
        assert_eq!(summary.safe_file_count, 0);
        assert_eq!(summary.protected_file_count, 2);
        assert!(summary.entries.iter().any(|e| {
            e.path.ends_with("draft_canvas.clip")
                && e.disposition
                    == CleanupDisposition::Protected {
                        rule: "PROTECTED_CREATOR_EXTENSION".to_string(),
                    }
        }));

        let _ = fs::remove_dir_all(&test_root);
    }
}
