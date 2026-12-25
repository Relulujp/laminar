//! Canonical registry coordinates, atomic journal persistence, multi-directory
//! journal history discovery, `powrprof.dll` power profile management, and Win32 mutation primitives.
//!
//! Security & Defender Harmony Invariants:
//! - Never writes to `SOFTWARE\Policies` (group policy hijack triggers Defender PUA heuristics).
//! - Never writes to `Windows Defender`, `SmartScreen`, `Firewall`, `HVCI`, or `UCPD.sys` guarded keys.
//! - Never spawns `powershell.exe`, `cmd.exe`, `wmic.exe`, `reg.exe`, or `fsutil.exe`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use ipc_contract::{RollbackJournal, validate_tx_id};

use crate::PlatformError;

/// `HKCU` subkey controlling Windows Game DVR background recording.
pub const REG_SUBKEY_GAMEDVR: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR";
pub const REG_VAL_APP_CAPTURE_ENABLED: &str = "AppCaptureEnabled";
pub const REG_VAL_HISTORICAL_CAPTURE_ENABLED: &str = "HistoricalCaptureEnabled";

/// `HKCU` `GameConfigStore` subkey controlling `GameDVR` ring buffer capture while preserving Game Bar.
pub const REG_SUBKEY_GAME_CONFIG_STORE: &str = r"System\GameConfigStore";
pub const REG_VAL_GAMEDVR_ENABLED: &str = "GameDVR_Enabled";
pub const REG_VAL_GAMEDVR_FSE_BEHAVIOR_MODE: &str = "GameDVR_FSEBehaviorMode";
pub const REG_VAL_GAMEDVR_DXGI_HONOR_FSE: &str = "GameDVR_DXGIHonorFSEWindowsCompatible";

/// `HKCU` subkey controlling UWP/Store app continuous background execution.
pub const REG_SUBKEY_BACKGROUND_APPS: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications";
pub const REG_VAL_GLOBAL_USER_DISABLED: &str = "GlobalUserDisabled";

/// `HKCU` subkey controlling Windows Search background toggle and Start Menu Bing web queries.
pub const REG_SUBKEY_SEARCH: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Search";
pub const REG_VAL_BG_APP_GLOBAL_TOGGLE: &str = "BackgroundAppGlobalToggle";
pub const REG_VAL_BING_SEARCH_ENABLED: &str = "BingSearchEnabled";

/// `HKCU` subkey controlling DWM desktop-wide Mica/Acrylic transparency blur (`EnableTransparency`).
pub const REG_SUBKEY_PERSONALIZE: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize";
pub const REG_VAL_ENABLE_TRANSPARENCY: &str = "EnableTransparency";

/// `HKCU` subkey controlling Windows Tips behavioral tracking and start/settings suggestions.
pub const REG_SUBKEY_CONTENT_DELIVERY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager";
pub const REG_VAL_SOFT_LANDING_ENABLED: &str = "SoftLandingEnabled";
pub const REG_VAL_TIPS_SUBSCRIBED_338389: &str = "SubscribedContent-338389Enabled";
pub const REG_VAL_SYSTEM_PANE_SUGGESTIONS: &str = "SystemPaneSuggestionsEnabled";

/// `HKCU` subkey controlling Explorer sync-provider promotional banners.
pub const REG_SUBKEY_EXPLORER_ADVANCED: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
pub const REG_VAL_SHOW_SYNC_PROVIDER_NOTIFICATIONS: &str = "ShowSyncProviderNotifications";

/// `HKCU` subkey controlling official Windows Game Mode (`AutoGameModeEnabled` / `AllowAutoGameMode`).
pub const REG_SUBKEY_GAMEBAR: &str = r"SOFTWARE\Microsoft\GameBar";
pub const REG_VAL_ALLOW_AUTO_GAMEMODE: &str = "AllowAutoGameMode";
pub const REG_VAL_AUTO_GAMEMODE_ENABLED: &str = "AutoGameModeEnabled";

/// `HKLM` subkey controlling WDDM Hardware-Accelerated GPU Scheduling (`HwSchMode`) and GPU TDR (`TdrLevel`).
pub const REG_SUBKEY_GRAPHICS_DRIVERS: &str = r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers";
pub const REG_VAL_HWSCH_MODE: &str = "HwSchMode";
pub const REG_VAL_TDR_LEVEL: &str = "TdrLevel";

/// `HKLM` subkey controlling Windows kernel memory management flags.
pub const REG_SUBKEY_MEMORY_MANAGEMENT: &str =
    r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management";
pub const REG_VAL_DISABLE_PAGING_EXECUTIVE: &str = "DisablePagingExecutive";
pub const REG_VAL_LARGE_SYSTEM_CACHE: &str = "LargeSystemCache";
pub const REG_VAL_CLEAR_PAGEFILE_AT_SHUTDOWN: &str = "ClearPageFileAtShutdown";

/// `HKLM` subkey controlling Windows Power Throttling (`PowerThrottlingOff`).
pub const REG_SUBKEY_POWER_THROTTLING: &str =
    r"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling";
pub const REG_VAL_POWER_THROTTLING_OFF: &str = "PowerThrottlingOff";

/// `HKLM` subkey controlling Multimedia Class Scheduler Service (`MMCSS`) network throttling.
pub const REG_SUBKEY_MMCSS_PROFILE: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile";
pub const REG_VAL_NETWORK_THROTTLING_INDEX: &str = "NetworkThrottlingIndex";

/// `HKLM` subkey controlling NTFS/NVMe TRIM delete notifications (`0` = TRIM enabled, `1` = disabled).
pub const REG_SUBKEY_FILESYSTEM: &str = r"SYSTEM\CurrentControlSet\Control\FileSystem";
pub const REG_VAL_DISABLE_DELETE_NOTIFY: &str = "DisableDeleteNotify";

/// Writes a [`RollbackJournal`] to `<dir>/<tx_id>.json` atomically using write-flush-rename.
pub fn write_journal_file_atomic(
    journal_dir: &Path,
    journal: &RollbackJournal,
) -> Result<PathBuf, PlatformError> {
    validate_tx_id(&journal.tx_id).map_err(|err| PlatformError::JournalIo(err.to_string()))?;
    fs::create_dir_all(journal_dir).map_err(|err| {
        PlatformError::JournalIo(format!(
            "failed creating journal directory '{}': {err}",
            journal_dir.display()
        ))
    })?;

    let final_path = journal_dir.join(format!("{}.json", journal.tx_id));
    let staging_path = journal_dir.join(format!("{}.json.tmp", journal.tx_id));

    let payload = serde_json::to_vec_pretty(journal)
        .map_err(|err| PlatformError::JournalIo(format!("journal JSON encode failed: {err}")))?;

    let write_res = (|| -> Result<(), PlatformError> {
        let mut tmp_file = File::create(&staging_path).map_err(|err| {
            PlatformError::JournalIo(format!(
                "failed creating staging journal '{}': {err}",
                staging_path.display()
            ))
        })?;
        tmp_file.write_all(&payload).map_err(|err| {
            PlatformError::JournalIo(format!(
                "failed writing staging journal '{}': {err}",
                staging_path.display()
            ))
        })?;
        tmp_file.sync_all().map_err(|err| {
            PlatformError::JournalIo(format!(
                "failed syncing staging journal '{}': {err}",
                staging_path.display()
            ))
        })
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&staging_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&staging_path, &final_path) {
        let _ = fs::remove_file(&staging_path);
        return Err(PlatformError::JournalIo(format!(
            "failed atomic rename '{}' -> '{}': {err}",
            staging_path.display(),
            final_path.display()
        )));
    }

    Ok(final_path)
}

/// Reads and deserializes `<dir>/<tx_id>.json`.
pub fn read_journal_file(
    journal_dir: &Path,
    tx_id: &str,
) -> Result<RollbackJournal, PlatformError> {
    validate_tx_id(tx_id).map_err(|err| PlatformError::JournalIo(err.to_string()))?;
    let path = journal_dir.join(format!("{tx_id}.json"));
    if !path.exists() {
        return Err(PlatformError::JournalNotFound(tx_id.to_string()));
    }
    let bytes = fs::read(&path).map_err(|err| {
        PlatformError::JournalIo(format!("failed reading '{}': {err}", path.display()))
    })?;
    serde_json::from_slice(&bytes).map_err(|err| {
        PlatformError::JournalIo(format!("failed parsing '{}': {err}", path.display()))
    })
}

/// Searches `journal_dirs` in order for `<tx_id>.json`, returning its parent directory and parsed journal.
pub fn read_journal_from_dirs(
    journal_dirs: &[PathBuf],
    tx_id: &str,
) -> Result<(PathBuf, RollbackJournal), PlatformError> {
    validate_tx_id(tx_id).map_err(|err| PlatformError::JournalIo(err.to_string()))?;
    for dir in journal_dirs {
        let candidate = dir.join(format!("{tx_id}.json"));
        if candidate.exists() {
            let journal = read_journal_file(dir, tx_id)?;
            return Ok((dir.clone(), journal));
        }
    }
    Err(PlatformError::JournalNotFound(tx_id.to_string()))
}

/// Marks `<tx_id>.json` inside `journal_dirs` as rolled back and atomically rewrites the file.
pub fn mark_journal_rolled_back_in_dirs(
    journal_dirs: &[PathBuf],
    tx_id: &str,
    rolled_back_unix_sec: u64,
) -> Result<(), PlatformError> {
    validate_tx_id(tx_id).map_err(|err| PlatformError::JournalIo(err.to_string()))?;
    let mut updated_any = false;
    for dir in journal_dirs {
        let candidate = dir.join(format!("{tx_id}.json"));
        if candidate.exists() {
            let mut journal = read_journal_file(dir, tx_id)?;
            journal.rolled_back_unix_sec = Some(rolled_back_unix_sec);
            let _ = write_journal_file_atomic(dir, &journal)?;
            updated_any = true;
        }
    }
    if updated_any {
        Ok(())
    } else {
        Err(PlatformError::JournalNotFound(tx_id.to_string()))
    }
}

/// Lists all valid [`RollbackJournal`] files across `journal_dirs`, sorted newest-first.
pub fn list_journals_in_dirs(
    journal_dirs: &[PathBuf],
) -> Result<Vec<RollbackJournal>, PlatformError> {
    let mut by_tx: BTreeMap<String, RollbackJournal> = BTreeMap::new();
    for dir in journal_dirs {
        if !dir.exists() {
            continue;
        }
        let dir_iter = fs::read_dir(dir).map_err(|err| {
            PlatformError::JournalIo(format!(
                "failed reading journal directory '{}': {err}",
                dir.display()
            ))
        })?;
        for entry_res in dir_iter {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let Ok(parsed) = serde_json::from_slice::<RollbackJournal>(&bytes) else {
                continue;
            };
            if validate_tx_id(&parsed.tx_id).is_err() {
                continue;
            }
            let replace = match by_tx.get(&parsed.tx_id) {
                None => true,
                Some(existing) => {
                    parsed.rolled_back_unix_sec.is_some()
                        && existing.rolled_back_unix_sec.is_none()
                }
            };
            if replace {
                by_tx.insert(parsed.tx_id.clone(), parsed);
            }
        }
    }

    let mut list: Vec<RollbackJournal> = by_tx.into_values().collect();
    list.sort_by(|a, b| (b.created_unix_sec, &b.tx_id).cmp(&(a.created_unix_sec, &a.tx_id)));
    Ok(list)
}

/// Selects the most recently created active (un-rolled-back and non-empty) [`RollbackJournal`],
/// preferring primary transaction records over internal `-usr` split companion records.
#[must_use]
pub fn select_latest_active_journal(journals: &[RollbackJournal]) -> Option<RollbackJournal> {
    if let Some(primary) = journals
        .iter()
        .find(|j| j.is_active() && !j.is_internal_companion())
    {
        return Some(primary.clone());
    }
    journals.iter().find(|j| j.is_active()).cloned()
}

/// Discovers the most recently created active [`RollbackJournal`] across `journal_dirs`.
pub fn find_latest_active_journal_in_dirs(
    journal_dirs: &[PathBuf],
) -> Result<Option<RollbackJournal>, PlatformError> {
    let all = list_journals_in_dirs(journal_dirs)?;
    Ok(select_latest_active_journal(&all))
}

/// Discovers the most recently created active [`RollbackJournal`] inside a single `journal_dir`.
pub fn find_latest_journal_in_dir(
    journal_dir: &Path,
) -> Result<Option<RollbackJournal>, PlatformError> {
    find_latest_active_journal_in_dirs(&[journal_dir.to_path_buf()])
}

#[cfg(target_os = "windows")]
pub mod win32 {
    //! Win32 Registry (`advapi32.dll`), Power Profile (`powrprof.dll`), codepage-aware console
    //! decoding, and `System32\netsh.exe`-only TCP diagnostic/repair helper (zero PowerShell/CMD/WMIC).

    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::Command;
    use std::ptr;

    use ipc_contract::RegHive;

    use crate::PlatformError;

    type HKey = isize;
    type LStatus = i32;

    const HKEY_CURRENT_USER: HKey = -0x7fff_ffff;
    const HKEY_LOCAL_MACHINE: HKey = -0x7fff_fffe;
    const KEY_READ: u32 = 0x20019;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_DWORD: u32 = 4;
    const REG_BINARY: u32 = 3;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_OPTION_NON_VOLATILE: u32 = 0;
    const ERROR_SUCCESS: LStatus = 0;
    const ERROR_FILE_NOT_FOUND: LStatus = 2;
    const ERROR_NO_MORE_ITEMS: LStatus = 259;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Guid {
        pub data1: u32,
        pub data2: u16,
        pub data3: u16,
        pub data4: [u8; 8],
    }

    pub const GUID_PCIEXPRESS_SUBGROUP: Guid = Guid {
        data1: 0x501a_4d13,
        data2: 0x42af,
        data3: 0x4429,
        data4: [0x9f, 0xd1, 0xa8, 0x21, 0x8c, 0x26, 0x8e, 0x20],
    };

    pub const GUID_PCIE_LSPM_SETTING: Guid = Guid {
        data1: 0xee12_f906,
        data2: 0xd277,
        data3: 0x404b,
        data4: [0xb6, 0xda, 0xe5, 0xfa, 0x1a, 0x57, 0x6d, 0xf5],
    };

    pub const GUID_DISK_SUBGROUP: Guid = Guid {
        data1: 0x0012_ee47,
        data2: 0x9041,
        data3: 0x4b5d,
        data4: [0x9b, 0x77, 0x53, 0x5f, 0xba, 0x8b, 0x14, 0x42],
    };

    pub const GUID_DISK_IDLE_SETTING: Guid = Guid {
        data1: 0x6738_e2c4,
        data2: 0xe8a5,
        data3: 0x4a42,
        data4: [0xb1, 0x6a, 0xe0, 0x40, 0xe7, 0x69, 0x75, 0x6e],
    };

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            h_key: HKey,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut HKey,
        ) -> LStatus;
        fn RegCreateKeyExW(
            h_key: HKey,
            lp_sub_key: *const u16,
            reserved: u32,
            lp_class: *const u16,
            dw_options: u32,
            sam_desired: u32,
            lp_security_attributes: *const c_void,
            phk_result: *mut HKey,
            lpdw_disposition: *mut u32,
        ) -> LStatus;
        fn RegEnumKeyExW(
            h_key: HKey,
            dw_index: u32,
            lp_name: *mut u16,
            lpcch_name: *mut u32,
            lp_reserved: *mut u32,
            lp_class: *mut u16,
            lpcch_class: *mut u32,
            lpft_last_write_time: *mut c_void,
        ) -> LStatus;
        fn RegQueryValueExW(
            h_key: HKey,
            lp_value_name: *const u16,
            lp_reserved: *const u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> LStatus;
        fn RegSetValueExW(
            h_key: HKey,
            lp_value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> LStatus;
        fn RegDeleteValueW(h_key: HKey, lp_value_name: *const u16) -> LStatus;
        fn RegCloseKey(h_key: HKey) -> LStatus;
    }

    #[link(name = "powrprof")]
    unsafe extern "system" {
        fn PowerGetActiveScheme(
            user_root_power_key: HKey,
            active_policy_guid: *mut *mut Guid,
        ) -> u32;
        fn PowerSetActiveScheme(user_root_power_key: HKey, scheme_guid: *const Guid) -> u32;
        fn PowerReadACValueIndex(
            root_power_key: HKey,
            scheme_guid: *const Guid,
            subgroup_of_power_settings_guid: *const Guid,
            power_setting_guid: *const Guid,
            ac_value_index: *mut u32,
        ) -> u32;
        fn PowerWriteACValueIndex(
            root_power_key: HKey,
            scheme_guid: *const Guid,
            subgroup_of_power_settings_guid: *const Guid,
            power_setting_guid: *const Guid,
            ac_value_index: u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
        fn GetOEMCP() -> u32;
        fn GetACP() -> u32;
        fn MultiByteToWideChar(
            code_page: u32,
            dw_flags: u32,
            lp_multi_byte_str: *const u8,
            cb_multi_byte: i32,
            lp_wide_char_str: *mut u16,
            cch_wide_char: i32,
        ) -> i32;
    }

    fn root_hkey(hive: RegHive) -> HKey {
        match hive {
            RegHive::Hkcu => HKEY_CURRENT_USER,
            RegHive::Hklm => HKEY_LOCAL_MACHINE,
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// Resolves `C:\Windows\System32` deterministically via `GetSystemDirectoryW`.
    pub fn canonical_system32_dir() -> PathBuf {
        let mut buf = [0_u16; 300];
        // SAFETY: Queries canonical Windows System32 directory into fixed stack buffer.
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), 300) } as usize;
        if len > 0 && len < 300 {
            PathBuf::from(String::from_utf16_lossy(&buf[..len]))
        } else {
            PathBuf::from(r"C:\Windows\System32")
        }
    }

    const CP_SHIFT_JIS: u32 = 932;
    const MB_ERR_INVALID_CHARS: u32 = 0x0000_0008;

    fn decode_with_codepage(raw: &[u8], byte_len: i32, cp: u32, flags: u32) -> Option<String> {
        if cp == 0 {
            return None;
        }
        // SAFETY: Queries required UTF-16 output length for `raw`.
        let needed =
            unsafe { MultiByteToWideChar(cp, flags, raw.as_ptr(), byte_len, ptr::null_mut(), 0) };
        let needed_usize = usize::try_from(needed).ok()?;
        if needed_usize == 0 {
            return None;
        }
        let mut wide = vec![0_u16; needed_usize];
        // SAFETY: `wide` is allocated to `needed` UTF-16 code units.
        let written = unsafe {
            MultiByteToWideChar(cp, flags, raw.as_ptr(), byte_len, wide.as_mut_ptr(), needed)
        };
        let written_usize = usize::try_from(written).ok()?;
        if written_usize == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(
            &wide[..written_usize.min(wide.len())],
        ))
    }

    fn contains_japanese_script(s: &str) -> bool {
        s.chars().any(|c| {
            matches!(
                c,
                '\u{3040}'..='\u{309F}'
                    | '\u{30A0}'..='\u{30FF}'
                    | '\u{4E00}'..='\u{9FFF}'
                    | '\u{FF66}'..='\u{FF9F}'
            )
        })
    }

    /// Decodes console stdout/stderr bytes using UTF-8 first, then falling back to the active
    /// Windows OEM / ANSI codepage (`CP932` on Japanese Windows) via `MultiByteToWideChar`.
    pub fn decode_console_bytes_windows(raw: &[u8]) -> String {
        if raw.is_empty() {
            return String::new();
        }
        if let Ok(utf8) = std::str::from_utf8(raw) {
            return utf8.to_string();
        }
        let Ok(byte_len) = i32::try_from(raw.len()) else {
            return String::from_utf8_lossy(raw).into_owned();
        };

        // SAFETY: Queries current OEM and ANSI codepages from kernel32.
        let (oem_cp, acp) = unsafe { (GetOEMCP(), GetACP()) };
        if oem_cp != CP_SHIFT_JIS
            && acp != CP_SHIFT_JIS
            && let Some(decoded) =
                decode_with_codepage(raw, byte_len, CP_SHIFT_JIS, MB_ERR_INVALID_CHARS)
            && contains_japanese_script(&decoded)
        {
            return decoded;
        }
        for cp in [oem_cp, acp] {
            if let Some(decoded) = decode_with_codepage(raw, byte_len, cp, 0) {
                return decoded;
            }
        }
        String::from_utf8_lossy(raw).into_owned()
    }

    pub fn format_guid(g: &Guid) -> String {
        format!(
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            g.data1,
            g.data2,
            g.data3,
            g.data4[0],
            g.data4[1],
            g.data4[2],
            g.data4[3],
            g.data4[4],
            g.data4[5],
            g.data4[6],
            g.data4[7]
        )
    }

    pub fn parse_guid(text: &str) -> Result<Guid, PlatformError> {
        let clean = text.trim().trim_matches(['{', '}']);
        let parts: Vec<&str> = clean.split('-').collect();
        if parts.len() != 5 || parts[3].len() != 4 || parts[4].len() != 12 {
            return Err(PlatformError::MutationFailed {
                op_summary: "parse_guid".to_string(),
                reason: format!("invalid GUID '{text}'"),
            });
        }
        let map_hex = |e: std::num::ParseIntError| PlatformError::MutationFailed {
            op_summary: "parse_guid".to_string(),
            reason: e.to_string(),
        };
        let data1 = u32::from_str_radix(parts[0], 16).map_err(map_hex)?;
        let data2 = u16::from_str_radix(parts[1], 16).map_err(map_hex)?;
        let data3 = u16::from_str_radix(parts[2], 16).map_err(map_hex)?;
        let mut data4 = [0_u8; 8];
        data4[0] = u8::from_str_radix(&parts[3][0..2], 16).map_err(map_hex)?;
        data4[1] = u8::from_str_radix(&parts[3][2..4], 16).map_err(map_hex)?;
        for i in 0..6 {
            let start = i * 2;
            data4[2 + i] = u8::from_str_radix(&parts[4][start..start + 2], 16).map_err(map_hex)?;
        }
        Ok(Guid {
            data1,
            data2,
            data3,
            data4,
        })
    }

    /// Queries the currently active Windows power scheme GUID via `PowerGetActiveScheme`.
    pub fn get_active_power_scheme_guid() -> Result<String, PlatformError> {
        let mut ptr_guid: *mut Guid = ptr::null_mut();
        // SAFETY: `PowerGetActiveScheme` allocates a `GUID` freed with `LocalFree`.
        let rc = unsafe { PowerGetActiveScheme(0, &raw mut ptr_guid) };
        if rc != 0 || ptr_guid.is_null() {
            return Err(PlatformError::MutationFailed {
                op_summary: "PowerGetActiveScheme".to_string(),
                reason: format!("Win32 error {rc}"),
            });
        }
        // SAFETY: Copies valid GUID value and frees system buffer via `LocalFree`.
        let guid_val = unsafe {
            let copied = *ptr_guid;
            let _ = LocalFree(ptr_guid.cast::<c_void>());
            copied
        };
        Ok(format_guid(&guid_val))
    }

    /// Activates `scheme_guid_str` via `PowerSetActiveScheme`.
    pub fn set_active_power_scheme_guid(scheme_guid_str: &str) -> Result<(), PlatformError> {
        let guid = parse_guid(scheme_guid_str)?;
        // SAFETY: `guid` is a valid stack `GUID`.
        let rc = unsafe { PowerSetActiveScheme(0, &raw const guid) };
        if rc != 0 {
            return Err(PlatformError::MutationFailed {
                op_summary: format!("PowerSetActiveScheme({scheme_guid_str})"),
                reason: format!("Win32 error {rc}"),
            });
        }
        Ok(())
    }

    /// Reads an AC power setting index on `scheme_guid_str`.
    pub fn read_power_ac_index(
        scheme_guid_str: &str,
        subgroup: &Guid,
        setting: &Guid,
    ) -> Result<u32, PlatformError> {
        let scheme = parse_guid(scheme_guid_str)?;
        let mut val: u32 = 0;
        // SAFETY: Reads AC DWORD setting index into `val`.
        let rc =
            unsafe { PowerReadACValueIndex(0, &raw const scheme, subgroup, setting, &raw mut val) };
        if rc != 0 {
            return Err(PlatformError::MutationFailed {
                op_summary: "PowerReadACValueIndex".to_string(),
                reason: format!("Win32 error {rc}"),
            });
        }
        Ok(val)
    }

    /// Writes an AC power setting index on `scheme_guid_str` and commits when `commit_active` is `true`.
    pub fn write_power_ac_index_with_commit(
        scheme_guid_str: &str,
        subgroup: &Guid,
        setting: &Guid,
        ac_value: u32,
        commit_active: bool,
    ) -> Result<(), PlatformError> {
        let scheme = parse_guid(scheme_guid_str)?;
        // SAFETY: Writes AC DWORD index onto `scheme`.
        let rc =
            unsafe { PowerWriteACValueIndex(0, &raw const scheme, subgroup, setting, ac_value) };
        if rc != 0 {
            return Err(PlatformError::MutationFailed {
                op_summary: "PowerWriteACValueIndex".to_string(),
                reason: format!("Win32 error {rc}"),
            });
        }
        if commit_active {
            // SAFETY: Commits updated settings onto active power policy.
            let apply_rc = unsafe { PowerSetActiveScheme(0, &raw const scheme) };
            if apply_rc != 0 {
                return Err(PlatformError::MutationFailed {
                    op_summary: "PowerSetActiveScheme(commit)".to_string(),
                    reason: format!("Win32 error {apply_rc}"),
                });
            }
        }
        Ok(())
    }

    /// Writes an AC power setting index on `scheme_guid_str` and commits it as the active scheme.
    pub fn write_power_ac_index(
        scheme_guid_str: &str,
        subgroup: &Guid,
        setting: &Guid,
        ac_value: u32,
    ) -> Result<(), PlatformError> {
        write_power_ac_index_with_commit(scheme_guid_str, subgroup, setting, ac_value, true)
    }

    /// Runs `C:\Windows\System32\netsh.exe` strictly for TCP Auto-Tuning inspection or repair.
    ///
    /// Never invokes `powershell.exe`, `cmd.exe`, `wmic.exe`, or script engines so Microsoft Defender
    /// AMSI / Attack Surface Reduction rules are never triggered.
    pub fn run_netsh_tcp_hidden(args: &[&str]) -> Result<String, PlatformError> {
        let full_exe = canonical_system32_dir().join("netsh.exe");
        let output = Command::new(&full_exe)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|err| PlatformError::MutationFailed {
                op_summary: format!("exec {}", full_exe.display()),
                reason: err.to_string(),
            })?;
        if !output.status.success() {
            return Err(PlatformError::MutationFailed {
                op_summary: format!("netsh.exe {args:?}"),
                reason: decode_console_bytes_windows(&output.stderr)
                    .trim()
                    .to_string(),
            });
        }
        Ok(decode_console_bytes_windows(&output.stdout))
    }

    /// Returns `true` when `hive\subkey` already exists and can be opened read-only.
    pub fn reg_key_exists(hive: RegHive, subkey: &str) -> bool {
        let subkey_w = to_wide(subkey);
        let mut hkey: HKey = 0;
        // SAFETY: Opens key read-only to test existence without creating keys.
        let rc = unsafe {
            RegOpenKeyExW(root_hkey(hive), subkey_w.as_ptr(), 0, KEY_READ, &raw mut hkey)
        };
        if rc == ERROR_SUCCESS {
            // SAFETY: Closes opened key handle.
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            true
        } else {
            false
        }
    }

    /// Enumerates direct child subkey names under `hive\subkey` via `RegEnumKeyExW`.
    pub fn enum_reg_subkeys(hive: RegHive, subkey: &str) -> Vec<String> {
        let subkey_w = to_wide(subkey);
        let mut hkey: HKey = 0;
        // SAFETY: Opens parent key with `KEY_READ`.
        let open_rc = unsafe {
            RegOpenKeyExW(root_hkey(hive), subkey_w.as_ptr(), 0, KEY_READ, &raw mut hkey)
        };
        if open_rc != ERROR_SUCCESS {
            return Vec::new();
        }

        let mut names = Vec::new();
        for index in 0..4096u32 {
            let mut name_buf = [0_u16; 260];
            let mut name_len: u32 = 260;
            // SAFETY: `hkey` is open for subkey enumeration and `name_buf` holds 260 UTF-16 units.
            let rc = unsafe {
                RegEnumKeyExW(
                    hkey,
                    index,
                    name_buf.as_mut_ptr(),
                    &raw mut name_len,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if rc == ERROR_NO_MORE_ITEMS || rc != ERROR_SUCCESS {
                break;
            }
            let valid_len = (name_len as usize).min(name_buf.len());
            if valid_len > 0 {
                names.push(String::from_utf16_lossy(&name_buf[..valid_len]));
            }
        }

        // SAFETY: Closes opened parent registry key handle.
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        names
    }

    /// Reads a `REG_SZ` / `REG_EXPAND_SZ` string value from Registry, returning `None` if absent.
    pub fn read_reg_string(hive: RegHive, subkey: &str, value_name: &str) -> Option<String> {
        let subkey_w = to_wide(subkey);
        let value_w = to_wide(value_name);
        let mut hkey: HKey = 0;

        // SAFETY: Opens key read-only.
        let open_rc = unsafe {
            RegOpenKeyExW(root_hkey(hive), subkey_w.as_ptr(), 0, KEY_READ, &raw mut hkey)
        };
        if open_rc != ERROR_SUCCESS {
            return None;
        }

        let mut reg_type: u32 = 0;
        let mut byte_len: u32 = 0;
        // SAFETY: First call queries byte size of UTF-16 string data.
        let size_rc = unsafe {
            RegQueryValueExW(
                hkey,
                value_w.as_ptr(),
                ptr::null(),
                &raw mut reg_type,
                ptr::null_mut(),
                &raw mut byte_len,
            )
        };
        if size_rc != ERROR_SUCCESS
            || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ)
            || byte_len == 0
            || byte_len > 8192
        {
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            return None;
        }

        let mut raw_bytes = vec![0_u8; byte_len as usize];
        // SAFETY: `raw_bytes` has `byte_len` capacity.
        let query_rc = unsafe {
            RegQueryValueExW(
                hkey,
                value_w.as_ptr(),
                ptr::null(),
                &raw mut reg_type,
                raw_bytes.as_mut_ptr(),
                &raw mut byte_len,
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if query_rc != ERROR_SUCCESS {
            return None;
        }

        let u16_len = (byte_len as usize) / 2;
        let mut wide = Vec::with_capacity(u16_len);
        for chunk in raw_bytes.chunks_exact(2).take(u16_len) {
            let code = u16::from_le_bytes([chunk[0], chunk[1]]);
            if code == 0 {
                break;
            }
            wide.push(code);
        }
        Some(String::from_utf16_lossy(&wide).trim().to_string())
    }

    /// Reads an existing `REG_DWORD` value, returning `Ok(None)` if the key or value does not exist.
    pub fn read_reg_dword(
        hive: RegHive,
        subkey: &str,
        value_name: &str,
    ) -> Result<Option<u32>, PlatformError> {
        let subkey_w = to_wide(subkey);
        let value_w = to_wide(value_name);
        let mut hkey: HKey = 0;

        // SAFETY: `subkey_w` is NUL-terminated UTF-16.
        let open_rc = unsafe {
            RegOpenKeyExW(root_hkey(hive), subkey_w.as_ptr(), 0, KEY_READ, &raw mut hkey)
        };
        if open_rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if open_rc != ERROR_SUCCESS {
            return Err(PlatformError::MutationFailed {
                op_summary: format!("RegOpenKeyExW({subkey})"),
                reason: format!("LSTATUS {open_rc}"),
            });
        }

        let mut reg_type: u32 = 0;
        let mut raw_val: u32 = 0;
        let mut byte_len: u32 = 4;
        // SAFETY: `hkey` is open with `KEY_READ` and `raw_val` provides 4 bytes of storage.
        let query_rc = unsafe {
            RegQueryValueExW(
                hkey,
                value_w.as_ptr(),
                ptr::null(),
                &raw mut reg_type,
                (&raw mut raw_val).cast::<u8>(),
                &raw mut byte_len,
            )
        };
        // SAFETY: Closes opened registry key handle.
        unsafe {
            let _ = RegCloseKey(hkey);
        }

        if query_rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if query_rc != ERROR_SUCCESS || reg_type != REG_DWORD {
            return Err(PlatformError::MutationFailed {
                op_summary: format!("RegQueryValueExW({subkey}\\{value_name})"),
                reason: format!("LSTATUS {query_rc}, type {reg_type}"),
            });
        }
        Ok(Some(raw_val))
    }

    /// Reads a boolean flag stored as either `REG_DWORD` or 1-byte `REG_BINARY`
    /// (common for Windows USB `Device Parameters\SelectiveSuspendEnabled`), returning `Ok(None)` if absent.
    pub fn read_reg_bool_flag(
        hive: RegHive,
        subkey: &str,
        value_name: &str,
    ) -> Result<Option<bool>, PlatformError> {
        let subkey_w = to_wide(subkey);
        let value_w = to_wide(value_name);
        let mut hkey: HKey = 0;

        // SAFETY: `subkey_w` is NUL-terminated UTF-16.
        let open_rc = unsafe {
            RegOpenKeyExW(root_hkey(hive), subkey_w.as_ptr(), 0, KEY_READ, &raw mut hkey)
        };
        if open_rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if open_rc != ERROR_SUCCESS {
            return Err(PlatformError::MutationFailed {
                op_summary: format!("RegOpenKeyExW({subkey})"),
                reason: format!("LSTATUS {open_rc}"),
            });
        }

        let mut reg_type: u32 = 0;
        let mut buf = [0_u8; 4];
        let mut byte_len: u32 = 4;
        // SAFETY: `hkey` is open with `KEY_READ` and `buf` provides 4 bytes for DWORD or 1-byte REG_BINARY.
        let query_rc = unsafe {
            RegQueryValueExW(
                hkey,
                value_w.as_ptr(),
                ptr::null(),
                &raw mut reg_type,
                buf.as_mut_ptr(),
                &raw mut byte_len,
            )
        };
        // SAFETY: Closes opened registry key handle.
        unsafe {
            let _ = RegCloseKey(hkey);
        }

        if query_rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if query_rc != ERROR_SUCCESS {
            return Err(PlatformError::MutationFailed {
                op_summary: format!("RegQueryValueExW({subkey}\\{value_name})"),
                reason: format!("LSTATUS {query_rc}, type {reg_type}"),
            });
        }
        match (reg_type, byte_len) {
            (REG_DWORD, 4) => Ok(Some(u32::from_le_bytes(buf) != 0)),
            (REG_BINARY, 1..=4) => Ok(Some(buf[..byte_len as usize].iter().any(|&b| b != 0))),
            _ => Err(PlatformError::MutationFailed {
                op_summary: format!("RegQueryValueExW({subkey}\\{value_name})"),
                reason: format!("unsupported registry flag type {reg_type} (len {byte_len})"),
            }),
        }
    }

    /// Writes or restores (`None` => deletes) a `REG_DWORD` value.
    pub fn write_or_restore_reg_dword(
        hive: RegHive,
        subkey: &str,
        value_name: &str,
        target: Option<u32>,
    ) -> Result<(), PlatformError> {
        // Hard runtime invariant: refuse any accidental write into `Policies` or `Windows Defender`.
        let lower = subkey.to_ascii_lowercase();
        if lower.contains(r"software\policies") || lower.contains("windows defender") {
            return Err(PlatformError::MutationFailed {
                op_summary: format!("RegSafetyBlock({subkey})"),
                reason: "refusing policy or Windows Security registry modification".to_string(),
            });
        }

        let subkey_w = to_wide(subkey);
        let value_w = to_wide(value_name);
        let mut hkey: HKey = 0;

        // SAFETY: Creates or opens target registry key with `KEY_SET_VALUE`.
        let create_rc = unsafe {
            RegCreateKeyExW(
                root_hkey(hive),
                subkey_w.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                ptr::null(),
                &raw mut hkey,
                ptr::null_mut(),
            )
        };
        if create_rc != ERROR_SUCCESS {
            return Err(PlatformError::MutationFailed {
                op_summary: format!("RegCreateKeyExW({subkey})"),
                reason: format!("LSTATUS {create_rc}"),
            });
        }

        let rc = if let Some(val) = target {
            let bytes = val.to_le_bytes();
            // SAFETY: `bytes` is 4-byte little-endian `REG_DWORD`.
            unsafe { RegSetValueExW(hkey, value_w.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4) }
        } else {
            // SAFETY: Deletes value that did not exist prior to the transaction.
            let del_rc = unsafe { RegDeleteValueW(hkey, value_w.as_ptr()) };
            if del_rc == ERROR_FILE_NOT_FOUND {
                ERROR_SUCCESS
            } else {
                del_rc
            }
        };

        // SAFETY: Closes registry key handle.
        unsafe {
            let _ = RegCloseKey(hkey);
        }

        if rc != ERROR_SUCCESS {
            return Err(PlatformError::MutationFailed {
                op_summary: format!("RegWriteOrDelete({subkey}\\{value_name})"),
                reason: format!("LSTATUS {rc}"),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ipc_contract::{JournalScope, RegHive, UndoEntry};

    use super::*;

    #[test]
    fn persists_loads_lists_and_marks_rolled_back_journals_across_directories() {
        let sys_dir = std::env::temp_dir().join(format!(
            "creator_pc_opt_journal_sys_{}",
            std::process::id()
        ));
        let user_dir = std::env::temp_dir().join(format!(
            "creator_pc_opt_journal_usr_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&sys_dir);
        let _ = fs::remove_dir_all(&user_dir);

        let older = RollbackJournal {
            tx_id: "tx-atomic-1".to_string(),
            created_unix_sec: 1_796_875_100,
            restore_point_seq: Some(100),
            entries: vec![UndoEntry::TcpAutoTuningLevel {
                previous_level: "disabled".to_string(),
            }],
            rolled_back_unix_sec: None,
            scope: JournalScope::SystemOnly,
            applied_operations: vec!["RepairTcpAutoTuningToNormal".to_string()],
            comparison: None,
        };
        let newer = RollbackJournal {
            tx_id: "tx-atomic-2".to_string(),
            created_unix_sec: 1_796_875_900,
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

        assert!(write_journal_file_atomic(&sys_dir, &older).is_ok());
        assert!(write_journal_file_atomic(&user_dir, &newer).is_ok());

        let dirs = vec![sys_dir.clone(), user_dir.clone()];
        let all = list_journals_in_dirs(&dirs).unwrap_or_default();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].tx_id, "tx-atomic-2");
        assert_eq!(all[1].tx_id, "tx-atomic-1");

        let active = find_latest_active_journal_in_dirs(&dirs);
        assert_eq!(active, Ok(Some(newer)));

        // Even if a duplicate copy of tx-atomic-1 exists in user_dir, marking rolled back updates BOTH directories:
        assert!(write_journal_file_atomic(&user_dir, &older).is_ok());
        assert!(mark_journal_rolled_back_in_dirs(&dirs, "tx-atomic-2", 1_796_876_000).is_ok());
        let active_after = find_latest_active_journal_in_dirs(&dirs);
        assert_eq!(active_after, Ok(Some(older)));
        assert!(mark_journal_rolled_back_in_dirs(&dirs, "tx-atomic-1", 1_796_876_100).is_ok());
        assert_eq!(find_latest_active_journal_in_dirs(&dirs), Ok(None));

        let _ = fs::remove_dir_all(&sys_dir);
        let _ = fs::remove_dir_all(&user_dir);
    }
}
