//! Windows System Restore Point creation boundary (`srclient.dll` `SRSetRestorePointW`).
//!
//! Resolves `SRSetRestorePointW` dynamically from `System32\srclient.dll` via
//! `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)` + `GetProcAddress` as recommended by
//! Microsoft Win32 documentation, avoiding deprecated static `srclient.lib` import dependencies
//! and degrading gracefully on Windows editions where System Restore is absent.

/// `BEGIN_SYSTEM_CHANGE` event type for `RESTOREPOINTINFOW::dwEventType`.
pub const BEGIN_SYSTEM_CHANGE: u32 = 100;
/// `END_SYSTEM_CHANGE` event type for `RESTOREPOINTINFOW::dwEventType`.
pub const END_SYSTEM_CHANGE: u32 = 101;
/// `MODIFY_SETTINGS` restore point category for reversible OS tuning transactions.
pub const MODIFY_SETTINGS: u32 = 12;
/// Maximum UTF-16 code units (including NUL) for `RESTOREPOINTINFOW::szDescription`.
pub const MAX_DESC_W: usize = 256;

/// Truncates and encodes a description into a fixed `MAX_DESC_W` NUL-terminated UTF-16 buffer.
#[must_use]
pub fn encode_restore_description_utf16(description: &str) -> [u16; MAX_DESC_W] {
    let mut buf = [0_u16; MAX_DESC_W];
    let limit = MAX_DESC_W - 1;
    for (idx, unit) in description.encode_utf16().take(limit).enumerate() {
        buf[idx] = unit;
    }
    buf
}

#[cfg(target_os = "windows")]
pub mod win32 {
    //! Dynamic `System32\srclient.dll` loader for `SRSetRestorePointW`.

    use std::ffi::c_void;
    use std::ptr;

    use super::{
        BEGIN_SYSTEM_CHANGE, END_SYSTEM_CHANGE, MAX_DESC_W, MODIFY_SETTINGS,
        encode_restore_description_utf16,
    };
    use crate::PlatformError;

    type HModule = *mut c_void;
    type SrSetRestorePointWFn =
        unsafe extern "system" fn(*mut RestorePointInfoW, *mut StateMgrStatus) -> i32;

    const ERROR_SUCCESS: u32 = 0;
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

    #[repr(C, packed(1))]
    struct RestorePointInfoW {
        dw_event_type: u32,
        dw_restore_pt_type: u32,
        ll_sequence_number: i64,
        sz_description: [u16; MAX_DESC_W],
    }

    #[repr(C, packed(1))]
    struct StateMgrStatus {
        n_status: u32,
        ll_sequence_number: i64,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(
            lp_lib_file_name: *const u16,
            h_file: *mut c_void,
            dw_flags: u32,
        ) -> HModule;
        fn GetProcAddress(
            h_module: HModule,
            lp_proc_name: *const u8,
        ) -> Option<SrSetRestorePointWFn>;
        fn FreeLibrary(h_lib_module: HModule) -> i32;
    }

    struct ScopedLibrary(HModule);

    impl Drop for ScopedLibrary {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `LoadLibraryExW` and is freed once on scope exit.
                unsafe {
                    let _ = FreeLibrary(self.0);
                }
            }
        }
    }

    /// Creates and seals a Windows System Restore Point, returning its sequence number.
    pub fn create_system_restore_point(description: &str) -> Result<u64, PlatformError> {
        let dll_wide: [u16; 13] = [
            u16::from(b's'),
            u16::from(b'r'),
            u16::from(b'c'),
            u16::from(b'l'),
            u16::from(b'i'),
            u16::from(b'e'),
            u16::from(b'n'),
            u16::from(b't'),
            u16::from(b'.'),
            u16::from(b'd'),
            u16::from(b'l'),
            u16::from(b'l'),
            0,
        ];

        // SAFETY: Loads `srclient.dll` strictly from `%SystemRoot%\System32` (`LOAD_LIBRARY_SEARCH_SYSTEM32`).
        let hmod = unsafe {
            LoadLibraryExW(
                dll_wide.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if hmod.is_null() {
            return Err(PlatformError::RestorePointFailed(
                "System32\\srclient.dll is unavailable on this Windows edition".to_string(),
            ));
        }
        let _guard = ScopedLibrary(hmod);

        // SAFETY: Resolves `SRSetRestorePointW` export from valid `hmod` using NUL-terminated ASCII name.
        let resolved = unsafe { GetProcAddress(hmod, c"SRSetRestorePointW".as_ptr().cast::<u8>()) };
        let Some(set_restore_point) = resolved else {
            return Err(PlatformError::RestorePointFailed(
                "SRSetRestorePointW export not found in srclient.dll".to_string(),
            ));
        };

        let desc_buf = encode_restore_description_utf16(description);
        let mut begin_info = RestorePointInfoW {
            dw_event_type: BEGIN_SYSTEM_CHANGE,
            dw_restore_pt_type: MODIFY_SETTINGS,
            ll_sequence_number: 0,
            sz_description: desc_buf,
        };
        let mut status = StateMgrStatus {
            n_status: 0,
            ll_sequence_number: 0,
        };

        // SAFETY: Both `begin_info` and `status` match `SRRestorePtAPI.h` 1-byte packed ABI.
        let ok = unsafe { set_restore_point(&raw mut begin_info, &raw mut status) };
        let status_code = status.n_status;
        let seq_i64 = status.ll_sequence_number;
        if ok == 0 || status_code != ERROR_SUCCESS || seq_i64 < 0 {
            return Err(PlatformError::RestorePointFailed(format!(
                "SRSetRestorePointW(BEGIN_SYSTEM_CHANGE) failed with Win32 status {status_code}"
            )));
        }

        let mut end_info = RestorePointInfoW {
            dw_event_type: END_SYSTEM_CHANGE,
            dw_restore_pt_type: MODIFY_SETTINGS,
            ll_sequence_number: seq_i64,
            sz_description: desc_buf,
        };
        let mut end_status = StateMgrStatus {
            n_status: 0,
            ll_sequence_number: seq_i64,
        };
        // SAFETY: Seals the restore point created above using its returned sequence number.
        let end_ok = unsafe { set_restore_point(&raw mut end_info, &raw mut end_status) };
        let end_code = end_status.n_status;
        if end_ok == 0 || end_code != ERROR_SUCCESS {
            return Err(PlatformError::RestorePointFailed(format!(
                "SRSetRestorePointW(END_SYSTEM_CHANGE) failed with Win32 status {end_code}"
            )));
        }

        u64::try_from(seq_i64).map_err(|_| {
            PlatformError::RestorePointFailed("negative restore point sequence number".to_string())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_description_encodes_and_nul_terminates() {
        let encoded = encode_restore_description_utf16("Laminar (tx-1)");
        assert_eq!(encoded[0], u16::from(b'L'));
        assert_eq!(encoded[MAX_DESC_W - 1], 0);
    }
}
