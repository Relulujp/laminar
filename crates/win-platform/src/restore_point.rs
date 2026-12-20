//! Windows System Restore Point creation boundary (`srclient.dll` `SRSetRestorePointW`).

/// `BEGIN_SYSTEM_CHANGE` event type for `RESTOREPOINTINFOW::dwEventType`.
pub const BEGIN_SYSTEM_CHANGE: u32 = 100;
/// `END_SYSTEM_CHANGE` event type for `RESTOREPOINTINFOW::dwEventType`.
pub const END_SYSTEM_CHANGE: u32 = 101;
/// `MODIFY_SETTINGS` restore point category for reversible OS tuning transactions.
pub const MODIFY_SETTINGS: u32 = 12;
/// Maximum UTF-16 code units (including NUL) for `RESTOREPOINTINFOW::szDescription`.
pub const MAX_DESC_W: usize = 256;

/// Truncates and encodes a description into a fixed `MAX_DESC_W` NUL-terminated UTF-16 buffer.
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
    //! FFI wrapper around `SRSetRestorePointW` in `srclient.dll`.

    use super::{
        BEGIN_SYSTEM_CHANGE, END_SYSTEM_CHANGE, MAX_DESC_W, MODIFY_SETTINGS,
        encode_restore_description_utf16,
    };
    use crate::PlatformError;

    const ERROR_SUCCESS: u32 = 0;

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

    #[link(name = "srclient")]
    unsafe extern "system" {
        fn SRSetRestorePointW(
            p_restore_pt_spec: *mut RestorePointInfoW,
            p_s_mgr_status: *mut StateMgrStatus,
        ) -> i32;
    }

    /// Creates and seals a Windows System Restore Point, returning its sequence number.
    pub fn create_system_restore_point(description: &str) -> Result<u64, PlatformError> {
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
        let ok = unsafe { SRSetRestorePointW(&raw mut begin_info, &raw mut status) };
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
        let end_ok = unsafe { SRSetRestorePointW(&raw mut end_info, &raw mut end_status) };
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
        let encoded = encode_restore_description_utf16("Creator PC Optimizer (tx-1)");
        assert_eq!(encoded[0], u16::from(b'C'));
        assert_eq!(encoded[MAX_DESC_W - 1], 0);
    }
}
