//! Recycle-Bin-only temporary file disposal via official Windows Shell COM `IFileOperation`
//! (`FOFX_ADDUNDORECORD | FOFX_RECYCLEONDELETE | FOF_NOCONFIRMATION | FOF_SILENT`).
//!
//! Permanent `DeleteFileW` / `std::fs::remove_file` calls are never used for user cleanup.

/// `FOF_SILENT` — suppress progress dialog box during automated batch cleanup.
pub const FOF_SILENT: u32 = 0x0004;
/// `FOF_NOCONFIRMATION` — respond "Yes to All" for Recycle Bin move confirmation.
pub const FOF_NOCONFIRMATION: u32 = 0x0010;
/// `FOF_ALLOWUNDO` — preserve undo information (Recycle Bin fallback flag).
pub const FOF_ALLOWUNDO: u32 = 0x0040;
/// `FOF_NOERRORUI` — return HRESULT codes programmatically instead of modal UI popups.
pub const FOF_NOERRORUI: u32 = 0x0400;
/// `FOFX_RECYCLEONDELETE` — Windows 8+ explicit Recycle Bin disposition flag.
pub const FOFX_RECYCLEONDELETE: u32 = 0x0008_0000;
/// `FOFX_ADDUNDORECORD` — record shell undo metadata so Ctrl+Z / Explorer Restore works.
pub const FOFX_ADDUNDORECORD: u32 = 0x2000_0000;

/// Exact `IFileOperation::SetOperationFlags` bitmask required by the Creator Safety Fence.
pub const SAFE_RECYCLE_OPERATION_FLAGS: u32 = FOFX_ADDUNDORECORD
    | FOFX_RECYCLEONDELETE
    | FOF_ALLOWUNDO
    | FOF_NOCONFIRMATION
    | FOF_SILENT
    | FOF_NOERRORUI;

#[cfg(target_os = "windows")]
pub mod win32 {
    //! Win32/COM `IFileOperation` batch wrapper moving verified temporary files to the Recycle Bin
    //! in a single STA COM transaction.

    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::ptr;

    use rule_engine::creator_fence::is_cleanup_candidate_safe;

    use super::SAFE_RECYCLE_OPERATION_FLAGS;
    use crate::PlatformError;

    type HResult = i32;

    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const CLSCTX_INPROC_SERVER: u32 = 0x1;
    const S_OK: HResult = 0;
    const S_FALSE: HResult = 1;

    /// Verified file candidate queued for batch COM Recycle Bin disposal.
    #[derive(Debug, Clone)]
    pub struct VerifiedRecycleCandidate {
        pub path: PathBuf,
        pub age_hours: u32,
        pub size_bytes: u64,
        pub is_locked: bool,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    static CLSID_FILE_OPERATION: Guid = Guid {
        data1: 0x3ad0_5575,
        data2: 0x8857,
        data3: 0x4850,
        data4: [0x92, 0x77, 0x11, 0xb8, 0x5b, 0xdb, 0x8e, 0x09],
    };

    static IID_IFILE_OPERATION: Guid = Guid {
        data1: 0x947a_ab5f,
        data2: 0x0a5c,
        data3: 0x4c13,
        data4: [0xb4, 0xd6, 0x4b, 0xf7, 0x83, 0x6f, 0xc9, 0xf8],
    };

    static IID_ISHELL_ITEM: Guid = Guid {
        data1: 0x4382_6d1e,
        data2: 0xe718,
        data3: 0x42ee,
        data4: [0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe],
    };

    #[repr(C)]
    struct IShellItem {
        lp_vtbl: *const IUnknownVtbl,
    }

    #[repr(C)]
    struct IUnknownVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    #[repr(C)]
    struct IFileOperation {
        lp_vtbl: *const IFileOperationVtbl,
    }

    #[repr(C)]
    struct IFileOperationVtbl {
        base: IUnknownVtbl,
        advise: *const c_void,
        unadvise: *const c_void,
        set_operation_flags: unsafe extern "system" fn(*mut IFileOperation, u32) -> HResult,
        set_progress_message: *const c_void,
        set_progress_dialog: *const c_void,
        set_properties: *const c_void,
        set_owner_window: *const c_void,
        apply_properties_to_item: *const c_void,
        apply_properties_to_items: *const c_void,
        rename_item: *const c_void,
        rename_items: *const c_void,
        move_item: *const c_void,
        move_items: *const c_void,
        copy_item: *const c_void,
        copy_items: *const c_void,
        delete_item:
            unsafe extern "system" fn(*mut IFileOperation, *mut IShellItem, *mut c_void) -> HResult,
        delete_items: *const c_void,
        new_item: *const c_void,
        perform_operations: unsafe extern "system" fn(*mut IFileOperation) -> HResult,
    }

    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> HResult;
        fn CoUninitialize();
        fn CoCreateInstance(
            rclsid: *const Guid,
            p_unk_outer: *mut c_void,
            dw_cls_context: u32,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> HResult;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHCreateItemFromParsingName(
            psz_path: *const u16,
            pbc: *mut c_void,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> HResult;
    }

    struct ComApartmentGuard {
        should_uninit: bool,
    }

    impl ComApartmentGuard {
        fn enter() -> Result<Self, PlatformError> {
            // SAFETY: Initializes STA COM on current worker thread if not already initialized.
            let hr = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_APARTMENTTHREADED) };
            if hr == S_OK || hr == S_FALSE {
                Ok(Self { should_uninit: true })
            } else {
                Err(PlatformError::MutationFailed {
                    op_summary: "CleanExpiredSafeTemp".to_string(),
                    reason: format!("CoInitializeEx failed with HRESULT {hr:#010x}"),
                })
            }
        }
    }

    impl Drop for ComApartmentGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                // SAFETY: Balanced with successful `CoInitializeEx` in `enter`.
                unsafe { CoUninitialize() };
            }
        }
    }

    /// Moves a batch of creator-fence-verified candidate files to the Windows Recycle Bin
    /// inside a single `IFileOperation` COM transaction with Explorer undo records.
    pub fn recycle_verified_files_batch(
        candidates: &[VerifiedRecycleCandidate],
        min_age_hours: u32,
    ) -> Result<u64, PlatformError> {
        std::thread::scope(|s| {
            s.spawn(|| recycle_verified_files_batch_sta(candidates, min_age_hours))
                .join()
                .map_err(|_| PlatformError::MutationFailed {
                    op_summary: "CleanExpiredSafeTemp".to_string(),
                    reason: "STA COM recycle worker thread panicked".to_string(),
                })?
        })
    }

    fn recycle_verified_files_batch_sta(
        candidates: &[VerifiedRecycleCandidate],
        min_age_hours: u32,
    ) -> Result<u64, PlatformError> {
        let mut eligible: Vec<&VerifiedRecycleCandidate> = Vec::new();
        for item in candidates {
            let path_str = item.path.to_string_lossy();
            if is_cleanup_candidate_safe(&path_str, item.age_hours, min_age_hours, item.is_locked) {
                eligible.push(item);
            }
        }
        if eligible.is_empty() {
            return Ok(0);
        }

        let _com = ComApartmentGuard::enter()?;
        let mut raw_op: *mut c_void = ptr::null_mut();
        // SAFETY: Instantiates `IFileOperation` in-proc COM server.
        let hr = unsafe {
            CoCreateInstance(
                &raw const CLSID_FILE_OPERATION,
                ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                &raw const IID_IFILE_OPERATION,
                &raw mut raw_op,
            )
        };
        if hr < 0 || raw_op.is_null() {
            return Err(PlatformError::MutationFailed {
                op_summary: "CleanExpiredSafeTemp".to_string(),
                reason: format!("CoCreateInstance(IFileOperation) failed: {hr:#010x}"),
            });
        }
        let file_op = raw_op.cast::<IFileOperation>();

        // SAFETY: Configures `SAFE_RECYCLE_OPERATION_FLAGS` before queuing items.
        let flags_hr = unsafe {
            ((*(*file_op).lp_vtbl).set_operation_flags)(file_op, SAFE_RECYCLE_OPERATION_FLAGS)
        };
        if flags_hr < 0 {
            unsafe {
                ((*(*file_op).lp_vtbl).base.release)(file_op.cast());
            }
            return Err(PlatformError::MutationFailed {
                op_summary: "CleanExpiredSafeTemp".to_string(),
                reason: format!("SetOperationFlags failed: {flags_hr:#010x}"),
            });
        }

        let mut shell_items: Vec<*mut IShellItem> = Vec::with_capacity(eligible.len());
        let mut queued_targets: Vec<(&std::path::Path, u64)> = Vec::with_capacity(eligible.len());

        for candidate in eligible {
            let wide_path: Vec<u16> = candidate
                .path
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let mut raw_item: *mut c_void = ptr::null_mut();
            // SAFETY: Creates `IShellItem` for verified absolute path.
            let item_hr = unsafe {
                SHCreateItemFromParsingName(
                    wide_path.as_ptr(),
                    ptr::null_mut(),
                    &raw const IID_ISHELL_ITEM,
                    &raw mut raw_item,
                )
            };
            if item_hr < 0 || raw_item.is_null() {
                continue;
            }
            let shell_item = raw_item.cast::<IShellItem>();
            // SAFETY: Queues `shell_item` into `file_op` batch.
            let del_hr = unsafe {
                ((*(*file_op).lp_vtbl).delete_item)(file_op, shell_item, ptr::null_mut())
            };
            if del_hr >= 0 {
                queued_targets.push((candidate.path.as_path(), candidate.size_bytes));
                shell_items.push(shell_item);
            } else {
                unsafe {
                    ((*(*shell_item).lp_vtbl).release)(shell_item.cast());
                }
            }
        }

        if shell_items.is_empty() {
            // SAFETY: Releases `file_op` when no items were queued.
            unsafe {
                ((*(*file_op).lp_vtbl).base.release)(file_op.cast());
            }
            return Ok(0);
        }

        // SAFETY: Executes queued Recycle Bin moves and releases all COM references.
        let perform_hr = unsafe {
            let res = ((*(*file_op).lp_vtbl).perform_operations)(file_op);
            for item in shell_items {
                ((*(*item).lp_vtbl).release)(item.cast());
            }
            ((*(*file_op).lp_vtbl).base.release)(file_op.cast());
            res
        };

        if perform_hr < 0 {
            return Err(PlatformError::MutationFailed {
                op_summary: "CleanExpiredSafeTemp".to_string(),
                reason: format!("IFileOperation::PerformOperations failed: {perform_hr:#010x}"),
            });
        }

        // Only count files that were actually moved out of their source path (handles partial skips).
        let freed_bytes = queued_targets
            .into_iter()
            .filter(|(path, _)| !path.exists())
            .fold(0_u64, |acc, (_, size)| acc.saturating_add(size));
        Ok(freed_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_recycle_flags_include_undo_record_silent_and_noconfirmation() {
        assert_ne!(SAFE_RECYCLE_OPERATION_FLAGS & FOFX_ADDUNDORECORD, 0);
        assert_ne!(SAFE_RECYCLE_OPERATION_FLAGS & FOF_NOCONFIRMATION, 0);
        assert_ne!(SAFE_RECYCLE_OPERATION_FLAGS & FOF_SILENT, 0);
        assert_ne!(SAFE_RECYCLE_OPERATION_FLAGS & FOFX_RECYCLEONDELETE, 0);
    }
}
