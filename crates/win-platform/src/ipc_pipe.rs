//! Hardened Named Pipe IPC security descriptor construction, TOCTOU-locked SHA-256
//! sidecar integrity verification, self-elevation transport, and bidirectional Win32 Named Pipe framing.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::PlatformError;

/// Prefix for per-session hardened Named Pipes connecting client and elevated worker.
pub const PIPE_NAME_PREFIX: &str = r"\\.\pipe\Laminar_v1_";

/// CLI flag identifying an internal on-demand self-elevated Named Pipe worker invocation.
pub const INTERNAL_ELEVATED_WORKER_FLAG: &str = "--internal-elevated-worker";

/// Builds a strict owner + Builtin Administrators (`BA`) DACL SDDL string:
/// `"D:P(A;;GA;;;BA)(A;;GA;;;<UserSID>)"`.
pub fn build_owner_admin_pipe_sddl(user_sid: &str) -> Result<String, PlatformError> {
    let trimmed = user_sid.trim();
    if !is_valid_windows_sid(trimmed) {
        return Err(PlatformError::IpcFailure(format!(
            "invalid Windows user SID '{trimmed}' for Named Pipe DACL"
        )));
    }
    Ok(format!("D:P(A;;GA;;;BA)(A;;GA;;;{trimmed})"))
}

/// Validates canonical numeric Windows SID syntax (`S-1-5-...`).
pub fn is_valid_windows_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    if rest.is_empty() || sid.len() > 128 {
        return false;
    }
    let parts: Vec<&str> = rest.split('-').collect();
    if parts.len() < 2 {
        return false;
    }
    parts
        .iter()
        .all(|segment| !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit()))
}

/// Computes the lowercase hex SHA-256 digest of an already-opened [`File`] handle.
pub fn compute_reader_sha256_hex<R: Read>(reader: &mut R) -> Result<String, PlatformError> {
    let mut hasher = Sha256::new();
    let mut chunk = [0_u8; 16 * 1024];
    loop {
        let count = reader.read(&mut chunk).map_err(|err| {
            PlatformError::SidecarIntegrityFailed(format!("error hashing sidecar stream: {err}"))
        })?;
        if count == 0 {
            break;
        }
        hasher.update(&chunk[..count]);
    }
    let digest = hasher.finalize();
    let mut hex_out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex_out, "{byte:02x}");
    }
    Ok(hex_out)
}

/// Computes the lowercase hex SHA-256 digest of a file on disk.
pub fn compute_file_sha256_hex(path: &Path) -> Result<String, PlatformError> {
    let mut file = File::open(path).map_err(|err| {
        PlatformError::SidecarIntegrityFailed(format!(
            "unable to open sidecar '{}': {err}",
            path.display()
        ))
    })?;
    compute_reader_sha256_hex(&mut file)
}

/// Enforces fail-closed sidecar SHA-256 pinning on release builds when using an external sidecar.
pub fn require_pinned_sha256_in_release(
    expected: Option<&str>,
    allow_unpinned_debug: bool,
) -> Result<Option<&str>, PlatformError> {
    match expected.map(str::trim) {
        Some(pin) if !pin.is_empty() => {
            if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(PlatformError::SidecarIntegrityFailed(
                    "expected SHA-256 digest must be 64 hexadecimal characters".to_string(),
                ));
            }
            Ok(Some(pin))
        }
        _ => {
            if allow_unpinned_debug {
                Ok(None)
            } else {
                Err(PlatformError::SidecarIntegrityFailed(
                    "release build missing compile-time CREATOR_OPT_WORKER_SHA256 pin".to_string(),
                ))
            }
        }
    }
}

/// Constant-time 64-char hex digest comparison.
pub fn verify_hex_digest_constant_time(
    actual_hex: &str,
    expected_sha256_hex: &str,
    label: &str,
) -> Result<(), PlatformError> {
    let normalized_expected = expected_sha256_hex.trim().to_ascii_lowercase();
    if normalized_expected.len() != 64
        || !normalized_expected
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err(PlatformError::SidecarIntegrityFailed(
            "expected SHA-256 digest must be 64 hexadecimal characters".to_string(),
        ));
    }

    let mut diff: u8 = 0;
    for (a, b) in actual_hex.bytes().zip(normalized_expected.bytes()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(PlatformError::SidecarIntegrityFailed(format!(
            "SHA-256 mismatch for '{label}': expected {normalized_expected}, got {actual_hex}"
        )));
    }
    Ok(())
}

/// Opens `sidecar_path` with write-denying read sharing (`FILE_SHARE_READ` on Windows)
/// and verifies its SHA-256 while keeping the lock handle alive across process launch.
pub fn open_locked_and_verify_sidecar(
    sidecar_path: &Path,
    expected_sha256_hex: Option<&str>,
) -> Result<File, PlatformError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        opts.share_mode(FILE_SHARE_READ);
    }

    let mut locked_file = opts.open(sidecar_path).map_err(|err| {
        PlatformError::SidecarIntegrityFailed(format!(
            "unable to lock binary '{}': {err}",
            sidecar_path.display()
        ))
    })?;

    if let Some(expected_hex) = expected_sha256_hex {
        let actual_hex = compute_reader_sha256_hex(&mut locked_file)?;
        let _ = locked_file.seek(SeekFrom::Start(0));
        verify_hex_digest_constant_time(
            &actual_hex,
            expected_hex,
            &sidecar_path.display().to_string(),
        )?;
    }

    Ok(locked_file)
}

/// Verifies `sidecar_path` SHA-256 digest in constant time.
pub fn verify_sidecar_sha256(
    sidecar_path: &Path,
    expected_sha256_hex: &str,
) -> Result<(), PlatformError> {
    let _locked = open_locked_and_verify_sidecar(sidecar_path, Some(expected_sha256_hex))?;
    Ok(())
}

/// Formats a deterministic per-transaction Named Pipe path.
#[must_use]
pub fn pipe_path_for_tx(tx_id: &str) -> String {
    format!("{PIPE_NAME_PREFIX}{tx_id}")
}

/// Validates that `pipe_name` strictly matches `\\.\pipe\Laminar_v1_<tx_id>`.
pub fn validate_named_pipe_path(pipe_name: &str) -> Result<(), PlatformError> {
    let Some(suffix) = pipe_name.strip_prefix(PIPE_NAME_PREFIX) else {
        return Err(PlatformError::IpcFailure(format!(
            "rejected untrusted Named Pipe path '{pipe_name}'"
        )));
    };
    ipc_contract::validate_tx_id(suffix).map_err(|err| {
        PlatformError::IpcFailure(format!("invalid session ID in Named Pipe path: {err}"))
    })
}

#[cfg(target_os = "windows")]
pub mod win32 {
    //! Full Win32 Named Pipe server/client transport with owner+admin SDDL DACL,
    //! token elevation detection, current token SID resolution, peer PID verification,
    //! and UAC `runas` launch (both pinned external sidecar and single-binary self-elevation).

    use std::ffi::c_void;
    use std::io::{self, Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;

    use ipc_contract::{
        ContractError, WorkerEvent, WorkerRequest, read_length_prefixed_frame,
        write_length_prefixed_frame,
    };

    use super::{
        INTERNAL_ELEVATED_WORKER_FLAG, build_owner_admin_pipe_sddl,
        open_locked_and_verify_sidecar, pipe_path_for_tx, require_pinned_sha256_in_release,
        validate_named_pipe_path,
    };
    use crate::PlatformError;

    type Handle = *mut c_void;
    type Bool = i32;

    const SDDL_REVISION_1: u32 = 1;
    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
    const INVALID_HANDLE_VALUE: isize = -1;
    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const SW_HIDE: i32 = 0;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_HANDLE_EOF: u32 = 38;
    const ERROR_CANCELLED: u32 = 1223;
    const WAIT_TIMEOUT_MS: u32 = 60_000;
    const WAIT_OBJECT_0: u32 = 0;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: Bool,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[repr(C)]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: Handle,
        lp_verb: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show: i32,
        h_inst_app: Handle,
        lp_id_list: *mut c_void,
        lp_class: *const u16,
        hkey_class: Handle,
        dw_hotkey: u32,
        h_icon_or_monitor: Handle,
        h_process: Handle,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> Bool;
        fn OpenProcessToken(
            process_handle: Handle,
            desired_access: u32,
            token_handle: *mut Handle,
        ) -> Bool;
        fn GetTokenInformation(
            token_handle: Handle,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> Bool;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> Bool;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn GetProcessId(process: Handle) -> u32;
        fn CreateNamedPipeW(
            lp_name: *const u16,
            dw_open_mode: u32,
            dw_pipe_mode: u32,
            n_max_instances: u32,
            n_out_buffer_size: u32,
            n_in_buffer_size: u32,
            n_default_time_out: u32,
            lp_security_attributes: *const SecurityAttributes,
        ) -> Handle;
        fn ConnectNamedPipe(h_named_pipe: Handle, lp_overlapped: *mut c_void) -> Bool;
        fn DisconnectNamedPipe(h_named_pipe: Handle) -> Bool;
        fn GetNamedPipeClientProcessId(pipe: Handle, client_process_id: *mut u32) -> Bool;
        fn GetNamedPipeServerProcessId(pipe: Handle, server_process_id: *mut u32) -> Bool;
        fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> Bool;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: Handle,
        ) -> Handle;
        fn ReadFile(
            h_file: Handle,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> Bool;
        fn WriteFile(
            h_file: Handle,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> Bool;
        fn FlushFileBuffers(h_file: Handle) -> Bool;
        fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: Handle, lp_exit_code: *mut u32) -> Bool;
        fn CloseHandle(h_object: Handle) -> Bool;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> Bool;
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// Returns `true` when the current process token already holds elevated Administrator rights.
    #[must_use]
    pub fn is_current_process_elevated() -> bool {
        let mut token: Handle = ptr::null_mut();
        // SAFETY: Opens current process access token for `TOKEN_QUERY`.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
        if opened == 0 || token.is_null() {
            return false;
        }
        let mut elevation = TokenElevation {
            token_is_elevated: 0,
        };
        let mut ret_len: u32 = 0;
        let expected_size = u32::try_from(std::mem::size_of::<TokenElevation>()).unwrap_or(4);
        // SAFETY: Queries 4-byte `TOKEN_ELEVATION` structure and closes token handle.
        let ok = unsafe {
            let res = GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                (&raw mut elevation).cast::<c_void>(),
                expected_size,
                &raw mut ret_len,
            );
            let _ = CloseHandle(token);
            res
        };
        ok != 0 && elevation.token_is_elevated != 0
    }

    /// Safe RAII wrapper around a Win32 Named Pipe `HANDLE` implementing `Read` and `Write`.
    pub struct Win32PipeStream {
        handle: Handle,
        is_server: bool,
    }

    impl Win32PipeStream {
        pub fn handle(&self) -> Handle {
            self.handle
        }
    }

    impl Read for Win32PipeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let chunk_len = u32::try_from(buf.len().min(64 * 1024)).unwrap_or(65_536);
            let mut bytes_read: u32 = 0;
            // SAFETY: `self.handle` is an open Win32 pipe handle and `buf` has at least `chunk_len` bytes.
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    buf.as_mut_ptr(),
                    chunk_len,
                    &raw mut bytes_read,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                // SAFETY: Reads thread-local Win32 error code.
                let code = unsafe { GetLastError() };
                if code == ERROR_BROKEN_PIPE || code == ERROR_HANDLE_EOF {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(i32::from_ne_bytes(
                    code.to_ne_bytes(),
                )));
            }
            Ok(bytes_read as usize)
        }
    }

    impl Write for Win32PipeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let chunk_len = u32::try_from(buf.len().min(64 * 1024)).unwrap_or(65_536);
            let mut written: u32 = 0;
            // SAFETY: `self.handle` is an open Win32 pipe handle and `buf` has `chunk_len` bytes.
            let ok = unsafe {
                WriteFile(
                    self.handle,
                    buf.as_ptr(),
                    chunk_len,
                    &raw mut written,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                // SAFETY: Reads thread-local Win32 error code.
                let code = unsafe { GetLastError() };
                return Err(io::Error::from_raw_os_error(i32::from_ne_bytes(
                    code.to_ne_bytes(),
                )));
            }
            Ok(written as usize)
        }

        fn flush(&mut self) -> io::Result<()> {
            // SAFETY: Flushes buffered bytes on valid pipe handle.
            let _ = unsafe { FlushFileBuffers(self.handle) };
            Ok(())
        }
    }

    impl Drop for Win32PipeStream {
        fn drop(&mut self) {
            if !self.handle.is_null() && (self.handle as isize) != INVALID_HANDLE_VALUE {
                // SAFETY: Disconnects server pipe if applicable and closes Win32 handle once.
                unsafe {
                    if self.is_server {
                        let _ = DisconnectNamedPipe(self.handle);
                    }
                    let _ = CloseHandle(self.handle);
                }
            }
        }
    }

    /// Queries the current process access token and returns its string SID (`S-1-5-...`).
    pub fn current_process_user_sid() -> Result<String, PlatformError> {
        let mut token: Handle = ptr::null_mut();
        // SAFETY: Queries current process pseudo-handle for `TOKEN_QUERY`.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
        if opened == 0 || token.is_null() {
            // SAFETY: Reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(PlatformError::IpcFailure(format!(
                "OpenProcessToken failed with Win32 code {code}"
            )));
        }

        let mut needed: u32 = 0;
        // SAFETY: First call probes buffer size required for `TOKEN_USER`.
        let _ = unsafe {
            GetTokenInformation(token, TOKEN_USER_CLASS, ptr::null_mut(), 0, &raw mut needed)
        };
        if needed == 0 || needed > 4096 {
            // SAFETY: Closes opened token handle.
            unsafe {
                let _ = CloseHandle(token);
            }
            return Err(PlatformError::IpcFailure(
                "GetTokenInformation returned invalid TOKEN_USER length".to_string(),
            ));
        }

        let u64_words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut aligned_buf = vec![0_u64; u64_words];
        // SAFETY: `aligned_buf` is 8-byte aligned and holds at least `needed` bytes for `TOKEN_USER`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                aligned_buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &raw mut needed,
            )
        };
        // SAFETY: Token handle is no longer needed once `aligned_buf` holds `TOKEN_USER`.
        unsafe {
            let _ = CloseHandle(token);
        }
        if ok == 0 {
            return Err(PlatformError::IpcFailure(
                "GetTokenInformation(TokenUser) failed".to_string(),
            ));
        }

        let mut wide_sid_ptr: *mut u16 = ptr::null_mut();
        // SAFETY: `aligned_buf` is 8-byte aligned and begins with `TokenUser`.
        let conv_ok = unsafe {
            let token_user = &*(aligned_buf.as_ptr().cast::<TokenUser>());
            ConvertSidToStringSidW(token_user.user.sid, &raw mut wide_sid_ptr)
        };
        if conv_ok == 0 || wide_sid_ptr.is_null() {
            return Err(PlatformError::IpcFailure(
                "ConvertSidToStringSidW failed".to_string(),
            ));
        }

        // SAFETY: `wide_sid_ptr` is NUL-terminated UTF-16 allocated by `ConvertSidToStringSidW` and freed via `LocalFree`.
        let sid_string = unsafe {
            let mut len = 0usize;
            while *wide_sid_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_sid_ptr, len);
            let s = String::from_utf16_lossy(slice);
            let _ = LocalFree(wide_sid_ptr.cast::<c_void>());
            s
        };
        Ok(sid_string)
    }

    /// Creates a single-instance duplex Named Pipe protected by `D:P(A;;GA;;;BA)(A;;GA;;;<UserSID>)`.
    pub fn create_hardened_named_pipe(
        pipe_name: &str,
        user_sid: &str,
    ) -> Result<Win32PipeStream, PlatformError> {
        validate_named_pipe_path(pipe_name)?;
        let sddl = build_owner_admin_pipe_sddl(user_sid)?;
        let sddl_w = to_wide_null(&sddl);
        let pipe_w = to_wide_null(pipe_name);

        let mut sd_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `sddl_w` is NUL-terminated UTF-16 and `sd_ptr` receives heap memory freed via `LocalFree`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &raw mut sd_ptr,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd_ptr.is_null() {
            // SAFETY: Reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(PlatformError::IpcFailure(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed with Win32 error {code}"
            )));
        }

        let sa = SecurityAttributes {
            n_length: u32::try_from(std::mem::size_of::<SecurityAttributes>()).unwrap_or(24),
            lp_security_descriptor: sd_ptr,
            b_inherit_handle: 0,
        };

        // SAFETY: `pipe_w` is NUL-terminated UTF-16 and `sa` points to a valid security descriptor.
        let handle = unsafe {
            CreateNamedPipeW(
                pipe_w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                64 * 1024,
                64 * 1024,
                15_000,
                &raw const sa,
            )
        };

        // SAFETY: `sd_ptr` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
        unsafe {
            let _ = LocalFree(sd_ptr);
        }

        if (handle as isize) == INVALID_HANDLE_VALUE || handle.is_null() {
            // SAFETY: Reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(PlatformError::IpcFailure(format!(
                "CreateNamedPipeW failed with Win32 error {code}"
            )));
        }
        Ok(Win32PipeStream {
            handle,
            is_server: true,
        })
    }

    /// Connects the elevated worker client to `pipe_name` and verifies `expected_parent_pid` when given.
    pub fn connect_worker_pipe_to_parent(
        pipe_name: &str,
        expected_parent_pid: Option<u32>,
    ) -> Result<Win32PipeStream, PlatformError> {
        validate_named_pipe_path(pipe_name)?;
        let pipe_w = to_wide_null(pipe_name);
        // SAFETY: Waits briefly if server is entering `ConnectNamedPipe`.
        let _ = unsafe { WaitNamedPipeW(pipe_w.as_ptr(), 5_000) };

        // SAFETY: Opens existing local Named Pipe with read/write duplex access.
        let handle = unsafe {
            CreateFileW(
                pipe_w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if (handle as isize) == INVALID_HANDLE_VALUE || handle.is_null() {
            // SAFETY: Reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(PlatformError::IpcFailure(format!(
                "worker failed opening Named Pipe '{pipe_name}' (Win32 code {code})"
            )));
        }

        let stream = Win32PipeStream {
            handle,
            is_server: false,
        };

        if let Some(expected_pid) = expected_parent_pid {
            let mut server_pid: u32 = 0;
            // SAFETY: Queries pipe server PID from kernel named pipe endpoint.
            let pid_ok =
                unsafe { GetNamedPipeServerProcessId(stream.handle(), &raw mut server_pid) };
            if pid_ok == 0 || server_pid != expected_pid {
                return Err(PlatformError::IpcFailure(format!(
                    "pipe server PID mismatch: expected parent PID {expected_pid}, got {server_pid}"
                )));
            }
        }

        Ok(stream)
    }

    fn launch_locked_binary_over_pipe(
        target_exe: &Path,
        locked_guard: std::fs::File,
        extra_flag_prefix: Option<&str>,
        session_id: &str,
        request: &WorkerRequest,
    ) -> Result<Vec<WorkerEvent>, PlatformError> {
        let user_sid = current_process_user_sid()?;
        let pipe_name = pipe_path_for_tx(session_id);
        let mut pipe = create_hardened_named_pipe(&pipe_name, &user_sid)?;

        let parent_pid = std::process::id();
        let verb_w = to_wide_null("runas");
        let file_w: Vec<u16> = target_exe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let params_str = match extra_flag_prefix {
            Some(prefix) => format!("{prefix} --pipe \"{pipe_name}\" --parent-pid {parent_pid}"),
            None => format!("--pipe \"{pipe_name}\" --parent-pid {parent_pid}"),
        };
        let params_w = to_wide_null(&params_str);

        let mut info = ShellExecuteInfoW {
            cb_size: u32::try_from(std::mem::size_of::<ShellExecuteInfoW>()).unwrap_or(112),
            f_mask: SEE_MASK_NOCLOSEPROCESS,
            hwnd: ptr::null_mut(),
            lp_verb: verb_w.as_ptr(),
            lp_file: file_w.as_ptr(),
            lp_parameters: params_w.as_ptr(),
            lp_directory: ptr::null(),
            n_show: SW_HIDE,
            h_inst_app: ptr::null_mut(),
            lp_id_list: ptr::null_mut(),
            lp_class: ptr::null(),
            hkey_class: ptr::null_mut(),
            dw_hotkey: 0,
            h_icon_or_monitor: ptr::null_mut(),
            h_process: ptr::null_mut(),
        };

        // SAFETY: `info` and wide strings live across `ShellExecuteExW`, while `locked_guard` prevents replacement.
        let launched = unsafe { ShellExecuteExW(&raw mut info) };
        drop(locked_guard);

        if launched == 0 || info.h_process.is_null() {
            // SAFETY: Reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            if code == ERROR_CANCELLED {
                return Err(PlatformError::UacCancelled);
            }
            return Err(PlatformError::IpcFailure(format!(
                "ShellExecuteExW(runas) failed with Win32 code {code}"
            )));
        }

        let worker_proc = info.h_process;
        // SAFETY: Reads kernel process ID of newly spawned elevated worker handle.
        let expected_worker_pid = unsafe { GetProcessId(worker_proc) };

        // Watchdog ensures `ConnectNamedPipe` never deadlocks if `worker_proc` exits early before connecting.
        let pipe_connected_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_aborted_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag_for_watchdog = std::sync::Arc::clone(&pipe_connected_flag);
        let abort_for_watchdog = std::sync::Arc::clone(&worker_aborted_flag);
        let pipe_name_for_watchdog = pipe_name.clone();
        let proc_addr = worker_proc as usize;

        let watchdog = std::thread::spawn(move || {
            let watched_handle = proc_addr as Handle;
            for _ in 0..300 {
                if flag_for_watchdog.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                // SAFETY: `watched_handle` remains open on the parent stack until `watchdog.join()` completes below.
                let wait_rc = unsafe { WaitForSingleObject(watched_handle, 100) };
                if flag_for_watchdog.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                if wait_rc == WAIT_OBJECT_0 {
                    // Worker terminated before connecting; poke the Named Pipe once to unblock `ConnectNamedPipe`.
                    abort_for_watchdog.store(true, std::sync::atomic::Ordering::Release);
                    let w = to_wide_null(&pipe_name_for_watchdog);
                    // SAFETY: Opens and immediately closes local pipe to release blocking `ConnectNamedPipe`.
                    unsafe {
                        let poke = CreateFileW(
                            w.as_ptr(),
                            GENERIC_READ | GENERIC_WRITE,
                            0,
                            ptr::null(),
                            OPEN_EXISTING,
                            0,
                            ptr::null_mut(),
                        );
                        if !poke.is_null() && (poke as isize) != INVALID_HANDLE_VALUE {
                            let _ = CloseHandle(poke);
                        }
                    }
                    return;
                }
            }
            if !flag_for_watchdog.load(std::sync::atomic::Ordering::Acquire) {
                abort_for_watchdog.store(true, std::sync::atomic::Ordering::Release);
                let w = to_wide_null(&pipe_name_for_watchdog);
                // SAFETY: Unblocks `ConnectNamedPipe` after 30s connection timeout.
                unsafe {
                    let poke = CreateFileW(
                        w.as_ptr(),
                        GENERIC_READ | GENERIC_WRITE,
                        0,
                        ptr::null(),
                        OPEN_EXISTING,
                        0,
                        ptr::null_mut(),
                    );
                    if !poke.is_null() && (poke as isize) != INVALID_HANDLE_VALUE {
                        let _ = CloseHandle(poke);
                    }
                }
            }
        });

        // SAFETY: Waits for elevated worker client connection on single-instance pipe.
        let connected = unsafe { ConnectNamedPipe(pipe.handle(), ptr::null_mut()) };
        pipe_connected_flag.store(true, std::sync::atomic::Ordering::Release);
        let _ = watchdog.join();

        if worker_aborted_flag.load(std::sync::atomic::Ordering::Acquire) {
            // SAFETY: Releases worker process handle before returning error.
            unsafe {
                let _ = CloseHandle(worker_proc);
            }
            return Err(PlatformError::IpcFailure(
                "elevated worker exited or timed out before connecting to Named Pipe".to_string(),
            ));
        }

        if connected == 0 {
            // SAFETY: `ERROR_PIPE_CONNECTED` indicates worker connected prior to `ConnectNamedPipe` call.
            let err_code = unsafe { GetLastError() };
            if err_code != ERROR_PIPE_CONNECTED {
                unsafe {
                    let _ = CloseHandle(worker_proc);
                }
                return Err(PlatformError::IpcFailure(format!(
                    "ConnectNamedPipe failed with Win32 code {err_code}"
                )));
            }
        }

        let mut client_pid: u32 = 0;
        // SAFETY: Queries client PID from connected named pipe server handle.
        let pid_ok = unsafe { GetNamedPipeClientProcessId(pipe.handle(), &raw mut client_pid) };
        if pid_ok == 0 || (expected_worker_pid != 0 && client_pid != expected_worker_pid) {
            // SAFETY: Closes process handle on peer verification failure.
            unsafe {
                let _ = CloseHandle(worker_proc);
            }
            return Err(PlatformError::IpcFailure(format!(
                "Named Pipe client PID mismatch: expected worker PID {expected_worker_pid}, got {client_pid}"
            )));
        }

        write_length_prefixed_frame(&mut pipe, request)
            .map_err(|err| PlatformError::IpcFailure(format!("failed sending request: {err}")))?;

        let mut events = Vec::new();
        let mut saw_terminal = false;
        loop {
            match read_length_prefixed_frame::<_, WorkerEvent>(&mut pipe) {
                Ok(ev) => {
                    let is_terminal = matches!(
                        ev,
                        WorkerEvent::TransactionCommitted { .. }
                            | WorkerEvent::ManualRollbackCompleted { .. }
                            | WorkerEvent::PreflightBlocked { .. }
                            | WorkerEvent::RolledBackOnError { .. }
                    );
                    events.push(ev);
                    if is_terminal {
                        saw_terminal = true;
                        break;
                    }
                }
                Err(ContractError::Io(_)) => break,
                Err(other) => {
                    // SAFETY: Releases worker process handle before returning error.
                    unsafe {
                        let _ = CloseHandle(worker_proc);
                    }
                    return Err(PlatformError::IpcFailure(format!(
                        "malformed WorkerEvent frame: {other}"
                    )));
                }
            }
        }

        let mut exit_code: u32 = 0;
        // SAFETY: Waits for short-lived worker process termination, reads exit status, and closes handle.
        unsafe {
            let _ = WaitForSingleObject(worker_proc, WAIT_TIMEOUT_MS);
            let _ = GetExitCodeProcess(worker_proc, &raw mut exit_code);
            let _ = CloseHandle(worker_proc);
        }

        if !saw_terminal {
            return Err(PlatformError::IpcFailure(format!(
                "elevated worker exited (code {exit_code}) before completing transaction"
            )));
        }

        Ok(events)
    }

    /// Spawns verified `elevated-worker.exe` via UAC `runas`, authenticates peer PID over the
    /// hardened Named Pipe, transmits `request`, and collects all streamed [`WorkerEvent`] frames.
    pub fn execute_request_via_elevated_sidecar(
        sidecar_exe: &Path,
        expected_sha256_hex: Option<&str>,
        session_id: &str,
        request: &WorkerRequest,
    ) -> Result<Vec<WorkerEvent>, PlatformError> {
        let verified_pin =
            require_pinned_sha256_in_release(expected_sha256_hex, cfg!(debug_assertions))?;
        let locked_sidecar = open_locked_and_verify_sidecar(sidecar_exe, verified_pin)?;
        launch_locked_binary_over_pipe(sidecar_exe, locked_sidecar, None, session_id, request)
    }

    /// Elevates the running single-file executable (`std::env::current_exe()`) itself via UAC
    /// `runas` with `--internal-elevated-worker`.
    pub fn execute_request_via_self_elevated_current_exe(
        session_id: &str,
        request: &WorkerRequest,
    ) -> Result<Vec<WorkerEvent>, PlatformError> {
        let current_exe = std::env::current_exe().map_err(|err| {
            PlatformError::SidecarIntegrityFailed(format!(
                "failed resolving current executable path: {err}"
            ))
        })?;
        let locked_self = open_locked_and_verify_sidecar(&current_exe, None)?;
        launch_locked_binary_over_pipe(
            &current_exe,
            locked_self,
            Some(INTERNAL_ELEVATED_WORKER_FLAG),
            session_id,
            request,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn builds_strict_owner_admin_sddl_and_rejects_injection() {
        let sddl = build_owner_admin_pipe_sddl("S-1-5-21-3623811015-3361044348-30300820-1013");
        assert_eq!(
            sddl,
            Ok("D:P(A;;GA;;;BA)(A;;GA;;;S-1-5-21-3623811015-3361044348-30300820-1013)".to_string())
        );

        assert!(build_owner_admin_pipe_sddl("WD)(A;;GA;;;AN").is_err());
        assert!(build_owner_admin_pipe_sddl("S-1-5-abc").is_err());
    }

    #[test]
    fn open_locked_and_verify_sidecar_checks_digest_without_toctou() {
        let mut temp_path = std::env::temp_dir();
        temp_path.push(format!(
            "creator_pc_opt_sidecar_locked_{}.bin",
            std::process::id()
        ));

        {
            let file = File::create(&temp_path);
            assert!(file.is_ok());
            if let Ok(mut f) = file {
                let _ = f.write_all(b"verified-elevated-worker-binary-v1");
            }
        }

        let digest = compute_file_sha256_hex(&temp_path).unwrap_or_default();
        let locked = open_locked_and_verify_sidecar(&temp_path, Some(&digest));
        assert!(locked.is_ok());
        drop(locked);

        assert!(
            open_locked_and_verify_sidecar(
                &temp_path,
                Some("0000000000000000000000000000000000000000000000000000000000000000")
            )
            .is_err()
        );

        let _ = std::fs::remove_file(&temp_path);
    }

    #[test]
    fn require_pinned_sha256_fails_closed_in_release_and_allows_unpinned_debug() {
        assert_eq!(
            require_pinned_sha256_in_release(None, false),
            Err(PlatformError::SidecarIntegrityFailed(
                "release build missing compile-time CREATOR_OPT_WORKER_SHA256 pin".to_string()
            ))
        );
        assert!(require_pinned_sha256_in_release(Some("   "), false).is_err());
        assert!(require_pinned_sha256_in_release(Some("not-hex"), false).is_err());

        let valid_pin = "a3f5c90123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert_eq!(
            require_pinned_sha256_in_release(Some(valid_pin), false),
            Ok(Some(valid_pin))
        );

        assert_eq!(require_pinned_sha256_in_release(None, true), Ok(None));
        assert!(require_pinned_sha256_in_release(Some("short-hex"), true).is_err());
    }

    #[test]
    fn named_pipe_path_validator_accepts_canonical_session_and_rejects_redirection() {
        let valid = pipe_path_for_tx("rb-tx-20261218-1");
        assert_eq!(validate_named_pipe_path(&valid), Ok(()));
        assert!(validate_named_pipe_path(r"\.\pipe\ArbitraryOtherPipe").is_err());
        assert!(validate_named_pipe_path(r"\.\pipe\Laminar_v1_").is_err());
        assert!(validate_named_pipe_path(r"\.\pipe\Laminar_v1_..\evil").is_err());
    }
}
