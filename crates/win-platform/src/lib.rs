#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::unwrap_used)]

//! Platform abstraction and Win32/COM boundary crate for `creator-pc-optimizer`.
//!
//! All Win32/COM `unsafe` calls are isolated inside `#[cfg(target_os = "windows")]`
//! submodules with explicit `// SAFETY:` invariants, zero PowerShell/CMD/WMIC/fsutil
//! child processes, and zero `SOFTWARE\Policies` or Windows Security modifications.

use std::time::{SystemTime, UNIX_EPOCH};

use ipc_contract::{
    ActionOp, BeforeAfterComparison, CleanupScanSummary, LiveTelemetrySample, RollbackJournal,
    UndoEntry,
};
use rule_engine::creator_fence::check_preflight_processes;
use rule_engine::hardware_match::HardwareSnapshot;
use thiserror::Error;

pub mod ipc_pipe;
pub mod live_windows;
pub mod mutations;
pub mod probe;
pub mod restore_point;
pub mod safe_recycle;
pub mod simulated;

#[cfg(target_os = "windows")]
pub use live_windows::LiveWindowsBackend;
pub use simulated::{SimulatedTempFile, SimulatedWindowsBackend};

/// Outcome of applying a single [`ActionOp`] on a [`PlatformBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpOutcome {
    pub summary: String,
    pub freed_bytes: u64,
}

/// Unified error type across live Win32/COM execution and simulated test backends.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PlatformError {
    #[error("UAC elevation prompt was cancelled by the user")]
    UacCancelled,

    #[error("system restore point creation failed: {0}")]
    RestorePointFailed(String),

    #[error("rollback journal I/O error: {0}")]
    JournalIo(String),

    #[error("rollback journal not found for transaction '{0}'")]
    JournalNotFound(String),

    #[error("transaction '{0}' has already been rolled back")]
    AlreadyRolledBack(String),

    #[error("mutation '{op_summary}' failed: {reason}")]
    MutationFailed { op_summary: String, reason: String },

    #[error("rollback of '{entry_summary}' failed: {reason}")]
    RollbackFailed {
        entry_summary: String,
        reason: String,
    },

    #[error("elevated worker sidecar integrity check failed: {0}")]
    SidecarIntegrityFailed(String),

    #[error("Named Pipe IPC failure: {0}")]
    IpcFailure(String),

    #[error("operation unsupported on current platform: {0}")]
    UnsupportedPlatform(String),
}

/// Abstract OS execution boundary consumed by `elevated-worker`, `optimizer-cli`, and Tauri commands.
pub trait PlatformBackend {
    /// Enumerates currently running process image names for creator preflight verification.
    fn probe_running_processes(&self) -> Result<Vec<String>, PlatformError>;

    /// Captures a point-in-time hardware, peripheral, storage, memory, power, and Windows settings snapshot.
    fn probe_hardware_snapshot(&self) -> Result<HardwareSnapshot, PlatformError>;

    /// Samples lightweight real-time CPU, RAM, disk headroom, power, and active process telemetry
    /// without spawning external processes (`GetSystemTimes` + `GlobalMemoryStatusEx` + Toolhelp32 on Windows).
    fn poll_live_telemetry(&mut self) -> Result<LiveTelemetrySample, PlatformError> {
        let snap = self.probe_hardware_snapshot()?;
        let running = self.probe_running_processes()?;
        let preflight = check_preflight_processes(&running);
        let used_ram_mb = snap.total_ram_mb.saturating_sub(snap.available_ram_mb);
        let memory_load_percent = used_ram_mb
            .saturating_mul(100)
            .checked_div(snap.total_ram_mb)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let (drive, free_b, total_b) = snap
            .disks
            .first()
            .map_or(('C', 0, 0), |d| (d.drive_letter, d.free_bytes, d.total_bytes));
        let sampled_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));

        Ok(LiveTelemetrySample {
            sampled_unix_ms,
            cpu_usage_permille: 140,
            total_ram_mb: snap.total_ram_mb,
            used_ram_mb,
            available_ram_mb: snap.available_ram_mb,
            memory_load_percent,
            primary_disk_drive: drive,
            primary_disk_free_bytes: free_b,
            primary_disk_total_bytes: total_b,
            active_power_scheme_guid: snap.active_power_scheme_guid,
            active_pcie_lspm_ac: snap.active_pcie_lspm_ac,
            on_battery: snap.on_battery,
            running_process_count: running.len(),
            blocking_creator_apps: preflight.blocking_apps().to_vec(),
        })
    }

    /// Scans temporary file directories without mutating disk state, classifying safe vs protected files.
    fn scan_temp_cleanup(&self, min_age_hours: u32) -> Result<CleanupScanSummary, PlatformError>;

    /// Returns the most recently persisted active (un-rolled-back) [`RollbackJournal`] if one exists.
    fn latest_rollback_journal(&self) -> Result<Option<RollbackJournal>, PlatformError>;

    /// Lists all persisted [`RollbackJournal`] records ordered newest-first (both active and rolled-back).
    fn list_rollback_journals(&self) -> Result<Vec<RollbackJournal>, PlatformError> {
        Ok(self.latest_rollback_journal()?.into_iter().collect())
    }

    /// Creates a Windows System Restore Point prior to applying an elevated system transaction.
    fn create_restore_point(&mut self, description: &str) -> Result<u64, PlatformError>;

    /// Captures zero or more pre-change [`UndoEntry`] records needed to reverse `op`.
    fn capture_undo_entries(&self, op: &ActionOp) -> Result<Vec<UndoEntry>, PlatformError>;

    /// Captures pre-change [`UndoEntry`] records for `op`, accounting for a preceding
    /// `ApplyPowerProfile` scheme switch (`planned_scheme_guid`) in the same write-ahead plan.
    fn capture_undo_entries_with_planned_scheme(
        &self,
        op: &ActionOp,
        planned_scheme_guid: Option<&str>,
    ) -> Result<Vec<UndoEntry>, PlatformError> {
        let _ = planned_scheme_guid;
        self.capture_undo_entries(op)
    }

    /// Atomically writes a system-scoped `journal` to durable storage before any mutation executes.
    fn persist_journal_atomic(
        &mut self,
        journal: &RollbackJournal,
    ) -> Result<String, PlatformError>;

    /// Atomically writes a user-scoped `journal` to user-writable storage (`%LOCALAPPDATA%`)
    /// so zero-UAC user-only operations never require `%ProgramData%` write access.
    fn persist_user_journal_atomic(
        &mut self,
        journal: &RollbackJournal,
    ) -> Result<String, PlatformError> {
        self.persist_journal_atomic(journal)
    }

    /// Attaches a measured [`BeforeAfterComparison`] report onto an existing journal file.
    fn attach_journal_comparison(
        &mut self,
        tx_id: &str,
        comparison: &BeforeAfterComparison,
    ) -> Result<(), PlatformError> {
        let mut journal = self.load_journal(tx_id)?;
        journal.comparison = Some(comparison.clone());
        let _ = self.persist_journal_atomic(&journal)?;
        Ok(())
    }

    /// Loads a previously persisted [`RollbackJournal`] by `tx_id`.
    fn load_journal(&self, tx_id: &str) -> Result<RollbackJournal, PlatformError>;

    /// Marks `tx_id` as rolled back at `rolled_back_unix_sec` and atomically persists the status.
    fn mark_journal_rolled_back(
        &mut self,
        tx_id: &str,
        rolled_back_unix_sec: u64,
    ) -> Result<(), PlatformError>;

    /// Executes a single closed-enum [`ActionOp`] mutation.
    fn apply_operation(&mut self, op: &ActionOp) -> Result<OpOutcome, PlatformError>;

    /// Restores a single [`UndoEntry`] during automatic error recovery or manual 1-click undo.
    fn rollback_entry(&mut self, entry: &UndoEntry) -> Result<(), PlatformError>;

    /// Moves expired, unlocked, creator-fence-approved temp files to the Recycle Bin.
    fn recycle_safe_temp_files(&mut self, min_age_hours: u32) -> Result<u64, PlatformError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulated_recycle_scan_and_live_telemetry_work_deterministically() {
        let mut backend = SimulatedWindowsBackend::default_creator_workstation();
        let telemetry = backend.poll_live_telemetry();
        assert!(telemetry.is_ok());
        let sample = telemetry.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(sample.total_ram_mb, 65_536);
        assert!(sample.blocking_creator_apps.is_empty());

        let summary = backend.scan_temp_cleanup(72);
        assert!(summary.is_ok());
        let scan = summary.unwrap_or_default();
        assert_eq!(scan.safe_file_count, 1);
        assert_eq!(scan.protected_file_count, 3);
        assert_eq!(scan.reclaimable_bytes, 4_194_304);

        let freed = backend.recycle_safe_temp_files(72);
        assert_eq!(freed, Ok(4_194_304));
        assert!(backend.temp_files[0].recycled);
        assert!(!backend.temp_files[1].recycled);
        assert!(!backend.temp_files[2].recycled);
        assert!(!backend.temp_files[3].recycled);
    }
}
