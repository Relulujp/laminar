#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

//! Transactional execution engine and shared coordinator for Creator PC Optimizer v1.0.
//!
//! Enforces strict write-ahead rollback journaling, worker-side TOCTOU creator
//! preflight re-verification, soft-fail system restore point creation, planned
//! power-scheme GUID propagation across write-ahead snapshots, automatic reverse
//! rollback on mid-transaction failure, zero-UAC user-context splitting, and
//! measured before/after baseline comparison.

use std::io::{Read, Write};
use std::ops::Range;
use std::time::{SystemTime, UNIX_EPOCH};

use ipc_contract::{
    ActionOp, ContractError, ExecutionPlan, JournalScope, RollbackJournal, UndoEntry, WorkerEvent,
    WorkerRequest, read_length_prefixed_frame, validate_tx_id, write_length_prefixed_frame,
};
use rule_engine::creator_fence::{PreflightStatus, allow_operation, check_preflight_processes};
use thiserror::Error;
use win_platform::{PlatformBackend, PlatformError};

pub mod coordinator;

/// Errors produced during worker request processing.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WorkerError {
    #[error("IPC contract validation failed: {0}")]
    Contract(#[from] ContractError),

    #[error("preflight blocked by running creator applications: {running_creator_apps:?}")]
    PreflightBlocked { running_creator_apps: Vec<String> },

    #[error("worker safety veto rejected '{operation}': {reason}")]
    OperationVetoed { operation: String, reason: String },

    #[error("platform error before mutation: {0}")]
    Platform(#[from] PlatformError),

    #[error("transaction '{tx_id}' was already rolled back")]
    AlreadyRolledBack { tx_id: String },

    #[error("step {failed_step} failed ('{reason}') and prior mutations were rolled back")]
    StepFailedAndRolledBack { failed_step: usize, reason: String },

    #[error("step {failed_step} failed ('{reason}') and emergency rollback encountered: {rollback_error}")]
    RollbackCompoundFailure {
        failed_step: usize,
        reason: String,
        rollback_error: String,
    },

    #[error("failed emitting worker event to IPC sink: {0}")]
    EventSink(String),
}

/// Sink receiving ordered [`WorkerEvent`] notifications during worker execution.
pub trait EventSink {
    /// Appends or transmits a structured [`WorkerEvent`].
    ///
    /// # Errors
    /// Returns [`WorkerError::EventSink`] when event delivery fails.
    fn emit(&mut self, event: WorkerEvent) -> Result<(), WorkerError>;
}

impl EventSink for Vec<WorkerEvent> {
    fn emit(&mut self, event: WorkerEvent) -> Result<(), WorkerError> {
        self.push(event);
        Ok(())
    }
}

/// Length-prefixed JSON pipe writer implementing [`EventSink`].
pub struct PipeEventWriter<W: Write> {
    writer: W,
}

impl<W: Write> PipeEventWriter<W> {
    pub const fn new(writer: W) -> Self {
        Self { writer }
    }

    pub fn into_inner(self) -> W {
        self.writer
    }
}

impl<W: Write> EventSink for PipeEventWriter<W> {
    fn emit(&mut self, event: WorkerEvent) -> Result<(), WorkerError> {
        write_length_prefixed_frame(&mut self.writer, &event)
            .map_err(|err| WorkerError::EventSink(err.to_string()))
    }
}

pub(crate) fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Executes a single [`WorkerRequest`] transactionally against `backend`, streaming
/// lifecycle events into `sink`.
///
/// # Errors
/// Returns [`WorkerError`] when contract validation, preflight checks, safety vetoes, or platform calls fail.
pub fn execute_request<B: PlatformBackend, S: EventSink>(
    backend: &mut B,
    request: WorkerRequest,
    sink: &mut S,
) -> Result<(), WorkerError> {
    match request {
        WorkerRequest::ApplyPlan(plan) => execute_apply_plan(backend, plan, sink),
        WorkerRequest::RollbackTransaction { tx_id } => {
            execute_manual_rollback(backend, &tx_id, sink)
        }
    }
}

/// Reads one length-prefixed [`WorkerRequest`] from `reader` and writes streamed
/// length-prefixed [`WorkerEvent`] frames to `writer`.
///
/// # Errors
/// Returns [`WorkerError`] if request framing or transactional execution fails.
pub fn serve_single_framed_request<B: PlatformBackend, R: Read, W: Write>(
    backend: &mut B,
    reader: &mut R,
    writer: W,
) -> Result<(), WorkerError> {
    let request: WorkerRequest = read_length_prefixed_frame(reader)?;
    let mut sink = PipeEventWriter::new(writer);
    execute_request(backend, request, &mut sink)
}

/// Runs an authenticated Windows Named Pipe elevated worker session when `--pipe` is passed.
///
/// # Errors
/// Returns an error string if pipe authentication, request decoding, or worker execution fails.
#[cfg(target_os = "windows")]
pub fn serve_windows_named_pipe_session(
    pipe_name: &str,
    expected_parent_pid: Option<u32>,
) -> Result<(), String> {
    use std::io::Write as _;
    use win_platform::LiveWindowsBackend;
    use win_platform::ipc_pipe::win32::connect_worker_pipe_to_parent;

    let mut pipe_reader = connect_worker_pipe_to_parent(pipe_name, expected_parent_pid)
        .map_err(|err| format!("pipe connection error: {err}"))?;
    let request: WorkerRequest = ipc_contract::read_length_prefixed_frame(&mut pipe_reader)
        .map_err(|err| format!("request decode error: {err}"))?;

    let mut backend = LiveWindowsBackend::with_client_process_id(expected_parent_pid);
    let mut sink = PipeEventWriter::new(&mut pipe_reader);
    let outcome = execute_request(&mut backend, request, &mut sink);
    let _ = sink.into_inner().flush();
    outcome.map_err(|err| err.to_string())
}

fn verify_worker_preflight<B: PlatformBackend, S: EventSink>(
    backend: &B,
    sink: &mut S,
) -> Result<(), WorkerError> {
    let running = backend.probe_running_processes()?;
    if let PreflightStatus::Blocked {
        running_creator_apps,
    } = check_preflight_processes(&running)
    {
        sink.emit(WorkerEvent::PreflightBlocked {
            running_creator_apps: running_creator_apps.clone(),
        })?;
        return Err(WorkerError::PreflightBlocked {
            running_creator_apps,
        });
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn execute_apply_plan<B: PlatformBackend, S: EventSink>(
    backend: &mut B,
    plan: ExecutionPlan,
    sink: &mut S,
) -> Result<(), WorkerError> {
    plan.validate()?;
    verify_worker_preflight(backend, sink)?;

    let mut snapshot = backend.probe_hardware_snapshot()?;
    snapshot.running_processes = backend.probe_running_processes()?;

    // If the plan requests a custom temp age threshold (e.g. 24h..71h), probe at that exact
    // age before `allow_operation` so a 0-count at 72h never vetoes valid 24h..71h cleanups.
    if let Some(requested_min_age) = plan.operations.iter().find_map(|op| match op {
        ActionOp::CleanExpiredSafeTemp { min_age_hours } => Some(*min_age_hours),
        _ => None,
    }) {
        let temp_summary = backend.scan_temp_cleanup(requested_min_age)?;
        snapshot.has_scanned_temp = true;
        snapshot.scanned_temp_min_age_hours = requested_min_age;
        snapshot.reclaimable_temp_count = temp_summary.safe_file_count;
        snapshot.reclaimable_temp_bytes = temp_summary.reclaimable_bytes;
    }

    for op in &plan.operations {
        if let Err(reason) = allow_operation(op, &snapshot) {
            return Err(WorkerError::OperationVetoed {
                operation: op.label(),
                reason,
            });
        }
    }

    let is_user_only = !plan.requires_elevation();

    // Create a Windows System Restore Point only when system/HKLM mutations are involved;
    // zero-UAC user-only operations skip `SRSetRestorePointW` cleanly.
    let restore_point_seq = if is_user_only {
        sink.emit(WorkerEvent::RestorePointSkipped {
            reason: "user-scoped non-elevated hygiene plan (zero UAC)".to_string(),
        })?;
        None
    } else {
        match backend.create_restore_point(&format!("Creator PC Optimizer ({})", plan.tx_id)) {
            Ok(seq) => {
                sink.emit(WorkerEvent::RestorePointCreated {
                    sequence_number: seq,
                })?;
                Some(seq)
            }
            Err(PlatformError::RestorePointFailed(reason)) => {
                sink.emit(WorkerEvent::RestorePointSkipped { reason })?;
                None
            }
            Err(fatal_err) => return Err(WorkerError::Platform(fatal_err)),
        }
    };

    let mut all_entries: Vec<UndoEntry> = Vec::new();
    let mut step_ranges: Vec<Range<usize>> = Vec::with_capacity(plan.operations.len());
    let mut planned_scheme_guid: Option<&str> = None;

    for op in &plan.operations {
        let start = all_entries.len();
        let captured =
            backend.capture_undo_entries_with_planned_scheme(op, planned_scheme_guid)?;
        if let ActionOp::ApplyPowerProfile { profile } = op {
            planned_scheme_guid = Some(profile.target_scheme_guid());
        }
        all_entries.extend(captured);
        let end = all_entries.len();
        step_ranges.push(start..end);
    }

    let scope = if is_user_only {
        JournalScope::UserOnly
    } else if plan.operations.iter().all(ActionOp::requires_elevation) {
        JournalScope::SystemOnly
    } else {
        JournalScope::SystemAndUser
    };

    let journal = RollbackJournal {
        tx_id: plan.tx_id.clone(),
        created_unix_sec: current_unix_seconds(),
        restore_point_seq,
        entries: all_entries,
        rolled_back_unix_sec: None,
        scope,
        applied_operations: plan.operations.iter().map(ActionOp::title_ja).collect(),
        comparison: None,
    };
    let journal_path = if is_user_only {
        backend.persist_user_journal_atomic(&journal)?
    } else {
        backend.persist_journal_atomic(&journal)?
    };
    sink.emit(WorkerEvent::JournalPersisted { path: journal_path })?;

    let total_steps = plan.operations.len();
    let mut applied_entry_end: usize = 0;
    let mut total_freed_bytes: u64 = 0;

    for (step_idx, op) in plan.operations.iter().enumerate() {
        match backend.apply_operation(op) {
            Ok(outcome) => {
                applied_entry_end = step_ranges[step_idx].end;
                total_freed_bytes = total_freed_bytes.saturating_add(outcome.freed_bytes);
                sink.emit(WorkerEvent::StepCompleted {
                    index: step_idx,
                    total: total_steps,
                    summary: outcome.summary,
                })?;
            }
            Err(apply_err) => {
                let reason = apply_err.to_string();
                let mut first_rollback_err: Option<String> = None;
                for undo in journal.entries[..applied_entry_end].iter().rev() {
                    if let Err(rb_err) = backend.rollback_entry(undo)
                        && first_rollback_err.is_none()
                    {
                        first_rollback_err = Some(rb_err.to_string());
                    }
                }
                let _ = backend.mark_journal_rolled_back(&plan.tx_id, current_unix_seconds());
                sink.emit(WorkerEvent::RolledBackOnError {
                    failed_step: step_idx,
                    reason: reason.clone(),
                })?;
                if let Some(rb_err) = first_rollback_err {
                    return Err(WorkerError::RollbackCompoundFailure {
                        failed_step: step_idx,
                        reason,
                        rollback_error: rb_err,
                    });
                }
                return Err(WorkerError::StepFailedAndRolledBack {
                    failed_step: step_idx,
                    reason,
                });
            }
        }
    }

    sink.emit(WorkerEvent::TransactionCommitted {
        tx_id: plan.tx_id,
        freed_bytes: total_freed_bytes,
    })?;
    Ok(())
}

fn execute_manual_rollback<B: PlatformBackend, S: EventSink>(
    backend: &mut B,
    tx_id: &str,
    sink: &mut S,
) -> Result<(), WorkerError> {
    validate_tx_id(tx_id)?;
    verify_worker_preflight(backend, sink)?;

    let journal = backend.load_journal(tx_id)?;
    if journal.rolled_back_unix_sec.is_some() {
        return Err(WorkerError::AlreadyRolledBack {
            tx_id: tx_id.to_string(),
        });
    }

    let mut restored_count: usize = 0;
    for entry in journal.entries.iter().rev() {
        backend.rollback_entry(entry)?;
        restored_count = restored_count.saturating_add(1);
    }

    backend.mark_journal_rolled_back(tx_id, current_unix_seconds())?;

    sink.emit(WorkerEvent::ManualRollbackCompleted {
        tx_id: tx_id.to_string(),
        restored_count,
    })?;
    Ok(())
}
