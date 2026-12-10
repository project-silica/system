//! Capability-scoped process launcher (`silica.proc.Launcher` v1).
//!
//! Replaces POSIX `fork`/`exec`, inherited file-descriptor tables, signals, and
//! global PIDs with explicit least-authority program instantiation:
//!
//! - Every call requires `scope::PROC_SPAWN` (enforced by `dispatch_scoped`).
//! - Builders and children are strictly isolated per caller and bounded by
//!   [`MAX_BUILDERS`], [`MAX_CHILDREN`], [`MAX_GRANTS_PER_CHILD`], and the
//!   launcher's configured `max_memory_bits` ceiling (`20..=32`).
//! - Nothing is inherited implicitly: a child receives ONLY the capabilities
//!   explicitly attached via `add_endpoint`, `add_frame`, and `add_pipe`.
//! - Stdio pipes (`stdin`, `stdout`, `stderr`) are placed at deterministic
//!   grant slots and communicated in the child's options (`stdin=<r>:<rn>:<wn>`,
//!   `stdout=...`, `stderr=...`).
//! - Child termination is reported through kernel exit (`EXIT_LABEL`) and fault
//!   (`FAULT_BADGE`) messages, signalling `exit_ready` with zero polling;
//!   `kill` revokes the child's Untyped in O(1) via [`Child::destroy`].

#![forbid(unsafe_code)]

use crate::{Child, FAULT_BADGE, Grant, Parent, Program, SpawnError, check_image, spawn};
use libsys::{self as sys, Cap, MsgInfo, ObjectType, Rights};
use silica_idl_rt::{CallError, Caller, CapList, ReplyBuf};
use silica_protocols::fs::file;
use silica_protocols::proc::launcher::{
    self, AddEndpointReply, AddFrameReply, AddPipeReply, BeginFrameReply, BeginReply, Error as LauncherError, KillReply, PipeKind,
    PollExitReply, StartReply,
};
use silica_protocols::scope;
use silica_rt::alloc::format;
use silica_rt::alloc::string::String;
use silica_rt::alloc::vec;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::{Lent, Memory};
use silica_rt::ring::{STREAM_HEADER, StreamProducer};
use silica_rt::{EXIT_LABEL, OPTIONS_MAX, slots};

/// Maximum concurrent in-progress child builders across a launcher instance.
pub const MAX_BUILDERS: usize = 8;
/// Maximum concurrent tracked children (running or exited-unreaped).
pub const MAX_CHILDREN: usize = 16;
/// Maximum capability grant slots attached to a single child (`0..32`).
pub const MAX_GRANTS_PER_CHILD: usize = 32;
/// Explicit user grant offsets (`add_endpoint` / `add_frame`): `0..23`.
/// Offsets `23..32` are reserved for deterministic stdio pipe slots.
pub const MAX_USER_GRANTS: u32 = 23;

/// Deterministic grant offset triple `(ring, readable, writable)` for `stdin`.
pub const PIPE_STDIN_BASE: u32 = 23;
/// Deterministic grant offset triple `(ring, readable, writable)` for `stdout`.
pub const PIPE_STDOUT_BASE: u32 = 26;
/// Deterministic grant offset triple `(ring, readable, writable)` for `stderr`.
pub const PIPE_STDERR_BASE: u32 = 29;

/// Minimum allowed `memory_bits` for a child (1 MiB).
pub const MIN_MEMORY_BITS: u8 = 20;
/// Hard upper ceiling on `max_memory_bits` (4 GiB).
pub const MAX_MEMORY_BITS_CEILING: u8 = 32;
/// Default per-child memory budget cap (16 MiB).
pub const DEFAULT_MAX_MEMORY_BITS: u8 = 24;
/// Default maximum ELF image size read from a file or frame (8 MiB).
pub const MAX_ELF_BYTES: usize = 8 * 1024 * 1024;
/// Hard upper ceiling on `max_elf_bytes` (256 MiB).
pub const MAX_ELF_BYTES_CEILING: usize = 256 * 1024 * 1024;
/// Maximum child name length in bytes.
pub const MAX_NAME_LEN: usize = 64;

/// Chunk size for IPC `read` fallback when reading an ELF from `silica.fs.File`.
const FILE_READ_CHUNK: usize = 4096;
/// Size in bits of the temporary lent frame used for bulk `read_frame` (64 KiB).
const FILE_BULK_BITS: u8 = 16;
/// Larger lent frame (256 KiB) used when reading ELF images >= 256 KiB.
const FILE_BULK_LARGE_BITS: u8 = 18;
/// Bound on how long `Launcher::begin` waits for a `silica.fs.File` call (10 s).
const FILE_CALL_LIMIT_NS: u64 = 10_000_000_000;

/// Configuration for a [`LauncherCore`] / [`Launcher`] instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LauncherConfig {
    /// Maximum `memory_bits` a caller may request (`20..=32`).
    pub max_memory_bits: u8,
    /// Maximum ELF size in bytes read by `begin` / `begin_frame`.
    pub max_elf_bytes: usize,
    /// First kernel exit/fault badge ID assigned to children spawned by this
    /// launcher (must stay well below `FAULT_BADGE` and any server client bits).
    pub child_id_base: u64,
}

impl Default for LauncherConfig {
    fn default() -> Self {
        Self { max_memory_bits: DEFAULT_MAX_MEMORY_BITS, max_elf_bytes: MAX_ELF_BYTES, child_id_base: 1 }
    }
}

impl LauncherConfig {
    /// Validate and clamp configuration into safe bounds.
    pub fn normalized(self) -> Self {
        Self {
            max_memory_bits: self.max_memory_bits.clamp(MIN_MEMORY_BITS, MAX_MEMORY_BITS_CEILING),
            max_elf_bytes: self.max_elf_bytes.clamp(4096, MAX_ELF_BYTES_CEILING),
            child_id_base: self.child_id_base.max(1),
        }
    }
}

/// Scale `(aspace_bits, space_bits, stack_bits)` for a child with `memory_bits`.
pub const fn child_resource_bits(memory_bits: u8) -> (u8, u8, u8) {
    let aspace_bits = match memory_bits {
        ..23 => 16,
        23..=25 => 17,
        26..=28 => 19,
        29.. => 21,
    };
    let space_bits = match memory_bits {
        ..26 => 10,
        26..=28 => 12,
        29.. => 13,
    };
    let stack_bits = match memory_bits {
        ..26 => 18,
        26..=28 => 20,
        29.. => 22,
    };
    (aspace_bits, space_bits, stack_bits)
}

/// Deterministic `(ring, readable, writable)` grant offsets for a stdio pipe.
pub const fn pipe_slots(kind: PipeKind) -> Option<(u32, u32, u32)> {
    match kind {
        PipeKind::Stdin => Some((PIPE_STDIN_BASE, PIPE_STDIN_BASE + 1, PIPE_STDIN_BASE + 2)),
        PipeKind::Stdout => Some((PIPE_STDOUT_BASE, PIPE_STDOUT_BASE + 1, PIPE_STDOUT_BASE + 2)),
        PipeKind::Stderr => Some((PIPE_STDERR_BASE, PIPE_STDERR_BASE + 1, PIPE_STDERR_BASE + 2)),
        PipeKind::Unknown(_) => None,
    }
}

fn pipe_index(kind: PipeKind) -> Option<usize> {
    match kind {
        PipeKind::Stdin => Some(0),
        PipeKind::Stdout => Some(1),
        PipeKind::Stderr => Some(2),
        PipeKind::Unknown(_) => None,
    }
}

#[derive(Clone, Debug)]
struct BuilderState {
    id: u32,
    owner: u64,
    memory_bits: u8,
    used_slots: u32,
    pipes: [bool; 3],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChildStatus {
    Running,
    Exited { status: i64, faulted: bool },
}

#[derive(Clone, Debug)]
struct ChildState {
    proc_id: u32,
    child_id: u64,
    owner: u64,
    status: ChildStatus,
}

/// Validated launch plan produced by [`LauncherCore::take_builder_for_start`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartPlan {
    pub proc_id: u32,
    pub child_id: u64,
    pub memory_bits: u8,
    pub options: String,
    pub max_slot: usize,
}

/// Pure, host-testable policy and state machine for `silica.proc.Launcher`.
///
/// Tracks builder budgets, per-caller isolation, slot non-overlap, option
/// assembly, child lifecycle transitions (running -> exited / faulted / killed
/// -> reaped), and hard capacity limits with zero kernel dependencies.
#[derive(Debug)]
pub struct LauncherCore {
    config: LauncherConfig,
    next_builder_id: u32,
    next_proc_id: u32,
    builders: Vec<BuilderState>,
    children: Vec<ChildState>,
}

impl LauncherCore {
    /// Create a new launcher state machine with `config`.
    pub fn new(config: LauncherConfig) -> Self {
        Self { config: config.normalized(), next_builder_id: 1, next_proc_id: 1, builders: Vec::new(), children: Vec::new() }
    }

    pub fn config(&self) -> LauncherConfig {
        self.config
    }

    pub fn builder_count(&self) -> usize {
        self.builders.len()
    }

    pub fn child_count(&self) -> usize {
        self.children.len()
    }

    /// Check whether a new builder with `memory_bits` is allowed.
    pub fn check_begin(&self, memory_bits: u8) -> Result<(), LauncherError> {
        if memory_bits < MIN_MEMORY_BITS {
            return Err(LauncherError::Invalid);
        }
        if memory_bits > self.config.max_memory_bits {
            return Err(LauncherError::NoMemory);
        }
        if self.builders.len() >= MAX_BUILDERS {
            return Err(LauncherError::NoRoom);
        }
        Ok(())
    }

    /// Allocate a new builder owned by `owner`.
    pub fn create_builder(&mut self, owner: u64, memory_bits: u8) -> Result<u32, LauncherError> {
        self.check_begin(memory_bits)?;
        let id = self.alloc_builder_id();
        self.builders.push(BuilderState { id, owner, memory_bits, used_slots: 0, pipes: [false; 3] });
        Ok(id)
    }

    /// Remove an unstarted builder (e.g., if ELF loading failed after pre-check).
    pub fn cancel_builder(&mut self, owner: u64, builder_id: u32) -> bool {
        if let Some(pos) = self.builders.iter().position(|b| b.id == builder_id && b.owner == owner) {
            self.builders.remove(pos);
            true
        } else {
            false
        }
    }

    /// Validate and reserve an endpoint grant at `slot` with attenuated `rights`.
    pub fn add_endpoint(&mut self, owner: u64, builder_id: u32, slot: u32, rights: u32) -> Result<Rights, LauncherError> {
        let rights = validate_rights(rights, false)?;
        self.reserve_user_slot(owner, builder_id, slot)?;
        Ok(rights)
    }

    /// Validate and reserve a frame grant at `slot` with attenuated `rights`
    /// (enforcing W^X).
    pub fn add_frame(&mut self, owner: u64, builder_id: u32, slot: u32, rights: u32) -> Result<Rights, LauncherError> {
        let rights = validate_rights(rights, true)?;
        self.reserve_user_slot(owner, builder_id, slot)?;
        Ok(rights)
    }

    /// Validate and reserve the deterministic grant triple for `kind`.
    pub fn add_pipe(&mut self, owner: u64, builder_id: u32, kind: PipeKind) -> Result<(u32, u32, u32), LauncherError> {
        let idx = pipe_index(kind).ok_or(LauncherError::Invalid)?;
        let slots = pipe_slots(kind).ok_or(LauncherError::Invalid)?;
        let b = self.builder_mut(owner, builder_id)?;
        if b.pipes[idx] {
            return Err(LauncherError::Invalid);
        }
        b.pipes[idx] = true;
        Ok(slots)
    }

    /// Validate `name` and `options`, check child capacity, and consume
    /// `builder_id` to produce a [`StartPlan`].
    ///
    /// Once a valid `builder_id` is found, it is consumed on `start` so double
    /// starts are always rejected with [`LauncherError::NoSuch`].
    pub fn take_builder_for_start(&mut self, owner: u64, builder_id: u32, name: &str, options: &str) -> Result<StartPlan, LauncherError> {
        let pos = self.builders.iter().position(|b| b.id == builder_id && b.owner == owner).ok_or(LauncherError::NoSuch)?;
        if self.children.len() >= MAX_CHILDREN {
            return Err(LauncherError::NoRoom);
        }
        validate_name(name)?;
        let assembled = assemble_options(name, self.builders[pos].pipes, options)?;
        let builder = self.builders.remove(pos);
        let proc_id = self.alloc_proc_id();
        let child_id = self.config.child_id_base.saturating_add(u64::from(proc_id.saturating_sub(1)));
        let max_slot = max_slot_for(&builder);
        Ok(StartPlan { proc_id, child_id, memory_bits: builder.memory_bits, options: assembled, max_slot })
    }

    /// Record a successfully spawned child in the active child table.
    pub fn commit_child(&mut self, owner: u64, proc_id: u32, child_id: u64) -> Result<(), LauncherError> {
        if self.children.len() >= MAX_CHILDREN {
            return Err(LauncherError::NoRoom);
        }
        self.children.push(ChildState { proc_id, child_id, owner, status: ChildStatus::Running });
        Ok(())
    }

    /// Record a kernel exit report (`EXIT_LABEL`) for `child_id`.
    /// Returns the child's `proc_id` if it was running.
    pub fn on_exit(&mut self, child_id: u64, status: i64) -> Option<u32> {
        let c = self.children.iter_mut().find(|c| c.child_id == child_id)?;
        if c.status == ChildStatus::Running {
            c.status = ChildStatus::Exited { status, faulted: false };
            Some(c.proc_id)
        } else {
            None
        }
    }

    /// Record a kernel fault report (`FAULT_BADGE`) for `child_id`.
    /// Returns the child's `proc_id` if it was running.
    pub fn on_fault(&mut self, child_id: u64) -> Option<u32> {
        let c = self.children.iter_mut().find(|c| c.child_id == child_id)?;
        if c.status == ChildStatus::Running {
            c.status = ChildStatus::Exited { status: -1, faulted: true };
            Some(c.proc_id)
        } else {
            None
        }
    }

    /// Mark `proc_id` killed by `owner`.
    ///
    /// Returns `Ok(true)` if the child transitioned from `Running` to `Exited`
    /// (caller must destroy the child and signal `exit_ready`), or `Ok(false)`
    /// if it had already exited (idempotent; preserves prior exit status).
    pub fn mark_killed(&mut self, owner: u64, proc_id: u32) -> Result<bool, LauncherError> {
        let c = self.children.iter_mut().find(|c| c.proc_id == proc_id && c.owner == owner).ok_or(LauncherError::NoSuch)?;
        if c.status == ChildStatus::Running {
            c.status = ChildStatus::Exited { status: -1, faulted: false };
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Query exit status of `proc_id` for `owner`; reaps the record once exited.
    pub fn poll_exit(&mut self, owner: u64, proc_id: u32) -> Result<PollExitReply, LauncherError> {
        let pos = self.children.iter().position(|c| c.proc_id == proc_id && c.owner == owner).ok_or(LauncherError::NoSuch)?;
        match self.children[pos].status {
            ChildStatus::Running => Ok(PollExitReply { exited: false, status: 0, faulted: false }),
            ChildStatus::Exited { status, faulted } => {
                self.children.remove(pos);
                Ok(PollExitReply { exited: true, status, faulted })
            }
        }
    }

    /// Whether `child_id` belongs to an active (running) child of this launcher.
    pub fn is_running_child_id(&self, child_id: u64) -> bool {
        self.children.iter().any(|c| c.child_id == child_id && c.status == ChildStatus::Running)
    }

    fn builder_mut(&mut self, owner: u64, builder_id: u32) -> Result<&mut BuilderState, LauncherError> {
        self.builders.iter_mut().find(|b| b.id == builder_id && b.owner == owner).ok_or(LauncherError::NoSuch)
    }

    fn reserve_user_slot(&mut self, owner: u64, builder_id: u32, slot: u32) -> Result<(), LauncherError> {
        if slot >= MAX_USER_GRANTS {
            return Err(LauncherError::Invalid);
        }
        let bit = 1u32 << slot;
        let b = self.builder_mut(owner, builder_id)?;
        if b.used_slots & bit != 0 {
            return Err(LauncherError::Invalid);
        }
        b.used_slots |= bit;
        Ok(())
    }

    fn alloc_builder_id(&mut self) -> u32 {
        loop {
            let id = self.next_builder_id;
            self.next_builder_id = self.next_builder_id.wrapping_add(1);
            if id != 0 && !self.builders.iter().any(|b| b.id == id) {
                return id;
            }
        }
    }

    fn alloc_proc_id(&mut self) -> u32 {
        loop {
            let id = self.next_proc_id;
            self.next_proc_id = self.next_proc_id.wrapping_add(1);
            if id != 0 && !self.children.iter().any(|c| c.proc_id == id) {
                return id;
            }
        }
    }
}

fn validate_rights(rights: u32, is_frame: bool) -> Result<Rights, LauncherError> {
    if rights == 0 || rights & !(Rights::ALL.0 as u32) != 0 {
        return Err(LauncherError::Invalid);
    }
    let r = Rights(rights as u8);
    if is_frame && r.has(Rights::WRITE) && r.has(Rights::EXEC) {
        return Err(LauncherError::Invalid);
    }
    Ok(r)
}

fn validate_name(name: &str) -> Result<(), LauncherError> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(LauncherError::Invalid);
    }
    if name.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'=') {
        return Err(LauncherError::Invalid);
    }
    Ok(())
}

fn assemble_options(name: &str, pipes: [bool; 3], caller_options: &str) -> Result<String, LauncherError> {
    if caller_options.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(LauncherError::Invalid);
    }
    let mut has_name = false;
    for tok in caller_options.split_ascii_whitespace() {
        if tok.starts_with("stdin=") || tok.starts_with("stdout=") || tok.starts_with("stderr=") {
            return Err(LauncherError::Invalid);
        }
        if tok.starts_with("name=") {
            has_name = true;
        }
    }
    let mut out = String::new();
    let mut push_tok = |tok: &str| {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(tok);
    };
    if !has_name {
        let s = format!("name={name}");
        push_tok(&s);
    }
    if pipes[0] {
        let s = format!("stdin={}:{}:{}", PIPE_STDIN_BASE, PIPE_STDIN_BASE + 1, PIPE_STDIN_BASE + 2);
        push_tok(&s);
    }
    if pipes[1] {
        let s = format!("stdout={}:{}:{}", PIPE_STDOUT_BASE, PIPE_STDOUT_BASE + 1, PIPE_STDOUT_BASE + 2);
        push_tok(&s);
    }
    if pipes[2] {
        let s = format!("stderr={}:{}:{}", PIPE_STDERR_BASE, PIPE_STDERR_BASE + 1, PIPE_STDERR_BASE + 2);
        push_tok(&s);
    }
    let trimmed = caller_options.trim();
    if !trimmed.is_empty() {
        push_tok(trimmed);
    }
    if out.len() > OPTIONS_MAX {
        return Err(LauncherError::Invalid);
    }
    Ok(out)
}

fn max_slot_for(b: &BuilderState) -> usize {
    let mut count = 0usize;
    if b.used_slots != 0 {
        count = (32 - b.used_slots.leading_zeros()) as usize;
    }
    if b.pipes[0] {
        count = count.max((PIPE_STDIN_BASE + 3) as usize);
    }
    if b.pipes[1] {
        count = count.max((PIPE_STDOUT_BASE + 3) as usize);
    }
    if b.pipes[2] {
        count = count.max((PIPE_STDERR_BASE + 3) as usize);
    }
    count.min(MAX_GRANTS_PER_CHILD)
}

// ---- Silica runtime server --------------------------------------------------

struct RuntimeGrant {
    slot: u32,
    handle: Handle,
    rights: Rights,
}

struct RuntimePipe {
    kind: PipeKind,
    ring: Handle,
    readable: Handle,
    writable: Handle,
}

struct BuilderRuntime {
    id: u32,
    image: Vec<u8>,
    exit_ready: Handle,
    grants: Vec<RuntimeGrant>,
    pipes: Vec<RuntimePipe>,
}

struct ChildRuntime {
    proc_id: u32,
    child_id: u64,
    child: Option<Child>,
    exit_ready: Handle,
    /// `(ring, readable)` for `Stdout` and `Stderr` pipes so the launcher can
    /// mark EOF and wake readers if the child faults or is killed via `kill`.
    close_pipes: Vec<(Handle, Handle)>,
    /// Parent capability handles derived into the child via `Grant::lend`.
    /// Must remain live for the child's lifetime because `sys::cap_delete`
    /// revokes derived descendants.
    _held_grants: Vec<Handle>,
}

/// Reusable `silica.proc.Launcher` server for Silica runtime services.
///
/// Embed in a supervisor or service's `Listener` loop:
/// 1. Route child exit (`EXIT_LABEL`) and fault (`FAULT_BADGE`) messages to
///    [`Launcher::handle_message`].
/// 2. Route incoming `silica.proc.Launcher` IPC calls to [`Launcher::dispatch`],
///    which enforces `scope::PROC_SPAWN` via `dispatch_scoped`.
pub struct Launcher {
    core: LauncherCore,
    parent: Parent,
    current_owner: u64,
    builders: Vec<BuilderRuntime>,
    children: Vec<ChildRuntime>,
}

impl Launcher {
    /// Create a launcher server using `parent` and `config`.
    pub fn new(parent: Parent, config: LauncherConfig) -> Self {
        Self { core: LauncherCore::new(config), parent, current_owner: 0, builders: Vec::new(), children: Vec::new() }
    }

    /// Borrow the underlying policy/state machine.
    pub fn core(&self) -> &LauncherCore {
        &self.core
    }

    /// Dispatch a `silica.proc.Launcher` request from caller `badge`, enforcing
    /// `scope::PROC_SPAWN` via `dispatch_scoped`.
    pub fn dispatch<R: ReplyBuf + ?Sized>(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut R,
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        self.current_owner = badge;
        let caller = Caller::new(scope::of(badge));
        launcher::dispatch_scoped(self, caller, request, caps, reply, reply_caps)
    }

    /// Handle a kernel exit (`EXIT_LABEL`) or fault (`FAULT_BADGE`) message if
    /// it belongs to a child owned by this launcher.
    ///
    /// Returns `true` if the message was consumed by this launcher.
    pub fn handle_message(&mut self, m: &sys::Message) -> bool {
        if m.badge & FAULT_BADGE != 0 {
            let child_id = m.badge & !FAULT_BADGE;
            if let Some(pos) = self.children.iter().position(|c| c.child_id == child_id && c.child.is_some()) {
                if let Some(child) = self.children[pos].child.as_mut()
                    && child.answer_peer_fault(m)
                {
                    let _ = sys::reply(MsgInfo::new(0, 0), [0; 4]);
                    return true;
                }
                if self.core.on_fault(child_id).is_some() {
                    self.terminate_runtime_child(pos);
                }
                return true;
            }
            return false;
        }
        if m.info.label() == EXIT_LABEL {
            let child_id = m.badge;
            if let Some(pos) = self.children.iter().position(|c| c.child_id == child_id && c.child.is_some()) {
                let status = m.words[0] as i64;
                if self.core.on_exit(child_id, status).is_some() {
                    self.terminate_runtime_child(pos);
                }
                return true;
            }
        }
        false
    }

    /// Destroy every remaining live child immediately via O(1) `CapRevoke`.
    pub fn destroy_all(&mut self) {
        for c in &mut self.children {
            if let Some(child) = c.child.take() {
                let _ = child.destroy();
            }
            close_output_pipes(&c.close_pipes);
            c.close_pipes.clear();
            let _ = sys::signal(c.exit_ready.cap());
        }
        self.children.clear();
        self.builders.clear();
    }

    fn terminate_runtime_child(&mut self, pos: usize) {
        let c = &mut self.children[pos];
        if let Some(child) = c.child.take() {
            let _ = child.destroy();
        }
        close_output_pipes(&c.close_pipes);
        c.close_pipes.clear();
        let _ = sys::signal(c.exit_ready.cap());
    }
}

impl Drop for Launcher {
    fn drop(&mut self) {
        self.destroy_all();
    }
}

impl launcher::Server<Handle> for Launcher {
    fn begin(&mut self, program: Handle, memory_bits: u8, exit_ready: Handle) -> Result<BeginReply, LauncherError> {
        self.core.check_begin(memory_bits)?;
        let image = read_elf_from_file(program, self.core.config().max_elf_bytes)?;
        let builder_id = self.core.create_builder(self.current_owner, memory_bits)?;
        self.builders.push(BuilderRuntime { id: builder_id, image, exit_ready, grants: Vec::new(), pipes: Vec::new() });
        Ok(BeginReply { builder_id })
    }

    fn begin_frame(
        &mut self,
        image: Handle,
        image_len: u32,
        memory_bits: u8,
        exit_ready: Handle,
    ) -> Result<BeginFrameReply, LauncherError> {
        self.core.check_begin(memory_bits)?;
        let bytes = read_elf_from_frame(image, image_len, self.core.config().max_elf_bytes)?;
        let builder_id = self.core.create_builder(self.current_owner, memory_bits)?;
        self.builders.push(BuilderRuntime { id: builder_id, image: bytes, exit_ready, grants: Vec::new(), pipes: Vec::new() });
        Ok(BeginFrameReply { builder_id })
    }

    fn add_endpoint(&mut self, builder_id: u32, slot: u32, endpoint: Handle, rights: u32) -> Result<AddEndpointReply, LauncherError> {
        let rights = self.core.add_endpoint(self.current_owner, builder_id, slot, rights)?;
        let b = self.builders.iter_mut().find(|b| b.id == builder_id).ok_or(LauncherError::NoSuch)?;
        b.grants.push(RuntimeGrant { slot, handle: endpoint, rights });
        Ok(AddEndpointReply {})
    }

    fn add_frame(&mut self, builder_id: u32, slot: u32, frame: Handle, rights: u32) -> Result<AddFrameReply, LauncherError> {
        let rights = self.core.add_frame(self.current_owner, builder_id, slot, rights)?;
        let b = self.builders.iter_mut().find(|b| b.id == builder_id).ok_or(LauncherError::NoSuch)?;
        b.grants.push(RuntimeGrant { slot, handle: frame, rights });
        Ok(AddFrameReply {})
    }

    fn add_pipe(
        &mut self,
        builder_id: u32,
        kind: PipeKind,
        ring: Handle,
        readable: Handle,
        writable: Handle,
    ) -> Result<AddPipeReply, LauncherError> {
        let info = sys::inspect_slot(slots::SPACE, ring.cap().0).ok().flatten().ok_or(LauncherError::Invalid)?;
        if info.ty != ObjectType::Frame || info.bits < 12 {
            return Err(LauncherError::Invalid);
        }
        let _slots = self.core.add_pipe(self.current_owner, builder_id, kind)?;
        let b = self.builders.iter_mut().find(|b| b.id == builder_id).ok_or(LauncherError::NoSuch)?;
        b.pipes.push(RuntimePipe { kind, ring, readable, writable });
        Ok(AddPipeReply {})
    }

    fn start<'a>(&'a mut self, builder_id: u32, name: &'a str, options: &'a str) -> Result<StartReply, LauncherError> {
        let plan = self.core.take_builder_for_start(self.current_owner, builder_id, name, options)?;
        let pos = self.builders.iter().position(|b| b.id == builder_id).ok_or(LauncherError::NoSuch)?;
        let runtime = self.builders.remove(pos);

        let mut grants = vec![Grant::none(); plan.max_slot];
        for g in &runtime.grants {
            if let Some(dst) = grants.get_mut(g.slot as usize) {
                *dst = Grant::lend(g.handle.cap(), g.rights);
            }
        }
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        for p in &runtime.pipes {
            if let Some((r_slot, rn_slot, wn_slot)) = pipe_slots(p.kind) {
                grants[r_slot as usize] = Grant::lend(p.ring.cap(), rw);
                let (rn_rights, wn_rights) = match p.kind {
                    PipeKind::Stdin => (Rights::READ, Rights::WRITE),
                    PipeKind::Stdout | PipeKind::Stderr => (Rights::WRITE, Rights::READ),
                    PipeKind::Unknown(_) => continue,
                };
                grants[rn_slot as usize] = Grant::lend(p.readable.cap(), rn_rights);
                grants[wn_slot as usize] = Grant::lend(p.writable.cap(), wn_rights);
            }
        }

        let (aspace_bits, space_bits, stack_bits) = child_resource_bits(plan.memory_bits);
        let prog = Program {
            mem_bits: plan.memory_bits,
            grants: &grants,
            options: plan.options.as_bytes(),
            aspace_bits,
            space_bits,
            stack_bits,
            ..Program::new(&runtime.image, plan.child_id)
        };
        let child = spawn(&self.parent, &prog).map_err(|e| match e {
            SpawnError::Kernel(sys::Error::NoMemory) => LauncherError::NoMemory,
            _ => LauncherError::SpawnFailed,
        })?;

        let mut close_pipes = Vec::new();
        let mut held_grants = Vec::new();
        for g in runtime.grants {
            held_grants.push(g.handle);
        }
        for p in runtime.pipes {
            if matches!(p.kind, PipeKind::Stdout | PipeKind::Stderr) {
                close_pipes.push((p.ring, p.readable));
                held_grants.push(p.writable);
            } else {
                held_grants.push(p.ring);
                held_grants.push(p.readable);
                held_grants.push(p.writable);
            }
        }

        self.core.commit_child(self.current_owner, plan.proc_id, plan.child_id)?;
        self.children.push(ChildRuntime {
            proc_id: plan.proc_id,
            child_id: plan.child_id,
            child: Some(child),
            exit_ready: runtime.exit_ready,
            close_pipes,
            _held_grants: held_grants,
        });
        Ok(StartReply { proc_id: plan.proc_id })
    }

    fn poll_exit(&mut self, proc_id: u32) -> Result<PollExitReply, LauncherError> {
        let reply = self.core.poll_exit(self.current_owner, proc_id)?;
        if reply.exited
            && let Some(pos) = self.children.iter().position(|c| c.proc_id == proc_id)
        {
            let mut removed = self.children.remove(pos);
            if let Some(child) = removed.child.take() {
                let _ = child.destroy();
            }
        }
        Ok(reply)
    }

    fn kill(&mut self, proc_id: u32) -> Result<KillReply, LauncherError> {
        let killed_now = self.core.mark_killed(self.current_owner, proc_id)?;
        if killed_now && let Some(pos) = self.children.iter().position(|c| c.proc_id == proc_id) {
            self.terminate_runtime_child(pos);
        }
        Ok(KillReply {})
    }
}

fn lend_cap(cap: Cap, rights: Rights) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, cap, rights, 0).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

fn read_elf_from_file(program: Handle, max_bytes: usize) -> Result<Vec<u8>, LauncherError> {
    let mut f = file::Client::<Channel, Handle>::from(Channel::owned_within(program, FILE_CALL_LIMIT_NS));
    let stat = f.stat().map_err(map_file_err)?.stat;
    let size = usize::try_from(stat.size).map_err(|_| LauncherError::SpawnFailed)?;
    if size == 0 || size > max_bytes {
        return Err(LauncherError::SpawnFailed);
    }
    let mut out = vec![0u8; size];
    let bulk = if size >= (1usize << FILE_BULK_LARGE_BITS) {
        Memory::new(FILE_BULK_LARGE_BITS).or_else(|_| Memory::new(FILE_BULK_BITS)).ok()
    } else if size > FILE_READ_CHUNK {
        Memory::new(FILE_BULK_BITS).ok()
    } else {
        None
    };
    let mut pos = 0usize;
    while pos < size {
        let rem = size - pos;
        if rem > FILE_READ_CHUNK
            && let Some(mem) = bulk.as_ref()
            && let Some(frame) = lend_cap(mem.frame(), Rights(Rights::READ.0 | Rights::WRITE.0))
        {
            let n = rem.min(mem.len());
            let got = (f.read_frame(pos as u64, frame, 0, n as u32).map_err(map_file_err)?.read as usize).min(n);
            if got == 0 {
                break;
            }
            mem.shared().read_bytes(0, &mut out[pos..pos + got]);
            pos += got;
            continue;
        }
        let want = rem.min(FILE_READ_CHUNK) as u32;
        let rep = f.read(pos as u64, want).map_err(map_file_err)?;
        let got = rep.data.len().min(rem);
        if got == 0 {
            break;
        }
        out[pos..pos + got].copy_from_slice(&rep.data[..got]);
        pos += got;
    }
    if pos < size {
        out.truncate(pos);
    }
    check_image(&out).map_err(|_| LauncherError::SpawnFailed)?;
    Ok(out)
}

fn read_elf_from_frame(image: Handle, image_len: u32, max_bytes: usize) -> Result<Vec<u8>, LauncherError> {
    let len = image_len as usize;
    if len == 0 || len > max_bytes {
        return Err(LauncherError::Invalid);
    }
    let info = sys::inspect_slot(slots::SPACE, image.cap().0).ok().flatten().ok_or(LauncherError::Invalid)?;
    if info.ty != ObjectType::Frame || len > (1usize << info.bits) {
        return Err(LauncherError::Invalid);
    }
    let lent = Lent::map(image.cap(), info.bits, Rights::READ).map_err(|_| LauncherError::SpawnFailed)?;
    let mut out = vec![0u8; len];
    lent.region().read_bytes(0, &mut out);
    drop(lent);
    check_image(&out).map_err(|_| LauncherError::SpawnFailed)?;
    Ok(out)
}

fn map_file_err(_e: CallError<file::Error>) -> LauncherError {
    LauncherError::SpawnFailed
}

fn close_output_pipes(pipes: &[(Handle, Handle)]) {
    let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
    for (ring, readable) in pipes {
        let Ok(Some(info)) = sys::inspect_slot(slots::SPACE, ring.cap().0) else { continue };
        if info.ty != ObjectType::Frame || info.bits < 12 {
            continue;
        }
        let Ok(lent) = Lent::map(ring.cap(), info.bits, rw) else { continue };
        let region = lent.region();
        if let Some(header) = region.part(0, STREAM_HEADER)
            && let Some(data) = region.part(STREAM_HEADER, region.len().saturating_sub(STREAM_HEADER))
            && let Some(mut prod) = StreamProducer::new(header, data)
        {
            prod.close(0);
            let _ = sys::signal(readable.cap());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use silica_idl_rt::{CapList, NoCap, Status};

    const OWNER_A: u64 = 1;
    const OWNER_B: u64 = 2;

    #[test]
    fn memory_bits_policy_and_ceiling_clamping() {
        let core = LauncherCore::new(LauncherConfig { max_memory_bits: 23, ..Default::default() });
        assert_eq!(core.config().max_memory_bits, 23);
        assert_eq!(core.check_begin(19), Err(LauncherError::Invalid));
        assert_eq!(core.check_begin(0), Err(LauncherError::Invalid));
        assert_eq!(core.check_begin(20), Ok(()));
        assert_eq!(core.check_begin(23), Ok(()));
        assert_eq!(core.check_begin(24), Err(LauncherError::NoMemory));
        assert_eq!(core.check_begin(28), Err(LauncherError::NoMemory));

        // Config ceiling cannot exceed MAX_MEMORY_BITS_CEILING (32).
        let clamped = LauncherCore::new(LauncherConfig { max_memory_bits: 40, ..Default::default() });
        assert_eq!(clamped.config().max_memory_bits, MAX_MEMORY_BITS_CEILING);
        assert_eq!(MAX_MEMORY_BITS_CEILING, 32);
        assert_eq!(clamped.check_begin(32), Ok(()));
        assert_eq!(clamped.check_begin(33), Err(LauncherError::NoMemory));
    }

    #[test]
    fn max_elf_bytes_default_and_ceiling_clamping() {
        let def = LauncherCore::new(LauncherConfig::default());
        assert_eq!(def.config().max_elf_bytes, MAX_ELF_BYTES);
        assert_eq!(MAX_ELF_BYTES, 8 * 1024 * 1024);
        assert_eq!(MAX_ELF_BYTES_CEILING, 256 * 1024 * 1024);

        let low = LauncherCore::new(LauncherConfig { max_elf_bytes: 128, ..Default::default() });
        assert_eq!(low.config().max_elf_bytes, 4096);

        let mid = LauncherCore::new(LauncherConfig { max_elf_bytes: 64 * 1024 * 1024, ..Default::default() });
        assert_eq!(mid.config().max_elf_bytes, 64 * 1024 * 1024);

        let high = LauncherCore::new(LauncherConfig { max_elf_bytes: 512 * 1024 * 1024, ..Default::default() });
        assert_eq!(high.config().max_elf_bytes, MAX_ELF_BYTES_CEILING);
    }

    #[test]
    fn child_resource_bits_scales_with_memory_bits() {
        assert_eq!(child_resource_bits(20), (16, 10, 18));
        assert_eq!(child_resource_bits(22), (16, 10, 18));
        assert_eq!(child_resource_bits(23), (17, 10, 18));
        assert_eq!(child_resource_bits(25), (17, 10, 18));
        assert_eq!(child_resource_bits(26), (19, 12, 20));
        assert_eq!(child_resource_bits(28), (19, 12, 20));
        assert_eq!(child_resource_bits(29), (21, 13, 22));
        assert_eq!(child_resource_bits(32), (21, 13, 22));
    }

    #[test]
    fn builder_limit_enforced() {
        let mut core = LauncherCore::new(LauncherConfig::default());
        let mut ids = Vec::new();
        for _ in 0..MAX_BUILDERS {
            ids.push(core.create_builder(OWNER_A, 22).unwrap());
        }
        assert_eq!(core.builder_count(), MAX_BUILDERS);
        assert_eq!(core.create_builder(OWNER_A, 22), Err(LauncherError::NoRoom));
        assert_eq!(core.create_builder(OWNER_B, 22), Err(LauncherError::NoRoom));

        assert!(core.cancel_builder(OWNER_A, ids[0]));
        assert_eq!(core.builder_count(), MAX_BUILDERS - 1);
        assert!(core.create_builder(OWNER_B, 22).is_ok());
    }

    #[test]
    fn child_limit_and_reap_reclaims_room() {
        let mut core = LauncherCore::new(LauncherConfig { child_id_base: 100, ..Default::default() });
        let mut procs = Vec::new();
        for _ in 0..MAX_CHILDREN {
            let b = core.create_builder(OWNER_A, 22).unwrap();
            let plan = core.take_builder_for_start(OWNER_A, b, "worker", "").unwrap();
            core.commit_child(OWNER_A, plan.proc_id, plan.child_id).unwrap();
            procs.push((plan.proc_id, plan.child_id));
        }
        assert_eq!(core.child_count(), MAX_CHILDREN);

        // Next start hits MAX_CHILDREN -> NoRoom.
        let extra = core.create_builder(OWNER_A, 22).unwrap();
        assert_eq!(core.take_builder_for_start(OWNER_A, extra, "overflow", ""), Err(LauncherError::NoRoom));

        // Exit and reap one child -> room returns.
        assert_eq!(core.on_exit(procs[0].1, 7), Some(procs[0].0));
        let rep = core.poll_exit(OWNER_A, procs[0].0).unwrap();
        assert_eq!(rep, PollExitReply { exited: true, status: 7, faulted: false });
        assert_eq!(core.child_count(), MAX_CHILDREN - 1);
        // Reaping again returns NoSuch.
        assert_eq!(core.poll_exit(OWNER_A, procs[0].0), Err(LauncherError::NoSuch));

        let plan = core.take_builder_for_start(OWNER_A, extra, "fits", "").unwrap();
        core.commit_child(OWNER_A, plan.proc_id, plan.child_id).unwrap();
        assert_eq!(core.child_count(), MAX_CHILDREN);
    }

    #[test]
    fn invalid_slots_rights_names_options_and_double_start_rejected() {
        let mut core = LauncherCore::new(LauncherConfig::default());
        let b = core.create_builder(OWNER_A, 22).unwrap();

        // Caller isolation: OWNER_B cannot touch OWNER_A's builder.
        assert_eq!(core.add_endpoint(OWNER_B, b, 0, Rights::READ.0 as u32), Err(LauncherError::NoSuch));

        // Slot bounds (0..MAX_USER_GRANTS) and duplicate slot rejection.
        assert_eq!(core.add_endpoint(OWNER_A, b, MAX_USER_GRANTS, Rights::READ.0 as u32), Err(LauncherError::Invalid));
        assert_eq!(core.add_endpoint(OWNER_A, b, 99, Rights::READ.0 as u32), Err(LauncherError::Invalid));
        assert_eq!(core.add_endpoint(OWNER_A, b, 0, 0), Err(LauncherError::Invalid));
        assert_eq!(core.add_endpoint(OWNER_A, b, 0, 0x100), Err(LauncherError::Invalid));
        assert_eq!(core.add_endpoint(OWNER_A, b, 0, Rights::READ.0 as u32), Ok(Rights::READ));
        assert_eq!(core.add_endpoint(OWNER_A, b, 0, Rights::READ.0 as u32), Err(LauncherError::Invalid));

        // Frame W^X enforcement.
        let wx = (Rights::WRITE.0 | Rights::EXEC.0) as u32;
        assert_eq!(core.add_frame(OWNER_A, b, 1, wx), Err(LauncherError::Invalid));
        assert_eq!(core.add_frame(OWNER_A, b, 1, Rights::READ.0 as u32), Ok(Rights::READ));

        // Pipe deterministic slots and duplicate rejection.
        assert_eq!(core.add_pipe(OWNER_A, b, PipeKind::Unknown(99)), Err(LauncherError::Invalid));
        assert_eq!(core.add_pipe(OWNER_A, b, PipeKind::Stdout), Ok((26, 27, 28)));
        assert_eq!(core.add_pipe(OWNER_A, b, PipeKind::Stdout), Err(LauncherError::Invalid));
        assert_eq!(core.add_pipe(OWNER_A, b, PipeKind::Stderr), Ok((29, 30, 31)));

        // Invalid names and spoofed/control options rejected (without consuming builder).
        assert_eq!(core.take_builder_for_start(OWNER_A, b, "", ""), Err(LauncherError::Invalid));
        assert_eq!(core.take_builder_for_start(OWNER_A, b, "bad name", ""), Err(LauncherError::Invalid));
        assert_eq!(core.take_builder_for_start(OWNER_A, b, "a=b", ""), Err(LauncherError::Invalid));
        let long_name = "a".repeat(MAX_NAME_LEN + 1);
        assert_eq!(core.take_builder_for_start(OWNER_A, b, &long_name, ""), Err(LauncherError::Invalid));
        assert_eq!(core.take_builder_for_start(OWNER_A, b, "ok", "stdout=0:1:2"), Err(LauncherError::Invalid));
        assert_eq!(core.take_builder_for_start(OWNER_A, b, "ok", "a=1\nb=2"), Err(LauncherError::Invalid));
        let long_opts = format!("x={}", "a".repeat(OPTIONS_MAX));
        assert_eq!(core.take_builder_for_start(OWNER_A, b, "ok", &long_opts), Err(LauncherError::Invalid));

        // Valid start succeeds and injects deterministic pipe options.
        let plan = core.take_builder_for_start(OWNER_A, b, "child", "child_mode=1").unwrap();
        assert_eq!(plan.options, "name=child stdout=26:27:28 stderr=29:30:31 child_mode=1");
        assert_eq!(plan.max_slot, 32);

        // Double start on consumed builder_id MUST fail with NoSuch.
        assert_eq!(core.take_builder_for_start(OWNER_A, b, "child", ""), Err(LauncherError::NoSuch));
    }

    #[test]
    fn exit_fault_and_kill_state_transitions_and_owner_isolation() {
        let mut core = LauncherCore::new(LauncherConfig { child_id_base: 0x1000, ..Default::default() });

        // Normal exit.
        let b1 = core.create_builder(OWNER_A, 22).unwrap();
        let p1 = core.take_builder_for_start(OWNER_A, b1, "c1", "").unwrap();
        core.commit_child(OWNER_A, p1.proc_id, p1.child_id).unwrap();
        assert_eq!(core.poll_exit(OWNER_A, p1.proc_id), Ok(PollExitReply { exited: false, status: 0, faulted: false }));
        // OWNER_B cannot poll or kill OWNER_A's child.
        assert_eq!(core.poll_exit(OWNER_B, p1.proc_id), Err(LauncherError::NoSuch));
        assert_eq!(core.mark_killed(OWNER_B, p1.proc_id), Err(LauncherError::NoSuch));

        assert_eq!(core.on_exit(p1.child_id, 42), Some(p1.proc_id));
        // Duplicate exit ignored; kill after exit is idempotent and preserves status 42.
        assert_eq!(core.on_exit(p1.child_id, 99), None);
        assert_eq!(core.mark_killed(OWNER_A, p1.proc_id), Ok(false));
        assert_eq!(core.poll_exit(OWNER_A, p1.proc_id), Ok(PollExitReply { exited: true, status: 42, faulted: false }));

        // Fault transition.
        let b2 = core.create_builder(OWNER_A, 22).unwrap();
        let p2 = core.take_builder_for_start(OWNER_A, b2, "c2", "").unwrap();
        core.commit_child(OWNER_A, p2.proc_id, p2.child_id).unwrap();
        assert_eq!(core.on_fault(p2.child_id), Some(p2.proc_id));
        assert_eq!(core.poll_exit(OWNER_A, p2.proc_id), Ok(PollExitReply { exited: true, status: -1, faulted: true }));

        // Kill transition.
        let b3 = core.create_builder(OWNER_A, 22).unwrap();
        let p3 = core.take_builder_for_start(OWNER_A, b3, "spin", "").unwrap();
        core.commit_child(OWNER_A, p3.proc_id, p3.child_id).unwrap();
        assert_eq!(core.mark_killed(OWNER_A, p3.proc_id), Ok(true));
        assert_eq!(core.mark_killed(OWNER_A, p3.proc_id), Ok(false));
        assert_eq!(core.poll_exit(OWNER_A, p3.proc_id), Ok(PollExitReply { exited: true, status: -1, faulted: false }));
        assert_eq!(core.child_count(), 0);
    }

    #[test]
    fn dispatch_scoped_rejects_caller_without_proc_spawn_scope() {
        struct MockServer;
        impl launcher::Server<NoCap> for MockServer {
            fn begin(&mut self, _: NoCap, _: u8, _: NoCap) -> Result<BeginReply, LauncherError> {
                Ok(BeginReply { builder_id: 1 })
            }
            fn add_endpoint(&mut self, _: u32, _: u32, _: NoCap, _: u32) -> Result<AddEndpointReply, LauncherError> {
                Ok(AddEndpointReply {})
            }
            fn add_frame(&mut self, _: u32, _: u32, _: NoCap, _: u32) -> Result<AddFrameReply, LauncherError> {
                Ok(AddFrameReply {})
            }
            fn add_pipe(&mut self, _: u32, _: PipeKind, _: NoCap, _: NoCap, _: NoCap) -> Result<AddPipeReply, LauncherError> {
                Ok(AddPipeReply {})
            }
            fn start<'a>(&'a mut self, _: u32, _: &'a str, _: &'a str) -> Result<StartReply, LauncherError> {
                Ok(StartReply { proc_id: 1 })
            }
            fn poll_exit(&mut self, _: u32) -> Result<PollExitReply, LauncherError> {
                Ok(PollExitReply { exited: true, status: 0, faulted: false })
            }
            fn begin_frame(&mut self, _: NoCap, _: u32, _: u8, _: NoCap) -> Result<BeginFrameReply, LauncherError> {
                Ok(BeginFrameReply { builder_id: 1 })
            }
            fn kill(&mut self, _: u32) -> Result<KillReply, LauncherError> {
                Ok(KillReply {})
            }
        }

        let mut req_buf = [0u8; 256];
        let mut req_caps = CapList::<NoCap>::new();
        let req_len = launcher::KillRequest { proc_id: 1 }.encode_message(&mut req_buf, &mut req_caps).unwrap();

        let mut rep_buf = [0u8; 256];
        let mut rep_caps = CapList::<NoCap>::new();
        let mut server = MockServer;

        // Caller without PROC_SPAWN scope -> PermissionDenied.
        let n = launcher::dispatch_scoped(&mut server, Caller::new(0), &req_buf[..req_len], req_caps, &mut rep_buf, &mut rep_caps);
        let hdr = silica_idl_rt::Header::decode(&rep_buf[..n]).unwrap();
        assert_eq!(hdr.status, Status::PermissionDenied);

        // Caller with PROC_SPAWN scope -> Ok.
        let req_caps2 = CapList::<NoCap>::new();
        let mut rep_caps2 = CapList::<NoCap>::new();
        let n2 = launcher::dispatch_scoped(
            &mut server,
            Caller::new(scope::PROC_SPAWN),
            &req_buf[..req_len],
            req_caps2,
            &mut rep_buf,
            &mut rep_caps2,
        );
        let hdr2 = silica_idl_rt::Header::decode(&rep_buf[..n2]).unwrap();
        assert_eq!(hdr2.status, Status::Ok);
    }
}
