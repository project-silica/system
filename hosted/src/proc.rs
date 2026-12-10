//! Capability-scoped process spawning (`silica.proc.Launcher`).
//!
//! Replaces POSIX `fork`/`exec`, inherited descriptors, signals, and global
//! PIDs. A program may spawn children ONLY when its parent granted it a
//! `silica.proc.Launcher` capability (`launcher=<grant>` option) carrying
//! `scope::PROC_SPAWN`. Without that grant, every call fails with `EACCES`.
//!
//! Children inherit nothing implicitly: only the directory descriptors listed
//! in `dir_fds` and the explicitly requested `stdout`/`stderr` shared-memory
//! pipes are attached. Waiting blocks on the child's `exit_ready` notification
//! with zero polling; killing revokes the child's Untyped in O(1).

use crate::errno::*;
use crate::files::{self, Obj};
use crate::pipe::{ShmPipeResources, ShmReadEnd, ShmWriteEnd};
use crate::sync::Lock;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use silica_idl_rt::{CallError, TransportError};
use silica_protocols::proc::launcher::{self, Error as LauncherError, PipeKind};
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::{Memory, OwnedObject};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};

/// Maximum user grant slots supported by `silica.proc.Launcher` (`0..23`).
const MAX_DIR_GRANTS: usize = 23;

struct ChildRecord {
    proc_id: u32,
    exit_ready: Arc<OwnedObject>,
    /// Lent `argv` / `envf` frames kept alive until the child is reaped.
    _held_frames: Vec<Memory>,
    /// Parent-owned `stdin` pipe backing kept alive until the child is reaped
    /// so closing `stdin_fd` delivers EOF without revoking the ring early.
    _held_pipes: Vec<Arc<ShmPipeResources>>,
}

/// Active children spawned by this process, paired with their `exit_ready`
/// notifications until reaped by [`wait`].
static CHILDREN: Lock<Vec<ChildRecord>> = Lock::new(Vec::new());

fn launcher_cap() -> Result<Cap, i32> {
    let grant = silica_rt::option("launcher").and_then(|g| g.parse::<u64>().ok()).filter(|g| *g < 64).ok_or(EACCES)?;
    Ok(Cap(slots::FIRST_GRANT + grant))
}

fn launcher_error(e: CallError<LauncherError>) -> i32 {
    match e {
        CallError::Error(e) => match e {
            LauncherError::NoSuch => ENOENT,
            LauncherError::NoRoom => EMFILE,
            LauncherError::Invalid => EINVAL,
            LauncherError::NoMemory => ENOMEM,
            LauncherError::SpawnFailed | LauncherError::Unknown(_) => EIO,
        },
        CallError::Transport(t) => match t {
            TransportError::Revoked | TransportError::PermissionDenied => EACCES,
            _ => EIO,
        },
    }
}

/// Pack NUL-separated strings for a lent `argv` or `envf` frame.
/// Rejects interior NULs and payloads larger than [`crate::MAX_LENT_FRAME_LEN`].
pub(crate) fn pack_nul_strings(items: &[&[u8]]) -> Result<Vec<u8>, i32> {
    let mut total = 0usize;
    for item in items {
        if item.contains(&0) {
            return Err(EINVAL);
        }
        total = total.checked_add(item.len() + 1).ok_or(EINVAL)?;
        if total > crate::MAX_LENT_FRAME_LEN {
            return Err(EINVAL);
        }
    }
    let mut out = Vec::with_capacity(total);
    for item in items {
        out.extend_from_slice(item);
        out.push(0);
    }
    Ok(out)
}

/// Minimum frame size in bits (`12..=20`) that holds `len` bytes.
pub(crate) fn frame_bits_for_len(len: usize) -> Option<u8> {
    if len == 0 || len > crate::MAX_LENT_FRAME_LEN {
        return None;
    }
    let size = len.max(4096).next_power_of_two();
    Some(size.trailing_zeros() as u8)
}

/// Assemble the child's explicit options string: prepends `dirs=...` (when
/// `dir_names` is non-empty and `options` lacks `dirs=`), appends any launcher
/// runtime tokens (`argv=`, `envf=`, `launcher=`), and then `options`.
pub(crate) fn build_child_options_ex(dir_names: &[String], extra_tokens: &[String], options: &str) -> String {
    let trimmed = options.trim();
    let has_dirs = trimmed.split_ascii_whitespace().any(|t| t.starts_with("dirs="));
    let mut out = String::new();
    let mut push = |tok: &str| {
        if tok.is_empty() {
            return;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(tok);
    };
    if !dir_names.is_empty() && !has_dirs {
        let mut dirs_opt = String::from("dirs=");
        let mut used: Vec<String> = Vec::with_capacity(dir_names.len());
        for (i, raw) in dir_names.iter().enumerate() {
            if i > 0 {
                dirs_opt.push(',');
            }
            let valid = !raw.is_empty()
                && !raw.bytes().any(|b| b == b'/' || b == b',' || b == b':' || b.is_ascii_whitespace() || b.is_ascii_control());
            let name = if valid && !used.iter().any(|u| u == raw) { raw.clone() } else { format!("dir{i}") };
            dirs_opt.push_str(&name);
            dirs_opt.push(':');
            dirs_opt.push_str(&format!("{i}"));
            used.push(name);
        }
        push(&dirs_opt);
    }
    for tok in extra_tokens {
        push(tok);
    }
    push(trimmed);
    out
}

/// Assemble the child's explicit options string: if `dir_names` is non-empty
/// and `options` does not already specify a `dirs=` token, prepend
/// `dirs=<name0>:0,<name1>:1,...`.
#[cfg(test)]
pub(crate) fn build_child_options(dir_names: &[String], options: &str) -> String {
    build_child_options_ex(dir_names, &[], options)
}

/// Spawn a capability-scoped child process with optional lent `argv`/`envf`
/// frames, explicit launcher delegation (`pass_launcher`), and `stdin`/`stdout`/`stderr`
/// shared-memory pipes. Returns `(proc_id, stdin_fd, stdout_fd, stderr_fd)`.
#[allow(clippy::too_many_arguments)]
pub fn spawn_ex(
    program_path: &[u8],
    name: &str,
    options: &str,
    argv: &[&[u8]],
    envp: &[&[u8]],
    memory_bits: u8,
    dir_fds: &[i32],
    pass_launcher: bool,
    want_stdin: bool,
    want_stdout: bool,
    want_stderr: bool,
) -> Result<(i32, Option<i32>, Option<i32>, Option<i32>), i32> {
    let ep = launcher_cap()?;
    let extra_slots = usize::from(!argv.is_empty()) + usize::from(!envp.is_empty()) + usize::from(pass_launcher);
    if dir_fds.len().saturating_add(extra_slots) > MAX_DIR_GRANTS {
        return Err(EINVAL);
    }

    // Validate and pack lent argv / envp payloads before opening a builder.
    let argv_bytes = if argv.is_empty() { None } else { Some(pack_nul_strings(argv)?) };
    let envp_bytes = if envp.is_empty() { None } else { Some(pack_nul_strings(envp)?) };

    // Validate and derive directory grant handles before opening a builder.
    let mut dirs: Vec<(Handle, String)> = Vec::with_capacity(dir_fds.len());
    for &fd in dir_fds {
        dirs.push(files::dir_cap_and_name(fd)?);
    }

    let program_handle = files::open_program_file(program_path)?;
    let exit_ready = Arc::new(OwnedObject::new(ObjectType::Notification, 0).map_err(|_| ENOMEM)?);
    let exit_ready_send = files::lend_cap(exit_ready.cap(), Rights::WRITE).ok_or(EMFILE)?;

    let mut client = launcher::Client::<Channel, Handle>::from(Channel::new(ep));
    let builder_id = client.begin(program_handle, memory_bits, exit_ready_send).map_err(launcher_error)?.builder_id;

    let call_rights = u32::from(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0);
    let mut dir_names = Vec::with_capacity(dirs.len());
    let mut next_slot: u32 = 0;
    for (handle, dname) in dirs {
        client.add_endpoint(builder_id, next_slot, handle, call_rights).map_err(launcher_error)?;
        dir_names.push(dname);
        next_slot += 1;
    }

    let mut held_frames: Vec<Memory> = Vec::new();
    let mut extra_tokens: Vec<String> = Vec::new();

    if let Some(bytes) = argv_bytes {
        let bits = frame_bits_for_len(bytes.len()).ok_or(EINVAL)?;
        let mem = Memory::new(bits).map_err(|_| ENOMEM)?;
        mem.shared().write_bytes(0, &bytes);
        let fh = files::lend_cap(mem.frame(), Rights::READ).ok_or(EMFILE)?;
        client.add_frame(builder_id, next_slot, fh, u32::from(Rights::READ.0)).map_err(launcher_error)?;
        extra_tokens.push(format!("argv={next_slot}:{}", bytes.len()));
        held_frames.push(mem);
        next_slot += 1;
    }

    if let Some(bytes) = envp_bytes {
        let bits = frame_bits_for_len(bytes.len()).ok_or(EINVAL)?;
        let mem = Memory::new(bits).map_err(|_| ENOMEM)?;
        mem.shared().write_bytes(0, &bytes);
        let fh = files::lend_cap(mem.frame(), Rights::READ).ok_or(EMFILE)?;
        client.add_frame(builder_id, next_slot, fh, u32::from(Rights::READ.0)).map_err(launcher_error)?;
        extra_tokens.push(format!("envf={next_slot}:{}", bytes.len()));
        held_frames.push(mem);
        next_slot += 1;
    }

    if pass_launcher {
        let lh = files::lend_cap(ep, Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0)).ok_or(EMFILE)?;
        client.add_endpoint(builder_id, next_slot, lh, call_rights).map_err(launcher_error)?;
        extra_tokens.push(format!("launcher={next_slot}"));
    }

    let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
    let mut held_pipes: Vec<Arc<ShmPipeResources>> = Vec::new();

    let in_pipe = if want_stdin {
        let (write_end, res, frame, readable, writable) = ShmWriteEnd::create()?;
        let ring_h = files::lend_cap(frame, rw).ok_or(EMFILE)?;
        let r_h = files::lend_cap(readable, Rights::READ).ok_or(EMFILE)?;
        let w_h = files::lend_cap(writable, Rights::WRITE).ok_or(EMFILE)?;
        client.add_pipe(builder_id, PipeKind::Stdin, ring_h, r_h, w_h).map_err(launcher_error)?;
        held_pipes.push(res);
        Some(write_end)
    } else {
        None
    };

    let out_pipe = if want_stdout {
        let (read_end, frame, readable, writable) = ShmReadEnd::create()?;
        let ring_h = files::lend_cap(frame, rw).ok_or(EMFILE)?;
        let r_h = files::lend_cap(readable, Rights::WRITE).ok_or(EMFILE)?;
        let w_h = files::lend_cap(writable, Rights::READ).ok_or(EMFILE)?;
        client.add_pipe(builder_id, PipeKind::Stdout, ring_h, r_h, w_h).map_err(launcher_error)?;
        Some(read_end)
    } else {
        None
    };

    let err_pipe = if want_stderr {
        let (read_end, frame, readable, writable) = ShmReadEnd::create()?;
        let ring_h = files::lend_cap(frame, rw).ok_or(EMFILE)?;
        let r_h = files::lend_cap(readable, Rights::WRITE).ok_or(EMFILE)?;
        let w_h = files::lend_cap(writable, Rights::READ).ok_or(EMFILE)?;
        client.add_pipe(builder_id, PipeKind::Stderr, ring_h, r_h, w_h).map_err(launcher_error)?;
        Some(read_end)
    } else {
        None
    };

    let child_options = build_child_options_ex(&dir_names, &extra_tokens, options);
    let proc_id = client.start(builder_id, name, &child_options).map_err(launcher_error)?.proc_id;

    CHILDREN.lock().push(ChildRecord { proc_id, exit_ready, _held_frames: held_frames, _held_pipes: held_pipes });

    let in_fd = in_pipe.map(|p| files::add(Obj::ShmPipeWrite(p)));
    let out_fd = out_pipe.map(|p| files::add(Obj::ShmPipeRead(p)));
    let err_fd = err_pipe.map(|p| files::add(Obj::ShmPipeRead(p)));
    Ok((proc_id as i32, in_fd, out_fd, err_fd))
}

/// Spawn a capability-scoped child process.
///
/// Opens `program_path` within the caller's granted directories, attaches ONLY
/// the explicitly named `dir_fds` and requested `stdout`/`stderr` shared-memory
/// pipes, and returns `(proc_id, stdout_fd, stderr_fd)`.
pub fn spawn(
    program_path: &[u8],
    name: &str,
    options: &str,
    memory_bits: u8,
    dir_fds: &[i32],
    want_stdout: bool,
    want_stderr: bool,
) -> Result<(i32, Option<i32>, Option<i32>), i32> {
    let (pid, _in_fd, out_fd, err_fd) =
        spawn_ex(program_path, name, options, &[], &[], memory_bits, dir_fds, false, false, want_stdout, want_stderr)?;
    Ok((pid, out_fd, err_fd))
}

/// Wait cleanly (zero polling) for `proc_id` to exit, fault, or be killed,
/// reaping it and returning `(status, faulted)`.
pub fn wait(proc_id: i32) -> Result<(i64, bool), i32> {
    let ep = launcher_cap()?;
    let pid = u32::try_from(proc_id).ok().filter(|id| *id > 0).ok_or(EINVAL)?;
    let exit_ready = {
        let children = CHILDREN.lock();
        children.iter().find(|c| c.proc_id == pid).map(|c| Arc::clone(&c.exit_ready)).ok_or(ENOENT)?
    };
    loop {
        let mut client = launcher::Client::<Channel, Handle>::from(Channel::new(ep));
        let rep = client.poll_exit(pid).map_err(launcher_error)?;
        if rep.exited {
            CHILDREN.lock().retain(|c| c.proc_id != pid);
            return Ok((rep.status, rep.faulted));
        }
        if sys::recv(exit_ready.cap(), Wait::Forever).is_err() {
            return Err(EIO);
        }
    }
}

/// Terminate `proc_id` immediately via O(1) `CapRevoke` on its Untyped.
pub fn kill(proc_id: i32) -> Result<(), i32> {
    let ep = launcher_cap()?;
    let pid = u32::try_from(proc_id).ok().filter(|id| *id > 0).ok_or(EINVAL)?;
    let mut client = launcher::Client::<Channel, Handle>::from(Channel::new(ep));
    client.kill(pid).map(drop).map_err(launcher_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn build_child_options_generates_and_respects_dirs() {
        assert_eq!(build_child_options(&[], "child_mode=1"), "child_mode=1");
        assert_eq!(build_child_options(&[String::from("ro")], "child_mode=1"), "dirs=ro:0 child_mode=1");
        assert_eq!(build_child_options(&[String::from("ro"), String::from("work")], ""), "dirs=ro:0,work:1");
        // Duplicate directory basenames are disambiguated deterministically.
        assert_eq!(build_child_options(&[String::from("sub"), String::from("sub")], "x=1"), "dirs=sub:0,dir1:1 x=1");
        // Explicit caller `dirs=` is preserved without duplication.
        assert_eq!(build_child_options(&[String::from("ro")], "dirs=custom:0 child_mode=1"), "dirs=custom:0 child_mode=1");
    }

    #[test]
    fn spawn_wait_kill_fail_eacces_without_launcher_grant() {
        assert_eq!(spawn(b"/bin/child", "child", "", 22, &[], false, false), Err(EACCES));
        assert_eq!(spawn_ex(b"/bin/child", "child", "", &[b"child", b"--ok"], &[b"K=V"], 22, &[], true, true, true, false), Err(EACCES));
        assert_eq!(wait(1), Err(EACCES));
        assert_eq!(kill(1), Err(EACCES));
        let _ = vec![0u8];
    }

    #[test]
    fn pack_nul_strings_and_frame_bits_sizing() {
        let packed = pack_nul_strings(&[b"rustc", b"--edition", b"2024"]).unwrap();
        assert_eq!(packed, b"rustc\0--edition\02024\0");
        assert_eq!(crate::split_nul_cstrings(&packed), vec![b"rustc\0".to_vec(), b"--edition\0".to_vec(), b"2024\0".to_vec()]);

        // Interior NUL rejected.
        assert_eq!(pack_nul_strings(&[b"bad\0arg"]), Err(EINVAL));

        // Frame sizing bounds.
        assert_eq!(frame_bits_for_len(0), None);
        assert_eq!(frame_bits_for_len(1), Some(12));
        assert_eq!(frame_bits_for_len(4096), Some(12));
        assert_eq!(frame_bits_for_len(4097), Some(13));
        assert_eq!(frame_bits_for_len(8193), Some(14));
        assert_eq!(frame_bits_for_len(crate::MAX_LENT_FRAME_LEN), Some(20));
        assert_eq!(frame_bits_for_len(crate::MAX_LENT_FRAME_LEN + 1), None);
    }

    #[test]
    fn build_child_options_ex_orders_dirs_tokens_and_options() {
        let opts = build_child_options_ex(
            &[String::from("bin")],
            &[String::from("argv=1:9000"), String::from("envf=2:32"), String::from("launcher=3")],
            "child_mode=ex",
        );
        assert_eq!(opts, "dirs=bin:0 argv=1:9000 envf=2:32 launcher=3 child_mode=ex");
    }
}
