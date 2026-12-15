use super::*;
use silica_protocols::{
    fs::{
        directory::{self, EntryKind},
        file,
    },
    session::manager,
};
use silica_rt::{
    ipc::{Channel, Handle},
    sys::Cap,
};

const READ: u32 = 1;
const EDIT: u32 = 15;
type Dir = directory::Client<Channel, Handle>;
type File = file::Client<Channel, Handle>;
const ACCESS: &str = "Cannot access folder. Check the path and home grant.";
const READ_FAILED: &str = "Cannot read file";
const SYNC: &str = "Change made but sync failed. Check the destination.";
const CHUNK: u64 = 3584;

fn walk(root: u64, path: &[String], rights: u32) -> Result<Dir, &'static str> {
    let mut dir = Dir::from(Channel::new(Cap(root)));
    for part in path {
        dir = Dir::from(Channel::owned(dir.open_dir(part, rights).map_err(|_| ACCESS)?.dir));
    }
    Ok(dir)
}
fn parent(root: u64, path: &[String], rights: u32) -> Result<(Dir, &str), &'static str> {
    let (name, dirs) = path.split_last().ok_or("Specify an entry inside home")?;
    Ok((walk(root, dirs, rights)?, name))
}
fn mime(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or("").to_ascii_lowercase().as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "pdf" => "application/pdf",
        "html" | "htm" => "text/html",
        "md" => "text/markdown",
        "txt" | "rs" | "toml" | "log" | "csv" | "css" | "json" | "xml" | "sh" => "text/plain",
        _ => "application/octet-stream",
    }
}

impl Shell {
    pub(super) fn execute<T: Transport<C>, C: silica_idl_rt::Capability>(
        &mut self,
        args: &[String],
        term: &mut terminal::Client<T, C>,
        root: u64,
        session: u64,
    ) -> Result<(), &'static str> {
        let Some((cmd, args)) = args.split_first() else { return Ok(()) };
        let arg = args.first().map(String::as_str).unwrap_or(".");
        if !matches!(cmd.as_str(), "ls" | "cd") && args.iter().any(|p| matches!(p.rsplit('/').next(), Some("." | ".." | ""))) {
            return Err("Specify an entry name");
        }
        let path = self.resolve(arg)?;
        match (cmd.as_str(), args.len()) {
            ("cd", 0 | 1) => {
                let next = if args.is_empty() { Vec::new() } else { path };
                walk(root, &next, READ)?.stat().map_err(|_| ACCESS)?;
                self.cwd = next;
            }
            ("ls", 0 | 1) => {
                let mut dir = walk(root, &path, READ)?;
                let mut cursor = 0;
                loop {
                    let page = dir.entries(cursor).map_err(|_| ACCESS)?;
                    for e in page.entries.iter() {
                        let suffix = if e.kind == EntryKind::Directory { "/" } else { "" };
                        term.write(&format!("{}{suffix}\n", e.name)).map_err(|_| "Console unavailable")?;
                    }
                    if page.next == 0 {
                        break;
                    }
                    if page.next == cursor {
                        return Err("Listing interrupted");
                    }
                    cursor = page.next;
                }
            }
            ("cat" | "open", 1) | ("cp", 2) => {
                let (mut dir, name) = parent(root, &path, READ)?;
                let file = dir.open_file(name, READ).map_err(|_| READ_FAILED)?.file;
                if cmd == "open" {
                    manager::Client::from(Channel::new(Cap(session)))
                        .open(file, name, mime(name))
                        .map_err(|_| "No available app or launch grant")?;
                    return Ok(());
                }
                let mut src = File::from(Channel::owned(file));
                let stat = src.stat().map_err(|_| READ_FAILED)?.stat;
                if cmd == "cat" {
                    // Bound the work and scrollback of a single interactive read.
                    if stat.size > 64 * 1024 {
                        return Err("Use open for files over 64 KiB");
                    }
                    let mut bytes = Vec::new();
                    while bytes.len() < stat.size as usize {
                        let data =
                            src.read(bytes.len() as u64, (stat.size - bytes.len() as u64).min(CHUNK) as u32).map_err(|_| READ_FAILED)?.data;
                        if data.is_empty() {
                            return Err(READ_FAILED);
                        }
                        bytes.extend_from_slice(data);
                    }
                    let mut text = core::str::from_utf8(&bytes).map_err(|_| "Not UTF-8 text")?;
                    while !text.is_empty() {
                        let mut end = text.len().min(CHUNK as usize);
                        while !text.is_char_boundary(end) {
                            end -= 1
                        }
                        term.write(&text[..end]).map_err(|_| "Console unavailable")?;
                        text = &text[end..];
                    }
                } else {
                    let dest = self.resolve(&args[1])?;
                    let (mut dir, new) = parent(root, &dest, EDIT)?;
                    let created = dir.create_file(new).map_err(|_| "Cannot create copy. Choose an unused name.")?;
                    let mut dst = File::from(Channel::owned(created.file));
                    const FAIL: &str = "Incomplete copy. Check the destination. The source was not removed.";
                    let mut pos = 0;
                    while pos < stat.size {
                        let data = src.read(pos, (stat.size - pos).min(CHUNK) as u32).map_err(|_| FAIL)?.data;
                        if data.is_empty() {
                            return Err(FAIL);
                        }
                        let n = dst.write(pos, data).map_err(|_| FAIL)?.written;
                        if n == 0 {
                            return Err(FAIL);
                        }
                        pos += u64::from(n);
                    }
                    if src.stat().map_err(|_| FAIL)?.stat.generation != stat.generation {
                        return Err(FAIL);
                    }
                    dst.sync().map_err(|_| SYNC)?;
                    dir.sync().map_err(|_| SYNC)?;
                }
            }
            ("mv", 2) | ("rm", 1) => {
                let (mut dir, name) = parent(root, &path, EDIT)?;
                let dest = if cmd == "rm" {
                    if path[0] == "Trash" {
                        return Err("Already in Trash");
                    }
                    let mut home = walk(root, &[], EDIT)?;
                    if let Err(e) = home.create_dir("Trash")
                        && !matches!(e, silica_idl_rt::CallError::Error(directory::Error::AlreadyExists))
                    {
                        return Err("Trash unavailable");
                    }
                    alloc::vec![String::from("Trash"), String::from(name)]
                } else {
                    self.resolve(&args[1])?
                };
                let (mut dst, new) = parent(root, &dest, EDIT)?;
                let target = dst.restrict(4).map_err(|_| ACCESS)?.dir;
                dir.move_new(name, target, new).map_err(|_| "Cannot move. Check the source and choose an unused name.")?;
                dst.sync().map_err(|_| SYNC)?;
                if self.cwd.starts_with(&path) {
                    self.cwd.splice(..path.len(), dest);
                }
            }
            _ => return Err("Usage: ls [folder], cd [folder], cat/open/rm file, cp/mv source destination"),
        }
        Ok(())
    }
}
