use std::fs::{self, File, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

pub struct Scratch {
    dir: PathBuf,
    next: u64,
    _held: File,
}

pub struct Tmp(PathBuf);

fn emptied(dir: &Path) -> io::Result<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => fs::create_dir(dir),
    }
}

impl Scratch {
    pub fn take(root: &Path) -> io::Result<Self> {
        fs::create_dir_all(root)?;
        for n in 0_u64.. {
            let held = File::options().create(true).truncate(false).write(true).open(root.join(format!("{n}.lock")))?;
            match held.try_lock() {
                Ok(()) => {
                    let dir = root.join(n.to_string());
                    emptied(&dir)?;
                    return Ok(Self { dir, next: 0, _held: held });
                }
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(e)) => return Err(e),
            }
        }
        Err(io::ErrorKind::StorageFull.into())
    }

    pub fn fresh(&mut self) -> io::Result<Tmp> {
        let dir = self.dir.join(self.next.to_string());
        self.next += 1;
        fs::create_dir(&dir)?;
        Ok(Tmp(dir))
    }
}

impl Tmp {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_program_sees_what_another_left_or_leaves() {
        let root = std::env::temp_dir().join(format!("silica-workbench-{}", std::process::id()));
        let mut first = Scratch::take(&root).unwrap();
        let mut second = Scratch::take(&root).unwrap();
        let (a, b, c) = (first.fresh().unwrap(), first.fresh().unwrap(), second.fresh().unwrap());
        let mut all = [a.path(), b.path(), c.path()];
        all.sort_unstable();
        assert!(all.windows(2).all(|two| two[0] != two[1]) && all.iter().all(|dir| dir.is_dir()), "{all:?}");
        fs::write(a.path().join("left"), "by a program").unwrap();
        let (of_a, of_c) = (a.path().to_path_buf(), c.path().to_path_buf());
        drop(a);
        assert!(!of_a.exists() && of_c.is_dir());

        fs::write(b.path().join("left"), "when the window went").unwrap();
        let of_b = b.path().to_path_buf();
        std::mem::forget(b);
        drop(first);
        let mut third = Scratch::take(&root).unwrap();
        assert!(!of_b.exists() && of_c.is_dir());
        assert_eq!(third.fresh().unwrap().path(), of_a);
        drop((second, c, third));
        fs::remove_dir_all(&root).unwrap();
    }
}
