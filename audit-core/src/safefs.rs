use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

const MAX_BYTES: u64 = 1024 * 1024;
const MAX_ENTRIES: usize = 4096;
const MAX_LINKS: u32 = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    NotFound,
    Denied,
    NotRegular,
    TooLarge,
    NotText,
    LinkLoop,
    Hidden,
    Io(io::ErrorKind),
}

impl From<io::Error> for ReadError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::NotFound => Self::NotFound,
            io::ErrorKind::PermissionDenied => Self::Denied,
            kind => Self::Io(kind),
        }
    }
}

/// Read-only view of a filesystem tree. Symlinks never resolve outside `root`.
pub struct Fs {
    root: PathBuf,
    sandboxed: bool,
}

impl Fs {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let sandboxed = root.join(".flatpak-info").exists();
        Self { root, sandboxed }
    }

    /// Inside Flatpak most paths describe the sandbox, not the computer: read the
    /// host's `/etc` and `/usr` from `/run/host` and refuse the rest.
    fn base(&self, path: &str) -> Result<PathBuf, ReadError> {
        let path = Path::new(path);
        let under = |dirs: &[&str]| dirs.iter().any(|d| path.starts_with(d));
        if !self.sandboxed {
            Ok(self.root.clone())
        } else if under(&["/etc", "/usr"]) {
            Ok(self.root.join("run/host"))
        } else if under(&[
            "/sys/class",
            "/sys/devices",
            "/sys/block",
            "/sys/dev",
            "/proc/self/status",
        ]) || (under(&["/proc/sys"]) && !under(&["/proc/sys/net"]))
        {
            Ok(self.root.clone())
        } else {
            Err(ReadError::Hidden)
        }
    }

    fn resolve(&self, path: &str) -> Result<PathBuf, ReadError> {
        let mut todo = parts(Path::new(path));
        let mut done = PathBuf::new();
        let mut links = 0;
        let base = self.base(path)?;
        while let Some(part) = todo.pop_front() {
            if part == ".." {
                done.pop();
                continue;
            }
            let full = base.join(&done).join(&part);
            if !fs::symlink_metadata(&full)?.is_symlink() {
                done.push(part);
                continue;
            }
            links += 1;
            if links > MAX_LINKS {
                return Err(ReadError::LinkLoop);
            }
            let target = fs::read_link(&full)?;
            if target.is_absolute() {
                done.clear();
            }
            for p in parts(&target).into_iter().rev() {
                todo.push_front(p);
            }
        }
        Ok(base.join(done))
    }

    /// Sorted entry names of a directory.
    pub fn list(&self, path: &str) -> Result<Vec<String>, ReadError> {
        let mut names = Vec::new();
        for entry in fs::read_dir(self.resolve(path)?)? {
            let name = entry?.file_name().into_string();
            names.push(name.map_err(|_| ReadError::NotText)?);
            if names.len() > MAX_ENTRIES {
                return Err(ReadError::TooLarge);
            }
        }
        names.sort();
        Ok(names)
    }

    /// Permission bits and owner. Works on files that cannot be opened.
    pub fn stat(&self, path: &str) -> Result<(u32, u32), ReadError> {
        let meta = fs::symlink_metadata(self.resolve(path)?)?;
        Ok((meta.mode() & 0o7777, meta.uid()))
    }

    pub fn modified(&self, path: &str) -> Result<SystemTime, ReadError> {
        Ok(fs::symlink_metadata(self.resolve(path)?)?.modified()?)
    }

    pub fn read(&self, path: &str) -> Result<String, ReadError> {
        // O_NONBLOCK stops a FIFO from hanging the scan.
        let target = self.resolve(path)?;
        // Check the type before opening: opening a device or socket can have side effects.
        if !fs::symlink_metadata(&target)?.is_file() {
            return Err(ReadError::NotRegular);
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY)
            .open(&target)?;
        if !file.metadata()?.is_file() {
            return Err(ReadError::NotRegular);
        }
        // procfs and sysfs report size 0, so the limit applies while reading.
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(ReadError::TooLarge);
        }
        String::from_utf8(bytes).map_err(|_| ReadError::NotText)
    }
}

fn parts(path: &Path) -> VecDeque<OsString> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p.to_os_string()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect()
}
