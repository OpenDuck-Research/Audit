//! The only file Audit writes: accepted risks and last statuses.
//! Owner-only, written from the main thread, never from the locked scan thread.
#![allow(clippy::disallowed_methods)]

use audit_core::safefs::Fs;
use audit_core::saved::Saved;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
use std::{fs, io};

fn dir() -> Option<PathBuf> {
    let state = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
    let base = state
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    Some(base.join("audit"))
}

pub fn load(known: &[&str]) -> Saved {
    let Some(dir) = dir() else {
        return Saved::default();
    };
    let path = dir.join("state");
    match path.to_str().map(|p| Fs::new("/").read(p)) {
        Some(Ok(text)) => Saved::parse(&text, known),
        _ => Saved::default(),
    }
}

/// Best effort: a failed save must not break a scan.
pub fn save(saved: &Saved) {
    let Some(dir) = dir() else { return };
    let write = || -> io::Result<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        let tmp = dir.join("state.tmp");
        let _ = fs::remove_file(&tmp);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(saved.render().as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, dir.join("state"))
    };
    let _ = write();
}
