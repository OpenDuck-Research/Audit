//! Detects dm-crypt. Cipher and key strength need root, so they are not judged.

use crate::report::{Category, Finding, Rule, Severity, Status, evaluate};
use crate::safefs::Fs;

const MOUNTS: &str = "/proc/self/mountinfo";

const fn rule(id: &'static str, title: &'static str, advice: &'static str) -> Rule {
    Rule::new(id, Category::Disk, Severity::High, title, advice)
}

static ROOT: Rule = rule(
    "DSK-01",
    "System disk encrypted",
    "Encryption is usually chosen at install time. Back up, then reinstall with it on.",
);
static HOME: Rule = rule(
    "DSK-02",
    "Home folder disk encrypted",
    "Back up, then move /home to an encrypted volume.",
);
static SWAP: Rule = rule(
    "DSK-03",
    "Swap encrypted",
    "Use encrypted swap or zram, so memory is not written to disk in the clear.",
);

/// `None` means it could not be determined.
fn encrypted(fs: &Fs, name: &str, depth: u8) -> Option<bool> {
    let dir = format!("/sys/class/block/{name}");
    fs.list(&dir).ok()?;
    if fs
        .read(&format!("{dir}/dm/uuid"))
        .is_ok_and(|u| u.starts_with("CRYPT-LUKS") || u.starts_with("CRYPT-PLAIN"))
    {
        return Some(true);
    }
    let below = fs.list(&format!("{dir}/slaves")).unwrap_or_default();
    if below.is_empty() {
        return Some(false);
    }
    let depth = depth.checked_sub(1)?;
    below
        .iter()
        .try_fold(true, |all, b| Some(all & encrypted(fs, b, depth)?))
}

fn device(fs: &Fs, source: &str) -> Option<bool> {
    let path = source.strip_prefix("/dev/")?;
    let name = match path.strip_prefix("mapper/") {
        Some(mapper) => fs.list("/sys/class/block").ok()?.into_iter().find(|b| {
            fs.read(&format!("/sys/class/block/{b}/dm/name"))
                .is_ok_and(|n| n.trim() == mapper)
        })?,
        None => path.to_owned(),
    };
    encrypted(fs, &name, 8)
}

/// Source device of the mount that holds `path`.
fn source<'a>(table: &'a str, path: &str) -> Option<&'a str> {
    table
        .lines()
        .filter_map(|line| {
            let (left, right) = line.split_once(" - ")?;
            let point = left.split_whitespace().nth(4)?;
            let source = right.split_whitespace().nth(1)?;
            std::path::Path::new(path)
                .starts_with(point)
                .then_some((point.len(), source))
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, source)| source)
}

fn verdict(result: Option<bool>) -> (Status, String) {
    match result {
        Some(true) => (Status::Pass, "Encrypted with dm-crypt".into()),
        Some(false) => (Status::Fail, "No dm-crypt layer found".into()),
        None => (Status::Unknown, "Storage layout not recognised".into()),
    }
}

fn swap(fs: &Fs, list: &str) -> Option<bool> {
    list.lines().skip(1).try_fold(true, |all, line| {
        let mut f = line.split_whitespace();
        let (path, kind) = (f.next()?, f.next()?);
        let safe = if path.starts_with("/dev/zram") {
            true
        } else if kind == "file" {
            device(fs, source(&fs.read(MOUNTS).ok()?, path)?)?
        } else {
            device(fs, path)?
        };
        Some(all & safe)
    })
}

pub fn checks(fs: &Fs) -> Vec<Finding> {
    let mount = |rule, path| {
        evaluate(fs, rule, MOUNTS, |t| {
            verdict(source(t, path).and_then(|s| device(fs, s)))
        })
    };
    vec![
        mount(&ROOT, "/"),
        mount(&HOME, "/home"),
        evaluate(fs, &SWAP, "/proc/swaps", |t| match swap(fs, t) {
            Some(true) => (Status::Pass, "No unencrypted swap".into()),
            other => verdict(other),
        }),
    ]
}
