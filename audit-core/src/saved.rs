//! What Audit remembers between runs: accepted risks and last statuses. No text from the system.

use crate::report::{Finding, Status};
use std::collections::{BTreeMap, BTreeSet};

const MAX_BYTES: usize = 64 * 1024;

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Saved {
    pub accepted: BTreeSet<String>,
    last: BTreeMap<String, Status>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Changes {
    pub fixed: usize,
    pub worse: usize,
}

const fn letter(s: Status) -> char {
    match s {
        Status::Pass => 'P',
        Status::Warn => 'W',
        Status::Fail => 'F',
        Status::Unknown => 'U',
    }
}

fn status(c: &str) -> Option<Status> {
    [Status::Pass, Status::Warn, Status::Fail, Status::Unknown]
        .into_iter()
        .find(|s| c.chars().eq([letter(*s)]))
}

const fn open(s: Status) -> bool {
    matches!(s, Status::Warn | Status::Fail)
}

impl Saved {
    /// Lines for unknown rules or bad values are dropped, so edits cannot inject anything.
    pub fn parse(text: &str, known: &[&str]) -> Self {
        let mut saved = Self::default();
        if text.len() > MAX_BYTES {
            return saved;
        }
        for line in text.lines() {
            let w: Vec<_> = line.split(' ').collect();
            match w.as_slice() {
                ["accepted", id] if known.contains(id) => {
                    saved.accepted.insert((*id).to_owned());
                }
                ["last", id, c] if known.contains(id) => {
                    if let Some(s) = status(c) {
                        saved.last.insert((*id).to_owned(), s);
                    }
                }
                _ => {}
            }
        }
        saved
    }

    pub fn render(&self) -> String {
        let mut out = String::from("audit-state 1\n");
        for id in &self.accepted {
            out += &format!("accepted {id}\n");
        }
        for (id, s) in &self.last {
            out += &format!("last {id} {}\n", letter(*s));
        }
        out
    }

    /// Compares with the previous scan, then remembers this one. `None` on the first scan.
    pub fn record(&mut self, found: &[Finding]) -> Option<Changes> {
        // A risk that is fixed no longer needs accepting.
        self.accepted.retain(|id| {
            !found
                .iter()
                .any(|f| f.rule.id == id && f.status == Status::Pass)
        });
        let first = self.last.is_empty();
        let mut changes = Changes { fixed: 0, worse: 0 };
        for f in found {
            let before = self.last.get(f.rule.id).copied();
            changes.fixed += usize::from(before.is_some_and(open) && f.status == Status::Pass);
            changes.worse += usize::from(open(f.status) && !before.is_some_and(open));
        }
        self.last = found
            .iter()
            .map(|f| (f.rule.id.to_owned(), f.status))
            .collect();
        (!first).then_some(changes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tampering() {
        let mut saved = Saved::default();
        saved.accepted.insert("KRN-01".into());
        saved.last.insert("KRN-01".into(), Status::Fail);
        let text = saved.render();
        assert_eq!(Saved::parse(&text, &["KRN-01"]), saved);
        let hostile = "accepted <b>x</b>\naccepted KRN-01\nlast KRN-01 X\nlast NOPE F\n";
        let got = Saved::parse(hostile, &["KRN-01"]);
        assert_eq!((got.accepted.len(), got.last.len()), (1, 0));
        assert_eq!(
            Saved::parse(&"a".repeat(MAX_BYTES + 1), &[]),
            Saved::default()
        );
    }
}
