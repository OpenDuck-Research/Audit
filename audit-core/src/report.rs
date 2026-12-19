use crate::safefs::{Fs, ReadError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Kernel,
    Network,
    Filesystem,
    Firewall,
    CameraMic,
    Device,
    Updates,
    Disk,
    Privacy,
    Apps,
    Accounts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Warn,
    Fail,
    Unknown,
}

pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    pub category: Category,
    pub severity: Severity,
    pub advice: &'static str,
}

#[allow(clippy::manual_non_exhaustive)]
pub struct Finding {
    pub rule: &'static Rule,
    pub status: Status,
    pub location: &'static str,
    pub observed: String,
    // Private, so other modules cannot build a finding by hand.
    #[allow(dead_code)]
    sealed: (),
}

impl Rule {
    pub const fn new(
        id: &'static str,
        category: Category,
        severity: Severity,
        title: &'static str,
        advice: &'static str,
    ) -> Self {
        Self {
            id,
            title,
            category,
            severity,
            advice,
        }
    }
}

/// Like `evaluate`, for a check that judges permissions and owner.
pub fn evaluate_stat(
    fs: &Fs,
    rule: &'static Rule,
    location: &'static str,
    judge: impl FnOnce(u32, u32) -> (Status, String),
) -> Finding {
    let (status, observed) = match fs.stat(location) {
        Ok((mode, uid)) => judge(mode, uid),
        Err(e) => (Status::Unknown, reason(e).to_owned()),
    };
    Finding {
        rule,
        status,
        location,
        observed: clean(&observed),
        sealed: (),
    }
}

/// The only way to build a finding: it can pass only on a value that was read.
pub fn evaluate(
    fs: &Fs,
    rule: &'static Rule,
    location: &'static str,
    judge: impl FnOnce(&str) -> (Status, String),
) -> Finding {
    let (status, observed) = match fs.read(location) {
        Ok(text) => judge(&text),
        Err(e) => (Status::Unknown, reason(e).to_owned()),
    };
    Finding {
        rule,
        status,
        location,
        observed: clean(&observed),
        sealed: (),
    }
}

/// Like `evaluate`, for a check that judges the entries of a directory.
pub fn evaluate_dir(
    fs: &Fs,
    rule: &'static Rule,
    location: &'static str,
    judge: impl FnOnce(&[String]) -> (Status, String),
) -> Finding {
    let (status, observed) = match fs.list(location) {
        Ok(names) => judge(&names),
        Err(e) => (Status::Unknown, reason(e).to_owned()),
    };
    Finding {
        rule,
        status,
        location,
        observed: clean(&observed),
        sealed: (),
    }
}

fn reason(e: ReadError) -> &'static str {
    match e {
        ReadError::NotFound => "Not present on this system",
        ReadError::Denied => "Reading this needs more permission",
        ReadError::Hidden => "Flatpak hides this. The native install can check it.",
        _ => "Could not be read safely",
    }
}

// System text is untrusted: drop control and direction characters, cap length.
fn clean(text: &str) -> String {
    let hidden = |c: &char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
    };
    text.trim()
        .chars()
        .filter(|c| !hidden(c))
        .take(200)
        .collect()
}

const CRITICAL_CAP: u8 = 40;

/// 0 to 100, weighted by severity; a failed High check caps it.
/// `None` when nothing could be checked.
pub fn score<'a>(findings: impl IntoIterator<Item = &'a Finding>) -> Option<u8> {
    let (mut earned, mut total, mut critical) = (0u64, 0u64, false);
    for f in findings {
        let weight = match f.rule.severity {
            Severity::Low => 1,
            Severity::Medium => 3,
            Severity::High => 6,
        };
        let points = match f.status {
            Status::Pass => 2,
            Status::Warn => 1,
            Status::Fail => 0,
            Status::Unknown => continue,
        };
        critical |= f.status == Status::Fail && f.rule.severity == Severity::High;
        earned += weight * points;
        total += weight * 2;
    }
    let score = u8::try_from((earned * 100).checked_div(total)?).ok()?;
    Some(if critical {
        score.min(CRITICAL_CAP)
    } else {
        score
    })
}
