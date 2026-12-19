//! Offline update signals. Whether updates are waiting cannot be known.

use crate::report::{Category, Finding, Rule, Severity, Status, evaluate, evaluate_dir};
use crate::safefs::Fs;
use std::time::{SystemTime, UNIX_EPOCH};

type Verdict = (Status, String);

static RECENT: Rule = Rule::new(
    "UPD-01",
    Category::Updates,
    Severity::Medium,
    "Packages changed in the last 14 days",
    "Install updates with your software centre.",
);
static SUPPORTED: Rule = Rule::new(
    "UPD-02",
    Category::Updates,
    Severity::High,
    "Distribution still supported",
    "Upgrade to a supported release.",
);

static AUTO: Rule = Rule::new(
    "UPD-03",
    Category::Updates,
    Severity::Medium,
    "Automatic updates on",
    "Enable unattended-upgrades (Debian, Ubuntu) or the dnf-automatic timer (Fedora).",
);

fn automatic(fs: &Fs) -> Finding {
    const APT: &str = "/etc/apt/apt.conf.d/20auto-upgrades";
    if fs.stat(APT).is_ok() {
        return evaluate(fs, &AUTO, APT, |t| {
            let on = t.lines().any(|l| {
                l.replace(' ', "")
                    .starts_with("APT::Periodic::Unattended-Upgrade\"1\"")
            });
            if on {
                (Status::Pass, "unattended-upgrades is on".into())
            } else {
                (Status::Warn, "unattended-upgrades is off".into())
            }
        });
    }
    evaluate_dir(
        fs,
        &AUTO,
        "/etc/systemd/system/timers.target.wants",
        |names| {
            if names
                .iter()
                .any(|n| n.starts_with("dnf-automatic") || n.starts_with("dnf5-automatic"))
            {
                (Status::Pass, "The automatic update timer is enabled".into())
            } else {
                (Status::Warn, "No automatic update setup found".into())
            }
        },
    )
}

const DAY: u64 = 86_400;

fn age(last: Option<SystemTime>, now: SystemTime) -> Verdict {
    let Some(days) = last
        .and_then(|t| now.duration_since(t).ok())
        .map(|d| d.as_secs() / DAY)
    else {
        return (Status::Unknown, "No usable package database date".into());
    };
    let status = match days {
        0..=14 => Status::Pass,
        15..=30 => Status::Warn,
        _ => Status::Fail,
    };
    (status, format!("Last package change {days} days ago"))
}

/// Days since 1970 to YYYY-MM-DD (proleptic Gregorian).
fn date(days: u64) -> String {
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

fn field<'a>(os: &'a str, key: &str) -> Option<&'a str> {
    let line = os
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))?;
    Some(line.trim_matches(|c| c == '"' || c == '\''))
}

/// Fedora states SUPPORT_END; Debian and Ubuntu ship distro-info tables.
fn support(fs: &Fs, os: &str, today: &str) -> Verdict {
    let from_table = || {
        let id = field(os, "ID").filter(|i| matches!(*i, "ubuntu" | "debian"))?;
        let series = field(os, "VERSION_CODENAME")?;
        let table = fs.read(&format!("/usr/share/distro-info/{id}.csv")).ok()?;
        let row = table
            .lines()
            .find(|l| l.split(',').nth(2) == Some(series))?;
        row.split(',').nth(5).map(str::to_owned)
    };
    let end = field(os, "SUPPORT_END")
        .map(str::to_owned)
        .or_else(from_table);
    match end.filter(|e| e.len() == 10) {
        Some(e) if e.as_str() > today => (Status::Pass, format!("Supported until {e}")),
        Some(e) => (Status::Fail, format!("Support ended {e}")),
        None => (Status::Unknown, "No support end date on this system".into()),
    }
}

pub fn checks(fs: &Fs, now: SystemTime) -> Vec<Finding> {
    // Ask for the rpm database first: Fedora can also carry a dpkg one.
    let (dir, files): (_, &[&str]) = if fs.modified("/usr/lib/sysimage/rpm/rpmdb.sqlite").is_ok() {
        (
            "/usr/lib/sysimage/rpm",
            &["rpmdb.sqlite", "rpmdb.sqlite-wal"],
        )
    } else {
        ("/var/lib/dpkg", &["status"])
    };
    let today = date(
        now.duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() / DAY),
    );
    vec![
        evaluate_dir(fs, &RECENT, dir, |_| {
            let newest = files
                .iter()
                .filter_map(|f| fs.modified(&format!("{dir}/{f}")).ok())
                .max();
            age(newest, now)
        }),
        evaluate(fs, &SUPPORTED, "/etc/os-release", |os| {
            support(fs, os, &today)
        }),
        automatic(fs),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn dates_and_ages() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(20_804), "2026-12-17");
        let now = UNIX_EPOCH + Duration::from_secs(100 * DAY);
        let ago = |d| age(Some(now - Duration::from_secs(d * DAY)), now).0;
        assert_eq!(
            [ago(14), ago(15), ago(31)],
            [Status::Pass, Status::Warn, Status::Fail]
        );
        assert_eq!(age(None, now).0, Status::Unknown);
    }
}
