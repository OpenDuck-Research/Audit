use crate::report::{Category, Finding, Rule, Severity, Status, evaluate};
use crate::safefs::Fs;

const fn rule(
    id: &'static str,
    severity: Severity,
    title: &'static str,
    advice: &'static str,
) -> Rule {
    Rule::new(id, Category::Accounts, severity, title, advice)
}

static ONLY_ROOT: Rule = rule(
    "ACC-01",
    Severity::High,
    "Only root has user ID 0",
    "Find the extra account in /etc/passwd and remove it, or give it a normal ID.",
);
static AUTOLOGIN: Rule = rule(
    "ACC-03",
    Severity::Medium,
    "No automatic login",
    "Remove AutomaticLoginEnable from the GDM settings so a password is needed at start.",
);

fn fields(text: &str) -> impl Iterator<Item = (&str, &str, &str)> {
    text.lines().filter_map(|l| {
        let mut f = l.split(':');
        Some((f.next()?, f.next()?, f.next()?))
    })
}

fn root_only(text: &str) -> (Status, String) {
    let extra: Vec<_> = fields(text)
        .filter(|(n, _, id)| *id == "0" && *n != "root")
        .map(|f| f.0)
        .collect();
    if extra.is_empty() {
        (Status::Pass, "Only root".into())
    } else {
        (
            Status::Fail,
            format!("Also user ID 0: {}", extra.join(", ")),
        )
    }
}

static SHELLS: Rule = rule(
    "ACC-04",
    Severity::Medium,
    "System accounts cannot log in",
    "Set the shell of service accounts to /usr/sbin/nologin.",
);

fn system_logins(text: &str) -> (Status, String) {
    let interactive = |s: &str| {
        matches!(
            s.rsplit('/').next(),
            Some("bash" | "sh" | "zsh" | "fish" | "dash" | "ksh" | "csh" | "tcsh")
        )
    };
    let bad: Vec<_> = text
        .lines()
        .filter_map(|l| {
            let f: Vec<_> = l.split(':').collect();
            let (name, uid, shell) = (f.first()?, f.get(2)?.parse::<u32>().ok()?, f.get(6)?);
            (uid != 0 && uid < 1000 && interactive(shell)).then_some(*name)
        })
        .collect();
    if bad.is_empty() {
        (Status::Pass, "No service account has a login shell".into())
    } else {
        (Status::Warn, format!("Login shell: {}", bad.join(", ")))
    }
}

static HASHING: Rule = rule(
    "ACC-05",
    Severity::Medium,
    "Strong password hashing",
    "Set ENCRYPT_METHOD YESCRYPT in /etc/login.defs.",
);

fn hashing(text: &str) -> (Status, String) {
    let method = text.lines().rev().find_map(|l| {
        let mut w = l.split_whitespace();
        (w.next() == Some("ENCRYPT_METHOD"))
            .then(|| w.next())
            .flatten()
    });
    match method {
        Some(m @ ("YESCRYPT" | "SHA512")) => (Status::Pass, format!("Method is {m}")),
        Some(m @ "SHA256") => (Status::Warn, format!("Method is {m}")),
        Some(m) => (Status::Fail, format!("Method is {m}")),
        None => (Status::Unknown, "No ENCRYPT_METHOD setting".into()),
    }
}

fn autologin(text: &str) -> (Status, String) {
    let on = text.lines().any(|l| {
        l.split_once('=').is_some_and(|(key, value)| {
            key.trim().eq_ignore_ascii_case("AutomaticLoginEnable")
                && value
                    .split('#')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("true")
        })
    });
    if on {
        (Status::Fail, "Automatic login is on".into())
    } else {
        (Status::Pass, "Off".into())
    }
}

pub fn checks(fs: &Fs) -> Vec<Finding> {
    let gdm = if fs.stat("/etc/gdm/custom.conf").is_ok() {
        "/etc/gdm/custom.conf"
    } else {
        "/etc/gdm3/custom.conf"
    };
    vec![
        evaluate(fs, &ONLY_ROOT, "/etc/passwd", root_only),
        evaluate(fs, &SHELLS, "/etc/passwd", system_logins),
        evaluate(fs, &HASHING, "/etc/login.defs", hashing),
        evaluate(fs, &AUTOLOGIN, gdm, autologin),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashing_methods() {
        assert_eq!(hashing("ENCRYPT_METHOD YESCRYPT\n").0, Status::Pass);
        assert_eq!(hashing("ENCRYPT_METHOD SHA256\n").0, Status::Warn);
        assert_eq!(
            hashing("#ENCRYPT_METHOD SHA512\nENCRYPT_METHOD MD5\n").0,
            Status::Fail
        );
        assert_eq!(hashing("UMASK 022\n").0, Status::Unknown);
    }

    #[test]
    fn accounts() {
        let good = "root:x:0:0::/root:/bin/sh\ndaemon:*:1:1::/:/sbin/nologin\n";
        assert_eq!(root_only(good).0, Status::Pass);
        let bad = "root:x:0:0::/:/bin/sh\ntoor:x:0:0::/:/bin/sh\nbob::1000:1000::/:/bin/sh\n";
        assert_eq!(
            system_logins("sys:x:100:100::/:/bin/bash\n").0,
            Status::Warn
        );
        assert_eq!(
            system_logins("s:x:100:100::/:/sbin/nologin\nbob:x:1000:1000::/:/bin/bash\n").0,
            Status::Pass
        );
        assert_eq!(root_only(bad).0, Status::Fail);
    }

    #[test]
    fn automatic_login_whitespace_and_comments() {
        assert_eq!(
            autologin("[daemon]\nAutomaticLoginEnable = true # enabled\n").0,
            Status::Fail
        );
        assert_eq!(
            autologin("[daemon]\nAutomaticLoginEnable\t=\tfalse\n").0,
            Status::Pass
        );
    }
}
