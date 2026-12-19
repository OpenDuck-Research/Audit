use crate::kernel::number;
use crate::report::{Category, Finding, Rule, Severity, Status, evaluate, evaluate_stat};
use crate::safefs::Fs;

const fn rule(id: &'static str, title: &'static str, advice: &'static str) -> Rule {
    Rule::new(id, Category::Filesystem, Severity::Medium, title, advice)
}

type Sysctl = (Rule, &'static str, fn(u64) -> bool);

static SYSCTLS: [Sysctl; 5] = [
    (
        rule(
            "FS-01",
            "Symlink protection",
            "Set fs.protected_symlinks=1.",
        ),
        "/proc/sys/fs/protected_symlinks",
        |v| v == 1,
    ),
    (
        rule(
            "FS-02",
            "Hardlink protection",
            "Set fs.protected_hardlinks=1.",
        ),
        "/proc/sys/fs/protected_hardlinks",
        |v| v == 1,
    ),
    (
        rule("FS-03", "FIFO protection", "Set fs.protected_fifos=2."),
        "/proc/sys/fs/protected_fifos",
        |v| v == 2,
    ),
    (
        rule(
            "FS-04",
            "Regular file protection",
            "Set fs.protected_regular=2.",
        ),
        "/proc/sys/fs/protected_regular",
        |v| v == 2,
    ),
    (
        rule(
            "FS-05",
            "No core dumps from privileged programs",
            "Set fs.suid_dumpable=0.",
        ),
        "/proc/sys/fs/suid_dumpable",
        |v| v == 0,
    ),
];

static PERMISSIONS: [(Rule, &str, u32); 20] = [
    (
        rule(
            "FS-10",
            "Password hashes protected",
            "chmod 640 (or less) and chown root.",
        ),
        "/etc/shadow",
        0o640,
    ),
    (
        rule(
            "FS-11",
            "Group passwords protected",
            "chmod 640 (or less) and chown root.",
        ),
        "/etc/gshadow",
        0o640,
    ),
    (
        rule(
            "FS-12",
            "User list not writable",
            "chmod 644 and chown root.",
        ),
        "/etc/passwd",
        0o644,
    ),
    (
        rule(
            "FS-13",
            "Group list not writable",
            "chmod 644 and chown root.",
        ),
        "/etc/group",
        0o644,
    ),
    (
        rule("FS-14", "Sudo rules protected", "chmod 440 and chown root."),
        "/etc/sudoers",
        0o440,
    ),
    (
        rule(
            "FS-15",
            "SSH server settings private",
            "chmod 600 and chown root.",
        ),
        "/etc/ssh/sshd_config",
        0o600,
    ),
    (
        rule(
            "FS-16",
            "System schedule private",
            "chmod 600 and chown root.",
        ),
        "/etc/crontab",
        0o600,
    ),
    (
        rule(
            "FS-17",
            "Mount table not writable by others",
            "chmod 644 and chown root.",
        ),
        "/etc/fstab",
        0o644,
    ),
    (
        rule(
            "FS-18",
            "Hosts file not writable by others",
            "chmod 644 and chown root.",
        ),
        "/etc/hosts",
        0o644,
    ),
    (
        rule(
            "FS-19",
            "Scheduled jobs folder not writable by others",
            "chmod 755 and chown root.",
        ),
        "/etc/cron.d",
        0o755,
    ),
    (
        rule(
            "FS-24",
            "/boot not writable by others",
            "chmod 755 and chown root.",
        ),
        "/boot",
        0o755,
    ),
    (
        rule(
            "FS-25",
            "Login scripts not writable by others",
            "chmod 644 and chown root.",
        ),
        "/etc/profile",
        0o644,
    ),
    (
        rule(
            "FS-26",
            "Login rules folder not writable by others",
            "chmod 755 and chown root.",
        ),
        "/etc/pam.d",
        0o755,
    ),
    (
        rule(
            "FS-27",
            "Security settings folder not writable by others",
            "chmod 755 and chown root.",
        ),
        "/etc/security",
        0o755,
    ),
    (
        rule(
            "FS-28",
            "Kernel settings folder not writable by others",
            "chmod 755 and chown root.",
        ),
        "/etc/sysctl.d",
        0o755,
    ),
    (
        rule(
            "FS-29",
            "SSH folder not writable by others",
            "chmod 755 and chown root.",
        ),
        "/etc/ssh",
        0o755,
    ),
    (
        rule(
            "FS-30",
            "Service settings folder not writable by others",
            "chmod 755 and chown root.",
        ),
        "/etc/systemd/system",
        0o755,
    ),
    (
        rule(
            "FS-31",
            "Program folder /usr/bin not writable by others",
            "chmod 755 and chown root.",
        ),
        "/usr/bin",
        0o755,
    ),
    (
        rule(
            "FS-32",
            "Library folder /usr/lib not writable by others",
            "chmod 755 and chown root.",
        ),
        "/usr/lib",
        0o755,
    ),
    (
        rule(
            "FS-33",
            "Login scripts folder not writable by others",
            "chmod 755 and chown root.",
        ),
        "/etc/profile.d",
        0o755,
    ),
];

static MOUNTS: [(Rule, &str, &[&str]); 3] = [
    (
        rule(
            "FS-20",
            "/tmp restricted",
            "Mount /tmp with nosuid,nodev,noexec.",
        ),
        "/tmp",
        &["nosuid", "nodev", "noexec"],
    ),
    (
        rule(
            "FS-21",
            "/dev/shm restricted",
            "Mount /dev/shm with nosuid,nodev,noexec.",
        ),
        "/dev/shm",
        &["nosuid", "nodev", "noexec"],
    ),
    (
        rule(
            "FS-22",
            "/home restricted",
            "Put /home on its own mount with nosuid,nodev.",
        ),
        "/home",
        &["nosuid", "nodev"],
    ),
];

static STICKY: Rule = rule(
    "FS-23",
    "/tmp protects other users' files",
    "Run: sudo chmod 1777 /tmp",
);

fn sticky(mode: u32, _uid: u32) -> (Status, String) {
    let status = if mode & 0o1000 != 0 {
        Status::Pass
    } else {
        Status::Fail
    };
    (status, format!("Mode {mode:o}"))
}

fn permission(mode: u32, uid: u32, max: u32) -> (Status, String) {
    let status = if mode & !max == 0 && uid == 0 {
        Status::Pass
    } else {
        Status::Fail
    };
    (status, format!("Mode {mode:o}, owner {uid}"))
}

fn mounted(table: &str, point: &str, needed: &[&str]) -> (Status, String) {
    let options = table.lines().rev().find_map(|line| {
        let mut f = line.split_whitespace().skip(4);
        (f.next() == Some(point)).then(|| f.next()).flatten()
    });
    let Some(options) = options else {
        return (Status::Fail, "Not a separate mount".into());
    };
    let missing: Vec<_> = needed
        .iter()
        .filter(|n| !options.split(',').any(|o| o == **n))
        .copied()
        .collect();
    if missing.is_empty() {
        (Status::Pass, format!("Options: {options}"))
    } else {
        (Status::Fail, format!("Missing: {}", missing.join(", ")))
    }
}

pub fn checks(fs: &Fs) -> Vec<Finding> {
    let sysctls = SYSCTLS
        .iter()
        .map(|(rule, path, ok)| evaluate(fs, rule, path, |t| number(t, *ok)));
    let permissions = PERMISSIONS.iter().map(|(rule, path, max)| {
        evaluate_stat(fs, rule, path, |mode, uid| permission(mode, uid, *max))
    });
    let mounts = MOUNTS.iter().map(|(rule, point, needed)| {
        evaluate(fs, rule, "/proc/self/mountinfo", |t| {
            mounted(t, point, needed)
        })
    });
    let sticky = [evaluate_stat(fs, &STICKY, "/tmp", sticky)];
    sysctls
        .chain(permissions)
        .chain(mounts)
        .chain(sticky)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permissions() {
        assert_eq!(permission(0o640, 0, 0o640).0, Status::Pass);
        assert_eq!(permission(0o000, 0, 0o640).0, Status::Pass);
        assert_eq!(permission(0o644, 0, 0o640).0, Status::Fail);
        assert_eq!(permission(0o640, 1000, 0o640).0, Status::Fail);
    }

    #[test]
    fn sticky_bit() {
        assert_eq!(sticky(0o1777, 0).0, Status::Pass);
        assert_eq!(sticky(0o777, 0).0, Status::Fail);
    }

    #[test]
    fn mounts() {
        let table = "1 0 0:1 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n";
        assert_eq!(mounted(table, "/tmp", &["nosuid"]).0, Status::Pass);
        assert_eq!(mounted(table, "/tmp", &["noexec"]).0, Status::Fail);
        assert_eq!(mounted(table, "/home", &["nodev"]).0, Status::Fail);
    }
}
