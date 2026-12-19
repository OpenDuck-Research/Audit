//! Strict (hardened server) baseline.

use crate::report::{Category, Finding, Rule, Severity, Status, evaluate, evaluate_dir};
use crate::safefs::Fs;

const fn rule(
    id: &'static str,
    severity: Severity,
    title: &'static str,
    advice: &'static str,
) -> Rule {
    Rule {
        id,
        title,
        category: Category::Kernel,
        severity,
        advice,
    }
}

struct Sysctl {
    rule: Rule,
    path: &'static str,
    ok: fn(u64) -> bool,
}

macro_rules! sysctl {
    ($id:literal, $sev:ident, $path:literal, $ok:expr, $title:literal, $advice:literal) => {
        Sysctl {
            rule: rule($id, Severity::$sev, $title, $advice),
            path: concat!("/proc/sys/", $path),
            ok: $ok,
        }
    };
}

static SYSCTLS: &[Sysctl] = &[
    sysctl!(
        "KRN-01",
        High,
        "kernel/randomize_va_space",
        |v| v == 2,
        "Address space randomisation",
        "Set kernel.randomize_va_space=2."
    ),
    sysctl!(
        "KRN-02",
        Medium,
        "kernel/kptr_restrict",
        |v| v >= 2,
        "Kernel addresses hidden",
        "Set kernel.kptr_restrict=2."
    ),
    sysctl!(
        "KRN-03",
        Medium,
        "kernel/dmesg_restrict",
        |v| v == 1,
        "Kernel log restricted",
        "Set kernel.dmesg_restrict=1."
    ),
    sysctl!(
        "KRN-04",
        Medium,
        "kernel/yama/ptrace_scope",
        |v| v >= 2,
        "Process tracing restricted",
        "Set kernel.yama.ptrace_scope=2. Debuggers will need root."
    ),
    sysctl!(
        "KRN-05",
        High,
        "kernel/unprivileged_bpf_disabled",
        |v| v >= 1,
        "BPF limited to root",
        "Set kernel.unprivileged_bpf_disabled=1."
    ),
    sysctl!(
        "KRN-06",
        Medium,
        "kernel/kexec_load_disabled",
        |v| v == 1,
        "Kernel replacement blocked",
        "Set kernel.kexec_load_disabled=1. Crash dumps and fast reboot may stop."
    ),
    sysctl!(
        "KRN-07",
        Low,
        "kernel/sysrq",
        |v| v == 0,
        "Magic SysRq keys off",
        "Set kernel.sysrq=0. You lose emergency keyboard commands."
    ),
    sysctl!(
        "KRN-08",
        Medium,
        "kernel/perf_event_paranoid",
        |v| v >= 2,
        "Performance events restricted",
        "Set kernel.perf_event_paranoid=2 or higher."
    ),
    sysctl!(
        "KRN-16",
        Medium,
        "vm/mmap_min_addr",
        |v| v >= 65536,
        "Low memory addresses protected",
        "Set vm.mmap_min_addr=65536."
    ),
    sysctl!(
        "KRN-17",
        Low,
        "dev/tty/ldisc_autoload",
        |v| v == 0,
        "Terminal drivers not auto-loaded",
        "Set dev.tty.ldisc_autoload=0."
    ),
    sysctl!(
        "KRN-18",
        Low,
        "vm/unprivileged_userfaultfd",
        |v| v == 0,
        "Userfaultfd limited to root",
        "Set vm.unprivileged_userfaultfd=0."
    ),
    sysctl!(
        "KRN-19",
        Low,
        "kernel/io_uring_disabled",
        |v| v >= 1,
        "io_uring restricted",
        "Set kernel.io_uring_disabled=2, or 1 if some programs need it."
    ),
    sysctl!(
        "KRN-21",
        Low,
        "kernel/ctrl-alt-del",
        |v| v == 0,
        "Ctrl-Alt-Del does not reboot",
        "Set kernel.ctrl-alt-del=0."
    ),
    sysctl!(
        "KRN-22",
        Low,
        "kernel/bpf_stats_enabled",
        |v| v == 0,
        "BPF statistics off",
        "Set kernel.bpf_stats_enabled=0."
    ),
];

static CMDLINE: Rule = rule(
    "KRN-20",
    Severity::High,
    "No protections switched off at boot",
    "Remove the option from the boot loader settings and reboot.",
);
const WEAKENING: [&str; 7] = [
    "mitigations=off",
    "nokaslr",
    "norandmaps",
    "nosmep",
    "nosmap",
    "pti=off",
    "spectre_v2=off",
];

fn boot_flags(text: &str, bad: &[&str]) -> (Status, String) {
    let found: Vec<_> = text
        .split_whitespace()
        .filter(|w| bad.contains(w))
        .collect();
    if found.is_empty() {
        (Status::Pass, "No weakening option".into())
    } else {
        (Status::Fail, format!("Boot options: {}", found.join(" ")))
    }
}

static IOMMU_BOOT: Rule = rule(
    "KRN-23",
    Severity::Medium,
    "IOMMU not switched off at boot",
    "Remove iommu=off from the boot loader settings.",
);
static RESCUE_BOOT: Rule = rule(
    "KRN-24",
    Severity::High,
    "Boot does not skip the login",
    "Remove single, emergency or init= options from the boot loader settings.",
);
static MAC_BOOT: Rule = rule(
    "KRN-25",
    Severity::High,
    "Access control not switched off at boot",
    "Remove selinux=0, apparmor=0 or enforcing=0 from the boot loader settings.",
);

static MODSIG: Rule = rule(
    "KRN-11",
    Severity::Medium,
    "Only signed modules load",
    "Boot with module.sig_enforce=1. Unsigned drivers will stop loading.",
);
static LOCKDOWN: Rule = rule(
    "KRN-12",
    Severity::Medium,
    "Kernel lockdown",
    "Boot with lockdown=confidentiality. Hibernation and some tools will stop.",
);
static TAINT: Rule = rule(
    "KRN-13",
    Severity::Low,
    "Kernel not tainted",
    "Look in the kernel log for the cause, such as a third-party driver or a crash.",
);
static MAC: Rule = rule(
    "KRN-14",
    Severity::High,
    "Mandatory access control",
    "Enable SELinux in enforcing mode, or AppArmor.",
);
static CPU: Rule = rule(
    "KRN-15",
    Severity::High,
    "CPU flaws mitigated",
    "Update the kernel and firmware. 'SMT vulnerable' needs hyper-threading off (boot with nosmt).",
);

const CPU_DIR: &str = "/sys/devices/system/cpu/vulnerabilities";

pub(crate) fn number(text: &str, ok: fn(u64) -> bool) -> (Status, String) {
    match text.trim().parse::<i64>() {
        Ok(v) if u64::try_from(v).is_ok_and(ok) => (Status::Pass, format!("Value is {v}")),
        Ok(v) => (Status::Fail, format!("Value is {v}")),
        Err(_) => (Status::Unknown, "Unexpected value".into()),
    }
}

pub fn checks(fs: &Fs) -> Vec<Finding> {
    let mut out: Vec<Finding> = SYSCTLS
        .iter()
        .map(|s| evaluate(fs, &s.rule, s.path, |t| number(t, s.ok)))
        .collect();

    out.push(evaluate(
        fs,
        &MODSIG,
        "/sys/module/module/parameters/sig_enforce",
        |t| {
            let status = match t.trim() {
                "Y" => Status::Pass,
                "N" => Status::Fail,
                _ => Status::Unknown,
            };
            (status, format!("sig_enforce is {t}"))
        },
    ));
    out.push(evaluate(
        fs,
        &LOCKDOWN,
        "/sys/kernel/security/lockdown",
        |t| {
            let active = t.split_whitespace().find(|w| w.starts_with('['));
            let status = match active {
                Some("[confidentiality]") => Status::Pass,
                Some("[integrity]") => Status::Warn,
                Some("[none]") => Status::Fail,
                _ => Status::Unknown,
            };
            (status, t.to_owned())
        },
    ));
    out.push(evaluate(fs, &TAINT, "/proc/sys/kernel/tainted", |t| {
        let (status, seen) = number(t, |v| v == 0);
        let status = if status == Status::Fail {
            Status::Warn
        } else {
            status
        };
        (status, seen)
    }));
    out.push(access_control(fs));
    out.push(evaluate(fs, &CMDLINE, "/proc/cmdline", |t| {
        boot_flags(t, &WEAKENING)
    }));
    out.push(evaluate(fs, &IOMMU_BOOT, "/proc/cmdline", |t| {
        boot_flags(t, &["iommu=off", "intel_iommu=off", "amd_iommu=off"])
    }));
    out.push(evaluate(fs, &RESCUE_BOOT, "/proc/cmdline", |t| {
        boot_flags(
            t,
            &[
                "single",
                "emergency",
                "rd.break",
                "init=/bin/sh",
                "init=/bin/bash",
                "systemd.unit=rescue.target",
                "systemd.unit=emergency.target",
            ],
        )
    }));
    out.push(evaluate(fs, &MAC_BOOT, "/proc/cmdline", |t| {
        boot_flags(t, &["selinux=0", "apparmor=0", "enforcing=0"])
    }));
    out.push(cpu_flaws(fs));
    out
}

fn access_control(fs: &Fs) -> Finding {
    const LSM: &str = "/sys/kernel/security/lsm";
    let active = fs.read(LSM).unwrap_or_default();
    if active.trim().split(',').any(|m| m == "selinux") {
        return evaluate(fs, &MAC, "/sys/fs/selinux/enforce", |t| match t.trim() {
            "1" => (Status::Pass, "SELinux is enforcing".into()),
            "0" => (Status::Fail, "SELinux is permissive".into()),
            _ => (Status::Unknown, "Unexpected value".into()),
        });
    }
    evaluate(fs, &MAC, LSM, |t| {
        let status = if t.trim().split(',').any(|m| m == "apparmor") {
            Status::Pass
        } else {
            Status::Fail
        };
        (status, format!("Active modules: {t}"))
    })
}

fn cpu_flaws(fs: &Fs) -> Finding {
    evaluate_dir(fs, &CPU, CPU_DIR, |names| {
        let mut bad = Vec::new();
        let mut unsure = names.is_empty();
        for name in names {
            match fs.read(&format!("{CPU_DIR}/{name}")) {
                Ok(t) if t.to_lowercase().contains("vulnerable") => bad.push(name.as_str()),
                Ok(t) if t.starts_with("Not affected") || t.contains("Mitigation") => {}
                _ => unsure = true,
            }
        }
        if !bad.is_empty() {
            (Status::Fail, format!("Exposed: {}", bad.join(", ")))
        } else if unsure {
            (
                Status::Unknown,
                "Some CPU reports could not be judged".into(),
            )
        } else {
            (Status::Pass, format!("{} flaws covered", names.len()))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_options_are_judged() {
        assert_eq!(boot_flags("quiet splash", &WEAKENING).0, Status::Pass);
        assert_eq!(
            boot_flags("ro mitigations=off quiet", &WEAKENING).0,
            Status::Fail
        );
    }
}
