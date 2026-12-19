use crate::report::{Category, Finding, Rule, Severity, Status, evaluate, evaluate_dir};
use crate::safefs::Fs;

const fn rule(id: &'static str, title: &'static str, advice: &'static str) -> Rule {
    Rule {
        id,
        title,
        category: Category::Device,
        severity: Severity::High,
        advice,
    }
}

static SECURE_BOOT: Rule = rule(
    "DEV-01",
    "Secure Boot",
    "Turn on Secure Boot in firmware settings. Have your disk recovery key ready first.",
);
static TPM: Rule = rule(
    "DEV-02",
    "TPM 2.0",
    "Enable the TPM (or fTPM/PTT) in firmware settings, if the computer has one.",
);
static IOMMU: Rule = rule(
    "DEV-03",
    "IOMMU against DMA attacks",
    "Enable VT-d or AMD-Vi in firmware settings.",
);

static FIREWIRE: Rule = Rule::new(
    "DEV-04",
    Category::Device,
    Severity::Medium,
    "No FireWire (DMA) driver loaded",
    "Blacklist firewire_ohci and firewire_core in /etc/modprobe.d.",
);

pub fn checks(fs: &Fs) -> Vec<Finding> {
    let mut out = vec![
        evaluate(
            fs,
            &SECURE_BOOT,
            "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
            // Four attribute bytes, then the value.
            |t| match t.as_bytes() {
                [_, _, _, _, 1] => (Status::Pass, "Enabled".into()),
                [_, _, _, _, 0] => (Status::Fail, "Disabled".into()),
                _ => (Status::Unknown, "Unexpected value".into()),
            },
        ),
        evaluate(
            fs,
            &TPM,
            "/sys/class/tpm/tpm0/tpm_version_major",
            |t| match t.trim() {
                "2" => (Status::Pass, "Version 2".into()),
                "1" => (Status::Warn, "Old version 1.2".into()),
                _ => (Status::Unknown, "Unexpected value".into()),
            },
        ),
        evaluate_dir(fs, &IOMMU, "/sys/class/iommu", |names| {
            if names.is_empty() {
                (Status::Fail, "No IOMMU active".into())
            } else {
                (Status::Pass, "Active".into())
            }
        }),
    ];
    out.push(evaluate_dir(fs, &FIREWIRE, "/sys/module", |names| {
        if names
            .iter()
            .any(|m| m == "firewire_ohci" || m == "firewire_core")
        {
            (Status::Fail, "A FireWire driver is loaded".into())
        } else {
            (Status::Pass, "Not loaded".into())
        }
    }));
    out
}
