//! System-wide Flatpak permissions, including system overrides.

use crate::report::{Category, Finding, Rule, Severity, Status, evaluate_dir};
use crate::safefs::{Fs, ReadError};
use std::collections::BTreeSet;

const APPS: &str = "/var/lib/flatpak/app";

const fn rule(id: &'static str, title: &'static str, advice: &'static str) -> Rule {
    Rule::new(id, Category::Apps, Severity::Medium, title, advice)
}

static GRANTS: [(Rule, &str, &[&str]); 3] = [
    (
        rule(
            "APP-01",
            "No Flatpak app can use every device (system settings)",
            "Remove with: sudo flatpak override --nodevice=all APP. This includes the camera.",
        ),
        "devices",
        &["all"],
    ),
    (
        rule(
            "APP-02",
            "No Flatpak app can read all your files (system settings)",
            "Narrow it with: sudo flatpak override --nofilesystem=host --nofilesystem=home APP.",
        ),
        "filesystems",
        &["host", "home", "~"],
    ),
    (
        rule(
            "APP-03",
            "No Flatpak app has open audio access (system settings)",
            "The pulseaudio socket allows recording. Remove with --nosocket=pulseaudio; sound may stop.",
        ),
        "sockets",
        &["pulseaudio"],
    ),
];

fn apply(text: &str, key: &str, set: &mut BTreeSet<String>) {
    let mut context = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            context = line == "[Context]";
        } else if let Some((k, v)) = line.split_once('=')
            && context
            && k == key
        {
            for item in v.split(';').filter(|i| !i.is_empty()) {
                match item.strip_prefix('!') {
                    Some(gone) => set.retain(|s| s.split(':').next() != Some(gone)),
                    None => {
                        set.insert(item.to_owned());
                    }
                }
            }
        }
    }
}

fn judge(fs: &Fs, apps: &[String], key: &str, risky: &[&str]) -> (Status, String) {
    let mut found = Vec::new();
    for app in apps {
        let Ok(meta) = fs.read(&format!("{APPS}/{app}/current/active/metadata")) else {
            return (Status::Unknown, format!("Could not read {app}"));
        };
        let mut set = BTreeSet::new();
        apply(&meta, key, &mut set);
        for name in ["global", app] {
            match fs.read(&format!("/var/lib/flatpak/overrides/{name}")) {
                Ok(t) => apply(&t, key, &mut set),
                Err(ReadError::NotFound) => {}
                Err(_) => return (Status::Unknown, "An override could not be read".into()),
            }
        }
        if set
            .iter()
            .any(|s| s.split(':').next().is_some_and(|p| risky.contains(&p)))
        {
            found.push(app.as_str());
        }
    }
    if found.is_empty() {
        (Status::Pass, format!("{} system apps checked", apps.len()))
    } else {
        (
            Status::Warn,
            format!("{}: {}", found.len(), found.join(", ")),
        )
    }
}

pub fn checks(fs: &Fs) -> Vec<Finding> {
    GRANTS
        .iter()
        .map(|(rule, key, risky)| evaluate_dir(fs, rule, APPS, |a| judge(fs, a, key, risky)))
        .collect()
}
