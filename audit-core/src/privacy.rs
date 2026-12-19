//! Camera, microphone and background services.

use crate::report::{Category, Finding, Rule, Severity, Status, evaluate_dir};
use crate::safefs::Fs;

type Verdict = (Status, String);

const fn rule(
    id: &'static str,
    category: Category,
    title: &'static str,
    advice: &'static str,
) -> Rule {
    Rule::new(id, category, Severity::Low, title, advice)
}

static CAMERA: Rule = rule(
    "CAM-01",
    Category::CameraMic,
    "Camera closed to other users",
    "Camera devices should not be readable or writable by everyone.",
);
static MIC: Rule = rule(
    "MIC-01",
    Category::CameraMic,
    "Microphone closed to other users",
    "Capture devices should not be readable or writable by everyone.",
);
static MIC_USE: Rule = rule(
    "MIC-02",
    Category::CameraMic,
    "Microphone not recording now",
    "Check your desktop's sound settings to see which app is listening.",
);
static CRASH: Rule = rule(
    "PRV-01",
    Category::Privacy,
    "No crash reporting service",
    "Disable apport, whoopsie or abrtd if you do not want crash data collected.",
);
static AVAHI: Rule = rule(
    "PRV-02",
    Category::Privacy,
    "Computer not announced on the network",
    "Disable avahi-daemon. Automatic printer discovery will stop.",
);

static PRINTERS: Rule = rule(
    "PRV-03",
    Category::Privacy,
    "No remote printer discovery",
    "Disable cups-browsed. It has had serious remote flaws and is rarely needed.",
);

const WANTS: &str = "/etc/systemd/system/multi-user.target.wants";

fn open_to_all(fs: &Fs, paths: &[String]) -> Verdict {
    for path in paths {
        match fs.stat(path) {
            Ok((mode, _)) if mode & 0o006 != 0 => {
                return (Status::Fail, format!("{path} has mode {mode:o}"));
            }
            Ok(_) => {}
            Err(_) => return (Status::Unknown, format!("Could not inspect {path}")),
        }
    }
    (Status::Pass, format!("{} devices checked", paths.len()))
}

fn recording(fs: &Fs, cards: &[String]) -> Verdict {
    let mut streams = 0;
    for card in cards.iter().filter(|c| {
        c.strip_prefix("card")
            .is_some_and(|n| n.parse::<u8>().is_ok())
    }) {
        let card = format!("/proc/asound/{card}");
        let Ok(pcms) = fs.list(&card) else {
            return (Status::Unknown, "Sound card could not be read".into());
        };
        for pcm in pcms
            .iter()
            .filter(|p| p.starts_with("pcm") && p.ends_with('c'))
        {
            for sub in fs.list(&format!("{card}/{pcm}")).unwrap_or_default() {
                if !sub.starts_with("sub") {
                    continue;
                }
                match fs.read(&format!("{card}/{pcm}/{sub}/status")) {
                    Ok(s) if s.trim() == "closed" => streams += 1,
                    Ok(_) => return (Status::Warn, "A capture stream is open".into()),
                    Err(_) => return (Status::Unknown, "Stream status unreadable".into()),
                }
            }
        }
    }
    (
        Status::Pass,
        format!("{streams} capture streams, all closed"),
    )
}

pub(crate) fn service(names: &[String], unwanted: &[&str]) -> Verdict {
    let found: Vec<_> = unwanted
        .iter()
        .filter(|u| names.iter().any(|n| n == *u))
        .copied()
        .collect();
    if found.is_empty() {
        (Status::Pass, "Not enabled at boot".into())
    } else {
        (Status::Warn, format!("Enabled: {}", found.join(", ")))
    }
}

fn devices(fs: &Fs) -> Vec<Finding> {
    let named = |dir: &str, names: &[String], keep: fn(&str) -> bool| -> Vec<String> {
        let kept = names.iter().filter(|n| keep(n));
        kept.map(|n| format!("{dir}/{n}")).collect()
    };
    vec![
        evaluate_dir(fs, &CAMERA, "/dev", |n| {
            open_to_all(fs, &named("/dev", n, |n| n.starts_with("video")))
        }),
        evaluate_dir(fs, &MIC, "/dev/snd", |n| {
            open_to_all(
                fs,
                &named("/dev/snd", n, |n| n.starts_with("pcm") && n.ends_with('c')),
            )
        }),
        evaluate_dir(fs, &MIC_USE, "/proc/asound", |cards| recording(fs, cards)),
    ]
}

pub fn checks(fs: &Fs) -> Vec<Finding> {
    let mut out = devices(fs);
    out.push(evaluate_dir(fs, &CRASH, WANTS, |n| {
        service(n, &["apport.service", "whoopsie.service", "abrtd.service"])
    }));
    out.push(evaluate_dir(fs, &PRINTERS, WANTS, |n| {
        service(n, &["cups-browsed.service"])
    }));
    out.push(evaluate_dir(fs, &AVAHI, WANTS, |n| {
        service(n, &["avahi-daemon.service"])
    }));
    out
}
