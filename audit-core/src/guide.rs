use crate::report::{Category, Finding, Status};

pub const fn status_label(status: Status) -> &'static str {
    match status {
        Status::Pass => "Pass",
        Status::Warn => "Warning",
        Status::Fail => "Fail",
        Status::Unknown => "Couldn't check",
    }
}

pub const fn category_info(category: Category) -> (&'static str, &'static str) {
    match category {
        Category::Kernel => (
            "Kernel",
            "A weak kernel lets one bad program take over the whole system.",
        ),
        Category::Network => (
            "Network",
            "These decide what other computers can reach or trick.",
        ),
        Category::Filesystem => (
            "Files",
            "Loose permissions let programs read or change what they should not.",
        ),
        Category::Firewall => (
            "Firewall",
            "A firewall blocks connections you did not ask for.",
        ),
        Category::CameraMic => ("Camera and microphone", "Unwanted access can record you."),
        Category::Device => (
            "Device integrity",
            "These resist tampering by someone who can touch the computer.",
        ),
        Category::Updates => ("Updates", "Old software keeps publicly known holes."),
        Category::Disk => (
            "Disk encryption",
            "Without it, a lost computer gives away your files.",
        ),
        Category::Privacy => (
            "Privacy",
            "These services share or announce information about you.",
        ),
        Category::Accounts => (
            "Accounts",
            "Accounts with extra rights, or shared IDs, are an easy way in.",
        ),
        Category::Apps => (
            "App permissions",
            "An app with broad access can reach far beyond its job.",
        ),
    }
}

/// Terminal command for a kernel setting. Audit shows it and never runs it.
pub fn command(f: &Finding) -> Option<String> {
    let setting = f
        .rule
        .advice
        .strip_prefix("Set ")?
        .split_whitespace()
        .next()?;
    let setting = setting.trim_end_matches(['.', ',']);
    (f.location.starts_with("/proc/sys/") && setting.contains('=')).then(|| {
        format!(
            "echo '{setting}' | sudo tee -a /etc/sysctl.d/99-audit.conf && sudo sysctl --system"
        )
    })
}

/// Rank word, colour class and one line of direction.
pub const fn rank(score: Option<u8>) -> (&'static str, &'static str, &'static str) {
    match score {
        None => ("No score", "dim-label", "Nothing could be checked."),
        Some(0..=49) => ("At risk", "error", "Fix the critical items first."),
        Some(50..=74) => ("Needs work", "warning", "Fix the problems, worst first."),
        Some(75..=89) => ("Good", "success", "Look at what is left."),
        Some(_) => ("Strong", "success", "Nothing important is left."),
    }
}

#[cfg(test)]
mod tests {
    use super::rank;

    #[test]
    fn bands() {
        let words: Vec<_> = [
            None,
            Some(49),
            Some(50),
            Some(74),
            Some(75),
            Some(89),
            Some(90),
        ]
        .map(|s| rank(s).0)
        .into();
        assert_eq!(
            words,
            [
                "No score",
                "At risk",
                "Needs work",
                "Needs work",
                "Good",
                "Good",
                "Strong"
            ]
        );
    }
}
