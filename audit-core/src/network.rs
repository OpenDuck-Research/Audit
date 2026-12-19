//! Network and firewall. Live firewall rules need root, so only boot setup is judged.

use crate::report::{Category, Finding, Rule, Severity, Status, evaluate};
use crate::safefs::{Fs, ReadError};

type Sysctl = (Rule, &'static str, fn(u64) -> bool);
type Verdict = (Status, String);

const fn rule(
    id: &'static str,
    severity: Severity,
    title: &'static str,
    advice: &'static str,
) -> Rule {
    Rule::new(id, Category::Network, severity, title, advice)
}

macro_rules! sysctl {
    ($id:literal, $path:literal, $ok:expr, $title:literal, $advice:literal) => {
        (
            rule($id, Severity::Low, $title, $advice),
            concat!("/proc/sys/net/", $path),
            $ok,
        )
    };
}

static SYSCTLS: [Sysctl; 11] = [
    sysctl!(
        "NET-01",
        "ipv4/tcp_syncookies",
        |v| v >= 1,
        "SYN flood protection",
        "Set net.ipv4.tcp_syncookies=1."
    ),
    sysctl!(
        "NET-02",
        "ipv4/ip_forward",
        |v| v == 0,
        "Not routing traffic",
        "Set net.ipv4.ip_forward=0. Containers and VMs need it on."
    ),
    sysctl!(
        "NET-06",
        "ipv4/conf/all/accept_source_route",
        |v| v == 0,
        "Source routing refused",
        "Set net.ipv4.conf.all.accept_source_route=0."
    ),
    sysctl!(
        "NET-07",
        "ipv4/conf/all/rp_filter",
        |v| v == 1,
        "Strict spoofing filter",
        "Set net.ipv4.conf.all.rp_filter=1. Some VPNs need loose mode."
    ),
    sysctl!(
        "NET-08",
        "ipv4/conf/all/log_martians",
        |v| v == 1,
        "Impossible addresses logged",
        "Set net.ipv4.conf.all.log_martians=1."
    ),
    sysctl!(
        "NET-09",
        "ipv4/icmp_echo_ignore_broadcasts",
        |v| v == 1,
        "Broadcast ping ignored",
        "Set net.ipv4.icmp_echo_ignore_broadcasts=1."
    ),
    sysctl!(
        "NET-11",
        "ipv4/tcp_rfc1337",
        |v| v == 1,
        "TIME-WAIT attack protection",
        "Set net.ipv4.tcp_rfc1337=1."
    ),
    sysctl!(
        "NET-12",
        "ipv4/icmp_ignore_bogus_error_responses",
        |v| v == 1,
        "Bogus ICMP errors ignored",
        "Set net.ipv4.icmp_ignore_bogus_error_responses=1."
    ),
    sysctl!(
        "NET-13",
        "ipv6/conf/all/accept_source_route",
        |v| v == 0,
        "IPv6 source routing refused",
        "Set net.ipv6.conf.all.accept_source_route=0."
    ),
    sysctl!(
        "NET-14",
        "ipv4/conf/all/proxy_arp",
        |v| v == 0,
        "Not answering ARP for others",
        "Set net.ipv4.conf.all.proxy_arp=0."
    ),
    sysctl!(
        "NET-15",
        "ipv6/conf/all/forwarding",
        |v| v == 0,
        "Not forwarding IPv6 traffic",
        "Set net.ipv6.conf.all.forwarding=0. Containers and VMs need it on."
    ),
];

// Redirect settings apply per interface, so "all" alone proves nothing.
static PER_INTERFACE: [(Rule, &str, &str); 3] = [
    (
        rule(
            "NET-03",
            Severity::Low,
            "IPv4 redirects refused",
            "Set net.ipv4.conf.*.accept_redirects=0.",
        ),
        "/proc/sys/net/ipv4/conf",
        "accept_redirects",
    ),
    (
        rule(
            "NET-04",
            Severity::Low,
            "IPv6 redirects refused",
            "Set net.ipv6.conf.*.accept_redirects=0.",
        ),
        "/proc/sys/net/ipv6/conf",
        "accept_redirects",
    ),
    (
        rule(
            "NET-05",
            Severity::Low,
            "Redirects not sent",
            "Set net.ipv4.conf.*.send_redirects=0.",
        ),
        "/proc/sys/net/ipv4/conf",
        "send_redirects",
    ),
];

fn every_interface(fs: &Fs, dir: &str, file: &str, names: &[String]) -> Verdict {
    let mut on = Vec::new();
    for name in names.iter().filter(|n| *n != "lo") {
        match fs.read(&format!("{dir}/{name}/{file}")) {
            Ok(v) if v.trim() == "0" => {}
            Ok(_) => on.push(name.as_str()),
            Err(_) => return (Status::Unknown, format!("Could not read {name}")),
        }
    }
    match (names.is_empty(), on.is_empty()) {
        (true, _) => (Status::Unknown, "No interfaces listed".into()),
        (_, true) => (Status::Pass, "Off on every interface".into()),
        _ => (Status::Fail, format!("On for: {}", on.join(", "))),
    }
}

static PORTS: Rule = rule(
    "NET-10",
    Severity::Medium,
    "No TCP service open to the network",
    "Run 'sudo ss -tlnp' to see which program owns each port, and stop the ones you do not need.",
);
static FIREWALL: Rule = Rule::new(
    "FW-01",
    Category::Firewall,
    Severity::High,
    "Firewall enabled at boot",
    "Enable firewalld or ufw. Check live rules with 'sudo nft list ruleset'.",
);
static UMASK: Rule = Rule::new(
    "FW-02",
    Category::Filesystem,
    Severity::Medium,
    "New files are private by default",
    "Set UMASK 027 in /etc/login.defs. Desktop sessions and shells can override it.",
);
static SSH_ROOT: Rule = rule(
    "SSH-01",
    Severity::High,
    "SSH root login off",
    "Set PermitRootLogin no. This matters only if the SSH server runs.",
);
static SSH_PASSWORD: Rule = rule(
    "SSH-02",
    Severity::Medium,
    "SSH password login off",
    "Use keys and set PasswordAuthentication no. Add your key first.",
);

static SSH_EMPTY: Rule = rule(
    "SSH-03",
    Severity::High,
    "SSH refuses empty passwords",
    "Set PermitEmptyPasswords no.",
);
static SSH_X11: Rule = rule(
    "SSH-04",
    Severity::Low,
    "SSH does not forward X11",
    "Set X11Forwarding no.",
);
static SSH_ENV: Rule = rule(
    "SSH-05",
    Severity::Medium,
    "SSH ignores user environments",
    "Set PermitUserEnvironment no.",
);
static UFW_DEFAULT: Rule = Rule::new(
    "FW-03",
    Category::Firewall,
    Severity::High,
    "ufw blocks incoming by default",
    "Run: sudo ufw default deny incoming",
);

fn ufw_default(text: &str) -> Verdict {
    let policy = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("DEFAULT_INPUT_POLICY="))
        .next_back();
    match policy.map(|p| p.trim_matches('"')) {
        Some("DROP" | "REJECT") => (
            Status::Pass,
            "Incoming traffic is blocked by default".into(),
        ),
        Some("ACCEPT") => (
            Status::Fail,
            "Incoming traffic is allowed by default".into(),
        ),
        _ => (Status::Unknown, "No default policy found".into()),
    }
}

fn more(fs: &Fs) -> Vec<Finding> {
    vec![
        evaluate(fs, &SSH_EMPTY, SSHD, |t| {
            ssh(fs, t, "PermitEmptyPasswords", "no")
        }),
        evaluate(fs, &SSH_X11, SSHD, |t| ssh(fs, t, "X11Forwarding", "no")),
        evaluate(fs, &SSH_ENV, SSHD, |t| {
            ssh(fs, t, "PermitUserEnvironment", "no")
        }),
        evaluate(fs, &UFW_DEFAULT, "/etc/default/ufw", ufw_default),
    ]
}

const SSHD: &str = "/etc/ssh/sshd_config";
const SSHD_DIR: &str = "/etc/ssh/sshd_config.d";
const WANTS: &str = "/etc/systemd/system/multi-user.target.wants";

fn loopback(addr: &str) -> bool {
    match addr.len() {
        8 => addr.ends_with("7F"),
        _ => {
            addr == "00000000000000000000000001000000"
                || (addr.starts_with("0000000000000000FFFF0000") && addr.ends_with("7F"))
        }
    }
}

/// Ports listening beyond this computer. `None` if the table is malformed.
fn exposed(table: &str) -> Option<Vec<u16>> {
    let mut ports = Vec::new();
    for line in table.lines().skip(1) {
        let mut f = line.split_whitespace().skip(1);
        let (local, state) = (f.next()?, f.nth(1)?);
        let (addr, port) = local.split_once(':')?;
        if state == "0A" && !loopback(addr) {
            ports.push(u16::from_str_radix(port, 16).ok()?);
        }
    }
    Some(ports)
}

fn ports(fs: &Fs, v4: &str) -> Verdict {
    let v6 = match fs.read("/proc/net/tcp6") {
        Ok(t) => exposed(&t),
        Err(ReadError::NotFound) => Some(Vec::new()),
        Err(_) => None,
    };
    let (Some(mut all), Some(more)) = (exposed(v4), v6) else {
        return (Status::Unknown, "Port table could not be read".into());
    };
    all.extend(more);
    all.sort_unstable();
    all.dedup();
    if all.is_empty() {
        (
            Status::Pass,
            "Nothing listening beyond this computer".into(),
        )
    } else {
        let list: Vec<_> = all.iter().map(u16::to_string).collect();
        (Status::Warn, format!("Open TCP ports: {}", list.join(", ")))
    }
}

fn firewall(fs: &Fs, services: &[String]) -> Verdict {
    let has = |name: &str| services.iter().any(|s| s == name);
    let ufw_on = || {
        fs.read("/etc/ufw/ufw.conf").is_ok_and(|t| {
            t.lines()
                .any(|l| l.trim().eq_ignore_ascii_case("ENABLED=yes"))
        })
    };
    let nft = fs
        .list("/etc/systemd/system/sysinit.target.wants")
        .is_ok_and(|l| l.iter().any(|s| s == "nftables.service"));
    if has("firewalld.service") {
        (Status::Pass, "firewalld starts at boot".into())
    } else if has("ufw.service") && ufw_on() {
        (Status::Pass, "ufw is enabled".into())
    } else if nft || has("nftables.service") {
        (
            Status::Warn,
            "nftables starts at boot; its rules were not read".into(),
        )
    } else {
        (Status::Fail, "No known firewall service is enabled".into())
    }
}

/// First global value of an sshd option, plus any values inside Match blocks.
#[derive(Default)]
struct SshOption {
    global: Option<String>,
    matched: Vec<String>,
}

fn sshd(
    fs: &Fs,
    text: &str,
    key: &str,
    mut in_match: bool,
    nested: bool,
    out: &mut SshOption,
) -> Option<()> {
    for line in text.lines() {
        let mut words = line
            .split(|c: char| c.is_whitespace() || c == '=' || c == '"')
            .filter(|w| !w.is_empty());
        let Some(word) = words.next() else { continue };
        let value = words.next().unwrap_or_default();
        if word.eq_ignore_ascii_case("match") {
            in_match = true;
        } else if word.eq_ignore_ascii_case("include") {
            // Only the stock drop-in folder is understood.
            if nested || value != format!("{SSHD_DIR}/*.conf") || words.next().is_some() {
                return None;
            }
            let names = match fs.list(SSHD_DIR) {
                Ok(n) => n,
                Err(ReadError::NotFound) => continue,
                Err(_) => return None,
            };
            for name in names.iter().filter(|n| n.ends_with(".conf")) {
                let part = fs.read(&format!("{SSHD_DIR}/{name}")).ok()?;
                sshd(fs, &part, key, in_match, true, out)?;
            }
        } else if word.eq_ignore_ascii_case(key) {
            let value = value.to_ascii_lowercase();
            if in_match {
                out.matched.push(value);
            } else {
                out.global.get_or_insert(value);
            }
        }
    }
    Some(())
}

fn ssh(fs: &Fs, text: &str, key: &str, default: &str) -> Verdict {
    let mut found = SshOption::default();
    if sshd(fs, text, key, false, false, &mut found).is_none() {
        return (
            Status::Unknown,
            "Included SSH files could not be read".into(),
        );
    }
    let value = found.global.unwrap_or_else(|| default.to_owned());
    let status = match value.as_str() {
        "no" if found.matched.iter().any(|v| v != "no") => Status::Warn,
        "no" => Status::Pass,
        "yes" => Status::Fail,
        "prohibit-password" | "without-password" | "forced-commands-only" => Status::Warn,
        _ => Status::Unknown,
    };
    (status, format!("{key} is {value}"))
}

fn umask(text: &str) -> Verdict {
    let value = text.lines().rev().find_map(|l| {
        let mut w = l.split_whitespace();
        (w.next() == Some("UMASK")).then(|| w.next()).flatten()
    });
    match value.and_then(|v| u32::from_str_radix(v, 8).ok()) {
        Some(m) if m & 0o027 == 0o027 => (Status::Pass, format!("UMASK is {m:03o}")),
        Some(m) => (Status::Fail, format!("UMASK is {m:03o}")),
        None => (Status::Unknown, "No UMASK setting found".into()),
    }
}

fn live(fs: &Fs) -> Vec<Finding> {
    SYSCTLS
        .iter()
        .map(|(rule, path, ok)| evaluate(fs, rule, path, |t| crate::kernel::number(t, *ok)))
        .chain(PER_INTERFACE.iter().map(|(rule, dir, file)| {
            crate::report::evaluate_dir(fs, rule, dir, |n| every_interface(fs, dir, file, n))
        }))
        .chain([evaluate(fs, &PORTS, "/proc/net/tcp", |t| ports(fs, t))])
        .collect()
}

static LEGACY: Rule = rule(
    "NET-16",
    Severity::High,
    "No plaintext login or file-transfer server",
    "Disable telnet, rsh, tftp and ftp servers and use SSH instead.",
);
static SHARING: Rule = rule(
    "NET-17",
    Severity::Medium,
    "No file-sharing server enabled",
    "Disable Samba, NFS and rpcbind if you do not share files.",
);

fn services(fs: &Fs) -> Vec<Finding> {
    let legacy = [
        "telnet.service",
        "rsh.socket",
        "rexec.socket",
        "tftp.service",
        "vsftpd.service",
        "proftpd.service",
    ];
    let sharing = [
        "smb.service",
        "smbd.service",
        "nfs-server.service",
        "rpcbind.service",
    ];
    vec![
        crate::report::evaluate_dir(fs, &LEGACY, WANTS, |n| crate::privacy::service(n, &legacy)),
        crate::report::evaluate_dir(fs, &SHARING, WANTS, |n| {
            crate::privacy::service(n, &sharing)
        }),
    ]
}

pub fn checks(fs: &Fs) -> Vec<Finding> {
    let mut out = live(fs);
    out.extend(services(fs));
    out.extend(more(fs));
    out.push(crate::report::evaluate_dir(fs, &FIREWALL, WANTS, |names| {
        firewall(fs, names)
    }));
    out.push(evaluate(fs, &UMASK, "/etc/login.defs", umask));
    out.push(evaluate(fs, &SSH_ROOT, SSHD, |t| {
        ssh(fs, t, "PermitRootLogin", "prohibit-password")
    }));
    out.push(evaluate(fs, &SSH_PASSWORD, SSHD, |t| {
        ssh(fs, t, "PasswordAuthentication", "yes")
    }));
    out
}
