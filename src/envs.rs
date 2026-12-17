//! The environment of the wrapped program.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::ffi::OsStrExt;

use crate::types::{ACTIVE_ENV, CONFIG_ENV, EnvMode, EnvPolicy, Plan};

/// Build the complete environment. Later steps override earlier ones.
pub fn build(
    parent: impl Iterator<Item = (OsString, OsString)>,
    plan: &Plan,
) -> BTreeMap<OsString, OsString> {
    let policy = &plan.env;
    let mut env = BTreeMap::new();
    let mut config_path = None;
    for (name, value) in parent {
        if name == CONFIG_ENV && !value.is_empty() {
            config_path = std::path::absolute(&value).ok();
        }
        if inherited(&name, policy) {
            env.insert(name, value);
        }
    }

    let mut set = |name: &str, value: &OsStr| {
        env.insert(name.into(), value.into());
    };
    // A px started inside must route by the same config, wherever it is run.
    if let Some(path) = &config_path {
        set(CONFIG_ENV, path.as_os_str());
    }
    for (lower, upper, value) in [
        ("http_proxy", "HTTP_PROXY", &plan.proxy_url),
        ("https_proxy", "HTTPS_PROXY", &plan.proxy_url),
        ("all_proxy", "ALL_PROXY", &plan.proxy_url),
        ("no_proxy", "NO_PROXY", &plan.no_proxy),
    ] {
        set(lower, value.as_ref());
        set(upper, value.as_ref());
    }
    if let Some(timezone) = &policy.timezone {
        set("TZ", timezone.as_ref());
    }
    if let Some(locale) = &policy.locale {
        set("LANG", locale.as_ref());
        set("LC_ALL", locale.as_ref());
    }
    for (name, value) in policy.set.iter().chain(&plan.target_env) {
        set(name, value.as_ref());
    }
    set(ACTIVE_ENV, "1".as_ref());
    if plan.allow_tailscale {
        for name in ["no_proxy", "NO_PROXY"] {
            if let Some(value) = env.get_mut(OsStr::new(name)) {
                *value = proxy_the_tailnet(&value.to_string_lossy()).into();
            }
        }
    }
    env
}

/// The tailnet must go through mihomo. Every entry of `no_proxy` that covers
/// any part of it would send a program there directly, where the sandbox
/// blocks it; all other entries stay as written.
fn proxy_the_tailnet(no_proxy: &str) -> String {
    let kept: Vec<_> = no_proxy
        .split(',')
        .filter(|entry| !covers_tailnet(entry))
        .collect();
    kept.join(",")
}

const TAILNET: [(IpAddr, u32); 2] = [
    (IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10),
    (
        IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0)),
        48,
    ),
];
const MAGIC_DNS: &str = "ts.net";

/// A domain covers its subdomains too; a leading `.` or `*.` makes no
/// difference here.
fn covers_tailnet(entry: &str) -> bool {
    let entry = entry.trim().to_ascii_lowercase();
    if entry == "*" {
        return true;
    }
    if let Some(network) = network(&entry) {
        return TAILNET.iter().any(|tailnet| overlap(network, *tailnet));
    }
    let host = entry.split(':').next().unwrap_or_default();
    let domain = host.trim_start_matches(['*', '.']).trim_end_matches('.');
    domain == MAGIC_DNS
        || domain.ends_with(&format!(".{MAGIC_DNS}"))
        || MAGIC_DNS.ends_with(&format!(".{domain}"))
}

/// An address or CIDR network, IPv6 also in brackets, with or without a port.
fn network(entry: &str) -> Option<(IpAddr, u32)> {
    let (address, length) = match entry.strip_prefix('[') {
        Some(rest) => {
            let (address, after) = rest.split_once(']')?;
            (address, after.strip_prefix('/'))
        }
        None => {
            let (address, length) = match entry.split_once('/') {
                Some((address, length)) => (address, Some(length)),
                None => (entry, None),
            };
            // Only IPv4 can have a port without brackets.
            match address.split_once(':') {
                Some((v4, port)) if !port.contains(':') => (v4, length),
                _ => (address, length),
            }
        }
    };
    let address: IpAddr = address.parse().ok()?;
    let bits = if address.is_ipv4() { 32 } else { 128 };
    let length = match length {
        Some(length) => length.parse().ok().filter(|length| *length <= bits)?,
        None => bits,
    };
    Some((address, length))
}

/// Whether two networks share an address.
fn overlap((a, a_length): (IpAddr, u32), (b, b_length): (IpAddr, u32)) -> bool {
    let (a, b, bits) = match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a).into(), u32::from(b).into(), 32),
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b), 128),
        _ => return false,
    };
    let common = a_length.min(b_length);
    common == 0 || (a ^ b) >> (bits - common) == 0
}

fn inherited(name: &OsStr, policy: &EnvPolicy) -> bool {
    let kept = match policy.mode {
        EnvMode::Allowlist => policy.keep.iter().any(|keep| name == keep.as_str()),
        EnvMode::Inherit => true,
    };
    kept && !policy
        .unset_prefixes
        .iter()
        .any(|prefix| name.as_bytes().starts_with(prefix.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    fn plan(env: EnvPolicy) -> Plan {
        Plan {
            port: 23456,
            proxy_url: "http://127.0.0.1:23456".into(),
            no_proxy: "localhost".into(),
            env,
            target_env: BTreeMap::new(),
            allow_tailscale: false,
            allow_ssh: false,
            deny_executables: Vec::new(),
            mask_paths: Vec::new(),
            linux: None,
        }
    }

    fn build_from(parent: &[(&str, &str)], plan: &Plan) -> BTreeMap<OsString, OsString> {
        build(parent.iter().map(|(k, v)| (k.into(), v.into())), plan)
    }

    fn map(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    const PARENT: &[(&str, &str)] = &[
        ("HOME", "/home/me"),
        ("PATH", "/bin"),
        ("AWS_SECRET", "x"),
        ("SSH_AUTH_SOCK", "/s"),
        ("LC_ALL", "zh_CN.UTF-8"),
        ("HTTPS_PROXY", "http://old:1"),
        ("PX_SANDBOX_ACTIVE", "0"),
        ("HOMEX", "not HOME"),
    ];

    const PX_VARS: [&str; 9] = [
        "ALL_PROXY",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "PX_SANDBOX_ACTIVE",
        "all_proxy",
        "http_proxy",
        "https_proxy",
        "no_proxy",
    ];

    #[test]
    fn allowlist_passes_only_kept_names() {
        let env = build_from(PARENT, &plan(EnvPolicy::default()));
        let mut expected = PX_VARS.to_vec();
        expected.extend(["HOME", "PATH"]);
        expected.sort_unstable();
        assert_eq!(env.keys().collect::<Vec<_>>(), expected);
        assert_eq!(env[OsStr::new("HOME")], "/home/me");
        for name in &PX_VARS {
            let expected = match *name {
                "PX_SANDBOX_ACTIVE" => "1",
                "NO_PROXY" | "no_proxy" => "localhost",
                _ => "http://127.0.0.1:23456",
            };
            assert_eq!(env[OsStr::new(name)], expected, "{name}");
        }
    }

    #[test]
    fn inherit_passes_all_but_unset_prefixes() {
        let env = build_from(
            PARENT,
            &plan(EnvPolicy {
                mode: EnvMode::Inherit,
                ..EnvPolicy::default()
            }),
        );
        let mut expected = PX_VARS.to_vec();
        expected.extend(["AWS_SECRET", "HOME", "HOMEX", "PATH"]);
        expected.sort_unstable();
        assert_eq!(env.keys().collect::<Vec<_>>(), expected);
        assert_eq!(env[OsStr::new("HTTPS_PROXY")], "http://127.0.0.1:23456");
    }

    #[test]
    fn unset_prefixes_beat_keep_but_not_locale() {
        let mut policy = EnvPolicy {
            keep: vec!["LC_ALL".into(), "LC_TIME".into()],
            ..EnvPolicy::default()
        };
        let parent = [("LC_ALL", "zh_CN.UTF-8"), ("LC_TIME", "C")];
        let env = build_from(&parent, &plan(policy.clone()));
        assert!(!env.contains_key(OsStr::new("LC_ALL")));
        policy.locale = Some("C.UTF-8".into());
        policy.timezone = Some("UTC".into());
        let env = build_from(&parent, &plan(policy));
        assert!(!env.contains_key(OsStr::new("LC_TIME")));
        assert_eq!(env[OsStr::new("LC_ALL")], "C.UTF-8");
        assert_eq!(env[OsStr::new("LANG")], "C.UTF-8");
        assert_eq!(env[OsStr::new("TZ")], "UTC");
    }

    #[test]
    fn later_steps_override_earlier_ones() {
        let mut plan = plan(EnvPolicy {
            timezone: Some("UTC".into()),
            set: map(&[
                ("TZ", "from-set"),
                ("A", "from-set"),
                ("B", "from-set"),
                ("no_proxy", "from-set"),
            ]),
            ..EnvPolicy::default()
        });
        plan.target_env = map(&[("B", "from-target"), ("PX_SANDBOX_ACTIVE", "0")]);
        let env = build_from(PARENT, &plan);
        for (name, value) in [
            ("TZ", "from-set"),
            ("A", "from-set"),
            ("B", "from-target"),
            ("no_proxy", "from-set"),
            ("NO_PROXY", "localhost"),
            ("PX_SANDBOX_ACTIVE", "1"),
        ] {
            assert_eq!(env[OsStr::new(name)], value, "{name}");
        }
    }

    #[test]
    fn no_proxy_lets_the_tailnet_through_mihomo() {
        let kept = "localhost, 127.0.0.1,::1,10.0.0.0/8,100.0.0.0/11,100.128.0.0/10,\
                    fd7a:115c:a1e1::/48,fc00::/8,ts.net.example,.ts.network,example.net,s.net,\
                    [::1]:8080,,192.168.1.1:80";
        let dropped = [
            "100.64.0.0/10",
            "100.0.0.0/8",
            "100.100.1.2",
            "100.100.100.100:53",
            " 100.127.255.255 ",
            "0.0.0.0/0",
            "::/0",
            "fc00::/7",
            "fd7a:115c:a1e0::1",
            "[fd7a:115c:a1e0::1]:22",
            "[fd7a:115c:a1e0::]/48",
            "FD7A:115C:A1E0:AB12::/64",
            "*",
            " * ",
            "ts.net",
            ".ts.net",
            "*.ts.net",
            "TS.NET",
            "host.x.ts.net",
            ".net",
            "net",
            "ts.net:443",
            "ts.net.",
        ]
        .join(",");
        let mut plan = plan(EnvPolicy::default());
        plan.no_proxy = format!("{dropped},{kept},{dropped}");
        plan.allow_tailscale = true;
        let env = build_from(&[], &plan);
        assert_eq!(env[OsStr::new("no_proxy")], kept);
        assert_eq!(env[OsStr::new("NO_PROXY")], kept);
        plan.allow_tailscale = false;
        let env = build_from(&[], &plan);
        assert_eq!(env[OsStr::new("no_proxy")], &*plan.no_proxy);
    }

    #[test]
    fn the_final_no_proxy_is_filtered() {
        let mut plan = plan(EnvPolicy {
            set: map(&[("no_proxy", "a,100.64.0.1")]),
            ..EnvPolicy::default()
        });
        plan.target_env = map(&[("NO_PROXY", ".ts.net,b")]);
        plan.allow_tailscale = true;
        let env = build_from(&[("no_proxy", "ts.net")], &plan);
        assert_eq!(env[OsStr::new("no_proxy")], "a");
        assert_eq!(env[OsStr::new("NO_PROXY")], "b");
    }

    #[test]
    fn non_utf8_survives() {
        let raw = |bytes: &[u8]| OsString::from_vec(bytes.to_vec());
        let parent = vec![
            (raw(b"PATH"), raw(b"/bin:/\xff")),
            (raw(b"ODD\xfe"), raw(b"\x80")),
            (raw(b"SSH_\xfe"), raw(b"x")),
        ];
        let allowlist = build(parent.clone().into_iter(), &plan(EnvPolicy::default()));
        assert_eq!(allowlist[OsStr::new("PATH")], raw(b"/bin:/\xff"));
        assert!(!allowlist.contains_key(&raw(b"ODD\xfe")));
        let inherit = build(
            parent.into_iter(),
            &plan(EnvPolicy {
                mode: EnvMode::Inherit,
                ..EnvPolicy::default()
            }),
        );
        assert_eq!(inherit[&raw(b"ODD\xfe")], raw(b"\x80"));
        assert!(!inherit.contains_key(&raw(b"SSH_\xfe")));
    }

    #[test]
    fn config_path_is_carried_over_as_absolute() {
        let policy = EnvPolicy::default();
        let env = build_from(&[("PX_CONFIG", "conf/px.toml")], &plan(policy.clone()));
        let expected = std::env::current_dir().unwrap().join("conf/px.toml");
        assert_eq!(env[OsStr::new("PX_CONFIG")], expected.as_os_str());
        let env = build_from(&[("PX_CONFIG", "")], &plan(policy));
        assert!(!env.contains_key(OsStr::new("PX_CONFIG")));
    }
}
