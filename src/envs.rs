//! The environment of the wrapped program.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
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
    env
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
