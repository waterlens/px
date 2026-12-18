//! The mihomo config template, what `allow_tailscale` adds to it, and its two
//! variables.

use std::io;

use anyhow::Context;

use crate::types::{LoadedConfig, Result};
use crate::util;

const BUILT_IN: &str = include_str!("../assets/mihomo.yaml.tmpl");

/// MagicDNS names are resolved by Tailscale's own resolver, and the tailnet is
/// reached directly, ahead of every other rule.
const POLICY: &str = "'+.ts.net': 100.100.100.100";
const RULES: [&str; 3] = [
    "DOMAIN-SUFFIX,ts.net,DIRECT",
    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
    "IP-CIDR6,fd7a:115c:a1e0::/48,DIRECT,no-resolve",
];

/// The configured template, or the built-in one if none is configured or the
/// file does not exist, with the Tailscale parts if they are allowed. A file
/// that exists but cannot be read is an error.
pub fn load(loaded: &LoadedConfig, allow_tailscale: bool) -> Result<String> {
    let template = read(loaded)?;
    if !allow_tailscale {
        return Ok(template);
    }
    Ok(with_tailscale(&template).unwrap_or_else(|| {
        let by_hand =
            RULES.iter().all(|rule| template.contains(rule)) && template.contains("+.ts.net");
        if !by_hand {
            util::error_line(format_args!(
                "cannot add the Tailscale rules to the mihomo template, it is not plain block \
                 style there: put `{}` first in `rules` and `{POLICY}` first in \
                 `dns.nameserver-policy`, or set allow_tailscale = false",
                RULES.join("`, `")
            ));
        }
        template
    }))
}

fn read(loaded: &LoadedConfig) -> Result<String> {
    let Some(configured) = &loaded.config.mihomo_template else {
        util::verbose(format_args!("using the built-in mihomo template"));
        return Ok(BUILT_IN.to_string());
    };
    let path = loaded.dir.join(configured);
    match std::fs::read_to_string(&path) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            util::verbose(format_args!(
                "mihomo template {} does not exist, using the built-in one",
                path.display()
            ));
            Ok(BUILT_IN.to_string())
        }
        Err(error) => {
            Err(error).with_context(|| format!("cannot read mihomo template {}", path.display()))
        }
    }
}

/// The template with `RULES` first in `rules` and `POLICY` first in
/// `dns.nameserver-policy`; every other byte stays as it is. `None` if this
/// cannot be done line by line: flow style, or an anchor, alias, tag or merge
/// key in the way. Without `rules` mihomo connects directly anyway, without
/// `dns` it uses the system's resolver, which knows MagicDNS.
fn with_tailscale(template: &str) -> Option<String> {
    let lines: Vec<&str> = template.split_inclusive('\n').collect();
    let eol = if template.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut inserts = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        if indent(line) > 0 || !is_content(line) {
            continue;
        }
        if let Some(value) = value_of(line, "rules") {
            if !is_block(value) {
                return None;
            }
            inserts.push(rule_insert(&lines, at, eol)?);
        } else if let Some(value) = value_of(line, "dns") {
            if !is_block(value) {
                return None;
            }
            inserts.extend(policy_insert(&lines, at, eol)?);
        } else if value_of(line, "<<").is_some() {
            // It may bring `dns` or `rules` along.
            return None;
        }
    }
    let mut patched = String::with_capacity(template.len() + 256);
    for (at, line) in lines.iter().enumerate() {
        patched.push_str(line);
        for (_, text) in inserts.iter().filter(|(after, _)| *after == at) {
            if !patched.ends_with('\n') {
                patched.push_str(eol);
            }
            patched.push_str(text);
        }
    }
    Some(patched)
}

/// What to insert after the line `at`, the `rules` key.
fn rule_insert(lines: &[&str], at: usize, eol: &str) -> Option<(usize, String)> {
    let pad = match lines[at + 1..].iter().find(|line| is_content(line)) {
        // The items may also be in the column of the key.
        Some(item) if is_item(item) => indent(item),
        Some(other) if indent(other) > 0 => return None,
        // No rules yet.
        _ => 2,
    };
    let pad = " ".repeat(pad);
    Some((at, RULES.map(|rule| format!("{pad}- {rule}{eol}")).concat()))
}

/// What to insert below the line `at`, the `dns` key: nothing if the policy
/// covers ts.net already, or if the section is empty and mihomo's DNS off.
fn policy_insert(lines: &[&str], at: usize, eol: &str) -> Option<Option<(usize, String)>> {
    let Some((column, keys)) = keys_below(lines, at) else {
        return Some(None);
    };
    let pad = " ".repeat(column);
    let found = keys
        .iter()
        .find_map(|&(at, line)| Some((at, value_of(line, "nameserver-policy")?)));
    let Some((policy, value)) = found else {
        // A merged mapping may have a policy that a new key would replace.
        if keys.iter().any(|(_, line)| value_of(line, "<<").is_some()) {
            return None;
        }
        let text = format!("{pad}nameserver-policy:{eol}{pad}{pad}{POLICY}{eol}");
        return Some(Some((at, text)));
    };
    if !is_block(value) {
        return None;
    }
    Some(match keys_below(lines, policy) {
        Some((_, entries)) if entries.iter().any(|(_, line)| covers_ts_net(line)) => None,
        // First, because mihomo tries the policies in order.
        Some((column, _)) => Some((policy, format!("{}{POLICY}{eol}", " ".repeat(column)))),
        None => Some((policy, format!("{pad}{pad}{POLICY}{eol}"))),
    })
}

/// The block mapping below the line `parent`: its column and its keys with
/// their line numbers. `None` if there is none.
fn keys_below<'a>(lines: &[&'a str], parent: usize) -> Option<(usize, Vec<(usize, &'a str)>)> {
    let outer = indent(lines[parent]);
    let mut block = (parent + 1..lines.len())
        .map(|at| (at, lines[at]))
        .filter(|(_, line)| is_content(line))
        .take_while(|(_, line)| indent(line) > outer)
        .peekable();
    let column = indent(block.peek()?.1);
    let keys = block.filter(|(_, line)| indent(line) == column && !is_item(line));
    Some((column, keys.collect()))
}

/// What follows `key:` if `line` is that key, quoted or not.
fn value_of<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let line = line.trim_start_matches(' ');
    let rest = ["", "'", "\""].into_iter().find_map(|quote| {
        line.strip_prefix(quote)?
            .strip_prefix(key)?
            .strip_prefix(quote)
    })?;
    let value = rest.trim_start_matches(' ').strip_prefix(':')?;
    (value.is_empty() || value.starts_with(char::is_whitespace)).then(|| value.trim())
}

/// The value is on the following lines, and has no anchor or tag.
fn is_block(value: &str) -> bool {
    value.is_empty() || value.starts_with('#')
}

/// Whether a `nameserver-policy` entry covers all of ts.net already. Its key
/// may be quoted and list several domains.
fn covers_ts_net(entry: &str) -> bool {
    let entry = entry.trim();
    let key = match entry.strip_prefix(['\'', '"']) {
        Some(quoted) => quoted.split(['\'', '"']).next(),
        None => entry
            .split(": ")
            .next()
            .map(|key| key.trim_end_matches(':')),
    };
    key.unwrap_or_default().split(',').any(|domain| {
        let domain = domain.trim();
        let below = domain
            .strip_prefix("+.")
            .or_else(|| domain.strip_prefix('.'));
        below.is_some_and(|below| below.eq_ignore_ascii_case("ts.net"))
    })
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// Neither blank nor a comment.
fn is_content(line: &str) -> bool {
    let line = line.trim();
    !line.is_empty() && !line.starts_with('#')
}

fn is_item(line: &str) -> bool {
    let line = line.trim();
    line == "-" || line.starts_with("- ")
}

pub fn render(template: &str, host: &str, port: u16) -> String {
    template
        .replace("{{LISTEN_HOST}}", host)
        .replace("{{LISTEN_PORT}}", &port.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Config;

    fn load_with(template: Option<&str>, allow_tailscale: bool) -> Result<String> {
        let loaded = LoadedConfig {
            config: Config {
                mihomo_template: template.map(Into::into),
                ..Config::default()
            },
            dir: env!("CARGO_MANIFEST_DIR").into(),
            path: concat!(env!("CARGO_MANIFEST_DIR"), "/config.toml").into(),
            exists: false,
        };
        load(&loaded, allow_tailscale)
    }

    const ADDED_RULES: &str = "\
- DOMAIN-SUFFIX,ts.net,DIRECT
- IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
- IP-CIDR6,fd7a:115c:a1e0::/48,DIRECT,no-resolve
";

    /// The rules as inserted with `pad` before each.
    fn rules(pad: &str) -> String {
        ADDED_RULES
            .lines()
            .map(|rule| format!("{pad}{rule}\n"))
            .collect()
    }

    #[test]
    fn renders_the_built_in_template() {
        let yaml = render(BUILT_IN, "127.0.0.1", 23456);
        assert!(yaml.starts_with("mixed-port: 23456\n"));
        assert!(yaml.contains("\nbind-address: '127.0.0.1'\n"));
        assert!(yaml.contains("\n    path: ./node.txt\n"));
        assert!(!yaml.contains("{{"));
        assert_eq!(yaml.lines().count(), BUILT_IN.lines().count());
    }

    #[test]
    fn replaces_every_occurrence_and_nothing_else() {
        assert_eq!(
            render(
                "{{LISTEN_PORT}} {{LISTEN_HOST}}:{{LISTEN_PORT}} {{OTHER}} {{ LISTEN_PORT }} {LISTEN_PORT} $1",
                "127.0.0.1",
                80
            ),
            "80 127.0.0.1:80 {{OTHER}} {{ LISTEN_PORT }} {LISTEN_PORT} $1"
        );
    }

    #[test]
    fn falls_back_only_when_absent() {
        assert_eq!(load_with(None, false).unwrap(), BUILT_IN);
        assert_eq!(load_with(Some("no/such.tmpl"), false).unwrap(), BUILT_IN);
        // Exists, but is a directory.
        assert!(load_with(Some("src"), false).is_err());
    }

    #[test]
    fn path_is_relative_to_the_config_or_absolute() {
        let absolute = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        for path in ["Cargo.toml", absolute] {
            assert!(
                load_with(Some(path), true)
                    .unwrap()
                    .starts_with("[package]")
            );
        }
    }

    /// The tailnet is allowed before anything is rejected, and only
    /// `allow_tailscale` makes the difference.
    #[test]
    fn the_built_in_template_gets_the_tailscale_parts() {
        let template = load_with(None, true).unwrap();
        let policy =
            "dns:\n  nameserver-policy:\n    '+.ts.net': 100.100.100.100\n  enable: true\n";
        assert!(template.contains(policy), "{template}");
        let rules = format!(
            "\nrules:\n{}  - IP-CIDR6,::/0,REJECT,no-resolve\n",
            rules("  ")
        );
        assert!(template.contains(&rules), "{template}");
        let without: String = template
            .lines()
            .filter(|line| !line.contains("ts.net") && !line.contains("DIRECT"))
            .map(|line| format!("{line}\n"))
            .collect();
        assert_eq!(without.replace("  nameserver-policy:\n", ""), BUILT_IN);
        for range in ["100.64.0.0/10", "fd7a:115c:a1e0::/48"] {
            assert!(!BUILT_IN.contains(&format!("{range},DIRECT")));
        }
        assert!(BUILT_IN.contains("\n  - IP-CIDR,100.64.0.0/10,REJECT,no-resolve\n"));
        // With `ipv6: false` mihomo refuses every IPv6 address, the tailnet's too.
        assert!(BUILT_IN.contains("\nipv6: true\n"));
    }

    #[test]
    fn custom_templates_keep_their_style() {
        let cases = [
            // Any indentation, comments, items in the column of the key, and
            // the new entry goes first.
            (
                "dns: # resolver\n    # comment\n    enable: true\n    nameserver-policy: # mine\n        \
                 'geosite:cn': 223.5.5.5\n        \"+.a.com,+.b.com\":\n        - 1.1.1.1\nrules:\n# first\n- MATCH,PROXY\n",
                format!(
                    "dns: # resolver\n    # comment\n    enable: true\n    nameserver-policy: # mine\n        \
                     '+.ts.net': 100.100.100.100\n        'geosite:cn': 223.5.5.5\n        \"+.a.com,+.b.com\":\n        \
                     - 1.1.1.1\nrules:\n{}# first\n- MATCH,PROXY\n",
                    rules("")
                ),
            ),
            // A new policy, at the end of the file without a newline.
            (
                "rules:\n   - MATCH,PROXY\n\"dns\":\n   enable: true\n   nameserver: [1.1.1.1]",
                format!(
                    "rules:\n{}   - MATCH,PROXY\n\"dns\":\n   nameserver-policy:\n      \
                     '+.ts.net': 100.100.100.100\n   enable: true\n   nameserver: [1.1.1.1]",
                    rules("   ")
                ),
            ),
            // An empty policy and empty rules.
            (
                "dns:\n  nameserver-policy:\n  enable: true\n'rules':",
                format!(
                    "dns:\n  nameserver-policy:\n    '+.ts.net': 100.100.100.100\n  enable: true\n'rules':\n{}",
                    rules("  ")
                ),
            ),
            // Windows line ends.
            (
                "dns:\r\n  enable: true\r\nrules:\r\n  - MATCH,PROXY\r\n",
                format!(
                    "dns:\r\n  nameserver-policy:\r\n    '+.ts.net': 100.100.100.100\r\n  enable: true\r\n\
                     rules:\r\n{}  - MATCH,PROXY\r\n",
                    rules("  ").replace('\n', "\r\n")
                ),
            ),
        ];
        for (template, expected) in cases {
            assert_eq!(with_tailscale(template).as_deref(), Some(&*expected));
        }
    }

    #[test]
    fn a_policy_for_all_of_ts_net_is_left_alone() {
        for entry in [
            "'+.ts.net': 1.2.3.4",
            "\"+.TS.net\": [1.2.3.4]",
            "+.ts.net: 1.2.3.4",
            ".ts.net:",
            "\"a.com, +.ts.net\": 1.2.3.4",
        ] {
            let template = format!("dns:\n  nameserver-policy:\n    {entry}\n    - x\nrules:\n");
            let expected = format!("{template}{}", rules("  "));
            assert_eq!(with_tailscale(&template), Some(expected), "{entry}");
        }
        for entry in [
            "'*.ts.net': x",
            "ts.net: x",
            "'+.a.ts.net': x",
            "+.net: x",
            "'+.ts.net.example': x",
        ] {
            let template = format!("dns:\n  nameserver-policy:\n    {entry}\n");
            let expected = format!("dns:\n  nameserver-policy:\n    {POLICY}\n    {entry}\n");
            assert_eq!(with_tailscale(&template), Some(expected), "{entry}");
        }
    }

    #[test]
    fn nothing_is_added_where_mihomo_does_not_need_it() {
        for template in [
            "",
            "mixed-port: 1\n",
            // Not at the top level, or other keys.
            "proxies:\n  - name: x\n    rules:\n      - a\ndns-x:\n  nameserver-policy:\n",
            "rule-providers:\n  rules:\n    type: http\nkey: |\n  rules:\n  dns:\n",
            // Empty, so mihomo's DNS is off.
            "dns:\n# comment\nmode: rule\n",
            "dns: # off\n",
        ] {
            assert_eq!(with_tailscale(template).as_deref(), Some(template));
        }
    }

    #[test]
    fn what_cannot_be_patched_safely_is_left_alone() {
        for template in [
            "rules: [MATCH,PROXY]\n",
            "rules: *common\n",
            "rules: &common\n  - MATCH,PROXY\n",
            "rules: !!seq\n  - MATCH,PROXY\n",
            "rules:\n  a: b\n",
            "dns: {enable: true}\n",
            "dns:\n  nameserver-policy: {}\n",
            "dns:\n  nameserver-policy: *policy\n",
            "dns:\n  <<: *base\n  enable: true\n",
            "<<: *base\nmixed-port: 1\n",
        ] {
            assert_eq!(with_tailscale(template), None, "{template}");
        }
        // With an explicit policy, a merge key does not matter.
        let merged = "dns:\n  <<: *base\n  nameserver-policy:\n    a: b\n";
        assert!(with_tailscale(merged).unwrap().contains("'+.ts.net'"));
    }

    #[test]
    fn a_template_that_cannot_be_patched_is_used_as_it_is() {
        let dir = std::env::temp_dir().join(format!("px-template-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let flow = format!("rules: [{}, MATCH,PROXY]\ndns: {{}}\n", RULES.join(", "));
        let by_hand = flow.replace("{}", "{nameserver-policy: {'+.ts.net': 100.100.100.100}}");
        for template in [flow, by_hand] {
            std::fs::write(dir.join("t.tmpl"), &template).unwrap();
            let path = dir.join("t.tmpl");
            assert_eq!(load_with(path.to_str(), true).unwrap(), template);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
