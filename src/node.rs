//! Choosing a node and normalizing its share link. Links contain credentials:
//! nothing here may put one into an error message.

use std::ffi::OsString;

use anyhow::{Context, anyhow, bail};

use crate::types::{Config, Invocation, NODE_ENV, Result, URL_ENV};

/// The normalized link of the node to use:
/// `--url` > `--node` > `PX_URL` > `PX_NODE` > `target.node` > `default_node`.
pub fn select(
    invocation: &Invocation,
    config: &Config,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<String> {
    let from_env = |name: &str| match env(name).filter(|value| !value.is_empty()) {
        Some(value) => value
            .into_string()
            .map(Some)
            .map_err(|_| anyhow!("{name} is not valid UTF-8")),
        None => Ok(None),
    };

    if let Some(url) = &invocation.url {
        return checked(url).context("invalid --url");
    }
    if let Some(name) = &invocation.node {
        return named(name, "--node", config);
    }
    if let Some(url) = from_env(URL_ENV)? {
        return checked(&url).with_context(|| format!("invalid {URL_ENV}"));
    }
    if let Some(name) = from_env(NODE_ENV)? {
        return named(&name, NODE_ENV, config);
    }
    if let Some(name) = &invocation.target_node {
        return named(name, "the target's `node`", config);
    }
    if let Some(name) = &config.default_node {
        return named(name, "`default_node`", config);
    }
    bail!("no node selected: set `default_node`, {NODE_ENV} or {URL_ENV}, or use --node or --url")
}

fn named(name: &str, source: &str, config: &Config) -> Result<String> {
    let Some(url) = config.nodes.get(name) else {
        let known: Vec<_> = config.nodes.keys().map(String::as_str).collect();
        bail!(
            "unknown node `{}` from {source} (configured: {})",
            hide_link(name),
            if known.is_empty() {
                "none".to_string()
            } else {
                known.join(", ")
            }
        );
    };
    checked(url).with_context(|| format!("invalid link of node `{name}`"))
}

/// mihomo reads `node.txt` as YAML or as one link per line. Only the form of a
/// link may pass: YAML could define a `direct` proxy, and a control character
/// could smuggle in a second line.
fn checked(url: &str) -> Result<String> {
    if url.trim().is_empty() {
        bail!("the share link is empty");
    }
    if url.chars().any(char::is_control) {
        bail!("the share link contains control characters");
    }
    if !url.split_once("://").is_some_and(|(scheme, rest)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
            && !rest.trim().is_empty()
    }) {
        bail!("the share link does not have the form <scheme>://...");
    }
    Ok(normalize(url))
}

/// `text` as it may appear in a message, for places where a user might have
/// put a share link by mistake.
pub fn hide_link(text: &str) -> &str {
    if text.contains("://") {
        "<share link>"
    } else {
        text
    }
}

/// Append the default `:443` to an `anytls://` authority without a port, which
/// mihomo's link parser insists on. All other bytes and links are unchanged.
pub fn normalize(url: &str) -> String {
    const SCHEME: &str = "anytls://";
    let Some(rest) = url
        .get(..SCHEME.len())
        .filter(|scheme| scheme.eq_ignore_ascii_case(SCHEME))
        .map(|_| &url[SCHEME.len()..])
    else {
        return url.to_string();
    };
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let after_host = if host_port.starts_with('[') {
        // Without a closing bracket there is no telling what was meant.
        host_port.split_once(']').map(|(_, after)| after)
    } else {
        match host_port.find(':') {
            None if host_port.is_empty() => None,
            None => Some(""),
            Some(0) => None,
            // Two colons or more: a bare IPv6 literal, ambiguous, left alone.
            Some(colon) => Some(&host_port[colon..]),
        }
    };
    let missing = match after_host {
        Some("") => ":443",
        Some(":") => "443",
        _ => return url.to_string(),
    };
    let (head, tail) = url.split_at(SCHEME.len() + authority.len());
    format!("{head}{missing}{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn anytls_gets_the_default_port() {
        for (url, expected) in [
            ("anytls://pw@host", "anytls://pw@host:443"),
            ("anytls://host", "anytls://host:443"),
            ("anytls://pw@host/", "anytls://pw@host:443/"),
            ("anytls://pw@host?sni=x", "anytls://pw@host:443?sni=x"),
            ("anytls://pw@host/?sni=x#t", "anytls://pw@host:443/?sni=x#t"),
            ("anytls://pw@host#tag:1", "anytls://pw@host:443#tag:1"),
            ("anytls://pw@host/?a=b@c:1", "anytls://pw@host:443/?a=b@c:1"),
            ("AnyTLS://pw@Host/%20", "AnyTLS://pw@Host:443/%20"),
            ("anytls://[::1]", "anytls://[::1]:443"),
            (
                "anytls://pw@[2001:db8::1]/?sni=x",
                "anytls://pw@[2001:db8::1]:443/?sni=x",
            ),
            ("anytls://pw@host:", "anytls://pw@host:443"),
            ("anytls://pw@host:/?sni=x", "anytls://pw@host:443/?sni=x"),
            ("anytls://pw@[::1]:", "anytls://pw@[::1]:443"),
            ("anytls://user:pw@host", "anytls://user:pw@host:443"),
            ("anytls://p@w:1@host#t", "anytls://p@w:1@host:443#t"),
            ("anytls://密码@例子.com/?x", "anytls://密码@例子.com:443/?x"),
        ] {
            assert_eq!(normalize(url), expected);
            assert_eq!(normalize(expected), expected, "not idempotent");
        }
    }

    #[test]
    fn everything_else_is_untouched() {
        for url in [
            "anytls://pw@host:8443/?sni=x",
            "anytls://[::1]:8443",
            "anytls://pw@[2001:db8::1]:8443/?sni=x#t",
            "anytls://pw@2001:db8::1/?sni=x",
            "anytls://pw@::1",
            "anytls://pw@[::1",
            "anytls://pw@[::1]junk",
            "anytls://",
            "anytls://pw@",
            "anytls://pw@:8443",
            "anytls://pw@:",
            "hysteria2://pw@example.com:20000-50000/",
            "hysteria2://pw@example.com",
            "vless://uuid@example.com?encryption=none&type=tcp#tag",
            "anytlsx://host",
            "x-anytls://host",
            "anytls:/",
            "例子例子例子",
            "",
        ] {
            assert_eq!(normalize(url), url);
        }
    }

    fn config() -> Config {
        Config {
            default_node: Some("default".into()),
            nodes: ["default", "target", "env", "flag"]
                .map(|name| (name.to_string(), format!("anytls://secret@{name}")))
                .into(),
            ..Config::default()
        }
    }

    fn select_with(invocation: &Invocation, env: &[(&str, &str)]) -> Result<String> {
        select(invocation, &config(), &|name| {
            env.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.into())
        })
    }

    #[test]
    fn precedence() {
        let envs = [("PX_URL", "anytls://secret@url-env"), ("PX_NODE", "env")];
        let mut invocation = Invocation {
            url: Some("anytls://secret@url-flag".into()),
            node: Some("flag".into()),
            target_node: Some("target".into()),
            ..Invocation::default()
        };
        let host = |invocation: &Invocation, env: &[(&str, &str)]| {
            select_with(invocation, env)
                .unwrap()
                .replace("anytls://secret@", "")
        };
        assert_eq!(host(&invocation, &envs), "url-flag:443");
        invocation.url = None;
        assert_eq!(host(&invocation, &envs), "flag:443");
        invocation.node = None;
        assert_eq!(host(&invocation, &envs), "url-env:443");
        assert_eq!(host(&invocation, &envs[1..]), "env:443");
        let empty = [("PX_URL", ""), ("PX_NODE", "")];
        assert_eq!(host(&invocation, &empty), "target:443");
        invocation.target_node = None;
        assert_eq!(host(&invocation, &[]), "default:443");
    }

    #[test]
    fn nothing_selected_is_an_error() {
        let error = select(&Invocation::default(), &Config::default(), &|_| None);
        assert!(error.unwrap_err().to_string().contains("no node selected"));
    }

    #[test]
    fn bad_links_are_rejected_without_showing_them() {
        for url in [
            "",
            "  ",
            "anytls://secret@h\nanytls://secret@evil",
            "anytls://secret@h\r",
            "anytls://secret@h\0",
            "anytls://secret@h\u{85}",
            "anytls//secret",
            "anytls:/secret@h",
            "secret@h:443",
            "://secret@h",
            "1a://secret@h",
            "any_tls://secret@h",
            "änytls://secret@h",
            " anytls://secret@h",
            "anytls://",
            "anytls:// ",
            "proxies: [{name: secret, type: direct}]",
            "proxies: [{name: secret, type: direct, x: 'a://b'}]",
            "{proxies: [{name: 'a://secret', type: direct}]}",
            "c2VjcmV0Oi8vc2VjcmV0",
        ] {
            let config = Config {
                default_node: Some("bad".into()),
                nodes: [("bad".to_string(), url.to_string())].into(),
                ..Config::default()
            };
            let option = Invocation {
                url: Some(url.into()),
                ..Invocation::default()
            };
            let env = |name: &str| (name == "PX_URL").then(|| url.into());
            let mut results = vec![
                select(&option, &config, &|_| None),
                select(&Invocation::default(), &config, &|_| None),
            ];
            // An empty variable counts as unset.
            if !url.is_empty() {
                results.push(select(&Invocation::default(), &config, &env));
            }
            for result in results {
                let error = format!("{:#}", result.unwrap_err());
                assert!(!error.contains("secret"), "{error}");
                assert!(error.contains("share link"), "{url:?}: {error}");
            }
        }
    }

    #[test]
    fn well_formed_links_pass_byte_for_byte() {
        for url in [
            // The sample in the specification.
            "hysteria2://password@example.com:20000-50000/",
            "anytls://password@example.com:443/?sni=example.com",
            "vless://uuid@example.com:443?encryption=none&security=reality&type=tcp#tag",
            // Unknown schemes are mihomo's business.
            "x+y-z.1://a",
            "vmess://eyJhIjoiYiJ9",
            "ss://YTpi@h:1#标签 with spaces",
        ] {
            let option = Invocation {
                url: Some(url.into()),
                ..Invocation::default()
            };
            assert_eq!(select_with(&option, &[]).unwrap(), url);
        }
    }

    #[test]
    fn unknown_node_lists_names_but_no_links() {
        for name in ["nope", "anytls://secret@host"] {
            let invocation = Invocation {
                node: Some(name.into()),
                ..Invocation::default()
            };
            let error = format!("{:#}", select_with(&invocation, &[]).unwrap_err());
            assert!(error.contains("default, env, flag, target"), "{error}");
            assert!(!error.contains("secret"), "{error}");
        }
    }

    #[test]
    fn non_utf8_environment_is_an_error_not_unset() {
        let bad = |name: &str| (name == "PX_NODE").then(|| OsString::from_vec(vec![0xff]));
        assert!(select(&Invocation::default(), &config(), &bad).is_err());
    }
}
