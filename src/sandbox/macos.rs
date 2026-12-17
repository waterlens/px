//! Seatbelt rules px adds to the profile nono generates. Last match wins;
//! nono emits `(allow|deny network...` rules after its own network section and
//! all others after its broad grants.
//!
//! To Seatbelt the `localhost:<port>` that nono allows is every address of this
//! machine, on the proxy's port only. There is no narrower form.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, ensure};

use super::deny::Denied;
use crate::types::Result;

#[cfg(target_os = "macos")]
pub fn isolate(port: u16, dir: &Path, denied: &[Denied]) -> Result<()> {
    let mut caps = super::capabilities(port)?.block_dns();
    for rule in rules(&dir.canonicalize()?, denied)? {
        caps.add_platform_rule(rule)?;
    }
    nono::Sandbox::apply_auto(&caps)?;
    Ok(())
}

/// `dir` is the temp dir, as a canonical path.
fn rules(dir: &Path, denied: &[Denied]) -> Result<Vec<String>> {
    let mut rules: Vec<String> = [
        // Credentials are not isolated: undo nono's keychain block.
        r#"(allow mach-lookup (global-name "com.apple.SecurityServer"))"#,
        r#"(allow mach-lookup (global-name "com.apple.securityd"))"#,
        r#"(allow mach-lookup (global-name "com.apple.security.keychaind"))"#,
        r#"(allow mach-lookup (global-name "com.apple.secd"))"#,
        r#"(allow mach-lookup (global-name "com.apple.security.agent"))"#,
        // Daemons that would resolve names or fetch URLs outside the sandbox.
        r#"(deny mach-lookup (global-name "com.apple.dnssd.service"))"#,
        r#"(deny mach-lookup (global-name "com.apple.nsurlsessiond"))"#,
        // launchd and the desktop would start processes outside the sandbox.
        // nono's `(deny default)` covers these too, but only until it grants one.
        "(deny job-creation)",
        "(deny lsopen)",
        "(deny appleevent-send)",
        // Files are not isolated, so neither are Unix sockets, except DNS.
        "(allow system-socket (socket-domain AF_UNIX))",
        "(allow network-outbound (remote unix-socket))",
        "(allow network-bind (local unix-socket))",
        r#"(deny network-outbound (path "/private/var/run/mDNSResponder"))"#,
        r#"(deny network-outbound (path "/var/run/mDNSResponder"))"#,
    ]
    .map(String::from)
    .into();

    // mihomo reads its configuration and the node again when told to.
    rules.push(format!("(deny file-write* (subpath {}))", quote(dir)?));
    // Nor may the directory be replaced by moving one that it is in.
    for parent in dir.ancestors().skip(1).filter(|dir| dir.parent().is_some()) {
        rules.push(format!(
            "(deny file-write-unlink (literal {}))",
            quote(parent)?
        ));
    }

    let paths: BTreeSet<_> = denied.iter().flat_map(|d| [&d.path, &d.real]).collect();
    for path in paths {
        rules.push(format!("(deny process-exec (literal {}))", quote(path)?));
    }
    Ok(rules)
}

/// As a string literal of the profile language.
fn quote(path: &Path) -> Result<String> {
    let path = path
        .to_str()
        .with_context(|| format!("{} is not UTF-8", path.display()))?;
    ensure!(
        !path.contains(char::is_control),
        "{path:?} contains a control character"
    );
    let escaped = path.replace('\\', r"\\").replace('"', "\\\"");
    Ok(format!("\"{escaped}\""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nono::CapabilitySet;

    const DIR: &str = "/private/tmp/px-abc";

    fn denied(path: &str, real: &str) -> Denied {
        Denied {
            path: path.into(),
            real: real.into(),
        }
    }

    #[test]
    fn rules_pass_nono_validation_and_quote_paths() {
        let denied = [
            denied("/usr/bin/open", "/usr/bin/open"),
            denied("/opt/link", r#"/opt/we"ird\(dir)/tool"#),
        ];
        let rules = rules(Path::new(r#"/private/t"mp/px-abc"#), &denied).unwrap();
        let mut caps = CapabilitySet::new();
        for rule in &rules {
            caps.add_platform_rule(rule.clone()).unwrap();
        }
        assert!(rules.contains(&r#"(deny process-exec (literal "/opt/link"))"#.to_string()));
        assert!(
            rules.contains(
                &r#"(deny process-exec (literal "/opt/we\"ird\\(dir)/tool"))"#.to_string()
            )
        );
        for rule in [
            r#"(deny file-write* (subpath "/private/t\"mp/px-abc"))"#,
            r#"(deny file-write-unlink (literal "/private/t\"mp"))"#,
            r#"(deny file-write-unlink (literal "/private"))"#,
        ] {
            assert!(rules.contains(&rule.to_string()), "{rule}");
        }
        assert!(!rules.iter().any(|rule| rule.contains(r#""/""#)));
        let open = rules
            .iter()
            .filter(|rule| rule.contains("/usr/bin/open"))
            .count();
        assert_eq!(open, 1, "identical spellings are emitted once");
    }

    #[test]
    fn dns_denies_come_after_the_unix_socket_grant() {
        let rules = rules(Path::new(DIR), &[]).unwrap();
        let position = |needle: &str| rules.iter().rposition(|rule| rule.contains(needle));
        assert!(position("(allow network-outbound") < position("(deny network-outbound"));
        // nono takes these for network rules and puts them in the wrong place.
        let network = rules.iter().filter(|rule| rule.contains("network"));
        assert!(!network.into_iter().any(|rule| rule.contains("subpath")));
    }

    #[test]
    fn nothing_may_be_started_outside_the_sandbox() {
        let rules = rules(Path::new(DIR), &[]).unwrap();
        for operation in ["job-creation", "lsopen", "appleevent-send"] {
            let about: Vec<_> = rules
                .iter()
                .filter(|rule| rule.contains(operation))
                .collect();
            assert_eq!(about, [&format!("(deny {operation})")]);
        }
    }

    #[test]
    fn control_characters_are_rejected() {
        let denied = [denied("/opt/a\nb", "/opt/ab")];
        assert!(rules(Path::new(DIR), &denied).is_err());
        assert!(rules(Path::new("/tmp/a\nb"), &[]).is_err());
    }
}
