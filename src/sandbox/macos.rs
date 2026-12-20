//! Seatbelt rules px adds to the profile nono generates. The last match wins,
//! though not always between an allow and a deny that both name a host and
//! port: in a small profile it depends on the port numbers. nono emits
//! `(allow|deny network...` rules after its own network section and all others
//! after its broad grants.
//!
//! A sandboxed process cannot execute a setuid or setgid program (EPERM). A
//! `process-exec` rule `(with no-sandbox)` lets it, and the program and
//! everything it starts then run without a profile. Such a rule matches the
//! name the file was executed by, with every symlink expanded (`/private/tmp`,
//! not `/tmp`) and in any case on a case-insensitive volume, but not its other
//! hard links; for a `#!` script, the interpreter's name. Between it and a
//! `(deny process-exec` for the same file the last match wins.
//!
//! Seatbelt knows no address but `*` and `localhost`, and its `localhost` is
//! every address of this machine, the wildcards included. So the target may
//! listen on all of them, and whoever reaches this machine may connect: Seatbelt
//! does not check the peer of an accepted connection.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, ensure};

use super::deny::Denied;
use super::unsandboxed::Unsandboxed;
use crate::node::hide_link;
use crate::types::Result;
use crate::util;

#[cfg(target_os = "macos")]
pub fn isolate(
    port: u16,
    dir: &Path,
    denied: &[Denied],
    unsandboxed: &[Unsandboxed],
) -> Result<()> {
    let mut caps = super::capabilities(port)?.block_dns();
    for rule in rules(&dir.canonicalize()?, denied, unsandboxed)? {
        caps.add_platform_rule(rule)?;
    }
    nono::Sandbox::apply_auto(&caps)?;
    Ok(())
}

/// `dir` is the temp dir, as a canonical path.
fn rules(dir: &Path, denied: &[Denied], unsandboxed: &[Unsandboxed]) -> Result<Vec<String>> {
    let mut rules: Vec<String> = [
        // Credentials are not isolated: undo nono's keychain block.
        r#"(allow mach-lookup (global-name "com.apple.SecurityServer"))"#,
        r#"(allow mach-lookup (global-name "com.apple.securityd"))"#,
        r#"(allow mach-lookup (global-name "com.apple.security.keychaind"))"#,
        r#"(allow mach-lookup (global-name "com.apple.secd"))"#,
        r#"(allow mach-lookup (global-name "com.apple.security.agent"))"#,
        // Daemons that would resolve names or fetch URLs outside the sandbox.
        // Keep these two and the three process-launch rules below in sync with
        // `lock::probe`.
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
        // TCP within this machine, which includes the services of others.
        // mihomo listens on the proxy port only.
        r#"(allow network-bind (local tcp "localhost:*"))"#,
        r#"(allow network-inbound (local tcp "localhost:*"))"#,
        r#"(allow network-outbound (remote tcp "localhost:*"))"#,
        // A DNS server on any address of this machine. Tested to hold in the
        // profiles px generates, where the proxy's and the Unix sockets' grants
        // come first; with neither, it held for some ports only.
        r#"(deny network-outbound (remote tcp "localhost:53"))"#,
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
    // Before the denies, which then win wherever both match.
    let mut freed = BTreeSet::new();
    for program in unsandboxed {
        if paths.contains(&program.path) || paths.contains(&program.real) {
            util::verbose(format_args!(
                "unsandboxed_executables: {} is left out, deny_executables denies it",
                hide_link(&program.path.to_string_lossy())
            ));
        } else if freed.insert(&program.real) {
            let real = quote(&program.real).context("unsandboxed_executables")?;
            rules.push(format!(
                "(allow process-exec (literal {real}) (with no-sandbox))"
            ));
        }
    }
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
        let rules = rules(Path::new(r#"/private/t"mp/px-abc"#), &denied, &[]).unwrap();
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
        let rules = rules(Path::new(DIR), &[], &[]).unwrap();
        let position = |needle: &str| rules.iter().rposition(|rule| rule.contains(needle));
        let grant = position("(remote unix-socket)").unwrap();
        assert!(Some(grant) < position("mDNSResponder"));
        // nono takes these for network rules and puts them in the wrong place.
        let network = rules.iter().filter(|rule| rule.contains("network"));
        assert!(!network.into_iter().any(|rule| rule.contains("subpath")));
    }

    #[test]
    fn tcp_within_this_machine_is_open_except_for_dns() {
        let rules = rules(Path::new(DIR), &[], &[]).unwrap();
        let at = |rule: &str| rules.iter().position(|r| r == rule).expect(rule);
        at(r#"(allow network-bind (local tcp "localhost:*"))"#);
        at(r#"(allow network-inbound (local tcp "localhost:*"))"#);
        let outbound = [
            "(allow network-outbound (remote unix-socket))",
            r#"(allow network-outbound (remote tcp "localhost:*"))"#,
            r#"(deny network-outbound (remote tcp "localhost:53"))"#,
        ];
        assert!(outbound.map(at).is_sorted());
        // `*` would also be every other machine.
        for rule in &rules {
            assert!(!rule.contains("udp") && !rule.contains("\"*:"), "{rule}");
        }
    }

    #[test]
    fn nothing_may_be_started_outside_the_sandbox() {
        let rules = rules(Path::new(DIR), &[], &[]).unwrap();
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
        assert!(rules(Path::new(DIR), &denied, &[]).is_err());
        assert!(rules(Path::new("/tmp/a\nb"), &[], &[]).is_err());
        let unsandboxed = [program("/opt/ab", "/opt/a\u{7f}b")];
        let error = rules(Path::new(DIR), &[], &unsandboxed).unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            r#"unsandboxed_executables: "/opt/a\u{7f}b" contains a control character"#
        );
    }

    fn program(path: &str, real: &str) -> Unsandboxed {
        Unsandboxed {
            path: path.into(),
            real: real.into(),
        }
    }

    fn no_sandbox(rules: &[String]) -> Vec<&str> {
        let rules = rules.iter().map(String::as_str);
        rules.filter(|rule| rule.contains("no-sandbox")).collect()
    }

    #[test]
    fn unsandboxed_programs_pass_nono_validation_and_come_before_every_deny() {
        let denied = [denied("/usr/bin/open", "/usr/bin/open")];
        let unsandboxed = [
            program("/bin/ps", "/bin/ps"),
            program("/opt/link", r#"/opt/we"ird\(dir)/tool"#),
        ];
        let rules = rules(Path::new(DIR), &denied, &unsandboxed).unwrap();
        let mut caps = CapabilitySet::new();
        for rule in &rules {
            caps.add_platform_rule(rule.clone()).unwrap();
        }
        assert_eq!(
            no_sandbox(&rules),
            [
                r#"(allow process-exec (literal "/bin/ps") (with no-sandbox))"#,
                r#"(allow process-exec (literal "/opt/we\"ird\\(dir)/tool") (with no-sandbox))"#,
            ]
        );
        let last = rules.iter().rposition(|rule| rule.contains("no-sandbox"));
        let first_deny = rules
            .iter()
            .position(|rule| rule.starts_with("(deny process-exec"));
        assert!(last.unwrap() < first_deny.unwrap(), "{rules:#?}");
    }

    #[test]
    fn a_program_that_is_also_denied_gets_no_rule() {
        let freed = program("/usr/bin/top", "/usr/bin/top");
        // The configured path or the real one, on either side.
        for denied in [
            denied("/opt/ps", "/opt/x"),
            denied("/opt/x", "/opt/ps"),
            denied("/bin/ps", "/opt/x"),
            denied("/opt/x", "/bin/ps"),
        ] {
            let unsandboxed = [program("/opt/ps", "/bin/ps"), freed.clone()];
            let rules = rules(Path::new(DIR), std::slice::from_ref(&denied), &unsandboxed).unwrap();
            assert_eq!(
                no_sandbox(&rules),
                [r#"(allow process-exec (literal "/usr/bin/top") (with no-sandbox))"#],
                "{denied:?}"
            );
        }
    }

    #[test]
    fn each_real_path_gets_one_rule() {
        let unsandboxed = [
            program("/usr/local/bin/ps", "/bin/ps"),
            program("/usr/bin/top", "/usr/bin/top"),
            program("/bin/ps", "/bin/ps"),
        ];
        let rules = rules(Path::new(DIR), &[], &unsandboxed).unwrap();
        assert_eq!(
            no_sandbox(&rules),
            [
                r#"(allow process-exec (literal "/bin/ps") (with no-sandbox))"#,
                r#"(allow process-exec (literal "/usr/bin/top") (with no-sandbox))"#,
            ]
        );
    }

    #[test]
    fn without_unsandboxed_programs_the_rules_are_as_before() {
        let denied = [
            denied("/usr/bin/open", "/usr/bin/open"),
            denied("/opt/link", "/opt/real"),
        ];
        assert_eq!(
            rules(Path::new(DIR), &denied, &[]).unwrap(),
            [
                r#"(allow mach-lookup (global-name "com.apple.SecurityServer"))"#,
                r#"(allow mach-lookup (global-name "com.apple.securityd"))"#,
                r#"(allow mach-lookup (global-name "com.apple.security.keychaind"))"#,
                r#"(allow mach-lookup (global-name "com.apple.secd"))"#,
                r#"(allow mach-lookup (global-name "com.apple.security.agent"))"#,
                r#"(deny mach-lookup (global-name "com.apple.dnssd.service"))"#,
                r#"(deny mach-lookup (global-name "com.apple.nsurlsessiond"))"#,
                "(deny job-creation)",
                "(deny lsopen)",
                "(deny appleevent-send)",
                "(allow system-socket (socket-domain AF_UNIX))",
                "(allow network-outbound (remote unix-socket))",
                "(allow network-bind (local unix-socket))",
                r#"(deny network-outbound (path "/private/var/run/mDNSResponder"))"#,
                r#"(deny network-outbound (path "/var/run/mDNSResponder"))"#,
                r#"(allow network-bind (local tcp "localhost:*"))"#,
                r#"(allow network-inbound (local tcp "localhost:*"))"#,
                r#"(allow network-outbound (remote tcp "localhost:*"))"#,
                r#"(deny network-outbound (remote tcp "localhost:53"))"#,
                r#"(deny file-write* (subpath "/private/tmp/px-abc"))"#,
                r#"(deny file-write-unlink (literal "/private/tmp"))"#,
                r#"(deny file-write-unlink (literal "/private"))"#,
                r#"(deny process-exec (literal "/opt/link"))"#,
                r#"(deny process-exec (literal "/opt/real"))"#,
                r#"(deny process-exec (literal "/usr/bin/open"))"#,
            ]
        );
    }
}
