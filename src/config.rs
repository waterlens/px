//! Locating and parsing `config.toml`.

use std::ffi::OsString;
use std::io;
use std::path::{Component, Path, PathBuf};

use anyhow::Context;

use crate::node::hide_link;
use crate::types::{CONFIG_ENV, Config, EnvMode, EnvPolicy, LoadedConfig, Result, Scheme};
use crate::util;

impl Default for EnvPolicy {
    fn default() -> Self {
        Self {
            mode: EnvMode::Allowlist,
            keep: strings(&[
                "HOME",
                "USER",
                "LOGNAME",
                "PATH",
                "TERM",
                "SHELL",
                "TMPDIR",
                "XDG_RUNTIME_DIR",
                "XDG_CONFIG_HOME",
                "XDG_CACHE_HOME",
                "XDG_DATA_HOME",
            ]),
            unset_prefixes: strings(&["SSH_", "LC_"]),
            timezone: None,
            locale: None,
            set: Default::default(),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            default_node: None,
            mihomo_template: None,
            scheme: Scheme::Http,
            no_proxy: "localhost,127.0.0.1,::1".into(),
            target_env_vars: strings(&["PX_TARGET"]),
            linux_namespaces: true,
            allow_tailscale: true,
            allow_ssh: true,
            deny_executables: Vec::new(),
            mask_paths: Vec::new(),
            unsandboxed_executables: Vec::new(),
            env: EnvPolicy::default(),
            nodes: Default::default(),
            targets: Default::default(),
        }
    }
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

/// Read `$PX_CONFIG`, or else the optional
/// `${XDG_CONFIG_HOME:-$HOME/.config}/px/config.toml`.
pub fn load() -> Result<LoadedConfig> {
    let (path, required) = file()?;
    load_file(&path, required)
}

/// Config path and whether a missing file is an error.
fn file() -> Result<(PathBuf, bool)> {
    match std::env::var_os(CONFIG_ENV).filter(|value| !value.is_empty()) {
        Some(path) => Ok((PathBuf::from(path), true)),
        None => {
            let dir = config_home(std::env::var_os("XDG_CONFIG_HOME"), std::env::home_dir())?;
            Ok((dir.join("px/config.toml"), false))
        }
    }
}

/// Config file that was read and rejected. Carries `target_env_vars`
/// recovered from its text so the file is read once (`PX_CONFIG` may be a
/// pipe).
#[derive(Debug)]
struct Invalid {
    message: String,
    target_env_vars: Vec<String>,
}

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Invalid {}

/// Best-effort `target_env_vars` from a failed [`load`], defaulting to
/// `["PX_TARGET"]`.
pub fn target_env_vars(error: &anyhow::Error) -> Vec<String> {
    match error.downcast_ref::<Invalid>() {
        Some(invalid) => invalid.target_env_vars.clone(),
        None => Config::default().target_env_vars,
    }
}

/// Extract `target_env_vars` even from a broken config: if the whole file does
/// not parse as TOML, scan top-level lines before the first `[table]` header.
fn target_env_vars_in(text: &str) -> Vec<String> {
    let names = match text.parse::<toml::Table>() {
        Ok(table) => env_vars(&table),
        Err(_) => text
            .lines()
            .take_while(|line| !line.trim_start().starts_with('['))
            .filter_map(|line| line.parse::<toml::Table>().ok())
            .find_map(|table| env_vars(&table)),
    };
    names.unwrap_or_else(|| Config::default().target_env_vars)
}

fn env_vars(table: &toml::Table) -> Option<Vec<String>> {
    match table.get("target_env_vars")? {
        toml::Value::Array(items) => items
            .iter()
            .map(|item| item.as_str().map(String::from))
            .collect(),
        _ => None,
    }
}

/// The XDG spec has a relative `XDG_CONFIG_HOME` ignored, like an empty one.
fn config_home(xdg: Option<OsString>, home: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(dir) = xdg.map(PathBuf::from).filter(|dir| dir.is_absolute()) {
        return Ok(dir);
    }
    let home = home
        .filter(|home| !home.as_os_str().is_empty())
        .with_context(|| format!("cannot determine the home directory; set {CONFIG_ENV}"))?;
    Ok(home.join(".config"))
}

fn load_file(path: &Path, required: bool) -> Result<LoadedConfig> {
    let path = std::path::absolute(path)
        .with_context(|| format!("cannot resolve config path {}", path.display()))?;
    let (config, exists) = match std::fs::read_to_string(&path) {
        Ok(text) => match parse(&text) {
            Ok(config) => (config, true),
            Err(reason) => {
                return Err(Invalid {
                    message: format!("invalid config {}: {reason}", path.display()),
                    target_env_vars: target_env_vars_in(&text),
                }
                .into());
            }
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound && !required => {
            util::verbose(format_args!(
                "no config at {}, using defaults",
                path.display()
            ));
            (Config::default(), false)
        }
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read config {}", path.display()));
        }
    };
    let dir = path.parent().unwrap_or(Path::new("/")).to_path_buf();
    Ok(LoadedConfig {
        config,
        dir,
        path,
        exists,
    })
}

/// The error is built by hand because `toml`'s own `Display` quotes the
/// offending source line, and serde quotes string values: either could be a
/// share link.
fn parse(text: &str) -> std::result::Result<Config, String> {
    let config: Config = toml::from_str(text).map_err(|error| {
        let message = match error.message() {
            message if message.contains("://") => "invalid value",
            message => message,
        };
        match error.span().and_then(|span| text.get(..span.start)) {
            Some(before) => {
                let line = before.matches('\n').count() + 1;
                let column = before.chars().rev().take_while(|c| *c != '\n').count() + 1;
                format!("line {line}, column {column}: {message}")
            }
            None => message.to_string(),
        }
    })?;
    for path in &config.mask_paths {
        check_path("mask_paths", path)?;
    }
    for path in &config.unsandboxed_executables {
        check_path("unsandboxed_executables", path)?;
    }
    for (name, target) in &config.targets {
        for path in target.unsandboxed_executables.iter().flatten() {
            check_path("unsandboxed_executables", path)
                .map_err(|problem| format!("{problem} (target {:?})", hide_link(name)))?;
        }
    }
    Ok(config)
}

/// Paths that do not exist are skipped later, so a malformed one would go
/// unnoticed, and masking `/` would hide everything. `key` names the list.
fn check_path(key: &str, path: &Path) -> std::result::Result<(), String> {
    let text = path.to_string_lossy();
    let has = |wanted: fn(&Component) -> bool| path.components().any(|part| wanted(&part));
    let problem = if text.contains(char::is_control) {
        "contains a control character"
    } else if !path.is_absolute() {
        "is not an absolute path"
    } else if has(|part| matches!(part, Component::ParentDir)) {
        "contains `..`"
    } else if !has(|part| matches!(part, Component::Normal(_))) {
        "is the root directory"
    } else {
        return Ok(());
    };
    Err(format!("{key}: {:?} {problem}", hide_link(&text)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../config.example.toml");

    #[test]
    fn example_parses() {
        let config = parse(EXAMPLE).unwrap();
        assert_eq!(config.default_node.as_deref(), Some("node_a"));
        assert_eq!(config.scheme, Scheme::Http);
        assert_eq!(config.nodes.len(), 3);
        assert_eq!(config.env.timezone.as_deref(), Some("America/Los_Angeles"));
        assert_eq!(config.env.set["BROWSER"], "/usr/bin/false");
        let target = &config.targets["mytool"];
        assert_eq!(target.bin, Path::new("/usr/local/bin/mytool-real"));
        assert_eq!(target.node.as_deref(), Some("node_b"));
        assert_eq!(target.prepend_args, ["--no-daemon"]);
        assert_eq!(target.env["MYTOOL_HOME"], "/path");
        assert_eq!((target.allow_tailscale, target.allow_ssh), (None, None));
        // install.sh copies this as the initial config, so `lock` must default to false.
        assert_eq!((target.shadow, target.lock), (true, false));
        assert!(!config.deny_executables.is_empty());
        // For the same reason, nothing may run outside the sandbox.
        assert!(config.unsandboxed_executables.is_empty());
        assert_eq!(target.unsandboxed_executables, None);
    }

    /// The example spells out the documented defaults, so it doubles as their
    /// reference.
    #[test]
    fn defaults_match_the_example() {
        let example = parse(EXAMPLE).unwrap();
        let default = parse("").unwrap();
        assert_eq!(default.scheme, example.scheme);
        assert_eq!(default.no_proxy, example.no_proxy);
        assert_eq!(default.target_env_vars, example.target_env_vars);
        assert_eq!(default.linux_namespaces, example.linux_namespaces);
        assert_eq!(default.no_proxy, "localhost,127.0.0.1,::1");
        assert!(default.allow_tailscale && example.allow_tailscale);
        assert!(default.allow_ssh && example.allow_ssh);
        assert_eq!(default.env.mode, example.env.mode);
        assert_eq!(default.env.keep, example.env.keep);
        assert_eq!(default.env.unset_prefixes, example.env.unset_prefixes);
        assert!(default.deny_executables.is_empty());
        assert!(default.mask_paths.is_empty());
        assert!(Config::default().unsandboxed_executables.is_empty());
        assert_eq!(
            default.unsandboxed_executables,
            example.unsandboxed_executables
        );
        assert!(default.env.set.is_empty());
        assert!(default.env.timezone.is_none() && default.env.locale.is_none());
        assert!(default.default_node.is_none() && default.mihomo_template.is_none());
        assert!(default.nodes.is_empty() && default.targets.is_empty());
        let mytool = &example.targets["mytool"];
        let bare = parse("[targets.t]\nbin = \"x\"\n").unwrap();
        let bare = &bare.targets["t"];
        assert_eq!((bare.shadow, bare.lock), (mytool.shadow, mytool.lock));
        assert_eq!(bare.unsandboxed_executables, mytool.unsandboxed_executables);
    }

    #[test]
    fn targets_are_shadowed_and_unlocked_unless_set() {
        let config = parse(
            "[targets.plain]\nbin = \"a\"\n\
             [targets.both]\nbin = \"b\"\nshadow = false\nlock = true\n\
             [targets.same]\nbin = \"c\"\nshadow = true\nlock = false\n",
        )
        .unwrap();
        let switches = |name: &str| {
            let target = &config.targets[name];
            (target.shadow, target.lock)
        };
        assert_eq!(switches("plain"), (true, false));
        assert_eq!(switches("both"), (false, true));
        assert_eq!(switches("same"), (true, false));
        for wrong in [
            "shadow = 1",
            "shadow = \"false\"",
            "lock = \"yes\"",
            "lock = [true]",
            "shadows = false",
            "locked = true",
            "Lock = true",
        ] {
            let target = format!("[targets.t]\nbin = \"a\"\n{wrong}");
            assert!(parse(&target).is_err(), "{target}");
        }
        // Per target only.
        assert!(parse("lock = true").is_err() && parse("shadow = false").is_err());
    }

    #[test]
    fn partial_env_table_keeps_other_defaults() {
        let config = parse("[env]\nmode = \"inherit\"\n").unwrap();
        assert_eq!(config.env.mode, EnvMode::Inherit);
        assert_eq!(config.env.keep, EnvPolicy::default().keep);
        assert_eq!(config.env.unset_prefixes, ["SSH_", "LC_"]);
    }

    /// The effective value is the target's, if it has one.
    #[test]
    fn switches_are_global_and_per_target() {
        let config = parse(
            "allow_tailscale = false\n\
             [targets.both]\nbin = \"a\"\nallow_tailscale = true\nallow_ssh = false\n\
             [targets.neither]\nbin = \"b\"\n",
        )
        .unwrap();
        assert_eq!((config.allow_tailscale, config.allow_ssh), (false, true));
        let both = &config.targets["both"];
        assert_eq!(
            (both.allow_tailscale, both.allow_ssh),
            (Some(true), Some(false))
        );
        let neither = &config.targets["neither"];
        assert_eq!((neither.allow_tailscale, neither.allow_ssh), (None, None));
        for wrong in [
            "allow_ssh = 1",
            "allow_tailscale = \"yes\"",
            "allow_tailnet = true",
        ] {
            assert!(parse(wrong).is_err(), "{wrong}");
            let target = format!("[targets.t]\nbin = \"a\"\n{wrong}");
            assert!(parse(&target).is_err(), "{target}");
        }
    }

    #[test]
    fn socks5_is_folded_into_socks5h() {
        for name in ["socks5", "socks5h"] {
            let config = parse(&format!("scheme = \"{name}\"")).unwrap();
            assert_eq!(config.scheme, Scheme::Socks5h);
        }
        assert!(parse("scheme = \"ftp\"").is_err());
    }

    #[test]
    fn errors_give_the_position_but_never_a_link() {
        for text in [
            "\nnodes = \"anytls://secret@host\"",
            "[nodes]\na = \"anytls://secret@host",
            "[nodes]\na = \"anytls://secret@host\" x",
            "[nodes]\na = anytls://secret@host",
            "[nodes]\na = [\"anytls://secret@host\"]",
            "\nscheme = \"anytls://secret@host\"",
        ] {
            let error = parse(text).unwrap_err();
            assert!(error.contains("line 2"), "{error}");
            assert!(
                !error.contains("secret") && !error.contains("host"),
                "{error}"
            );
        }
        let typo = parse("deny_executable = []").unwrap_err();
        assert!(typo.contains("deny_executable"), "{typo}");
    }

    #[test]
    fn mask_paths_are_absolute_and_not_the_root() {
        // They need not exist.
        let paths = ["/run/docker.sock", "/nonexistent/a b", "/a/..b/", "/套接字"];
        let config = parse(&format!("mask_paths = {paths:?}")).unwrap();
        assert_eq!(config.mask_paths, paths.map(PathBuf::from));
        for (bad, reason) in [
            ("", "not an absolute path"),
            ("run/docker.sock", "not an absolute path"),
            ("~/x", "not an absolute path"),
            ("anytls://secret@host", "not an absolute path"),
            ("/", "root directory"),
            ("//./", "root directory"),
            ("/run/..", "contains `..`"),
            ("/run/../etc", "contains `..`"),
            ("/run/a\\nb", "control character"),
            ("/run/a\\u0000", "control character"),
            ("/run/a\\u007f", "control character"),
        ] {
            let error = parse(&format!("mask_paths = [\"/ok\", \"{bad}\"]")).unwrap_err();
            assert!(error.starts_with("mask_paths: "), "{error}");
            assert!(error.contains(reason), "{error}");
            assert!(!error.contains(char::is_control), "{error:?}");
            assert!(!error.contains("secret"), "{error}");
        }
    }

    /// The target's list replaces the global one when set, even to `[]`.
    #[test]
    fn unsandboxed_executables_are_global_and_per_target() {
        // They need not exist, on any platform.
        let paths = ["/bin/ps", "/nonexistent/a b", "/a/..b/", "/套接字"];
        let config = parse(&format!(
            "unsandboxed_executables = {paths:?}\n\
             [targets.own]\nbin = \"a\"\nunsandboxed_executables = [\"/usr/bin/top\"]\n\
             [targets.none]\nbin = \"b\"\nunsandboxed_executables = []\n\
             [targets.unset]\nbin = \"c\"\n"
        ))
        .unwrap();
        assert_eq!(config.unsandboxed_executables, paths.map(PathBuf::from));
        let list = |name: &str| config.targets[name].unsandboxed_executables.clone();
        assert_eq!(list("own"), Some(vec![PathBuf::from("/usr/bin/top")]));
        assert_eq!(list("none"), Some(vec![]));
        assert_eq!(list("unset"), None);
        for wrong in [
            "unsandboxed_executables = \"/bin/ps\"",
            "unsandboxed_executables = [1]",
            "unsandboxed_executables = [[\"/bin/ps\"]]",
            "unsandboxed_executables = true",
        ] {
            assert!(parse(wrong).is_err(), "{wrong}");
            let target = format!("[targets.t]\nbin = \"a\"\n{wrong}");
            assert!(parse(&target).is_err(), "{target}");
        }
        for typo in [
            "unsandboxed_executable = [\"/bin/ps\"]",
            "[targets.t]\nbin = \"a\"\nunsandboxed_executable = []",
        ] {
            let error = parse(typo).unwrap_err();
            assert!(
                error.contains("unknown field `unsandboxed_executable`"),
                "{error}"
            );
        }
    }

    /// Same check and same words as `mask_paths`, with the target named when
    /// the entry is a target's.
    #[test]
    fn unsandboxed_executables_are_checked_like_mask_paths() {
        let link = r#""<share link>""#;
        let relative = "is not an absolute path";
        let root = "is the root directory";
        let dots = "contains `..`";
        let control = "contains a control character";
        for (bad, shown, problem) in [
            ("", r#""""#, relative),
            ("ps", r#""ps""#, relative),
            ("bin/ps", r#""bin/ps""#, relative),
            ("~/bin/ps", r#""~/bin/ps""#, relative),
            ("vless://uuid@host:443", link, relative),
            ("/", r#""/""#, root),
            ("//", r#""//""#, root),
            ("/bin/..", r#""/bin/..""#, dots),
            ("/usr/../bin/ps", r#""/usr/../bin/ps""#, dots),
            ("/opt/../vless://uuid@host:443", link, dots),
            (r"/bin/p\ns", r#""/bin/p\ns""#, control),
            (r"/bin/ps\u0000", r#""/bin/ps\0""#, control),
            (r"/bin/ps\u007f", r#""/bin/ps\u{7f}""#, control),
            (r"/vless://uuid@host:443\t", link, control),
        ] {
            let list = format!("[\"/bin/ps\", \"{bad}\"]");
            let expected = format!("unsandboxed_executables: {shown} {problem}");
            let global = parse(&format!("unsandboxed_executables = {list}"));
            assert_eq!(global.unwrap_err(), expected);
            let target = parse(&format!(
                "[targets.ok]\nbin = \"a\"\n\
                 [targets.t]\nbin = \"b\"\nunsandboxed_executables = {list}"
            ));
            assert_eq!(target.unwrap_err(), format!("{expected} (target \"t\")"));
            let mask = parse(&format!("mask_paths = {list}"));
            assert_eq!(mask.unwrap_err(), format!("mask_paths: {shown} {problem}"));
        }
        // The target's name is the user's too.
        for (name, shown) in [
            ("vless://uuid@host:443", r#""<share link>""#),
            (r"a\u001b[31m", r#""a\u{1b}[31m""#),
        ] {
            let text =
                format!("[targets.\"{name}\"]\nbin = \"a\"\nunsandboxed_executables = [\"ps\"]");
            let expected = format!("unsandboxed_executables: \"ps\" {relative} (target {shown})");
            assert_eq!(parse(&text).unwrap_err(), expected);
        }
    }

    #[test]
    fn target_env_vars_are_read_from_a_config_that_does_not_load() {
        let default = || Config::default().target_env_vars;
        let names = target_env_vars_in;
        // Missing or malformed key.
        for text in [
            "",
            "target_env_vars = [\"MINE\"",
            "target_env_vars = \"MINE\"",
            "target_env_vars = [\"MINE\", 1]",
            "target_env_vars = [[\"MINE\"]]",
            "[env]\ntarget_env_vars = [\"MINE\"]",
            "target_env_var = [\"MINE\"]",
            // Inside a table, ignored by the top-level fallback scan.
            "[targets.x\ntarget_env_vars = [\"MINE\"]\n",
            "a = [\n[env]\ntarget_env_vars = [\"MINE\"]\n",
            // Multiline array in a broken file: single-line fallback skips it.
            "target_env_vars = [\n  \"MINE\",\n]\n[targets.x\n",
            "target_env_vars = \"MINE\"\n[targets.x\n",
            "target_env_vars.x = [\"MINE\"]\n[targets.x\n",
        ] {
            assert_eq!(names(text), default(), "{text}");
        }
        // Broken TOML, with a valid single-line `target_env_vars` before any table.
        for text in [
            "target_env_vars = [\"MINE\", \"ALSO\"]\n[targets.x\n",
            "default_node = \nTarget_env_vars = 1\ntarget_env_vars = [\"MINE\", \"ALSO\"] # mine\n",
            "# px\r\n\"target_env_vars\" = [ \"MINE\", \"ALSO\" ]\r\n[targets.x\r\n",
            "  target_env_vars=['MINE','ALSO']\nscheme = http\n",
        ] {
            assert!(text.parse::<toml::Table>().is_err(), "{text}");
            assert_eq!(names(text), ["MINE", "ALSO"], "{text}");
        }
        // Valid TOML that fails `Config` validation.
        for text in [
            "target_env_vars = [\"MINE\", \"ALSO\"]\nbogus = 1\n",
            "scheme = \"ftp\"\ntarget_env_vars = [\"MINE\", \"ALSO\"]\n",
            "target_env_vars = [\"MINE\", \"ALSO\"]\n[targets.t]\nlock = \"yes\"\n",
            "target_env_vars = [\"MINE\", \"ALSO\"]\nmask_paths = [\"/\"]\n",
        ] {
            assert!(parse(text).is_err(), "{text}");
            assert_eq!(names(text), ["MINE", "ALSO"], "{text}");
        }
        assert_eq!(names("target_env_vars = []"), Vec::<String>::new());
        assert_eq!(names(EXAMPLE), parse(EXAMPLE).unwrap().target_env_vars);
    }

    #[test]
    fn a_config_that_does_not_load_is_read_once_for_its_target_variables() {
        let dir = crate::tempdir::TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        dir.write("config.toml", b"target_env_vars = [\"MINE\"]\nbogus = 1\n")
            .unwrap();
        let error = load_file(&path, true).unwrap_err();
        let shown = format!("{error:#}");
        let expected = format!(
            "invalid config {}: line 2, column 1: unknown field",
            path.display()
        );
        assert!(shown.starts_with(&expected), "{shown}");
        // Removing the file proves `target_env_vars` uses the text `load_file` already read.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(target_env_vars(&error), ["MINE"]);
        let unread = load_file(&path, true).unwrap_err();
        assert_eq!(target_env_vars(&unread), Config::default().target_env_vars);
    }

    #[test]
    fn only_the_default_file_may_be_missing() {
        let path = Path::new("/nonexistent/px/config.toml");
        let loaded = load_file(path, false).unwrap();
        assert_eq!(loaded.dir, Path::new("/nonexistent/px"));
        assert_eq!((loaded.path.as_path(), loaded.exists), (path, false));
        assert!(loaded.config.targets.is_empty());
        let error = format!("{:#}", load_file(path, true).unwrap_err());
        assert!(error.contains("/nonexistent/px/config.toml"), "{error}");
    }

    #[test]
    fn a_file_that_was_read_exists() {
        let dir = crate::tempdir::TempDir::new().unwrap();
        dir.write("config.toml", b"[targets.t]\nbin = \"x\"\n")
            .unwrap();
        let path = dir.path().join("config.toml");
        for required in [false, true] {
            let loaded = load_file(&path, required).unwrap();
            assert_eq!((&loaded.path, loaded.exists), (&path, true));
            assert_eq!(loaded.dir, dir.path());
            assert!(loaded.config.targets.contains_key("t"));
        }
    }

    #[test]
    fn the_default_file_follows_xdg_config_home() {
        let home = || Some(PathBuf::from("/home/user"));
        let dir = |xdg: Option<&str>, home| {
            config_home(xdg.map(OsString::from), home).map_err(|error| error.to_string())
        };
        assert_eq!(dir(Some("/xdg/config"), home()), Ok("/xdg/config".into()));
        assert_eq!(dir(Some("/xdg/config"), None), Ok("/xdg/config".into()));
        for xdg in [None, Some(""), Some("relative"), Some("~/.config")] {
            let expected = Ok("/home/user/.config".into());
            assert_eq!(dir(xdg, home()), expected, "{xdg:?}");
        }
        for home in [None, Some(PathBuf::new())] {
            let error = dir(Some("relative"), home).unwrap_err();
            assert!(error.contains(CONFIG_ENV), "{error}");
        }
    }

    #[test]
    fn relative_paths_become_absolute_and_errors_name_the_file() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        // Unit tests run in the package root.
        let loaded = load_file(Path::new("config.example.toml"), true).unwrap();
        assert_eq!(loaded.dir, manifest_dir);
        assert_eq!(loaded.path, manifest_dir.join("config.example.toml"));
        assert!(loaded.exists);
        let error = format!(
            "{:#}",
            load_file(&manifest_dir.join("Cargo.toml"), true).unwrap_err()
        );
        assert!(error.contains("Cargo.toml: line"), "{error}");
    }
}
