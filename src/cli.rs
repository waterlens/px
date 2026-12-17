//! Turning `argv` into an `Action`. Business arguments are opaque here: they
//! are moved, never inspected.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::anyhow;

use crate::node::hide_link;
use crate::types::{Action, Config, Invocation, Result, Scheme, Target};
use crate::util::{exec_error, exit_error, is_executable, which_all};

const HELP: &str = "\
px - run a command behind an on-demand mihomo proxy, with all other network
     access blocked by the kernel

Usage:
  px [OPTIONS] -- <COMMAND> [ARGS...]   wrap any command
  PX_TARGET=<TARGET> px [ARGS...]       run a configured target
  <TARGET> [ARGS...]                    same, where <TARGET> is a symlink to px

The last two pass every argument to the target unchanged. A target is a
[targets.<name>] entry of the config file.

Options:
  -n, --node <NAME>      node from [nodes] to use
      --url <SHARE_URL>  share link to use instead of a configured node
      --scheme <SCHEME>  scheme of the exported proxy URL: http, socks5h
      --port <PORT>      local mihomo port (default: random)
  -h, --help             print this help
  -V, --version          print the version

Node precedence:
  --url, --node, PX_URL, PX_NODE, the target's `node`, `default_node`

Environment:
  PX_CONFIG   config file (default: ${XDG_CONFIG_HOME:-~/.config}/px/config.toml)
  PX_NODE     node name
  PX_URL      share link
  PX_TARGET   target name (variable names are set by `target_env_vars`)
  PX_VERBOSE  1 prints debug messages to stderr
";

pub fn is_px(argv0: &OsStr) -> bool {
    Path::new(argv0).file_stem() == Some(OsStr::new("px"))
}

/// Decide what to run. `env` looks up an environment variable.
pub fn route(
    argv0: &OsStr,
    args: Vec<OsString>,
    config: &Config,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Action> {
    if !is_px(argv0) {
        let path = Path::new(argv0);
        // The stem is only a fallback, so that `python3.12` can be a target.
        for name in [path.file_name(), path.file_stem()].into_iter().flatten() {
            if let Some(target) = find_target(name, config) {
                return Ok(run_target(target, args));
            }
        }
        return Err(unknown_target(path.file_name().unwrap_or(argv0), config));
    }

    let problem = match split_explicit(&args) {
        Ok((options, command)) => return explicit(&options, command),
        Err(problem) => problem,
    };
    let name = config
        .target_env_vars
        .iter()
        .find_map(|name| env(name).filter(|value| !value.is_empty()));
    if let Some(name) = name {
        return match find_target(&name, config) {
            Some(target) => Ok(run_target(target, args)),
            None => Err(unknown_target(&name, config)),
        };
    }
    match args.first().and_then(|arg| arg.to_str()) {
        Some("-h" | "--help") => Ok(Action::Print(HELP.to_string())),
        Some("-V" | "--version") => {
            Ok(Action::Print(format!("px {}\n", env!("CARGO_PKG_VERSION"))))
        }
        _ => Err(usage(&problem)),
    }
}

fn find_target<'a>(name: &OsStr, config: &'a Config) -> Option<&'a Target> {
    config.targets.get(name.to_str()?)
}

fn unknown_target(name: &OsStr, config: &Config) -> anyhow::Error {
    let known: Vec<_> = config.targets.keys().map(String::as_str).collect();
    anyhow!(
        "no target `{}` in the config (configured: {})",
        hide_link(&name.to_string_lossy()),
        if known.is_empty() {
            "none".to_string()
        } else {
            known.join(", ")
        }
    )
}

fn run_target(target: &Target, args: Vec<OsString>) -> Action {
    let bin = target.bin.as_os_str();
    Action::Run(Invocation {
        program: bin.into(),
        argv0: bin.into(),
        args: target
            .prepend_args
            .iter()
            .map(OsString::from)
            .chain(args)
            .collect(),
        env: target.env.clone(),
        is_target: true,
        target_node: target.node.clone(),
        allow_tailscale: target.allow_tailscale,
        allow_ssh: target.allow_ssh,
        ..Invocation::default()
    })
}

fn usage(problem: &str) -> anyhow::Error {
    exit_error(
        2,
        format!("{problem}\nusage: px [OPTIONS] -- <COMMAND> [ARGS...]   (see `px --help`)"),
    )
}

/// Option values as typed, not validated yet.
#[derive(Default)]
struct Options<'a> {
    node: Option<&'a str>,
    url: Option<&'a str>,
    scheme: Option<&'a str>,
    port: Option<&'a str>,
}

/// Split `[px options] -- <command>...`. `Err` says why `args` does not have
/// that form, in which case nothing in it may be taken for a px option.
fn split_explicit(args: &[OsString]) -> std::result::Result<(Options<'_>, &[OsString]), String> {
    let mut options = Options::default();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if arg == "--" {
            return match rest.as_slice() {
                [] => Err("missing command after `--`".into()),
                command => Ok((options, command)),
            };
        }
        let Some(text) = arg.to_str() else {
            return Err("unexpected argument that is not valid UTF-8".into());
        };
        let (flag, inline) = match text.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, Some(value)),
            _ => (text, None),
        };
        let slot = match flag {
            "-n" | "--node" => &mut options.node,
            "--url" => &mut options.url,
            "--scheme" => &mut options.scheme,
            "--port" => &mut options.port,
            _ if flag.starts_with('-') => {
                return Err(format!("unknown option `{}`", hide_link(flag)));
            }
            _ => return Err(format!("missing `--` before `{}`", hide_link(text))),
        };
        let value = match inline {
            Some(value) => value,
            None => match rest.next() {
                Some(value) if value != "--" => value
                    .to_str()
                    .ok_or_else(|| format!("the value of `{flag}` is not valid UTF-8"))?,
                _ => return Err(format!("option `{flag}` needs a value")),
            },
        };
        *slot = Some(value);
    }
    Err("missing `--` and a command".into())
}

fn explicit(options: &Options, command: &[OsString]) -> Result<Action> {
    let scheme = options
        .scheme
        .map(|value| Scheme::try_from(value.to_string()))
        .transpose()
        .map_err(|problem| usage(&problem))?;
    let port = match options.port {
        Some(value) => match value.parse() {
            Ok(port) if port != 0 => Some(port),
            _ => {
                return Err(usage(&format!(
                    "invalid port `{value}` (expected 1 to 65535)"
                )));
            }
        },
        None => None,
    };
    Ok(Action::Run(Invocation {
        program: command[0].clone(),
        argv0: command[0].clone(),
        args: command[1..].to_vec(),
        url: options.url.map(Into::into),
        node: options.node.map(Into::into),
        scheme,
        port,
        ..Invocation::default()
    }))
}

/// Find the executable of `invocation`. A name with a `/` is used as is, any
/// other is looked up in `PATH`.
pub fn resolve_program(invocation: &Invocation) -> Result<PathBuf> {
    let name = &invocation.program;
    // A target usually has the same name as the px symlink that selects it.
    // Executing that symlink would lead straight back here, forever.
    let is_self = |path: &Path| invocation.is_target && is_this_binary(path);

    if name.as_bytes().contains(&b'/') {
        let path = PathBuf::from(name);
        if is_self(&path) {
            return Err(exit_error(
                126,
                format!(
                    "target binary {} is px itself; set `bin` to the real program",
                    path.display()
                ),
            ));
        }
        if let Err(error) = path.metadata() {
            return Err(exec_error(&path, &error));
        }
        if !is_executable(&path) {
            return Err(exit_error(
                126,
                format!("{} is not an executable file", path.display()),
            ));
        }
        return Ok(path);
    }

    let path = std::env::var_os("PATH").unwrap_or_default();
    which_all(name, &path)
        .find(|candidate| !is_self(candidate))
        .ok_or_else(|| {
            exit_error(
                127,
                format!("command not found: {}", hide_link(&name.to_string_lossy())),
            )
        })
}

/// Same file, through any chain of symlinks or hard links.
fn is_this_binary(path: &Path) -> bool {
    let id = |path: &Path| path.metadata().ok().map(|meta| (meta.dev(), meta.ino()));
    std::env::current_exe().is_ok_and(|exe| id(&exe).is_some() && id(&exe) == id(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ExitError;
    use std::os::unix::ffi::OsStringExt;

    fn config() -> Config {
        toml::from_str(
            r#"
            target_env_vars = ["PX_TARGET", "SECOND"]
            [targets.tool]
            bin = "/opt/tool-real"
            node = "n"
            prepend_args = ["--no-daemon", "-x"]
            env = { A = "1" }
            allow_tailscale = false
            allow_ssh = true
            [targets."python3.12"]
            bin = "/opt/python"
            [targets.python3]
            bin = "/opt/other"
            "#,
        )
        .unwrap()
    }

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    fn route_with(argv0: &str, args: &[OsString], env: &[(&str, &str)]) -> Result<Action> {
        route(OsStr::new(argv0), args.to_vec(), &config(), &|name| {
            env.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.into())
        })
    }

    fn run(argv0: &str, args: &[OsString], env: &[(&str, &str)]) -> Invocation {
        match route_with(argv0, args, env).unwrap() {
            Action::Run(invocation) => invocation,
            Action::Print(_) => panic!("expected a program to run"),
        }
    }

    fn fails(args: &[&str], env: &[(&str, &str)]) -> (i32, String) {
        let error = route_with("px", &os(args), env).unwrap_err();
        let code = error.downcast_ref::<ExitError>().map_or(1, |e| e.code);
        (code, format!("{error:#}"))
    }

    /// Everything that looks like something px might want to interpret.
    fn hostile() -> Vec<OsString> {
        let mut args = os(&[
            "--",
            "-n",
            "x",
            "--help",
            "-V",
            "--url",
            "",
            "--url=anytls://a@b",
            "--port",
            "0",
            "--",
            "a b",
            "__enter-sandbox",
            "\n",
        ]);
        args.push(OsString::from_vec(b"\xff=\xfe".to_vec()));
        args
    }

    fn with_prepended(args: &[OsString]) -> Vec<OsString> {
        let mut all = os(&["--no-daemon", "-x"]);
        all.extend_from_slice(args);
        all
    }

    #[test]
    fn recognizes_px() {
        for name in ["px", "/usr/bin/px", "./px"] {
            assert!(is_px(OsStr::new(name)), "{name}");
        }
        for name in ["", "tool", "/px/tool", "pxx", "PX"] {
            assert!(!is_px(OsStr::new(name)), "{name}");
        }
    }

    #[test]
    fn symlink_mode_passes_everything_through() {
        for argv0 in ["tool", "/home/me/bin/tool"] {
            // PX_TARGET plays no role here.
            let invocation = run(argv0, &hostile(), &[("PX_TARGET", "python3")]);
            assert_eq!(
                invocation,
                Invocation {
                    program: "/opt/tool-real".into(),
                    argv0: "/opt/tool-real".into(),
                    args: with_prepended(&hostile()),
                    env: [("A".to_string(), "1".to_string())].into(),
                    is_target: true,
                    target_node: Some("n".into()),
                    allow_tailscale: Some(false),
                    allow_ssh: Some(true),
                    ..Invocation::default()
                }
            );
        }
        // Not set, so the global values apply.
        let other = run("python3", &[], &[]);
        assert_eq!((other.allow_tailscale, other.allow_ssh), (None, None));
    }

    #[test]
    fn symlink_mode_prefers_the_full_name_over_the_stem() {
        assert_eq!(run("python3.12", &[], &[]).program, "/opt/python");
        assert_eq!(run("python3.13", &[], &[]).program, "/opt/other");
        let error = route_with("/bin/nosuch", &[], &[]).unwrap_err().to_string();
        assert!(
            error.contains("`nosuch`") && error.contains("tool"),
            "{error}"
        );
    }

    #[test]
    fn env_target_mode_passes_everything_through() {
        let env = [("PX_TARGET", ""), ("SECOND", "tool")];
        for args in [
            vec![],
            os(&["log", "--", "file"]),
            os(&["--help"]),
            os(&["-V"]),
            os(&["-n"]),
            os(&["-n", "--", "x"]),
            os(&["-n", "a", "-v", "--", "x"]),
            // No command after `--`, so this is not explicit mode.
            os(&["--"]),
            os(&["-n", "a", "--"]),
            hostile()[1..].to_vec(),
        ] {
            let invocation = run("px", &args, &env);
            assert_eq!(invocation.program, "/opt/tool-real");
            assert_eq!(invocation.args, with_prepended(&args));
            assert_eq!((invocation.node, invocation.url), (None, None));
            assert!(invocation.is_target);
        }
    }

    #[test]
    fn env_target_must_exist() {
        let env = [("PX_TARGET", "nosuch"), ("SECOND", "tool")];
        assert!(fails(&["x"], &env).1.contains("`nosuch`"));
    }

    #[test]
    fn explicit_mode() {
        // An explicit command wins over PX_TARGET.
        let env = [("PX_TARGET", "tool")];
        let mut args = os(&[
            "-n",
            "ignored",
            "--node",
            "a",
            "--url=anytls://p@h/?x=y",
            "--scheme",
            "SOCKS5",
            "--port=8080",
            "--",
            "curl",
            "--",
            "--port",
            "x",
        ]);
        args.push(OsString::from_vec(vec![0xff]));
        let mut expected_args = os(&["--", "--port", "x"]);
        expected_args.push(OsString::from_vec(vec![0xff]));
        assert_eq!(
            run("/usr/bin/px", &args, &env),
            Invocation {
                program: "curl".into(),
                argv0: "curl".into(),
                args: expected_args,
                node: Some("a".into()),
                url: Some("anytls://p@h/?x=y".into()),
                scheme: Some(Scheme::Socks5h),
                port: Some(8080),
                ..Invocation::default()
            }
        );
        assert_eq!(run("px", &os(&["--", "--help"]), &[]).program, "--help");
    }

    #[test]
    fn usage_errors_exit_with_2_and_say_why() {
        for (args, reason) in [
            (&[][..], "missing `--` and a command"),
            (&["--"], "missing command after `--`"),
            (&["curl", "x"], "missing `--` before `curl`"),
            (&["-n", "a", "curl"], "missing `--` before `curl`"),
            (&["-x", "--", "curl"], "unknown option `-x`"),
            (&["--ur=x", "--", "curl"], "unknown option `--ur`"),
            (&["-n"], "`-n` needs a value"),
            (&["--node", "--", "curl"], "`--node` needs a value"),
            (&["--port", "0", "--", "curl"], "invalid port `0`"),
            (&["--port=65536", "--", "curl"], "invalid port `65536`"),
            (&["--port=", "--", "curl"], "invalid port ``"),
            (&["--scheme", "ftp", "--", "curl"], "scheme `ftp`"),
        ] {
            let (code, message) = fails(args, &[]);
            assert_eq!(code, 2, "{args:?}");
            assert!(message.contains(reason), "{args:?}: {message}");
        }
        for args in [
            &["anytls://secret@h", "--", "curl"][..],
            &["-nanytls://secret@h", "--", "curl"],
            &["--ulr=anytls://secret@h", "--", "curl"],
        ] {
            assert!(!fails(args, &[]).1.contains("secret"), "{args:?}");
        }
    }

    #[test]
    fn help_and_version() {
        for (arg, start) in [
            ("-h", "px - "),
            ("--help", "px - "),
            ("-V", "px 0."),
            ("--version", "px 0."),
        ] {
            match route_with("px", &os(&[arg]), &[]).unwrap() {
                Action::Print(text) => assert!(text.starts_with(start) && text.ends_with('\n')),
                Action::Run(_) => panic!("{arg} must print"),
            }
        }
    }

    fn resolve(program: impl Into<OsString>, is_target: bool) -> std::result::Result<PathBuf, i32> {
        resolve_program(&Invocation {
            program: program.into(),
            is_target,
            ..Invocation::default()
        })
        .map_err(|error| error.downcast_ref::<ExitError>().unwrap().code)
    }

    #[test]
    fn resolves_paths_and_names() {
        for is_target in [false, true] {
            assert_eq!(resolve("/bin/sh", is_target), Ok("/bin/sh".into()));
            assert_eq!(resolve("/nonexistent/x", is_target), Err(127));
            assert_eq!(resolve("./Cargo.toml", is_target), Err(126));
            assert_eq!(resolve("/", is_target), Err(126));
            assert_eq!(resolve("px-test-no-such-command", is_target), Err(127));
            assert_eq!(resolve("", is_target), Err(127));
            assert!(resolve("sh", is_target).unwrap().ends_with("sh"));
        }
    }

    #[test]
    fn a_target_may_not_be_px_itself() {
        let exe = std::env::current_exe().unwrap();
        assert_eq!(resolve(&exe, true), Err(126));
        assert_eq!(resolve(&exe, false), Ok(exe));
    }
}
