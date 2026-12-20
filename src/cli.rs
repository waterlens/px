//! Turning `argv` into an `Action`. Business arguments are opaque here: they
//! are moved, never inspected.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::anyhow;

use crate::node::hide_link;
use crate::paths::{self, is_this_binary};
use crate::types::{Action, Config, Invocation, Result, Scheme, Shell, Target};
use crate::util::{exec_error, exit_error, is_executable, which_all};

const HELP: &str = "\
px - run a command behind an on-demand mihomo proxy, with all other network
     access blocked by the kernel

Usage:
  px [OPTIONS] -- <COMMAND> [ARGS...]   wrap any command
  PX_TARGET=<TARGET> px [ARGS...]       run a configured target
  <TARGET> [ARGS...]                    same, where <TARGET> is a symlink to px
  px sync                               link targets to px in the shadow
                                        directory and remove stale links
  px init <fish|zsh|bash>               print shell code that keeps the shadow
                                        directory first in PATH
  px lock [TARGET...]                   sync, then replace each target's binary
                                        with a stub that runs it only inside a
                                        sandbox (default: targets with
                                        `lock = true`)
  px unlock [TARGET...]                 restore locked binaries (default: all);
                                        targets with `lock = true` are re-locked
                                        when next started through px
  px doctor                             check px and each target

Running a target passes every argument to it unchanged. A target is a
[targets.<name>] entry of the config file. The shadow directory is
${XDG_DATA_HOME:-~/.local/share}/px/bin.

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
            if let Some((name, target)) = find_target(name, config) {
                return Ok(run_target(name, target, args));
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
            Some((name, target)) => Ok(run_target(name, target, args)),
            None => Err(unknown_target(&name, config)),
        };
    }
    match args.first().and_then(|arg| arg.to_str()) {
        Some("-h" | "--help") => Ok(Action::Print(HELP.to_string())),
        Some("-V" | "--version") => {
            Ok(Action::Print(format!("px {}\n", env!("CARGO_PKG_VERSION"))))
        }
        Some("sync") => no_arguments("sync", &args[1..]).map(|()| Action::Sync),
        Some("init") => shell(&args[1..]).map(Action::Init),
        Some("lock") => target_names("lock", &args[1..], config).map(Action::Lock),
        Some("unlock") => target_names("unlock", &args[1..], config).map(Action::Unlock),
        Some("doctor") => no_arguments("doctor", &args[1..]).map(|()| Action::Doctor),
        _ => Err(usage(&problem)),
    }
}

fn no_arguments(command: &str, rest: &[OsString]) -> Result<()> {
    match rest {
        [] => Ok(()),
        _ => Err(usage_of(
            &format!("`px {command}` takes no arguments"),
            command,
        )),
    }
}

fn shell(rest: &[OsString]) -> Result<Shell> {
    const FORM: &str = "init <fish|zsh|bash>";
    reject_options("init", rest, FORM)?;
    let problem = match rest {
        [word] => match word.to_str() {
            Some("fish") => return Ok(Shell::Fish),
            Some("zsh") => return Ok(Shell::Zsh),
            Some("bash") => return Ok(Shell::Bash),
            _ => format!(
                "unknown shell `{}` for `px init`",
                hide_link(&word.to_string_lossy())
            ),
        },
        [] => "`px init` needs the name of a shell".into(),
        _ => "`px init` takes the name of one shell".into(),
    };
    Err(usage_of(&problem, FORM))
}

/// Validate target names in `rest` and deduplicate them in order.
fn target_names(command: &str, rest: &[OsString], config: &Config) -> Result<Vec<String>> {
    reject_options(command, rest, &format!("{command} [TARGET...]"))?;
    let mut names: Vec<String> = Vec::new();
    for arg in rest {
        let (name, _) = find_target(arg, config).ok_or_else(|| unknown_target(arg, config))?;
        if !names.contains(name) {
            names.push(name.clone());
        }
    }
    Ok(names)
}

/// No subcommand takes options; treat any leading `-` as an unknown option.
fn reject_options(command: &str, rest: &[OsString], form: &str) -> Result<()> {
    match rest.iter().find(|arg| arg.as_bytes().starts_with(b"-")) {
        Some(option) => Err(usage_of(
            &format!(
                "unknown option `{}` for `px {command}`",
                hide_link(&option.to_string_lossy())
            ),
            form,
        )),
        None => Ok(()),
    }
}

fn find_target<'a>(name: &OsStr, config: &'a Config) -> Option<(&'a String, &'a Target)> {
    config.targets.get_key_value(name.to_str()?)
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

fn run_target(name: &str, target: &Target, args: Vec<OsString>) -> Action {
    let bin = target.bin.as_os_str();
    Action::Run(Box::new(Invocation {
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
        target: Some(name.into()),
        lock: target.lock,
        target_node: target.node.clone(),
        allow_tailscale: target.allow_tailscale,
        allow_ssh: target.allow_ssh,
        unsandboxed_executables: target.unsandboxed_executables.clone(),
        ..Invocation::default()
    }))
}

fn usage(problem: &str) -> anyhow::Error {
    usage_of(problem, "[OPTIONS] -- <COMMAND> [ARGS...]")
}

fn usage_of(problem: &str, form: &str) -> anyhow::Error {
    exit_error(
        2,
        format!("{problem}\nusage: px {form}   (see `px --help`)"),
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
    Ok(Action::Run(Box::new(Invocation {
        program: command[0].clone(),
        argv0: command[0].clone(),
        args: command[1..].to_vec(),
        url: options.url.map(Into::into),
        node: options.node.map(Into::into),
        scheme,
        port,
        ..Invocation::default()
    })))
}

/// Find the executable of `invocation`. A name with a `/` is used as is, any
/// other is looked up in `PATH`.
pub fn resolve_program(invocation: &Invocation) -> Result<PathBuf> {
    let name = &invocation.program;
    // A target usually shares the name of the px symlink that invokes it;
    // resolving back to px or the shadow directory would loop forever.
    if name.as_bytes().contains(&b'/') {
        let path = PathBuf::from(name);
        if invocation.is_target && is_this_binary(&path) {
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
    let found = match invocation.is_target {
        true => paths::programs(name, &path).next(),
        false => which_all(name, &path).next(),
    };
    found.ok_or_else(|| {
        exit_error(
            127,
            format!("command not found: {}", hide_link(&name.to_string_lossy())),
        )
    })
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
            unsandboxed_executables = ["/bin/ps"]
            [targets.tool]
            bin = "/opt/tool-real"
            node = "n"
            prepend_args = ["--no-daemon", "-x"]
            env = { A = "1" }
            allow_tailscale = false
            allow_ssh = true
            unsandboxed_executables = ["/usr/bin/top"]
            [targets."python3.12"]
            bin = "/opt/python"
            unsandboxed_executables = []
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
            Action::Run(invocation) => *invocation,
            other => panic!("expected a program to run, not {other:?}"),
        }
    }

    fn fails(args: &[&str], env: &[(&str, &str)]) -> (i32, String) {
        fails_with(&os(args), env)
    }

    fn fails_with(args: &[OsString], env: &[(&str, &str)]) -> (i32, String) {
        let error = route_with("px", args, env).unwrap_err();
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
                    target: Some("tool".into()),
                    target_node: Some("n".into()),
                    allow_tailscale: Some(false),
                    allow_ssh: Some(true),
                    unsandboxed_executables: Some(vec!["/usr/bin/top".into()]),
                    ..Invocation::default()
                }
            );
        }
        // Not set, so the global values apply.
        let other = run("python3", &[], &[]);
        assert_eq!((other.allow_tailscale, other.allow_ssh), (None, None));
        assert_eq!(other.unsandboxed_executables, None);
        // Set to empty, which is not the same.
        let empty = run("python3.12", &[], &[]).unsandboxed_executables;
        assert_eq!(empty, Some(vec![]));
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
            let list = invocation.unsandboxed_executables;
            assert_eq!(list, Some(vec!["/usr/bin/top".into()]));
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
        // The config's list applies, even to a command named like a target.
        let named = run("px", &os(&["--", "tool"]), &[]);
        assert_eq!(
            (named.is_target, named.unsandboxed_executables),
            (false, None)
        );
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
                other => panic!("{arg} must print, not {other:?}"),
            }
        }
    }

    const SUBCOMMANDS: [&str; 5] = ["sync", "init", "lock", "unlock", "doctor"];

    #[test]
    fn subcommands_are_arguments_of_a_target() {
        for word in SUBCOMMANDS {
            for args in [os(&[word]), os(&[word, "zsh", "tool", "-h", "--"])] {
                let program_and_args = |invocation: Invocation| {
                    assert!(invocation.is_target);
                    (invocation.program, invocation.args)
                };
                let expected = ("/opt/tool-real".into(), with_prepended(&args));
                let linked = run("tool", &args, &[]);
                assert_eq!(program_and_args(linked), expected, "{args:?}");
                let env = [("PX_TARGET", ""), ("SECOND", "tool")];
                let named = run("px", &args, &env);
                assert_eq!(program_and_args(named), expected, "{args:?}");
            }
            // An unknown target in the env var still fails.
            let (code, message) = fails(&[word], &[("PX_TARGET", "nosuch")]);
            assert_eq!(code, 1);
            assert!(message.contains("`nosuch`"), "{message}");
        }
    }

    #[test]
    fn subcommands_are_commands_and_arguments_after_double_dash() {
        for word in SUBCOMMANDS {
            let invocation = run("px", &os(&["--", word, "zsh"]), &[]);
            assert_eq!(
                (invocation.program, invocation.args),
                (word.into(), os(&["zsh"]))
            );
            let env = [("PX_TARGET", "tool")];
            let invocation = run("px", &os(&["-n", "a", "--", "sh", word]), &env);
            assert_eq!(
                (invocation.program, invocation.args, invocation.node),
                ("sh".into(), os(&[word]), Some("a".into()))
            );
            assert!(!invocation.is_target);
        }
    }

    #[test]
    fn subcommands_come_first_and_alone() {
        for (args, expected) in [
            (&["sync"][..], "Sync"),
            (&["doctor"], "Doctor"),
            (&["init", "fish"], "Init(Fish)"),
            (&["init", "zsh"], "Init(Zsh)"),
            (&["init", "bash"], "Init(Bash)"),
            (&["lock"], "Lock([])"),
            (
                &["lock", "python3", "tool", "python3"],
                r#"Lock(["python3", "tool"])"#,
            ),
            (&["unlock"], "Unlock([])"),
            (
                &["unlock", "python3.12", "tool"],
                r#"Unlock(["python3.12", "tool"])"#,
            ),
        ] {
            // An empty target variable is ignored.
            let action = route_with("px", &os(args), &[("PX_TARGET", "")]).unwrap();
            assert_eq!(format!("{action:?}"), expected, "{args:?}");
        }
        // Misspelled or preceded by options: treated as explicit mode, not a subcommand.
        for (args, reason) in [
            (&["-n", "x", "sync"][..], "missing `--` before `sync`"),
            (&["--port=1", "doctor"], "missing `--` before `doctor`"),
            (&["Sync"], "missing `--` before `Sync`"),
            (&["help"], "missing `--` before `help`"),
        ] {
            let (code, message) = fails(args, &[]);
            assert_eq!(code, 2, "{args:?}");
            assert!(message.contains(reason), "{args:?}: {message}");
            assert!(message.contains("usage: px [OPTIONS] -- <COMMAND>"));
        }
    }

    #[test]
    fn subcommand_errors_name_the_subcommand_and_its_usage() {
        let sync = "usage: px sync   (see `px --help`)";
        let doctor = "usage: px doctor   (see `px --help`)";
        let init = "usage: px init <fish|zsh|bash>   (see `px --help`)";
        let lock = "usage: px lock [TARGET...]   (see `px --help`)";
        let unlock = "usage: px unlock [TARGET...]   (see `px --help`)";
        for (args, reason, usage) in [
            (&["sync", "x"][..], "`px sync` takes no arguments", sync),
            (&["sync", "--"], "`px sync` takes no arguments", sync),
            (&["sync", "--help"], "`px sync` takes no arguments", sync),
            (&["sync", ""], "`px sync` takes no arguments", sync),
            (&["doctor", "-h"], "`px doctor` takes no arguments", doctor),
            (
                &["doctor", "tool"],
                "`px doctor` takes no arguments",
                doctor,
            ),
            (&["init"], "`px init` needs the name of a shell", init),
            (&["init", "sh"], "unknown shell `sh` for `px init`", init),
            (&["init", "Zsh"], "unknown shell `Zsh` for `px init`", init),
            (&["init", ""], "unknown shell `` for `px init`", init),
            (
                &["init", "zsh", "bash"],
                "`px init` takes the name of one shell",
                init,
            ),
            (&["init", "--"], "unknown option `--` for `px init`", init),
            (
                &["init", "--help"],
                "unknown option `--help` for `px init`",
                init,
            ),
            (
                &["init", "zsh", "-x"],
                "unknown option `-x` for `px init`",
                init,
            ),
            (&["lock", "-h"], "unknown option `-h` for `px lock`", lock),
            (&["lock", "--"], "unknown option `--` for `px lock`", lock),
            (
                &["lock", "--", "tool"],
                "unknown option `--` for `px lock`",
                lock,
            ),
            // Options are rejected before target names are checked.
            (
                &["lock", "nosuch", "--all"],
                "unknown option `--all` for `px lock`",
                lock,
            ),
            (
                &["unlock", "tool", "-"],
                "unknown option `-` for `px unlock`",
                unlock,
            ),
        ] {
            let (code, message) = fails(args, &[]);
            assert_eq!(code, 2, "{args:?}");
            assert_eq!(message, format!("{reason}\n{usage}"), "{args:?}");
        }
        for (args, name) in [
            (&["lock", "nosuch"][..], "`nosuch`"),
            (&["lock", "tool", "nosuch"], "`nosuch`"),
            (&["unlock", "Tool"], "`Tool`"),
            (&["unlock", ""], "``"),
        ] {
            let (code, message) = fails(args, &[]);
            assert_eq!(code, 1, "{args:?}");
            assert!(message.starts_with(&format!("no target {name} in the config")));
            assert!(message.contains("python3, python3.12, tool"), "{message}");
        }
        let odd = || OsString::from_vec(b"\xff".to_vec());
        for (command, code) in [
            ("sync", 2),
            ("doctor", 2),
            ("init", 2),
            ("lock", 1),
            ("unlock", 1),
        ] {
            let (actual, message) = fails_with(&[command.into(), odd()], &[]);
            assert_eq!(actual, code, "{command}: {message}");
        }
    }

    #[test]
    fn subcommands_never_echo_a_share_link() {
        for args in [
            &["sync", "anytls://secret@h"][..],
            &["doctor", "anytls://secret@h"],
            &["init", "anytls://secret@h"],
            &["init", "-anytls://secret@h"],
            &["init", "zsh", "anytls://secret@h"],
            &["lock", "anytls://secret@h"],
            &["lock", "--url=anytls://secret@h"],
            &["unlock", "tool", "anytls://secret@h"],
        ] {
            let (_, message) = fails(args, &[]);
            assert!(!message.contains("secret"), "{args:?}: {message}");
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
