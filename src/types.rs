//! Data shared between modules. Behaviour lives in the owning modules.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub type Result<T> = anyhow::Result<T>;

/// Hidden subcommand: the sandboxed half of the two-stage process model.
pub const ENTER_SANDBOX: &str = "__enter-sandbox";
/// Hidden subcommand: the TCP -> bridge.sock forwarder inside the Linux netns.
pub const BRIDGE: &str = "__bridge";
/// Hidden subcommand: ssh's `ProxyCommand`, stdin/stdout <-> mihomo.
pub const CONNECT: &str = "__connect";
/// Hidden subcommand: entry point for lock stubs (`<locked path> <original> <args...>`).
pub const LOCKED: &str = "__locked";
/// Set to `1` for everything running inside a px sandbox.
pub const ACTIVE_ENV: &str = "PX_SANDBOX_ACTIVE";
pub const CONFIG_ENV: &str = "PX_CONFIG";
pub const NODE_ENV: &str = "PX_NODE";
pub const URL_ENV: &str = "PX_URL";
pub const VERBOSE_ENV: &str = "PX_VERBOSE";
/// Where mihomo listens, and where the target is told to find it.
pub const LISTEN_HOST: &str = "127.0.0.1";

/// An error that also fixes the process exit code (2 usage, 126 not
/// executable, 127 not found). Any other error exits with 1.
#[derive(Debug)]
pub struct ExitError {
    pub code: i32,
    pub message: String,
}

impl std::fmt::Display for ExitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ExitError {}

/// How the wrapped program ended, after all cleanup is done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Exited(i32),
    Signaled(i32),
}

/// Scheme used in the exported proxy URL. `socks5` is folded into `socks5h`
/// so clients never resolve names locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Scheme {
    #[default]
    Http,
    Socks5h,
}

impl TryFrom<String> for Scheme {
    type Error = String;

    fn try_from(value: String) -> std::result::Result<Self, String> {
        match value.to_ascii_lowercase().as_str() {
            "http" => Ok(Self::Http),
            "socks5" | "socks5h" => Ok(Self::Socks5h),
            _ => Err(format!(
                "unsupported proxy scheme `{value}` (expected http, socks5h or socks5)"
            )),
        }
    }
}

impl From<Scheme> for String {
    fn from(scheme: Scheme) -> Self {
        scheme.to_string()
    }
}

impl std::fmt::Display for Scheme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Http => "http",
            Self::Socks5h => "socks5h",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnvMode {
    #[default]
    Allowlist,
    Inherit,
}

/// The `[env]` table.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EnvPolicy {
    pub mode: EnvMode,
    pub keep: Vec<String>,
    pub unset_prefixes: Vec<String>,
    pub timezone: Option<String>,
    pub locale: Option<String>,
    pub set: BTreeMap<String, String>,
}

/// A `[targets.<name>]` table.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub bin: PathBuf,
    #[serde(default)]
    pub node: Option<String>,
    #[serde(default)]
    pub prepend_args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// These two override the global switches.
    #[serde(default)]
    pub allow_tailscale: Option<bool>,
    #[serde(default)]
    pub allow_ssh: Option<bool>,
    /// Replaces the global list, even when empty.
    #[serde(default)]
    pub unsandboxed_executables: Option<Vec<PathBuf>>,
    /// Create a `<name> -> px` symlink in the shadow directory during `px sync`.
    #[serde(default = "enabled")]
    pub shadow: bool,
    /// Replace the target binary with a sandbox-only stub (`px lock`) and
    /// refresh it when px launches the target.
    #[serde(default)]
    pub lock: bool,
}

fn enabled() -> bool {
    true
}

/// `config.toml`. Unknown keys are errors: a typo must not silently weaken
/// the sandbox.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub default_node: Option<String>,
    pub mihomo_template: Option<PathBuf>,
    pub scheme: Scheme,
    pub no_proxy: String,
    pub target_env_vars: Vec<String>,
    pub linux_namespaces: bool,
    /// Let mihomo connect directly to the tailnet this machine is in.
    pub allow_tailscale: bool,
    /// Make ssh use the proxy without being told to.
    pub allow_ssh: bool,
    pub deny_executables: Vec<String>,
    /// Linux: absolute paths hidden from the target, in addition to the
    /// entrances of the host's systemd and D-Bus.
    pub mask_paths: Vec<PathBuf>,
    /// macOS: absolute paths of programs that run outside the sandbox, with
    /// everything they start.
    pub unsandboxed_executables: Vec<PathBuf>,
    pub env: EnvPolicy,
    pub nodes: BTreeMap<String, String>,
    pub targets: BTreeMap<String, Target>,
}

/// A parsed config plus the directory relative paths are resolved against.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: Config,
    pub dir: PathBuf,
    /// Resolved absolute path of the config file (even if absent).
    pub path: PathBuf,
    /// Whether `path` existed on disk (`false` when falling back to defaults).
    pub exists: bool,
}

/// What the command line asked for.
#[derive(Debug)]
pub enum Action {
    /// `--help` / `--version`: text for stdout, exit 0.
    Print(String),
    Run(Box<Invocation>),
    Sync,
    Init(Shell),
    /// Validated `[targets]` names; empty when none were given on the CLI.
    Lock(Vec<String>),
    Unlock(Vec<String>),
    Doctor,
}

/// Shell supported by `px init`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    Fish,
    Zsh,
    Bash,
}

/// One program to run. Arguments are raw `OsString`s and are never re-parsed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Invocation {
    /// As configured (`target.bin`) or typed after `--`; not yet looked up.
    pub program: OsString,
    /// `argv[0]` the program sees.
    pub argv0: OsString,
    pub args: Vec<OsString>,
    /// `target.env`.
    pub env: BTreeMap<String, String>,
    /// True for `[targets]` entries, false for `px -- cmd`.
    pub is_target: bool,
    /// Key in `[targets]`, when `is_target` is true.
    pub target: Option<String>,
    /// `target.lock`.
    pub lock: bool,
    /// `--url`, highest priority.
    pub url: Option<String>,
    /// `--node`.
    pub node: Option<String>,
    /// `target.node`, only above `default_node`.
    pub target_node: Option<String>,
    /// `target.allow_tailscale` and `target.allow_ssh`, override the config.
    pub allow_tailscale: Option<bool>,
    pub allow_ssh: Option<bool>,
    /// `target.unsandboxed_executables`, replaces the config's list.
    pub unsandboxed_executables: Option<Vec<PathBuf>>,
    /// `--scheme`, overrides the config.
    pub scheme: Option<Scheme>,
    /// `--port`; random when absent.
    pub port: Option<u16>,
}

/// Everything `__enter-sandbox` needs, written as JSON to `<temp_dir>/plan.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Plan {
    /// Port mihomo listens on; also the port bound inside the Linux netns.
    pub port: u16,
    /// `scheme://127.0.0.1:port`.
    pub proxy_url: String,
    pub no_proxy: String,
    pub env: EnvPolicy,
    pub target_env: BTreeMap<String, String>,
    pub allow_tailscale: bool,
    pub allow_ssh: bool,
    pub deny_executables: Vec<String>,
    pub mask_paths: Vec<PathBuf>,
    /// As configured; macOS checks and resolves them in `__enter-sandbox`.
    #[serde(default)]
    pub unsandboxed_executables: Vec<PathBuf>,
    /// `(original, stub)` pairs for locked binaries. In Linux mount namespaces
    /// `original` is bind-mounted read-only over `stub`; otherwise the stub
    /// execs `original` itself.
    #[serde(default)]
    pub restore_mounts: Vec<(PathBuf, PathBuf)>,
    /// Linux only: how the child is isolated. `None` on macOS.
    pub linux: Option<LinuxPlan>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinuxPlan {
    /// Enter new user/net/uts/mnt namespaces; `<temp_dir>/bridge.sock` leads
    /// to mihomo. `supervisor` is the supervisor's pid.
    Namespaces { supervisor: i32 },
    /// Stay in the host namespaces; `control` is the inherited fd of the
    /// socket over which the seccomp listener is handed to the supervisor.
    Host { control: i32 },
}
