//! The switches `allow_tailscale` and `allow_ssh`, seen from outside: what
//! mihomo is given, what the target finds and which way ssh connects. mihomo
//! is a fake that records its configuration and every CONNECT, and then plays
//! an ssh server for as long as it takes to swap banners.
//!
//! Most ssh tests use the real configuration, which is only read, with a host
//! that it leaves alone. OpenSSH takes the home directory from the password
//! database, not from `$HOME`, so on Linux the tests in `fake` run px in a user
//! and mount namespace of their own, with a made-up `/etc/passwd`, `/etc/ssh`
//! and home directory.

mod common;

use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::symlink;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const PX: &str = env!("CARGO_BIN_EXE_px");
const LINK: &str = "vless://user@node.example.com:443?sni=front.example.com#tag";
/// Far above anything that should take time, so that a hang fails the test.
const PATIENCE: Duration = Duration::from_secs(60);
/// What ssh is pointed at when it reads the real configuration.
const HOST: &str = "px-test.example";
/// Keeps ssh from asking, waiting, or writing to the real home directory.
const SSH_OPTIONS: &str = "-o BatchMode=yes -o StrictHostKeyChecking=no \
     -o UserKnownHostsFile=/dev/null -o ControlMaster=no -o ControlPath=none \
     -o ConnectTimeout=20";

const TAILNET_RULES: [&str; 3] = [
    "DOMAIN-SUFFIX,ts.net,DIRECT",
    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
    "IP-CIDR6,fd7a:115c:a1e0::/48,DIRECT,no-resolve",
];
/// Always in the built-in template, before anything that reaches the node.
const LOCAL_REJECTS: [&str; 6] = [
    "IP-CIDR,127.0.0.0/8,REJECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,REJECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,REJECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,REJECT,no-resolve",
    "IP-CIDR,100.64.0.0/10,REJECT,no-resolve",
    "IP-CIDR6,::/0,REJECT,no-resolve",
];
const MAGIC_DNS: &str = "100.100.100.100";

// ---------------------------------------------------------------- fixture

/// A directory with a config, a fake mihomo and a `TMPDIR` for px.
struct Fixture {
    dir: PathBuf,
}

impl Fixture {
    /// `config` has top-level keys first and may end in any table.
    fn new(config: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("ac{}-{next}", std::process::id());
        // On macOS px makes its directory in TMPDIR, and socket paths are short.
        let dir = [
            PathBuf::from(env!("CARGO_TARGET_TMPDIR")),
            std::env::temp_dir(),
        ]
        .map(|base| base.join(&name))
        .into_iter()
        .find(|dir| dir.join("tmp/px-XXXXXX/bridge.sock").as_os_str().len() <= 103)
        .unwrap_or_else(|| Path::new("/tmp").join(&name));
        for name in ["bin", "tmp", "record"] {
            fs::create_dir_all(dir.join(name)).unwrap();
        }
        let fixture = Self { dir };
        fixture.configure(config);
        fixture.helper("mihomo", "mihomo");
        fixture
    }

    fn configure(&self, config: &str) {
        let config = format!("default_node = \"test\"\n{config}\n[nodes]\ntest = \"{LINK}\"\n");
        fs::write(self.dir.join("config.toml"), config).unwrap();
    }

    /// A script in `bin` that runs `helper` below in this test binary.
    fn helper(&self, name: &str, role: &str) -> PathBuf {
        let script = format!(
            "#!/bin/sh\nPX_TEST_ARGS=$(printf '%s\\n' \"$@\")\n\
             PX_TEST_ROLE='{role}' PX_TEST_RECORD='{}'\n\
             export PX_TEST_ARGS PX_TEST_ROLE PX_TEST_RECORD\n\
             exec '{}' --exact helper --ignored --nocapture >/dev/null\n",
            self.dir.join("record").display(),
            std::env::current_exe().unwrap().display(),
        );
        let path = self.dir.join("bin").join(name);
        common::write_program(&path, &script, 0o755);
        path
    }

    fn path(&self) -> String {
        let path = std::env::var("PATH").unwrap();
        format!("{}:{path}", self.dir.join("bin").display())
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(PX);
        command
            .args(args)
            .env_clear()
            .env("PATH", self.path())
            .env("PX_CONFIG", self.dir.join("config.toml"))
            .env("TMPDIR", self.dir.join("tmp"));
        if let Some(home) = std::env::var_os("HOME") {
            command.env("HOME", home);
        }
        command
    }

    fn run(&self, args: &[&str]) -> Done {
        run(&mut self.command(args))
    }

    fn record(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.dir.join("record").join(name)).ok()
    }

    /// What mihomo was given last.
    fn mihomo_config(&self) -> String {
        self.record("config.yaml").expect("mihomo did not run")
    }

    /// Every CONNECT so far: the target and the first line the client sent.
    fn connects(&self) -> Vec<(String, String)> {
        let mut connects: Vec<_> = self
            .record("connects")
            .unwrap_or_default()
            .lines()
            .map(|line| {
                let (target, first) = line.split_once(' ').unwrap_or((line, ""));
                (target.to_owned(), first.to_owned())
            })
            .collect();
        connects.sort();
        connects
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(pid) = self.record("pid").filter(|_| thread::panicking()) {
            // SAFETY: plain system call. A failed test may leave it running.
            unsafe { libc::kill(pid.parse().unwrap(), libc::SIGKILL) };
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct Done {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: String,
}

impl Done {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
}

impl std::fmt::Debug for Done {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let stdout: String = self.text().chars().take(4000).collect();
        let stderr = &self.stderr;
        write!(
            f,
            "{}\n--- stdout:\n{stdout}\n--- stderr:\n{stderr}",
            self.status
        )
    }
}

fn run(command: &mut Command) -> Done {
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    finish(child)
}

/// Wait for `child` while collecting its output; a hang fails the test.
fn finish(mut child: Child) -> Done {
    fn collect(mut pipe: impl Read + Send + 'static) -> thread::JoinHandle<Vec<u8>> {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            bytes
        })
    }
    let stdout = collect(child.stdout.take().unwrap());
    let stderr = collect(child.stderr.take().unwrap());
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if start.elapsed() > PATIENCE {
            let _ = child.kill();
            let _ = child.wait();
            panic!("still running after {PATIENCE:?}");
        }
        thread::sleep(Duration::from_millis(5));
    };
    let stderr = String::from_utf8_lossy(&stderr.join().unwrap()).into_owned();
    Done {
        status,
        stdout: stdout.join().unwrap(),
        stderr,
    }
}

/// `linux_namespaces` values that make a difference here.
fn modes() -> &'static [bool] {
    match cfg!(target_os = "linux") {
        true => &[true, false],
        false => &[false],
    }
}

/// Whether px will use namespaces: configured and possible.
#[cfg(target_os = "linux")]
fn namespaced(configured: bool) -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    configured && *AVAILABLE.get_or_init(px::sandbox::linux::namespaces_available)
}

#[cfg(not(target_os = "linux"))]
fn namespaced(_: bool) -> bool {
    false
}

fn ssh_installed() -> bool {
    static INSTALLED: OnceLock<bool> = OnceLock::new();
    let installed = *INSTALLED.get_or_init(|| {
        let output = Command::new("ssh").arg("-V").stdin(Stdio::null()).output();
        output.is_ok_and(|output| output.status.success())
    });
    if !installed {
        eprintln!("SKIPPED: no ssh");
    }
    installed
}

/// Whether the real ssh configuration leaves `HOST` alone: no proxy of its
/// own, and no master connection that would leave a socket in ~/.ssh.
fn real_ssh() -> bool {
    static CHECK: OnceLock<Result<(), String>> = OnceLock::new();
    if !ssh_installed() {
        return false;
    }
    let check = CHECK.get_or_init(|| {
        let output = Command::new("ssh")
            .args(["-G", HOST])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("`ssh -G` fails here: {stderr}"));
        }
        let options = ssh_options(&String::from_utf8_lossy(&output.stdout));
        if let Some(key) = ["proxycommand", "proxyjump"]
            .into_iter()
            .find(|key| options.iter().any(|(k, _)| k == key))
        {
            return Err(format!("the ssh configuration has a {key} for {HOST}"));
        }
        if ssh_option(&options, "controlmaster").is_some_and(|value| value != "false") {
            return Err(format!(
                "the ssh configuration has a ControlMaster for {HOST}"
            ));
        }
        Ok(())
    });
    match check {
        Ok(()) => true,
        Err(why) => {
            eprintln!("SKIPPED: {why}");
            false
        }
    }
}

/// `ssh -G` output as key and value.
fn ssh_options(output: &str) -> Vec<(String, String)> {
    output
        .lines()
        .filter_map(|line| line.split_once(' '))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

fn ssh_option<'a>(options: &'a [(String, String)], key: &str) -> Option<&'a str> {
    options
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, value)| value.as_str())
}

/// px's fallback, as `ssh -G` shows it.
fn proxied(options: &[(String, String)]) -> bool {
    ssh_option(options, "proxycommand").is_some_and(|command| command.contains("__connect"))
}

fn mixed_port(config: &str) -> u16 {
    let line = config.lines().find_map(|l| l.strip_prefix("mixed-port: "));
    line.unwrap().trim().parse().unwrap()
}

fn render(template: &str, port: u16) -> String {
    template
        .replace("{{LISTEN_PORT}}", &port.to_string())
        .replace("{{LISTEN_HOST}}", "127.0.0.1")
}

// ---------------------------------------------------------------- YAML

/// A YAML document as JSON, parsed by Ruby or else by Python. `None`, after a
/// SKIPPED line, where neither can.
fn yaml(text: &str) -> Option<Value> {
    const PARSERS: [&[&str]; 2] = [
        &[
            "ruby",
            "-ryaml",
            "-rjson",
            "-e",
            "print JSON.generate(YAML.safe_load($stdin.read))",
        ],
        &[
            "python3",
            "-c",
            "import json, sys, yaml; json.dump(yaml.safe_load(sys.stdin), sys.stdout)",
        ],
    ];
    static PARSER: OnceLock<Option<&[&str]>> = OnceLock::new();
    let parser = PARSER.get_or_init(|| {
        let works = |parser: &&[&str]| parse_yaml(parser, "a: 1").ok() == Some(json!({"a": 1}));
        PARSERS.into_iter().find(works)
    });
    let Some(parser) = parser else {
        eprintln!("SKIPPED: neither Ruby nor Python can parse YAML here");
        return None;
    };
    let document = parse_yaml(parser, text);
    Some(document.unwrap_or_else(|error| panic!("not valid YAML: {error}\n{text}")))
}

fn parse_yaml(parser: &[&str], text: &str) -> Result<Value, String> {
    let mut child = Command::new(parser[0])
        .args(&parser[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| error.to_string())?;
    // Small enough for the pipe.
    let written = child.stdin.take().unwrap().write_all(text.as_bytes());
    let output = child
        .wait_with_output()
        .map_err(|error| error.to_string())?;
    if !output.status.success() || written.is_err() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    serde_json::from_slice(&output.stdout).map_err(|error| error.to_string())
}

fn rules(document: &Value) -> Vec<String> {
    let rules = document["rules"].as_array().cloned().unwrap_or_default();
    let text = |rule: Value| rule.as_str().unwrap().to_owned();
    rules.into_iter().map(text).collect()
}

/// Whether `+.ts.net` goes to MagicDNS, and only there.
fn resolves_tailnet(document: &Value) -> bool {
    let servers = match &document["dns"]["nameserver-policy"]["+.ts.net"] {
        Value::String(server) => vec![server.as_str()],
        Value::Array(servers) => servers.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    let magic = |server: &&str| {
        let server = server.strip_prefix("udp://").unwrap_or(server);
        server.strip_suffix(":53").unwrap_or(server) == MAGIC_DNS
    };
    !servers.is_empty() && servers.iter().all(magic)
}

// ---------------------------------------------------------------- tailscale

#[test]
fn the_built_in_template_lets_only_an_allowed_tailnet_through() {
    let fixture = Fixture::new("");
    let mut documents = Vec::new();
    for allow in [true, false] {
        fixture.configure(&format!("allow_tailscale = {allow}"));
        let done = fixture.run(&["--", "true"]);
        assert!(done.status.success(), "{done:?}");
        let Some(document) = yaml(&fixture.mihomo_config()) else {
            return;
        };
        documents.push(document);
    }
    let (on, off) = (&documents[0], &documents[1]);
    let (on_rules, off_rules) = (rules(on), rules(off));

    assert_eq!(on_rules[..3], TAILNET_RULES, "{on_rules:#?}");
    assert_eq!(on_rules[3..], off_rules[..], "only the three are added");
    for rule in TAILNET_RULES {
        assert!(!off_rules.iter().any(|r| r == rule), "{off_rules:#?}");
    }
    // Loopback and private addresses never reach the node, in both cases.
    let proxied = off_rules.iter().position(|rule| rule.ends_with(",PROXY"));
    let proxied = proxied.expect("no rule leads to the node");
    for rule in LOCAL_REJECTS {
        let index = off_rules.iter().position(|r| r == rule);
        let index = index.unwrap_or_else(|| panic!("no {rule}: {off_rules:#?}"));
        assert!(index < proxied, "{rule} comes too late: {off_rules:#?}");
    }

    assert!(resolves_tailnet(on), "{:#}", on["dns"]);
    assert!(off["dns"]["nameserver-policy"]["+.ts.net"].is_null());
    // Everything else is still resolved through the node.
    for key in [
        "nameserver",
        "default-nameserver",
        "proxy-server-nameserver",
    ] {
        assert_eq!(on["dns"][key], off["dns"][key], "{key}");
    }
}

/// Custom templates that px can patch, each `(what is special, template)`.
const TEMPLATES: [(&str, &str); 5] = [
    (
        "comments, a policy, flow style elsewhere",
        "# A template of my own
mixed-port: {{LISTEN_PORT}}
bind-address: '{{LISTEN_HOST}}'
mode: rule
proxies: []
dns:
  enable: true
  # resolvers
  nameserver:
    - https://1.1.1.1/dns-query#PROXY
  nameserver-policy:
    'corp.example': 10.1.2.3
proxy-groups:
  - name: PROXY
    type: select
    proxies: [DIRECT]
rules:
  # a comment first
  - DOMAIN-SUFFIX,example.org,DIRECT  # and one behind
  - IP-CIDR6,::/0,REJECT,no-resolve
  - MATCH,PROXY
",
    ),
    (
        "CRLF, four spaces, items in the column of their key, rules before dns",
        "mixed-port: {{LISTEN_PORT}}
rules:
- DOMAIN,example.org,DIRECT
- MATCH,PROXY
dns:
    enable: true
    nameserver:
    - 8.8.8.8
profile:
    store-selected: false
",
    ),
    (
        "no dns",
        "mixed-port: {{LISTEN_PORT}}
rules:
    - MATCH,PROXY
",
    ),
    (
        "no rules, no final newline",
        "mixed-port: {{LISTEN_PORT}}
dns:
  enable: true
  nameserver:
    - 1.1.1.1",
    ),
    (
        "ts.net has a resolver already",
        "mixed-port: {{LISTEN_PORT}}
dns:
  enable: true
  nameserver-policy:
    '+.ts.net': 192.168.7.53
    'corp.example': 192.168.7.53
  nameserver:
    - 1.1.1.1
rules:
  - MATCH,PROXY
",
    ),
];

/// Templates that px cannot patch safely.
const UNPATCHABLE: [(&str, &str); 4] = [
    (
        "flow-style rules",
        "mixed-port: {{LISTEN_PORT}}\nrules: ['MATCH,PROXY']\n",
    ),
    (
        "flow-style dns",
        "mixed-port: {{LISTEN_PORT}}\ndns: {enable: true, nameserver: [1.1.1.1]}\nrules:\n  - MATCH,PROXY\n",
    ),
    (
        "flow-style policy",
        "mixed-port: {{LISTEN_PORT}}\ndns:\n  enable: true\n  nameserver-policy: {'corp.example': 10.1.2.3}\nrules:\n  - MATCH,PROXY\n",
    ),
    (
        "rules from an alias",
        "mixed-port: {{LISTEN_PORT}}\ncommon: &common\n  - MATCH,PROXY\nrules: *common\n",
    ),
];

#[test]
fn custom_templates_are_patched_or_left_alone() {
    let fixture = Fixture::new("");
    let patchable = TEMPLATES.iter().map(|(name, text)| (name, text, true));
    let unpatchable = UNPATCHABLE.iter().map(|(name, text)| (name, text, false));
    for (name, template, patchable) in patchable.chain(unpatchable) {
        let template = match name.contains("CRLF") {
            true => template.replace('\n', "\r\n"),
            false => template.to_string(),
        };
        fs::write(fixture.dir.join("custom.tmpl"), &template).unwrap();
        let mut results = Vec::new();
        for allow in [false, true] {
            let config = format!("mihomo_template = \"custom.tmpl\"\nallow_tailscale = {allow}");
            fixture.configure(&config);
            let done = fixture.run(&["--", "true"]);
            assert!(done.status.success(), "{name}: {done:?}");
            let config = fixture.mihomo_config();
            let original = render(&template, mixed_port(&config));
            results.push((original, config, done.stderr));
        }
        let (original, off, stderr) = &results[0];
        assert_eq!(
            off, original,
            "{name}: changed with allow_tailscale = false"
        );
        assert_eq!(stderr, "", "{name}");

        let (original, on, stderr) = &results[1];
        if patchable {
            assert_eq!(stderr, "", "{name}");
            assert_patched(name, original, on);
        } else {
            assert_eq!(on, original, "{name}: patched although it cannot be");
            let lines: Vec<_> = stderr.lines().collect();
            assert!(
                lines.len() == 1 && lines[0].contains("allow_tailscale"),
                "{name}: one warning that names allow_tailscale, not:\n{stderr}"
            );
        }
    }
}

/// `patched` keeps every line of `original` in order, is valid YAML and adds
/// the Tailscale parts and nothing else.
fn assert_patched(name: &str, original: &str, patched: &str) {
    let mut lines = patched.split('\n');
    for line in original.split('\n') {
        assert!(
            lines.any(|other| other == line),
            "{name}: {line:?} is lost or moved:\n{patched}"
        );
    }
    let (Some(mut before), Some(mut after)) = (yaml(original), yaml(patched)) else {
        return;
    };

    let (old, new) = (rules(&before), rules(&after));
    if before.get("rules").is_some() {
        let mut expected: Vec<String> = TAILNET_RULES.map(String::from).into();
        expected.extend(old);
        assert_eq!(new, expected, "{name}:\n{patched}");
    } else {
        assert!(new.is_empty() || new == TAILNET_RULES, "{name}:\n{patched}");
    }

    let policy = |document: &Value| document["dns"]["nameserver-policy"].clone();
    if before.get("dns").is_none() {
        // mihomo then asks the system, which knows MagicDNS.
        assert!(after.get("dns").is_none(), "{name}:\n{patched}");
    } else if policy(&before)["+.ts.net"].is_null() {
        assert!(resolves_tailnet(&after), "{name}:\n{patched}");
    } else {
        assert_eq!(policy(&after), policy(&before), "{name}:\n{patched}");
    }

    for document in [&mut before, &mut after] {
        let document = document.as_object_mut().unwrap();
        document.remove("rules");
        let Some(dns) = document.get_mut("dns").and_then(Value::as_object_mut) else {
            continue;
        };
        if let Some(policy) = dns
            .get_mut("nameserver-policy")
            .and_then(Value::as_object_mut)
        {
            policy.remove("+.ts.net");
            if policy.is_empty() {
                dns.remove("nameserver-policy");
            }
        }
    }
    assert_eq!(after, before, "{name}: more has changed:\n{patched}");
}

/// `no_proxy` entries, and whether each may stay when the tailnet is allowed:
/// whatever covers a part of it would make clients bypass mihomo.
const NO_PROXY: &[(&str, bool)] = &[
    ("localhost", true),
    ("100.64.0.0/10", false),
    ("127.0.0.1", true),
    (".ts.net", false),
    ("::1", true),
    ("100.100.1.2", false),
    ("[::1]:8080", true),
    ("*.ts.net", false),
    ("10.0.0.0/8", true),
    ("fd7a:115c:a1e0::/48", false),
    ("100.63.255.255", true),
    ("[fd7a:115c:a1e0::1]:22", false),
    ("100.128.0.0/9", true),
    ("100.0.0.0/8", false),
    ("fd7a:115c:a1e1::/48", true),
    ("::/0", false),
    ("fe80::/10", true),
    ("fc00::/7", false),
    ("example.net", true),
    ("*", false),
    ("ts.network", true),
    ("ts.net", false),
    (".example.com", true),
    ("host.x.ts.net", false),
    ("FOO.TS.NET:443", false),
    (" .Ts.Net ", false),
    (".net", false),
    ("net", false),
    ("100.100.100.100:53", false),
    ("100.127.255.255", false),
    ("100.96.0.0/12", false),
    ("0.0.0.0/0", false),
    ("fd7a:115c:a1e0::53", false),
    ("192.168.0.0/16", true),
];

#[test]
fn no_proxy_keeps_nothing_that_covers_an_allowed_tailnet() {
    const PRINT: &str = r#"printf "%s\n%s\n" "$no_proxy" "$NO_PROXY""#;
    const DEFAULT: &str = "localhost,127.0.0.1,::1";
    let entries = |all: bool| {
        let kept = NO_PROXY.iter().filter(|(_, keep)| all || *keep);
        kept.map(|(entry, _)| *entry).collect::<Vec<_>>().join(",")
    };
    let (set, target) = (
        ".ts.net,set.example,100.100.100.100",
        "target.example,fd7a:115c:a1e0::/48",
    );
    let fixture = Fixture::new("");
    for allow in [true, false] {
        fixture.configure(&format!("allow_tailscale = {allow}"));
        let done = fixture.run(&["--", "sh", "-c", PRINT]);
        assert_eq!(
            done.text(),
            format!("{DEFAULT}\n{DEFAULT}\n"),
            "the default"
        );

        fixture.configure(&format!(
            "allow_tailscale = {allow}\nno_proxy = \"{}\"\n\
             [env]\nset = {{ NO_PROXY = \"{set}\" }}\n\
             [targets.own]\nbin = \"/bin/sh\"\nprepend_args = [\"-c\", '{PRINT}', \"sh\"]\n\
             env = {{ no_proxy = \"{target}\" }}\n",
            entries(true)
        ));
        let expected = match allow {
            true => [
                entries(false),
                "set.example".into(),
                "target.example".into(),
            ],
            false => [entries(true), set.into(), target.into()],
        };
        let done = fixture.run(&["--", "sh", "-c", PRINT]);
        assert_eq!(done.text(), format!("{}\n{}\n", expected[0], expected[1]));
        // Also when `[env].set` or `target.env` set them.
        let done = run(fixture.command(&[]).env("PX_TARGET", "own"));
        assert_eq!(done.text(), format!("{}\n{}\n", expected[2], expected[1]));
    }
}

// ---------------------------------------------------------------- both switches

/// The no_proxy that `both_switches_default_on_and_targets_override_them`
/// sets, then how many proxy commands of px ssh would use.
const PROBE: &str =
    r#"printf "%s\n" "$no_proxy"; ssh -G px-test.example 2>/dev/null | grep -c __connect; true"#;

#[test]
fn both_switches_default_on_and_targets_override_them() {
    let ssh = real_ssh();
    let target = |name: &str, keys: &str| {
        format!(
            "[targets.{name}]\nbin = \"/bin/sh\"\nprepend_args = [\"-c\", '{PROBE}', \"sh\"]\n{keys}\n"
        )
    };
    // Each config with who runs and what they should find: Tailscale, ssh.
    let cases = [
        (
            [
                target("plain", ""),
                target("ts_off", "allow_tailscale = false"),
                target("ssh_off", "allow_ssh = false"),
            ]
            .concat(),
            vec![
                (None, true, true),
                (Some("plain"), true, true),
                (Some("ts_off"), false, true),
                (Some("ssh_off"), true, false),
            ],
        ),
        (
            [
                "allow_tailscale = false\nallow_ssh = false\n".into(),
                target("plain", ""),
                target("ts_on", "allow_tailscale = true"),
                target("ssh_on", "allow_ssh = true"),
            ]
            .concat(),
            vec![
                (None, false, false),
                (Some("plain"), false, false),
                (Some("ts_on"), true, false),
                (Some("ssh_on"), false, true),
            ],
        ),
        (
            [
                "allow_tailscale = true\nallow_ssh = true\n".into(),
                target("off", "allow_tailscale = false\nallow_ssh = false"),
            ]
            .concat(),
            vec![(None, true, true), (Some("off"), false, false)],
        ),
    ];
    let fixture = Fixture::new("");
    for &namespaces in modes() {
        for (config, runs) in &cases {
            fixture.configure(&format!(
                "linux_namespaces = {namespaces}\nno_proxy = \"localhost,.ts.net\"\n{config}"
            ));
            for &(target, tailscale, wrapped) in runs {
                let done = match target {
                    None => fixture.run(&["--", "sh", "-c", PROBE]),
                    Some(name) => run(fixture.command(&[]).env("PX_TARGET", name)),
                };
                let what =
                    format!("{target:?}, linux_namespaces = {namespaces}, {config}\n{done:?}");
                let text = done.text();
                let lines: Vec<_> = text.lines().collect();
                let no_proxy = if tailscale {
                    "localhost"
                } else {
                    "localhost,.ts.net"
                };
                assert_eq!(lines.first(), Some(&no_proxy), "{what}");
                let rules = fixture.mihomo_config().contains(TAILNET_RULES[0]);
                assert_eq!(rules, tailscale, "{what}");
                if ssh {
                    assert_eq!(lines.get(1) != Some(&"0"), wrapped, "{what}");
                }
            }
        }
    }
}

// ---------------------------------------------------------------- ssh

/// Also: a `-F` of the user's wins, and one in the remote command does not.
#[test]
fn the_real_ssh_configuration_stays_whole() {
    if !real_ssh() {
        return;
    }
    let outside = Command::new("ssh")
        .args(["-G", HOST])
        .stdin(Stdio::null())
        .output();
    let outside = String::from_utf8(outside.unwrap().stdout).unwrap();
    let other = |text: &str| -> Vec<String> {
        let lines = text
            .lines()
            .filter(|line| !line.starts_with("proxycommand "));
        lines.map(String::from).collect()
    };
    for &namespaces in modes() {
        let fixture = Fixture::new(&format!("linux_namespaces = {namespaces}"));
        let own = fixture.dir.join("own.conf");
        fs::write(&own, "Host *\n    Port 2299\n").unwrap();
        let script = format!(
            "ssh -G {HOST} && echo == && ssh -F {} -G {HOST} && echo == && ssh -G {HOST} grep -F x",
            own.display()
        );
        let done = fixture.run(&["--", "sh", "-c", &script]);
        assert!(done.status.success(), "{done:?}");
        assert!(!done.stderr.contains("Bad owner"), "{done:?}");
        let text = done.text();
        let parts: Vec<_> = text.split("==\n").collect();
        assert_eq!(parts.len(), 3, "{done:?}");
        assert_eq!(other(parts[0]), other(&outside), "{done:?}");
        assert!(proxied(&ssh_options(parts[0])), "{done:?}");
        let own = ssh_options(parts[1]);
        assert!(!proxied(&own) && ssh_option(&own, "port") == Some("2299"));
        assert!(proxied(&ssh_options(parts[2])), "{done:?}");
    }
}

#[test]
fn ssh_scp_sftp_and_git_go_through_mihomo() {
    if !real_ssh() {
        return;
    }
    let git = Command::new("git").arg("--version").output();
    let git = git.is_ok_and(|output| output.status.success());
    if !git {
        eprintln!("SKIPPED: git over ssh, no git");
    }
    for &namespaces in modes() {
        for allow in [true, false] {
            let fixture = Fixture::new(&format!(
                "linux_namespaces = {namespaces}\nallow_ssh = {allow}"
            ));
            let copy = fixture.dir.join("copy");
            let script = format!(
                "ssh {SSH_OPTIONS} -v -p 2201 {HOST} true 2>&1 | grep 'remote software version'
                 scp {SSH_OPTIONS} -P 2202 {HOST}:/nonexistent {copy}
                 sftp {SSH_OPTIONS} -P 2203 {HOST} </dev/null
                 GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 \
                   git ls-remote ssh://git@{HOST}:2204/repo.git
                 true",
                copy = copy.display()
            );
            let done = fixture.run(&["--", "sh", "-c", &script]);
            let connects = fixture.connects();
            let what = format!("allow_ssh = {allow}, linux_namespaces = {namespaces}");
            if !allow {
                assert!(connects.is_empty(), "{what}: {connects:?} {done:?}");
                continue;
            }
            let ports = if git { 2201..2205 } else { 2201..2204 };
            let expected: Vec<_> = ports.map(|port| format!("{HOST}:{port}")).collect();
            let targets: Vec<_> = connects.iter().map(|(target, _)| target.as_str()).collect();
            assert_eq!(targets, expected, "{what}: {done:?}");
            for (target, first) in &connects {
                assert!(first.starts_with("SSH-2.0-"), "{target} sent {first:?}");
            }
            assert!(
                done.text().contains("remote software version PxTest"),
                "{what}: {done:?}"
            );
        }
    }
}

#[test]
fn git_and_path_change_only_without_namespaces() {
    const SCRIPT: &str = r#"printf "%s\n" "${GIT_SSH_COMMAND-unset}" "$(command -v ssh)" "$(command -v scp)" "$(command -v sftp)""#;
    if !ssh_installed() {
        return;
    }
    let fixture = Fixture::new("");
    let outside = Command::new("sh")
        .args(["-c", SCRIPT])
        .env_clear()
        .env("PATH", fixture.path())
        .output()
        .unwrap();
    let outside = String::from_utf8(outside.stdout).unwrap();
    let outside: Vec<_> = outside.lines().collect();
    assert_eq!(outside[0], "unset");
    let target = |name: &str, env: &str| {
        format!(
            "[targets.{name}]\nbin = \"/bin/sh\"\nprepend_args = [\"-c\", '{SCRIPT}', \"sh\"]\nenv = {{ {env} }}\n"
        )
    };
    for &namespaces in modes() {
        for allow in [true, false] {
            fixture.configure(&format!(
                "linux_namespaces = {namespaces}\nallow_ssh = {allow}\n{}{}",
                target("own", "GIT_SSH_COMMAND = \"my-ssh\""),
                target("git_ssh", "GIT_SSH = \"/bin/true\"")
            ));
            let what = format!("allow_ssh = {allow}, linux_namespaces = {namespaces}");
            let done = fixture.run(&["--", "sh", "-c", SCRIPT]);
            let text = done.text();
            let inside: Vec<_> = text.lines().collect();
            assert_eq!(inside.len(), 4, "{what}: {done:?}");
            if allow && !namespaced(namespaces) {
                assert_ne!(inside[0], "unset", "{what}");
                let dir = Path::new(inside[1]).parent();
                for (inside, outside) in inside[1..].iter().zip(&outside[1..]) {
                    assert_ne!(inside, outside, "{what}");
                    assert_eq!(Path::new(inside).parent(), dir, "{what}");
                }
            } else {
                assert_eq!(inside, outside, "{what}");
            }
            // The target's own choice stays.
            let done = run(fixture.command(&[]).env("PX_TARGET", "own"));
            assert!(done.text().starts_with("my-ssh\n"), "{what}: {done:?}");
            let done = run(fixture.command(&[]).env("PX_TARGET", "git_ssh"));
            assert!(done.text().starts_with("unset\n"), "{what}: {done:?}");
        }
    }
}

#[test]
fn ssh_by_any_path_uses_the_proxy_unless_denied() {
    if !real_ssh() {
        return;
    }
    let real = Command::new("sh")
        .args(["-c", "command -v ssh"])
        .output()
        .unwrap();
    let real = String::from_utf8(real.stdout).unwrap().trim().to_owned();
    for &namespaces in modes() {
        let config =
            format!("linux_namespaces = {namespaces}\n[targets.myssh]\nbin = \"{real}\"\n");
        let fixture = Fixture::new(&config);
        let what = format!("linux_namespaces = {namespaces}");
        // Another ssh first in PATH, found by px itself.
        let alternative = fixture.dir.join("alternative");
        fs::create_dir(&alternative).unwrap();
        symlink(&real, alternative.join("ssh")).unwrap();
        let path = format!("{}:{}", alternative.display(), fixture.path());
        let done = run(fixture
            .command(&["--", "ssh", "-G", HOST])
            .env("PATH", path));
        assert!(proxied(&ssh_options(&done.text())), "{what}: {done:?}");
        let done = run(fixture.command(&["-G", HOST]).env("PX_TARGET", "myssh"));
        assert!(proxied(&ssh_options(&done.text())), "{what}: {done:?}");

        fixture.configure(&format!("deny_executables = [\"ssh\"]\n{config}"));
        let done = fixture.run(&["--", "sh", "-c", "ssh -V 2>&1; echo \"exit $?\""]);
        let text = done.text();
        assert!(
            !text.contains("OpenSSH") && !text.contains("exit 0"),
            "{what}: {done:?}"
        );
    }
}

// ---------------------------------------------------------------- px __connect

/// Run `px __connect` for port 22 of `host` against a proxy that reads the
/// request head and then does `serve`. `input` goes to stdin, which is then
/// closed, or with `hold` kept open until px has ended. Also returns the head.
fn connect(
    host: &str,
    input: Vec<u8>,
    hold: bool,
    serve: impl FnOnce(TcpStream) + Send + 'static,
) -> (Done, Option<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let (sender, head) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = sender.send(read_head(&mut stream));
        serve(stream);
    });
    let mut child = Command::new(PX)
        .args(["__connect", &port, host, "22"])
        .env_clear()
        // Must not be read.
        .env("PX_CONFIG", "/nonexistent/config.toml")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = thread::spawn(move || {
        let _ = stdin.write_all(&input);
        hold.then_some(stdin)
    });
    let done = finish(child);
    drop(writer.join().unwrap());
    (done, head.try_recv().ok())
}

fn noise(length: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut bytes = Vec::with_capacity(length);
    while bytes.len() < length {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    }
    bytes.truncate(length);
    bytes
}

#[test]
fn connect_carries_bytes_both_ways_untouched() {
    let data = noise(8 << 20);
    let (done, head) = connect("example.com", data.clone(), false, |mut stream| {
        // Slowly, and the server's banner comes with the end of the reply.
        let pieces = [
            "HTTP/1.",
            "1 200 Connection established\r",
            "\nProxy-Agent: test\r\n",
            "\r",
            "\nSSH-2.0-server\r\n",
        ];
        for piece in pieces {
            thread::sleep(Duration::from_millis(50));
            stream.write_all(piece.as_bytes()).unwrap();
        }
        // Echoes until px passes on the end of its input.
        io::copy(&mut stream.try_clone().unwrap(), &mut stream).unwrap();
        stream.write_all(b"after the end\n").unwrap();
    });
    let head = head.expect("no CONNECT");
    assert!(
        head.starts_with("CONNECT example.com:22 HTTP/1.1\r\n"),
        "{head:?}"
    );
    assert!(done.status.success(), "{done:?}");
    let expected = [&b"SSH-2.0-server\r\n"[..], &data, b"after the end\n"].concat();
    assert!(
        done.stdout == expected,
        "{} bytes instead of {}: {}",
        done.stdout.len(),
        expected.len(),
        done.stderr
    );
}

#[test]
fn connect_ends_when_the_proxy_does() {
    let (done, head) = connect("example.com", Vec::new(), true, |mut stream| {
        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nbye\n").unwrap();
    });
    assert!(head.is_some(), "no CONNECT: {done:?}");
    assert!(done.status.success(), "{done:?}");
    assert_eq!(done.text(), "bye\n");
}

#[test]
fn connect_fails_cleanly_unless_the_proxy_agrees() {
    let replies: [&[u8]; 7] = [
        b"HTTP/1.1 403 Forbidden\r\n\r\n",
        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n",
        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 5\r\n\r\nerror",
        b"HTTP/1.1 101 Switching Protocols\r\n\r\nSSH-2.0-server\r\n",
        b"SSH-2.0-not-a-proxy\r\n",
        b"",
        b"HTTP/1.1 200 OK\r\nX-Cut: short\r\n",
    ];
    let endless = |mut stream: TcpStream| {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n");
        let line = format!("X-Padding: {}\r\n", "x".repeat(1000));
        for _ in 0..1000 {
            if stream.write_all(line.as_bytes()).is_err() {
                return;
            }
        }
        // Open, so that only a limit ends the wait.
        thread::sleep(PATIENCE);
    };
    let cases = replies
        .into_iter()
        .map(|reply| {
            let serve: Box<dyn FnOnce(TcpStream) + Send> = Box::new(move |mut stream| {
                let _ = stream.write_all(reply);
            });
            (String::from_utf8_lossy(reply).into_owned(), serve)
        })
        .chain([("an endless head".to_string(), Box::new(endless) as _)]);
    for (what, serve) in cases {
        let (done, head) = connect("example.com", b"input".to_vec(), true, serve);
        assert!(
            head.is_some_and(|head| head.starts_with("CONNECT ")),
            "{what:?}: no CONNECT: {done:?}"
        );
        assert_eq!(done.status.code(), Some(1), "{what:?}: {done:?}");
        assert!(done.stdout.is_empty(), "{what:?}: {done:?}");
        assert!(!done.stderr.is_empty(), "{what:?}: says nothing");
    }
}

#[test]
fn connect_asks_for_the_target_and_nothing_else() {
    for (host, request) in [
        ("example.com", "CONNECT example.com:22 HTTP/1.1"),
        ("100.64.0.1", "CONNECT 100.64.0.1:22 HTTP/1.1"),
        (
            "fd7a:115c:a1e0::1",
            "CONNECT [fd7a:115c:a1e0::1]:22 HTTP/1.1",
        ),
    ] {
        let (done, head) = connect(host, Vec::new(), false, |mut stream| {
            let _ = stream.write_all(b"HTTP/1.0 200 Connection established\r\n\r\n");
        });
        assert_eq!(
            head.as_deref().and_then(|h| h.lines().next()),
            Some(request)
        );
        assert!(done.status.success(), "{host}: {done:?}");
    }
    for host in ["evil.example\r\nX-Injected: 1", "a\nb", "a\tb", "\x1b[31m"] {
        let (done, head) = connect(host, Vec::new(), false, |mut stream| {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
        });
        assert_eq!(done.status.code(), Some(1), "{host:?}: {done:?}");
        assert!(done.stdout.is_empty(), "{host:?}: {done:?}");
        let head = head.unwrap_or_default();
        assert!(!head.contains("CONNECT"), "{host:?} was sent: {head:?}");
    }
}

// ---------------------------------------------------------------- made-up ssh

/// Linux: px in a user and mount namespace of the test's own, where a made-up
/// `/etc/ssh` and `/etc/passwd` cover the real ones. Root's files belong to
/// nobody there, as in px's own namespace.
#[cfg(target_os = "linux")]
mod fake {
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::{CStr, CString};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::process::CommandExt;

    use serde_json::Map;

    use super::*;

    /// Ends without a newline: px has to add one before its own lines. The last
    /// Include finds nothing unless `System::new` is asked for root's file.
    const SYSTEM: &str = "# made up for px's tests
Include /etc/ssh/ssh_config.d/*.conf
Include relative.conf
Host sys-alias
    HostName sys-alias.example
    Port 2201
Host *
    ServerAliveInterval 17
    ServerAliveCountMax 5
    Include /etc/ssh/root.conf";

    const USER: &str = "Include user-included.conf
Host user-alias
    HostName alias-target.example
    Port 2202
    User alias-user
Host jumped
    ProxyJump jump-user@jump-host.example:2203
Host own-proxy
    ProxyCommand /bin/echo own %h %p
Host *
    ServerAliveCountMax 9
";

    struct System {
        etc: PathBuf,
        home: PathBuf,
        mounts: Vec<(PathBuf, PathBuf)>,
    }

    impl System {
        /// With `root`, the real `/etc/ssh/ssh_config` becomes
        /// `/etc/ssh/root.conf`, a file of root that is included.
        fn new(fixture: &Fixture, root: bool) -> Option<Self> {
            if !ssh_installed() {
                return None;
            }
            Self::build(fixture, root)
                .inspect_err(|why| eprintln!("SKIPPED: no made-up /etc/ssh and home: {why}"))
                .ok()
        }

        fn build(fixture: &Fixture, root: bool) -> Result<Self, String> {
            let base = fixture.dir.join("system");
            let (etc, home, outside) = (base.join("etc"), base.join("home"), base.join("outside"));
            let file = |path: PathBuf, content: &str, mode: u32| {
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, content).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            };
            file(etc.join("ssh_config"), SYSTEM, 0o644);
            let include = format!("ConnectTimeout 23\nInclude {}/*.conf\n", outside.display());
            file(etc.join("ssh_config.d/10-test.conf"), &include, 0o640);
            file(outside.join("included.conf"), "TCPKeepAlive no\n", 0o644);
            file(
                outside.join("linked.txt"),
                "NumberOfPasswordPrompts 2\n",
                0o644,
            );
            symlink(
                outside.join("linked.txt"),
                etc.join("ssh_config.d/20-link.conf"),
            )
            .unwrap();
            file(etc.join("relative.conf"), "ConnectionAttempts 3\n", 0o644);
            file(etc.join("sub/nested.conf"), "# in a subdirectory\n", 0o644);
            file(
                etc.join("ssh_known_hosts"),
                "known.example ssh-ed25519 AAAA\n",
                0o644,
            );
            file(etc.join("moduli"), "# made up\n", 0o644);
            file(etc.join("ssh_host_ed25519_key"), "private\n", 0o600);
            file(etc.join("ssh_host_ed25519_key.pub"), "public\n", 0o644);
            // SAFETY: plain system calls.
            if unsafe { libc::geteuid() } != 0 {
                file(etc.join("unreadable"), "secret\n", 0o000);
            }
            mkfifo(&etc.join("fifo"));
            symlink(".", etc.join("cycle")).unwrap();

            file(home.join(".ssh/config"), USER, 0o600);
            file(
                home.join(".ssh/user-included.conf"),
                "IdentitiesOnly yes\n",
                0o600,
            );
            // Where a relative Include of the system would end up with `-F`.
            file(
                home.join(".ssh/relative.conf"),
                "ConnectionAttempts 8\n",
                0o600,
            );
            for dir in [&home, &home.join(".ssh")] {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
            }

            let mut mounts = Vec::new();
            if root {
                let real = Path::new("/etc/ssh/ssh_config");
                if !real.is_file() {
                    return Err("no /etc/ssh/ssh_config".into());
                }
                file(etc.join("root.conf"), "", 0o644);
                mounts.push((real.into(), etc.join("root.conf")));
            }
            if !Path::new("/etc/ssh").is_dir() {
                return Err("no /etc/ssh to cover".into());
            }
            mounts.push((etc.clone(), "/etc/ssh".into()));
            // SAFETY: plain system call.
            let uid = unsafe { libc::getuid() }.to_string();
            let passwd = fs::read_to_string("/etc/passwd").map_err(|e| e.to_string())?;
            let home_text = home.to_str().unwrap();
            let mut found = false;
            let passwd: String = passwd
                .lines()
                .map(|line| {
                    let mut fields: Vec<_> = line.split(':').collect();
                    if fields.len() == 7 && fields[2] == uid {
                        fields[5] = home_text;
                        found = true;
                    }
                    fields.join(":") + "\n"
                })
                .collect();
            if !found {
                return Err(format!("uid {uid} is not in /etc/passwd"));
            }
            file(base.join("passwd"), &passwd, 0o644);
            mounts.push((base.join("passwd"), "/etc/passwd".into()));

            let system = Self { etc, home, mounts };
            // The namespace works, and ssh will find the made-up home.
            let script = fixture.helper("home", "home");
            let mut command = Command::new("/bin/sh");
            command.arg(script);
            system.wrap(&mut command);
            let status = command
                .status()
                .map_err(|e| format!("no user namespace: {e}"))?;
            match fixture.record("home") {
                Some(home) if status.success() && Path::new(&home) == system.home => Ok(system),
                home => Err(format!("the home directory is {home:?} ({status})")),
            }
        }

        fn wrap(&self, command: &mut Command) {
            let c = |path: &Path| CString::new(path.as_os_str().as_bytes()).unwrap();
            let mounts: Vec<_> = self
                .mounts
                .iter()
                .map(|(from, to)| (c(from), c(to)))
                .collect();
            // SAFETY: plain system calls.
            let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
            let maps = [
                (c"/proc/self/setgroups", "deny".to_string()),
                (c"/proc/self/uid_map", format!("{uid} {uid} 1")),
                (c"/proc/self/gid_map", format!("{gid} {gid} 1")),
            ];
            command.env("HOME", &self.home);
            let check = |result: i32| match result {
                -1 => Err(io::Error::last_os_error()),
                _ => Ok(()),
            };
            // SAFETY: system calls only, on memory prepared before the fork.
            unsafe {
                command.pre_exec(move || {
                    check(libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS))?;
                    for (path, content) in &maps {
                        let fd = libc::open(path.as_ptr(), libc::O_WRONLY);
                        check(fd)?;
                        let written = libc::write(fd, content.as_ptr().cast(), content.len());
                        libc::close(fd);
                        if written != content.len() as isize {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    let (kind, data) = (std::ptr::null(), std::ptr::null());
                    let private = libc::MS_REC | libc::MS_PRIVATE;
                    check(libc::mount(
                        c"none".as_ptr(),
                        c"/".as_ptr(),
                        kind,
                        private,
                        data,
                    ))?;
                    for (from, to) in &mounts {
                        let flags = libc::MS_BIND | libc::MS_REC;
                        check(libc::mount(from.as_ptr(), to.as_ptr(), kind, flags, data))?;
                    }
                    Ok(())
                });
            }
        }
    }

    fn mkfifo(path: &Path) {
        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: the path is a valid string.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o644) }, 0);
    }

    /// Run `script` in px in the made-up system.
    fn run_in(system: &System, fixture: &Fixture, script: &str) -> Done {
        let mut command = fixture.command(&["--", "sh", "-c", script]);
        system.wrap(&mut command);
        run(&mut command)
    }

    /// `ssh -G` output for each host.
    fn sections(text: &str) -> BTreeMap<String, Vec<(String, String)>> {
        let mut sections = BTreeMap::new();
        for section in text.split("== ").skip(1) {
            let (host, options) = section.split_once('\n').unwrap();
            sections.insert(host.to_owned(), ssh_options(options));
        }
        sections
    }

    #[test]
    fn user_and_system_configs_work_on_top_of_the_proxy() {
        const HOSTS: &str = "sys-alias user-alias jumped own-proxy";
        for &namespaces in modes() {
            let fixture = Fixture::new(&format!("linux_namespaces = {namespaces}"));
            let Some(system) = System::new(&fixture, false) else {
                return;
            };
            let script = format!(
                "for host in {HOSTS}; do echo \"== $host\"; ssh -G \"$host\"; done
                 echo '== connections'
                 for host in {HOSTS}; do
                     ssh {SSH_OPTIONS} -v \"$host\" true 2>&1 | grep 'remote software version'
                 done
                 true"
            );
            let done = run_in(&system, &fixture, &script);
            let what = format!("linux_namespaces = {namespaces}: {done:?}");
            assert!(!done.stderr.contains("Bad owner"), "{what}");
            let sections = sections(&done.text());
            let has = |host: &str, expected: &[(&str, &str)]| {
                let options = &sections[host];
                for (key, value) in expected {
                    assert_eq!(
                        ssh_option(options, key),
                        Some(*value),
                        "{host} {key}: {what}"
                    );
                }
            };
            // Every file of the system's and the user's, the user's first.
            has(
                "sys-alias",
                &[
                    ("hostname", "sys-alias.example"),
                    ("port", "2201"),
                    ("serveraliveinterval", "17"),
                    ("serveralivecountmax", "9"),
                    ("connecttimeout", "23"),
                    ("connectionattempts", "3"),
                    ("tcpkeepalive", "no"),
                    ("numberofpasswordprompts", "2"),
                    ("identitiesonly", "yes"),
                ],
            );
            assert!(proxied(&sections["sys-alias"]), "{what}");
            has(
                "user-alias",
                &[
                    ("hostname", "alias-target.example"),
                    ("port", "2202"),
                    ("user", "alias-user"),
                    ("connecttimeout", "23"),
                ],
            );
            assert!(proxied(&sections["user-alias"]), "{what}");
            has(
                "jumped",
                &[("proxyjump", "jump-user@jump-host.example:2203")],
            );
            assert_eq!(
                ssh_option(&sections["jumped"], "proxycommand"),
                None,
                "{what}"
            );
            has("own-proxy", &[("proxycommand", "/bin/echo own %h %p")]);

            // The jump host is reached through mihomo, the own proxy is used.
            let targets: Vec<_> = fixture.connects().into_iter().map(|(t, _)| t).collect();
            let expected = [
                "alias-target.example:2202",
                "jump-host.example:2203",
                "sys-alias.example:2201",
            ];
            assert_eq!(targets, expected, "{what}");
            assert!(
                done.text().contains("remote software version PxTest"),
                "{what}"
            );
        }
    }

    #[test]
    fn etc_ssh_becomes_a_read_only_copy_with_the_fallback_last() {
        let fixture = Fixture::new("");
        let Some(system) = System::new(&fixture, false) else {
            return;
        };
        if !namespaced(true) {
            eprintln!("SKIPPED: px has no namespaces here");
            return;
        }
        // Nothing here runs ssh, which would wait for a writer; px must not.
        mkfifo(&system.home.join(".ssh/fifo"));
        let user = system.home.join(".ssh/config");
        let mut config = fs::OpenOptions::new().append(true).open(user).unwrap();
        config.write_all(b"Include fifo\n").unwrap();
        let list = fixture.helper("list", "list");
        let mut lists = Vec::new();
        for allow in [true, false] {
            fixture.configure(&format!(
                "allow_ssh = {allow}\nmask_paths = [\"/etc/ssh/moduli\"]"
            ));
            let done = run_in(&system, &fixture, &format!("sh {} list", list.display()));
            assert!(done.status.success(), "{done:?}");
            let list = fixture.record("list").expect("no list");
            lists.push(serde_json::from_str::<Value>(&list).unwrap());
        }
        let (on, off) = (&lists[0], &lists[1]);
        let files = |list: &Value| list["files"].as_object().unwrap().clone();
        let source = |name: &str| fs::read_to_string(system.etc.join(name)).unwrap();

        let mut on_files = files(on);
        on_files.retain(|name, _| !name.starts_with("cycle"));
        let names: BTreeSet<_> = on_files.keys().map(String::as_str).collect();
        let expected = BTreeSet::from([
            "moduli",
            "relative.conf",
            "ssh_config",
            "ssh_config.d/10-test.conf",
            "ssh_config.d/20-link.conf",
            "ssh_host_ed25519_key.pub",
            "ssh_known_hosts",
            "sub/nested.conf",
        ]);
        assert_eq!(names, expected, "{on:#}");
        for (name, file) in &on_files {
            assert_eq!(file["uid"], on["uid"], "{name} keeps its owner");
            let content = file["content"].as_str().unwrap();
            match name.as_str() {
                "moduli" => assert_eq!(content, "", "mask_paths win"),
                "ssh_config" => assert_fallback_last(content),
                _ => assert_eq!(content, source(name), "{name}"),
            }
            if name != "moduli" {
                let mode = fs::metadata(system.etc.join(name)).unwrap().mode() & 0o7777;
                assert_eq!(file["mode"], mode, "{name}");
            }
        }
        // EROFS
        assert_eq!(on["write"], 30, "{on:#}");

        let off_files = files(off);
        assert_eq!(off_files["ssh_config"]["content"], SYSTEM);
        assert!(off_files.contains_key("ssh_host_ed25519_key"), "{off:#}");
    }

    /// The made-up system configuration, then only `Host *` with px's
    /// `ProxyCommand`.
    fn assert_fallback_last(config: &str) {
        let rest = config.strip_prefix(SYSTEM).expect(config);
        let rest = rest.strip_prefix('\n').expect(config);
        let lines: Vec<_> = rest
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        assert_eq!(lines.len(), 2, "{config}");
        assert_eq!(lines[0], "Host *", "{config}");
        let command = lines[1].to_ascii_lowercase();
        assert!(
            command.starts_with("proxycommand") && command.contains("__connect"),
            "{config}"
        );
    }

    #[test]
    fn included_files_of_root_do_not_upset_ssh() {
        let fixture = Fixture::new("");
        let Some(system) = System::new(&fixture, true) else {
            return;
        };
        if !namespaced(true) {
            eprintln!("SKIPPED: px has no namespaces here");
            return;
        }
        for allow in [false, true] {
            fixture.configure(&format!("allow_ssh = {allow}"));
            let done = run_in(&system, &fixture, "ssh -G sys-alias");
            if allow {
                assert!(done.status.success(), "{done:?}");
                assert!(!done.stderr.contains("Bad owner"), "{done:?}");
                assert!(proxied(&ssh_options(&done.text())), "{done:?}");
            } else {
                // Otherwise this test would prove nothing.
                assert!(done.stderr.contains("Bad owner or permissions"), "{done:?}");
            }
        }
    }

    pub(super) fn record_home(record: &Path) {
        // SAFETY: the entry stays valid until the next call; nothing else calls.
        let home = unsafe {
            let entry = libc::getpwuid(libc::getuid());
            assert!(!entry.is_null());
            CStr::from_ptr((*entry).pw_dir)
                .to_string_lossy()
                .into_owned()
        };
        save(record, "home", &home);
    }

    /// Every file under /etc/ssh, and whether ssh_config can be written.
    pub(super) fn list_etc_ssh(record: &Path, name: &str) {
        fn walk(dir: &Path, prefix: &str, files: &mut Map<String, Value>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
                let meta = entry.path().symlink_metadata().unwrap();
                let value = if meta.is_dir() {
                    walk(&entry.path(), &format!("{name}/"), files);
                    continue;
                } else if meta.is_file() {
                    let content = fs::read(entry.path()).ok();
                    let content = content.map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
                    json!({"uid": meta.uid(), "mode": meta.mode() & 0o7777, "content": content})
                } else {
                    json!({"symlink": meta.file_type().is_symlink()})
                };
                files.insert(name, value);
            }
        }
        let mut files = Map::new();
        walk(Path::new("/etc/ssh"), "", &mut files);
        let write = fs::OpenOptions::new()
            .append(true)
            .open("/etc/ssh/ssh_config");
        let write = write.err().and_then(|error| error.raw_os_error());
        // SAFETY: plain system call.
        let uid = unsafe { libc::getuid() };
        let list = json!({"uid": uid, "files": files, "write": write});
        save(record, name, &list.to_string());
    }
}

// ---------------------------------------------------------------- helpers

/// Not a test: the programs that `Fixture::helper` puts in `PATH`.
#[test]
#[ignore = "run by the other tests"]
fn helper() {
    let Ok(role) = std::env::var("PX_TEST_ROLE") else {
        return;
    };
    let record = PathBuf::from(std::env::var("PX_TEST_RECORD").unwrap());
    let args = std::env::var("PX_TEST_ARGS").unwrap();
    match role.as_str() {
        "mihomo" => fake_mihomo(&record, &args),
        #[cfg(target_os = "linux")]
        "home" => fake::record_home(&record),
        #[cfg(target_os = "linux")]
        "list" => fake::list_etc_ssh(&record, &args),
        _ => panic!("{role}"),
    }
}

/// Appears complete or not at all.
fn save(record: &Path, name: &str, content: &str) {
    let partial = record.join(format!("{name}.partial"));
    fs::write(&partial, content).unwrap();
    fs::rename(partial, record.join(name)).unwrap();
}

/// Just enough of mihomo for px to trust it, whatever the configuration.
fn fake_mihomo(record: &Path, args: &str) {
    if args.starts_with("-t") {
        return;
    }
    save(record, "pid", &std::process::id().to_string());
    let dir = args.lines().skip_while(|arg| *arg != "-d").nth(1).unwrap();
    let dir = Path::new(dir);
    let config = fs::read_to_string(dir.join("config.yaml")).unwrap();
    save(record, "config.yaml", &config);
    // Listening before the control socket exists makes every answer final.
    // Someone else may have taken the port since px chose it: like the real
    // one, report no port, and px starts again with another.
    let port = match TcpListener::bind(("127.0.0.1", mixed_port(&config))) {
        Ok(listener) => {
            let record = record.to_owned();
            thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let record = record.clone();
                    thread::spawn(move || play_ssh_server(stream, &record));
                }
            });
            mixed_port(&config)
        }
        Err(_) => 0,
    };
    let socket = std::env::var("CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX").unwrap();
    for stream in UnixListener::bind(dir.join(socket)).unwrap().incoming() {
        answer(stream.unwrap(), port);
    }
}

fn answer(mut stream: UnixStream, port: u16) {
    let ok = |body: &str| {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let head = read_head(&mut stream);
    let reply = match head.lines().next().unwrap_or_default() {
        request if request.starts_with("PUT ") => {
            // Closing with unread input would reset the connection.
            let _ = stream.read_exact(&mut [0; 2]);
            "HTTP/1.1 204 No Content\r\n\r\n".into()
        }
        "GET /configs HTTP/1.1" => ok(&format!(r#"{{"mixed-port":{port}}}"#)),
        "GET /proxies HTTP/1.1" => ok(r#"{"proxies":{"PROXY":{"all":["tag"]}}}"#),
        _ => "HTTP/1.1 404 Not Found\r\n\r\n".into(),
    };
    let _ = stream.write_all(reply.as_bytes());
}

/// Accept a CONNECT, greet like an ssh server and record the target with the
/// first line the client sends.
fn play_ssh_server(mut stream: TcpStream, record: &Path) {
    let head = read_head(&mut stream);
    // px also connects just to see whether the port is open.
    let Some(target) = head
        .strip_prefix("CONNECT ")
        .and_then(|rest| rest.split(' ').next())
    else {
        return;
    };
    let reply = b"HTTP/1.1 200 Connection established\r\n\r\nSSH-2.0-PxTest\r\n";
    if stream.write_all(reply).is_err() {
        return;
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut line = Vec::new();
    let mut byte = [0];
    while line.len() < 255 && !line.ends_with(b"\n") && matches!(stream.read(&mut byte), Ok(1)) {
        line.push(byte[0]);
    }
    let line = String::from_utf8_lossy(&line);
    let entry = format!("{target} {}\n", line.trim_end());
    let mut file = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(record.join("connects"))
        .unwrap();
    file.write_all(entry.as_bytes()).unwrap();
}

/// Read until the empty line that ends a request, or EOF.
fn read_head(stream: &mut impl Read) -> String {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
        head.push(byte[0]);
    }
    String::from_utf8_lossy(&head).into_owned()
}
