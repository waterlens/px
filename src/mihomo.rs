//! One private mihomo per run: find (or install) the binary, write its files,
//! start it, prove that it is ready and stop it again.

use std::ffi::OsStr;
use std::fs::{self, File, Permissions};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail, ensure};
use serde_json::{Value, json};

use crate::signals::{Interrupted, Signals};
use crate::tempdir::TempDir;
use crate::types::{LISTEN_HOST, Result};
use crate::{template, util};

const POLL: Duration = Duration::from_millis(5);
const START_TIMEOUT: Duration = Duration::from_secs(10);
/// `mihomo -t` may download geodata that a custom template refers to.
const CHECK_TIMEOUT: Duration = Duration::from_secs(120);
const STOP_TIMEOUT: Duration = Duration::from_secs(2);
/// Another program can take a random port before mihomo does.
const PORT_ATTEMPTS: u32 = 5;
const CONTROL_SOCKET: &str = "ctl.sock";
/// What px and mihomo itself leave in the directory, of no use once it runs.
const OBSOLETE: [&str; 7] = [
    "node.txt",
    "config.yaml",
    "cache.db",
    "mihomo.log",
    "stdout",
    "stderr",
    CONTROL_SOCKET,
];

const RELEASES: &str = "https://github.com/MetaCubeX/mihomo/releases";
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);

/// mihomo runs, but the port it was given is not its own.
#[derive(Debug)]
struct PortLost(String);

impl std::fmt::Display for PortLost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PortLost {}

/// A running mihomo; stopped on drop.
pub struct Mihomo {
    child: Child,
    port: u16,
}

impl Mihomo {
    /// Start mihomo for the node `link` and wait until it accepts connections
    /// and will really send them through that node. Afterwards `dir` is a new
    /// directory under the same path.
    pub fn start(
        dir: &mut TempDir,
        link: &str,
        template: &str,
        requested: Option<u16>,
        signals: &Signals,
    ) -> Result<Self> {
        let binary = find(signals)?;
        let mut attempts = requested.map_or(PORT_ATTEMPTS, |_| 1);
        let mihomo = loop {
            let port = choose_port(requested)?;
            attempts -= 1;
            match Self::launch(&binary, dir, link, template, port, signals) {
                Err(error) if error.is::<PortLost>() && attempts > 0 => {
                    util::verbose(format_args!(
                        "mihomo did not get port {port}, trying another"
                    ));
                }
                result => break result?,
            }
        };
        // The target can write to this directory, and mihomo watches it: a new
        // `node.txt` would become its node, the control socket takes a whole new
        // configuration. It keeps watching the old directory, which is gone now,
        // and so are the credentials. The rest has to stay: mihomo opens the
        // geodata of a custom template when it first needs it, or else exits.
        dir.renew(&OBSOLETE)?;
        util::verbose(format_args!(
            "{} (pid {}) is ready on {LISTEN_HOST}:{}",
            binary.display(),
            mihomo.child.id(),
            mihomo.port
        ));
        Ok(mihomo)
    }

    fn launch(
        binary: &Path,
        dir: &TempDir,
        link: &str,
        template: &str,
        port: u16,
        signals: &Signals,
    ) -> Result<Self> {
        dir.write("node.txt", format!("{link}\n").as_bytes())?;
        let config = template::render(template, LISTEN_HOST, port);
        dir.write("config.yaml", config.as_bytes())?;

        let mut test = Command::new(binary);
        test.arg("-t");
        configure(&mut test, dir.path());
        let output = run(&mut test, dir, CHECK_TIMEOUT, signals)
            .with_context(|| format!("cannot check the configuration with {}", binary.display()))?;
        if !output.status.success() {
            let log = redact(&(output.stdout + &output.stderr), link);
            bail!(
                "mihomo rejected its configuration ({}):\n{}",
                output.status,
                log.trim_end()
            );
        }

        let socket = dir.path().join(CONTROL_SOCKET);
        // Left by the previous attempt, if there was one.
        let _ = fs::remove_file(&socket);
        let log_path = dir.path().join("mihomo.log");
        let log = dir.create("mihomo.log")?;
        let mut command = listening_only_on(port, binary);
        configure(&mut command, dir.path());
        command
            // Lets px ask whether the node was understood; relative to `-d`.
            .env("CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX", CONTROL_SOCKET)
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        let child = command
            .spawn()
            .with_context(|| format!("cannot start {}", binary.display()))?;
        let mut mihomo = Self { child, port };
        let startup = Startup {
            mihomo: &mut mihomo,
            socket,
            signals,
            deadline: Instant::now() + START_TIMEOUT,
        };
        startup.finish().map_err(|error| {
            if error.is::<Interrupted>() {
                return error;
            }
            let log = redact(&read_lossy(&log_path), link);
            let message = format!("{error:#}; mihomo log:\n{}", log.trim_end());
            match error.is::<PortLost>() {
                true => PortLost(message).into(),
                false => anyhow!(message),
            }
        })?;
        Ok(mihomo)
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    #[cfg(target_os = "linux")]
    pub fn pid(&self) -> i32 {
        self.child.id() as i32
    }

    pub fn has_exited(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(Some(_)))
    }
}

/// The time between starting mihomo and trusting it.
struct Startup<'a> {
    mihomo: &'a mut Mihomo,
    socket: PathBuf,
    signals: &'a Signals,
    deadline: Instant,
}

impl Startup<'_> {
    /// Wait until connections to the port go through the node.
    fn finish(mut self) -> Result<()> {
        // Without it there is no telling whether the node is in use.
        while !self.socket.exists() {
            self.wait("no control socket, so this version seems too old; please update mihomo")?;
        }

        // mihomo knows no proxies until its first load has begun, and a reload
        // of the same configuration (~3 ms) waits for the end of that load. So
        // this reload returns when mihomo is up, which only then stops dropping
        // connections, and all answers after it are final.
        while self.get("/proxies")?["proxies"]
            .as_object()
            .is_none_or(|proxies| proxies.is_empty())
        {
            self.wait("it does not load its configuration")?;
        }
        self.request("PUT", "/configs?force=false", "{}")?;

        // It reports the ports it has really opened and runs on without the
        // others, which then belong to a stranger. If just the UDP half is
        // missing it closes the port again but still reports it, hence the
        // connection.
        let port = self.mihomo.port;
        let ports = self.get("/configs")?;
        let opened = ["mixed-port", "port", "socks-port"].map(|name| ports[name] == port);
        if !opened.contains(&true) || TcpStream::connect((LISTEN_HOST, port)).is_err() {
            let reason = format!(
                "mihomo does not listen on port {port}: either another program took it, or the \
                 template does not set mixed-port, port or socks-port to {{{{LISTEN_PORT}}}}"
            );
            return Err(PortLost(reason).into());
        }

        let reply = self.get("/proxies")?;
        let proxies = reply["proxies"].as_object().context("no proxy list")?;
        for (name, proxy) in proxies {
            // The built-in stand-in for a group without any node: a direct connection.
            if proxy["all"] == json!(["COMPATIBLE"]) {
                bail!("mihomo cannot use this node: proxy group `{name}` is empty");
            }
        }
        Ok(())
    }

    fn get(&mut self, path: &str) -> Result<Value> {
        let reply = self.request("GET", path, "")?;
        serde_json::from_slice(&reply).with_context(|| format!("unexpected reply to GET {path}"))
    }

    fn wait(&mut self, reason: &str) -> Result<()> {
        if let Some(status) = self.mihomo.child.try_wait()? {
            bail!("mihomo ended during startup ({status})");
        }
        ensure!(
            Instant::now() < self.deadline,
            "mihomo was not ready after {} s: {reason}",
            START_TIMEOUT.as_secs()
        );
        self.signals.pause(POLL)
    }

    /// One HTTP exchange over the control socket; returns the body.
    fn request(&mut self, method: &str, path: &str, body: &str) -> Result<Vec<u8>> {
        let mut stream = loop {
            // Refused between `bind` and `listen`.
            match UnixStream::connect(&self.socket) {
                Ok(stream) => break stream,
                Err(_) => self.wait("its control socket does not answer")?,
            }
        };
        // Keeps signals, the timeout and the death of mihomo in view. Set before
        // the request, because macOS refuses it once the peer has hung up.
        stream.set_read_timeout(Some(POLL))?;
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: px\r\nConnection: close\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        )?;
        let mut reply = Vec::new();
        while let Err(error) = stream.read_to_end(&mut reply) {
            if error.kind() != io::ErrorKind::WouldBlock {
                return Err(error).context("cannot read from the control socket of mihomo");
            }
            self.wait("its control socket does not answer")?;
        }
        parse_reply(&reply).with_context(|| format!("{method} {path}"))
    }
}

impl Drop for Mihomo {
    fn drop(&mut self) {
        if self.has_exited() {
            return;
        }
        // SAFETY: plain system call; the child is not reaped yet, so the pid is still its own.
        unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        let deadline = Instant::now() + STOP_TIMEOUT;
        while Instant::now() < deadline {
            if self.has_exited() {
                return;
            }
            thread::sleep(Duration::from_millis(2));
        }
        kill(&mut self.child);
    }
}

fn kill(child: &mut Child) {
    // Both fail only if the child is gone already.
    let _ = child.kill();
    let _ = child.wait();
}

/// The target may connect to every TCP port of this machine, so mihomo may not
/// listen on any but `port`: its controller, DNS server or other inbounds would
/// take the target past the node. Seatbelt also stops those that a template
/// opens late or that a reload opens again.
#[cfg(target_os = "macos")]
fn listening_only_on(port: u16, binary: &Path) -> Command {
    // Allows only, after a deny that names nothing: of an allow and a deny that
    // both name a host and port, the one that wins depends on the port numbers.
    let profile = format!(
        "(version 1)(allow default)(deny network-inbound)\
         (allow network-inbound (local unix-socket))\
         (allow network-inbound (local udp \"*:*\"))\
         (allow network-inbound (local tcp \"localhost:{port}\"))"
    );
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command.arg("-p").arg(profile).arg("--").arg(binary);
    command
}

/// On Linux the target's own sandbox keeps it away from mihomo's other ports.
#[cfg(not(target_os = "macos"))]
fn listening_only_on(_port: u16, binary: &Path) -> Command {
    Command::new(binary)
}

/// Arguments, environment and process attributes of every mihomo px runs.
fn configure(command: &mut Command, dir: &Path) {
    command
        .arg("-d")
        .arg(dir)
        .arg("-f")
        .arg(dir.join("config.yaml"))
        // Ctrl+C is for the target; mihomo has to outlive it.
        .process_group(0);
    for (name, _) in std::env::vars_os() {
        let Some(text) = name.to_str() else { continue };
        // An outer proxy would be chained; `CLASH_*` overrides the arguments.
        let lower = text.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "http_proxy" | "https_proxy" | "all_proxy" | "no_proxy"
        ) || text.starts_with("CLASH_")
        {
            command.env_remove(name);
        }
    }
    #[cfg(target_os = "linux")]
    die_with_px(command);
}

/// Not even SIGKILL for px may leave mihomo behind.
#[cfg(target_os = "linux")]
fn die_with_px(command: &mut Command) {
    let px = std::process::id() as i32;
    // SAFETY: the closure only makes async-signal-safe system calls.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == -1 {
                return Err(io::Error::last_os_error());
            }
            // px died before the line above took effect.
            if libc::getppid() != px {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
}

fn read_lossy(path: &Path) -> String {
    fs::read(path).map_or_else(
        |error| format!("(cannot read {}: {error})", path.display()),
        |bytes| String::from_utf8_lossy(&bytes).into_owned(),
    )
}

/// mihomo quotes links it cannot parse in its log, credentials included.
fn redact(text: &str, link: &str) -> String {
    let body = link.split_once("://").map_or(link, |(_, body)| body);
    let end = body.find(['/', '?', '#']).unwrap_or(body.len());
    let (authority, rest) = body.split_at(end);
    let (user, host) = authority.rsplit_once('@').unwrap_or(("", authority));
    let mut secrets = vec![link, body, authority, user, host];
    secrets.extend(user.split(':'));
    secrets.extend(host.split(':'));
    secrets.extend(rest.split(['?', '&', '#', '=', '/']));
    // Longest first, or a part would spoil the match of the whole. Very short
    // parts identify nothing and would garble the message.
    secrets.retain(|secret| secret.len() >= 6);
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    secrets
        .into_iter()
        .fold(text.to_owned(), |text, secret| text.replace(secret, "***"))
}

/// The body of a complete, successful HTTP reply.
fn parse_reply(reply: &[u8]) -> Result<Vec<u8>> {
    let end = reply
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .context("truncated HTTP reply")?;
    let head = str::from_utf8(&reply[..end])?.to_ascii_lowercase();
    let body = &reply[end + 4..];
    let status = head.lines().next().unwrap_or_default();
    ensure!(
        status
            .split(' ')
            .nth(1)
            .is_some_and(|code| code.starts_with('2')),
        "unexpected HTTP reply `{status}`"
    );
    let header = |name: &str| {
        head.lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.trim())
    };
    if header("transfer-encoding").is_some_and(|value| value.contains("chunked")) {
        return dechunk(body);
    }
    if let Some(length) = header("content-length") {
        ensure!(length.parse() == Ok(body.len()), "truncated HTTP reply");
    }
    Ok(body.to_vec())
}

fn dechunk(mut body: &[u8]) -> Result<Vec<u8>> {
    let mut whole = Vec::new();
    loop {
        let line = body
            .windows(2)
            .position(|window| window == b"\r\n")
            .context("truncated chunk")?;
        let size = str::from_utf8(&body[..line])?;
        let size = usize::from_str_radix(size.split(';').next().unwrap_or_default().trim(), 16)?;
        if size == 0 {
            return Ok(whole);
        }
        let chunk = body[line + 2..].get(..size).context("truncated chunk")?;
        whole.extend_from_slice(chunk);
        body = body.get(line + 2 + size + 2..).context("truncated chunk")?;
    }
}

/// The port to listen on: `requested`, or a random free one.
fn choose_port(requested: Option<u16>) -> Result<u16> {
    if let Some(port) = requested {
        check_port(port).with_context(|| format!("cannot use port {port}"))?;
        return Ok(port);
    }
    let mut random = File::open("/dev/urandom").context("cannot open /dev/urandom")?;
    for _ in 0..100 {
        let mut bytes = [0; 4];
        random.read_exact(&mut bytes)?;
        let port = 20000 + (u32::from_ne_bytes(bytes) % 41000) as u16;
        if check_port(port).is_ok() {
            return Ok(port);
        }
    }
    bail!("found no free port in 20000..=60999")
}

/// mihomo's mixed port needs both TCP and UDP.
fn check_port(port: u16) -> io::Result<()> {
    TcpListener::bind((LISTEN_HOST, port))?;
    UdpSocket::bind((LISTEN_HOST, port))?;
    Ok(())
}

struct Output {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

/// Run a helper to its end. Unlike `Command::output`, a signal or the timeout
/// ends it early. `scratch` takes its output.
fn run(
    command: &mut Command,
    scratch: &TempDir,
    timeout: Duration,
    signals: &Signals,
) -> Result<Output> {
    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            kill(&mut self.0);
        }
    }

    command
        .stdin(Stdio::null())
        .stdout(scratch.create("stdout")?)
        .stderr(scratch.create("stderr")?);
    let deadline = Instant::now() + timeout;
    let mut child = KillOnDrop(command.spawn()?);
    let status = loop {
        if let Some(status) = child.0.try_wait()? {
            break status;
        }
        ensure!(
            Instant::now() < deadline,
            "no result after {} s",
            timeout.as_secs()
        );
        // SIGCHLD ends the pause as soon as the helper is done.
        signals.pause(Duration::from_millis(200))?;
    };
    Ok(Output {
        status,
        stdout: read_lossy(&scratch.path().join("stdout")),
        stderr: read_lossy(&scratch.path().join("stderr")),
    })
}

fn find(signals: &Signals) -> Result<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    if let Some(binary) = util::which_all(OsStr::new("mihomo"), &path).next() {
        return Ok(binary);
    }
    let home = std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .context("mihomo is not in PATH and HOME is not set")?;
    let binary = std::path::absolute(home)?.join(".local/bin/mihomo");
    if !util::is_executable(&binary) {
        install(&binary, signals).context("mihomo is not installed and cannot be downloaded")?;
    }
    Ok(binary)
}

/// Download the latest release to `destination`.
fn install(destination: &Path, signals: &Signals) -> Result<()> {
    let architecture = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => bail!("there is no known release for {other}"),
    };
    let directory = destination.parent().context("no parent directory")?;
    fs::create_dir_all(directory)
        .with_context(|| format!("cannot create {}", directory.display()))?;
    // Same file system as the destination, so that the final rename is atomic.
    let scratch = TempDir::new_in(directory)?;

    util::error_line(format_args!(
        "mihomo not found, installing the latest release as {}",
        destination.display()
    ));
    let latest = format!("{RELEASES}/latest");
    let args = ["-o", "/dev/null", "-w", "%{url_effective}"];
    let address = curl(&args, &latest, &scratch, signals)?;
    let tag = release_tag(&address)?;

    let asset = scratch.path().join("mihomo.gz");
    let binary = scratch.path().join("mihomo");
    let mut problem = String::new();
    for variant in variants(architecture) {
        // Absent unless the previous variant was unusable.
        let _ = fs::remove_file(&binary);
        let url = asset_url(tag, variant);
        util::verbose(format_args!("downloading {url}"));
        let target = asset.to_str().context("the path of HOME is not UTF-8")?;
        curl(&["-o", target], &url, &scratch, signals)?;

        let mut gzip = Command::new("gzip");
        gzip.arg("-d").arg(&asset);
        let output =
            run(&mut gzip, &scratch, DOWNLOAD_TIMEOUT, signals).context("cannot run gzip")?;
        ensure!(output.status.success(), "gzip: {}", output.stderr.trim());
        fs::set_permissions(&binary, Permissions::from_mode(0o755))?;

        // The plain amd64 build refuses to run on older processors.
        let mut version = Command::new(&binary);
        version.arg("-v");
        match run(&mut version, &scratch, CHECK_TIMEOUT, signals) {
            Ok(output) if output.status.success() => {
                return fs::rename(&binary, destination)
                    .with_context(|| format!("cannot install {}", destination.display()));
            }
            Ok(output) => {
                problem = format!(
                    "{}: {}",
                    output.status,
                    (output.stdout + &output.stderr).trim()
                )
            }
            Err(error) if error.is::<Interrupted>() => return Err(error),
            Err(error) => problem = format!("{error:#}"),
        }
    }
    bail!("the downloaded mihomo {tag} does not run here: {problem}")
}

/// Returns what curl writes to stdout.
fn curl(args: &[&str], url: &str, scratch: &TempDir, signals: &Signals) -> Result<String> {
    let mut command = Command::new("curl");
    command
        .args(["-fsSL", "--proto", "=https", "--connect-timeout", "20"])
        // Give up on a stalled transfer.
        .args(["--speed-limit", "1024", "--speed-time", "30"])
        .args(args)
        .arg(url);
    let output =
        run(&mut command, scratch, DOWNLOAD_TIMEOUT, signals).context("cannot run curl")?;
    ensure!(
        output.status.success(),
        "cannot fetch {url}: {}",
        output.stderr.trim()
    );
    Ok(output.stdout)
}

fn variants(architecture: &str) -> &[&str] {
    match architecture {
        "amd64" => &["amd64", "amd64-compatible"],
        _ => &["arm64"],
    }
}

fn asset_url(tag: &str, variant: &str) -> String {
    let os = if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    };
    format!("{RELEASES}/download/{tag}/mihomo-{os}-{variant}-{tag}.gz")
}

/// The tag in the address `releases/latest` redirects to.
fn release_tag(address: &str) -> Result<&str> {
    let tag = address
        .trim()
        .strip_prefix(RELEASES)
        .and_then(|rest| rest.strip_prefix("/tag/"))
        .with_context(|| format!("unexpected address of the latest release: {address:?}"))?;
    let valid = tag.len() <= 64
        && tag.starts_with('v')
        && tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte));
    ensure!(valid, "unexpected release tag {tag:?}");
    Ok(tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_plain_and_chunked_replies() {
        let body = |reply: &[u8]| String::from_utf8(parse_reply(reply).unwrap()).unwrap();
        assert_eq!(body(b"HTTP/1.1 204 No Content\r\n\r\n"), "");
        assert_eq!(
            body(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
            "ok"
        );
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
            3\r\nabc\r\n4;x=y\r\ndefg\r\n0\r\n\r\n";
        assert_eq!(body(chunked), "abcdefg");
    }

    #[test]
    fn rejects_broken_replies() {
        for reply in [
            "",
            "HTTP/1.1 200 OK\r\n",
            "HTTP/1.1 404 Not Found\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nff\r\n{}",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n{}",
        ] {
            assert!(parse_reply(reply.as_bytes()).is_err(), "{reply:?}");
        }
    }

    #[test]
    fn redacts_every_part_of_the_link() {
        let link =
            "vless://some-uuid:secret@node.example.com:443?sni=front.example.com&pbk=publickey#tag";
        let log = format!(
            "error line:{link}\n dial node.example.com:443, secret, front.example.com, publickey"
        );
        assert_eq!(
            redact(&log, link),
            "error line:***\n dial ***, ***, ***, ***"
        );
        assert_eq!(
            redact("line:vless://garbage", "vless://garbage"),
            "line:***"
        );
        assert_eq!(redact("nothing to hide", "ss://"), "nothing to hide");
    }

    #[test]
    fn picks_free_ports_and_refuses_busy_ones() {
        assert!((20000..=60999).contains(&choose_port(None).unwrap()));
        let tcp = TcpListener::bind((LISTEN_HOST, 0)).unwrap();
        assert!(choose_port(Some(tcp.local_addr().unwrap().port())).is_err());
        let udp = UdpSocket::bind((LISTEN_HOST, 0)).unwrap();
        assert!(choose_port(Some(udp.local_addr().unwrap().port())).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mihomo_may_listen_on_its_port_only() {
        let port = choose_port(None).unwrap();
        // Free again once the statement ends.
        let other = TcpListener::bind((LISTEN_HOST, 0)).unwrap().local_addr();
        let other = other.unwrap().port();
        let perl = |code: String| {
            let script = format!("use IO::Socket; {code} or exit 1");
            let mut perl = listening_only_on(port, Path::new("/usr/bin/perl"));
            perl.args(["-e", &script]).status().unwrap().success()
        };
        let tcp = |host: &str, port: u16| {
            perl(format!(
                "IO::Socket::INET->new(Listen => 1, LocalAddr => '{host}', LocalPort => {port})"
            ))
        };
        assert!(tcp("127.0.0.1", port) && tcp("0.0.0.0", port));
        assert!(!tcp("127.0.0.1", other) && !tcp("0.0.0.0", 0));
        // What mihomo needs besides.
        assert!(perl(format!(
            "IO::Socket::INET->new(Proto => 'udp', LocalAddr => '127.0.0.1', LocalPort => {other})"
        )));
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("ctl.sock");
        let socket = socket.to_str().unwrap();
        assert!(perl(format!(
            "IO::Socket::UNIX->new(Listen => 1, Local => '{socket}')"
        )));
    }

    #[test]
    fn accepts_only_plain_release_tags() {
        let tag = |suffix: &str| release_tag(&format!("{RELEASES}{suffix}")).map(str::to_owned);
        assert_eq!(tag("/tag/v1.19.30").unwrap(), "v1.19.30");
        for bad in [
            "",
            "/latest",
            "/tag/",
            "/tag/v1/../../x",
            "/tag/v1 -o",
            "/tag/v1?x",
            "/tag/1.0",
        ] {
            assert!(tag(bad).is_err(), "{bad}");
        }
        assert!(release_tag("https://example.com/tag/v1.0").is_err());
    }

    #[test]
    fn names_release_assets() {
        let url = asset_url("v1.2.3", "amd64-compatible");
        assert!(url.starts_with("https://github.com/MetaCubeX/mihomo/releases/download/v1.2.3/"));
        assert!(url.ends_with("-amd64-compatible-v1.2.3.gz"));
        assert_eq!(variants("arm64"), ["arm64"]);
    }
}
