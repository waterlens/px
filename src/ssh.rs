//! Makes ssh, scp, sftp and git over ssh use the proxy, on top of the user's
//! and the system's own ssh configuration.
//!
//! OpenSSH keeps the first value it finds for an option, so a `Host *` with a
//! `ProxyCommand` at the very end of the system config only applies where
//! nothing else has set `ProxyCommand` or `ProxyJump`. It gets there in one of
//! two ways:
//! * with a mount namespace, in a copy of /etc/ssh mounted over the original;
//! * without, in a config of its own that ssh is given with `-F`.

use std::ffi::{CStr, OsStr, OsString};
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::{collections::BTreeSet, io, os::unix::fs::MetadataExt, path::Component};

use anyhow::{Context, bail};

use crate::types::{CONNECT, Result};
use crate::util;

const SYSTEM_DIR: &str = "/etc/ssh";
const SYSTEM_CONFIG: &str = "/etc/ssh/ssh_config";
/// The programs that read ssh's configuration.
const NAMES: [&str; 3] = ["ssh", "scp", "sftp"];

/// The `Host *` block, after creating `<dir>/px`, the link it calls. A link of
/// that name, because the hidden subcommand needs `argv[0]` to be `px` and
/// because the path must pass ssh's `%` expansion and any `$SHELL` unquoted.
fn fallback(dir: &Path, port: u16) -> Result<String> {
    let link = dir.join("px");
    let plain = |path: &&str| {
        path.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._-+,".contains(&byte))
    };
    let Some(path) = link.to_str().filter(plain) else {
        bail!(
            "cannot name {} in an ssh config; set TMPDIR to a plain path",
            link.display()
        );
    };
    let exe = std::env::current_exe()
        .and_then(fs::canonicalize)
        .context("cannot locate px itself")?;
    symlink(exe, &link).with_context(|| format!("cannot create {path}"))?;
    Ok(format!(
        "# Added by px (allow_ssh): hosts without a ProxyCommand or ProxyJump of\n\
         # their own go through the proxy.\n\
         Host *\n\tProxyCommand {path} {CONNECT} {port} %h %p\n"
    ))
}

// ------------------------------------------------------------ namespaces

/// What to mount read-only over what: a copy of /etc/ssh with the fallback at
/// the end of `ssh_config`, and copies of root's config files elsewhere. In the
/// user namespace those belong to `nobody`, and ssh rejects such an included
/// file. `home` is the target's `HOME`, which ssh uses for `~` in `Include`.
#[cfg(target_os = "linux")]
pub fn mounts(dir: &Path, port: u16, home: Option<&OsStr>) -> Result<Vec<(PathBuf, PathBuf)>> {
    let system = Path::new(SYSTEM_DIR);
    if !system.is_dir() {
        util::verbose(format_args!("allow_ssh: there is no {SYSTEM_DIR}"));
        return Ok(Vec::new());
    }
    let fallback = fallback(dir, port)?;
    let ours = dir.join("ssh");
    create_dir(&ours)?;
    let copy = ours.join("etc");
    copy_dir(system, &copy, Some(fallback.as_bytes()), &mut Vec::new())?;
    let mut mounts = vec![(copy, system.to_owned())];

    // SAFETY: cannot fail or touch memory.
    if unsafe { libc::geteuid() } == 0 {
        return Ok(mounts);
    }
    let tilde = home
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .or_else(passwd_home);
    let mut walk = Walk::new(tilde, system.to_owned());
    if let Some(home) = passwd_home() {
        walk.visit(&home.join(".ssh/config"), true, 0);
    }
    walk.visit(Path::new(SYSTEM_CONFIG), false, 0);
    let inside = system.canonicalize().context("cannot resolve /etc/ssh")?;
    let mut targets = BTreeSet::new();
    for path in walk.seen {
        // In the copy, which has no links.
        let copied =
            path.starts_with(system) && !path.components().any(|part| part == Component::ParentDir);
        let Ok(real) = path.canonicalize() else {
            continue;
        };
        let root = fs::metadata(&real).is_ok_and(|meta| meta.uid() == 0);
        if root && !copied && !real.starts_with(&inside) {
            targets.insert(real);
        }
    }
    for (index, target) in targets.into_iter().enumerate() {
        let copy = ours.join(index.to_string());
        if copy_file(&target, &copy, None)? {
            mounts.push((copy, target));
        }
    }
    Ok(mounts)
}

/// Copy what the user can read, following links, with the same permissions
/// plus the owner's right to read. Host keys are left out even for root.
#[cfg(target_os = "linux")]
fn copy_dir(
    from: &Path,
    to: &Path,
    fallback: Option<&[u8]>,
    ancestors: &mut Vec<PathBuf>,
) -> Result<()> {
    let context = || format!("cannot copy {}", from.display());
    let real = from.canonicalize().with_context(context)?;
    if ancestors.contains(&real) {
        util::verbose(format_args!("allow_ssh: {} is a loop", from.display()));
        return Ok(());
    }
    let entries = match fs::read_dir(from) {
        Ok(entries) => Some(entries),
        // At the top the fallback still needs a place.
        Err(error) if skippable(&error) && fallback.is_some() => None,
        Err(error) if skippable(&error) => return Ok(()),
        Err(error) => return Err(error).with_context(context),
    };
    let mode = fs::metadata(from)
        .with_context(context)?
        .permissions()
        .mode();
    create_dir(to)?;
    ancestors.push(real);
    let mut has_config = false;
    for entry in entries.into_iter().flatten() {
        let name = entry.with_context(context)?.file_name();
        let bytes = name.as_bytes();
        if bytes.starts_with(b"ssh_host_") && bytes.ends_with(b"_key") {
            continue;
        }
        let (from, to) = (from.join(&name), to.join(&name));
        let append = fallback.filter(|_| name == "ssh_config");
        match fs::metadata(&from) {
            Ok(meta) if meta.is_dir() => copy_dir(&from, &to, None, ancestors)?,
            Ok(meta) if meta.is_file() => {
                let copied = copy_file(&from, &to, append)?;
                has_config |= copied && append.is_some();
            }
            // Sockets, FIFOs, devices.
            Ok(_) => {}
            Err(error) if skippable(&error) => {}
            Err(error) => return Err(error).with_context(context),
        }
    }
    ancestors.pop();
    if let Some(fallback) = fallback.filter(|_| !has_config) {
        write(&to.join("ssh_config"), fallback, 0o644)?;
    }
    fs::set_permissions(to, fs::Permissions::from_mode(mode & 0o777 | 0o500))
        .with_context(|| format!("cannot write {}", to.display()))
}

/// False if it is not a regular file that the user can read.
#[cfg(target_os = "linux")]
fn copy_file(from: &Path, to: &Path, append: Option<&[u8]>) -> Result<bool> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let context = || format!("cannot copy {}", from.display());
    // Not stuck on a FIFO that has replaced the file.
    let opened = File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(from);
    let mut file = match opened {
        Ok(file) => file,
        Err(error) if skippable(&error) => return Ok(false),
        Err(error) => return Err(error).with_context(context),
    };
    let meta = file.metadata().with_context(context)?;
    if !meta.is_file() {
        return Ok(false);
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).with_context(context)?;
    if let Some(append) = append {
        if !bytes.is_empty() && !bytes.ends_with(b"\n") {
            bytes.push(b'\n');
        }
        bytes.extend(append);
    }
    write(to, &bytes, meta.permissions().mode() & 0o777 | 0o400)?;
    Ok(true)
}

/// Not there, not for this user, or a link loop: ssh would not get it either.
#[cfg(target_os = "linux")]
fn skippable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::NotFound | ErrorKind::PermissionDenied
    ) || error.raw_os_error() == Some(libc::ELOOP)
}

/// Every config file ssh may read, by following `Include` as ssh does: in all
/// blocks, with globs, `~` and paths relative to ~/.ssh or /etc/ssh.
#[cfg(target_os = "linux")]
struct Walk {
    tilde: Option<PathBuf>,
    system: PathBuf,
    /// As ssh opens them.
    seen: BTreeSet<PathBuf>,
    /// Real paths, and whether they were read as user config.
    done: BTreeSet<(PathBuf, bool)>,
}

#[cfg(target_os = "linux")]
impl Walk {
    fn new(tilde: Option<PathBuf>, system: PathBuf) -> Self {
        Self {
            tilde,
            system,
            seen: BTreeSet::new(),
            done: BTreeSet::new(),
        }
    }

    fn visit(&mut self, path: &Path, user: bool, depth: usize) {
        // ssh's own limit.
        const MAX_DEPTH: usize = 16;
        let Ok(real) = path.canonicalize() else {
            return;
        };
        if depth > MAX_DEPTH || !real.is_file() {
            return;
        }
        self.seen.insert(path.to_owned());
        if !self.done.insert((real.clone(), user)) {
            return;
        }
        let Ok(config) = fs::read(&real) else {
            return;
        };
        for line in config.split(|&byte| byte == b'\n') {
            for arg in include_args(line).into_iter().flatten() {
                for path in self.expand(&arg, user) {
                    self.visit(&path, user, depth + 1);
                }
            }
        }
    }

    fn expand(&self, arg: &[u8], user: bool) -> Vec<PathBuf> {
        let arg = OsStr::from_bytes(arg);
        let pattern = match arg.as_bytes() {
            // Depends on the host or on variables: unknown here.
            bytes if bytes.contains(&b'%') || bytes.windows(2).any(|pair| pair == b"${") => {
                util::verbose(format_args!("allow_ssh: not following Include {arg:?}"));
                return Vec::new();
            }
            [b'~', rest @ ..] if user && (rest.is_empty() || rest[0] == b'/') => {
                let Some(home) = &self.tilde else {
                    return Vec::new();
                };
                home.join(OsStr::from_bytes(rest.strip_prefix(b"/").unwrap_or(rest)))
            }
            [b'~', ..] => return Vec::new(),
            [b'/', ..] => PathBuf::from(arg),
            _ if user => match &self.tilde {
                Some(home) => home.join(".ssh").join(arg),
                None => return Vec::new(),
            },
            _ => self.system.join(arg),
        };
        glob(&pattern)
    }
}

#[cfg(target_os = "linux")]
fn glob(pattern: &Path) -> Vec<PathBuf> {
    let Ok(pattern) = std::ffi::CString::new(pattern.as_os_str().as_bytes()) else {
        return Vec::new();
    };
    // SAFETY: an all-zero glob_t is the initial state; glob fills it in and
    // globfree releases it, whatever glob returned.
    unsafe {
        let mut found: libc::glob_t = std::mem::zeroed();
        let mut paths = Vec::new();
        if libc::glob(pattern.as_ptr(), 0, None, &mut found) == 0 {
            for index in 0..found.gl_pathc {
                let path = CStr::from_ptr(*found.gl_pathv.add(index));
                paths.push(PathBuf::from(OsStr::from_bytes(path.to_bytes())));
            }
        }
        libc::globfree(&mut found);
        paths
    }
}

// ------------------------------------------------------------ ssh -F

/// The config to give ssh with `-F`: first the user's, then the system's, then
/// the fallback. In such a file relative `Include`s are looked up in ~/.ssh,
/// so the system config is copied in with those made absolute.
pub fn config_file(dir: &Path, port: u16) -> Result<PathBuf> {
    let fallback = fallback(dir, port)?;
    let system = match fs::read(SYSTEM_CONFIG) {
        Ok(system) => Some(system),
        // ssh skips it then as well.
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::PermissionDenied
            ) =>
        {
            None
        }
        Err(error) => return Err(error).with_context(|| format!("cannot read {SYSTEM_CONFIG}")),
    };
    let home = passwd_home().or_else(|| std::env::var_os("HOME").map(PathBuf::from));
    let config = compose(home.as_deref(), system.as_deref(), &fallback);
    let ours = dir.join("ssh");
    create_dir(&ours)?;
    let path = ours.join("config");
    write(&path, &config, 0o600)?;
    Ok(path)
}

fn compose(home: Option<&Path>, system: Option<&[u8]>, fallback: &str) -> Vec<u8> {
    let mut config = Vec::new();
    // ssh reads ~/.ssh/config from the home in the password database, while
    // `~` in `Include` is `$HOME`.
    if let Some(home) = home.filter(|home| home.is_absolute()) {
        config.extend(b"Include ");
        config.extend(quote_arg(&glob_escape(
            home.join(".ssh/config").as_os_str().as_bytes(),
        )));
        config.push(b'\n');
    }
    for line in system
        .unwrap_or_default()
        .split_inclusive(|&byte| byte == b'\n')
    {
        let relative = |arg: &Vec<u8>| !matches!(arg.first(), Some(b'/' | b'~' | b'%' | b'$'));
        match include_args(line) {
            Some(args) if args.iter().any(relative) => {
                config.extend(b"Include");
                for arg in args {
                    config.push(b' ');
                    if relative(&arg) {
                        let absolute = [format!("{SYSTEM_DIR}/").as_bytes(), &arg].concat();
                        config.extend(quote_arg(&absolute));
                    } else {
                        config.extend(quote_arg(&arg));
                    }
                }
                config.push(b'\n');
            }
            _ => config.extend(line),
        }
    }
    if !config.is_empty() && !config.ends_with(b"\n") {
        config.push(b'\n');
    }
    config.extend(fallback.as_bytes());
    config
}

/// `<dir>/ssh/bin` with an ssh, scp and sftp that call the first real one in
/// `path` with `-F config`. A `-F` of the user's comes later and wins.
pub fn wrappers(dir: &Path, config: &Path, path: &OsStr) -> Result<PathBuf> {
    let bin = dir.join("ssh/bin");
    create_dir(&bin)?;
    for name in NAMES {
        let Some(real) = util::which_all(OsStr::new(name), path).next() else {
            continue;
        };
        let mut script = b"#!/bin/sh\nexec ".to_vec();
        script.extend(sh_quote(real.as_os_str()));
        script.extend(b" -F ");
        script.extend(sh_quote(config.as_os_str()));
        script.extend(b" \"$@\"\n");
        write(&bin.join(name), &script, 0o700)?;
    }
    Ok(bin)
}

/// For `GIT_SSH_COMMAND`. Through `PATH`, which leads to the wrapper unless
/// the program has replaced it, and to the blocker if ssh is denied.
pub fn git_command(config: &Path) -> OsString {
    let mut command = b"ssh -F ".to_vec();
    command.extend(sh_quote(config.as_os_str()));
    OsString::from_vec(command)
}

/// What goes before the arguments of `program` if it is one of ssh, scp and
/// sftp: px looked it up before the wrappers existed.
pub fn args_for(program: &Path, config: &Path) -> Vec<OsString> {
    let named = |path: &Path| {
        path.file_name()
            .is_some_and(|name| NAMES.iter().any(|known| name == *known))
    };
    if named(program) || program.canonicalize().is_ok_and(|real| named(&real)) {
        vec!["-F".into(), config.into()]
    } else {
        Vec::new()
    }
}

// ------------------------------------------------------------ helpers

/// The arguments of an `Include` line, unquoted as ssh does it; `None` for
/// other lines and for broken quotes, which ssh rejects.
fn include_args(line: &[u8]) -> Option<Vec<Vec<u8>>> {
    let blank = |byte: &u8| b" \t\r\n\x0c".contains(byte);
    let end = line.iter().rposition(|byte| !blank(byte))? + 1;
    let start = line.iter().position(|byte| !blank(byte))?;
    let line = &line[start..end];
    let keyword = line
        .iter()
        .position(|byte| b" \t\r\n\"=".contains(byte))
        .unwrap_or(line.len());
    if !line[..keyword].eq_ignore_ascii_case(b"include") {
        return None;
    }
    let skip = |rest: &[u8]| -> usize { rest.iter().take_while(|byte| blank(byte)).count() };
    let mut rest = &line[keyword..];
    rest = &rest[skip(rest)..];
    if let Some(after) = rest.strip_prefix(b"=") {
        rest = &after[skip(after)..];
    }
    argv_split(rest)
}

/// OpenSSH's `argv_split`, ending at a comment.
fn argv_split(line: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut args = Vec::new();
    let mut bytes = line.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b' ' | b'\t' => continue,
            b'#' => break,
            _ => {}
        }
        let mut arg = Vec::new();
        let mut quote = None;
        let mut next = Some(byte);
        while let Some(byte) = next {
            match (byte, quote) {
                (b'\\', _) => match bytes.peek() {
                    Some(&escaped @ (b'\'' | b'"' | b'\\')) => {
                        arg.push(escaped);
                        bytes.next();
                    }
                    Some(b' ') if quote.is_none() => {
                        arg.push(b' ');
                        bytes.next();
                    }
                    _ => arg.push(b'\\'),
                },
                (b' ' | b'\t', None) => break,
                (b'"' | b'\'', None) => quote = Some(byte),
                (_, Some(open)) if byte == open => quote = None,
                _ => arg.push(byte),
            }
            next = bytes.next();
        }
        if quote.is_some() {
            return None;
        }
        args.push(arg);
    }
    Some(args)
}

/// A double-quoted argument for an ssh config line.
fn quote_arg(arg: &[u8]) -> Vec<u8> {
    let mut quoted = vec![b'"'];
    for &byte in arg {
        if matches!(byte, b'"' | b'\\') {
            quoted.push(b'\\');
        }
        quoted.push(byte);
    }
    quoted.push(b'"');
    quoted
}

fn glob_escape(path: &[u8]) -> Vec<u8> {
    let mut escaped = Vec::new();
    for &byte in path {
        if matches!(byte, b'*' | b'?' | b'[' | b'\\') {
            escaped.push(b'\\');
        }
        escaped.push(byte);
    }
    escaped
}

fn sh_quote(word: &OsStr) -> Vec<u8> {
    let mut quoted = vec![b'\''];
    for &byte in word.as_bytes() {
        match byte {
            b'\'' => quoted.extend(b"'\\''"),
            _ => quoted.push(byte),
        }
    }
    quoted.push(b'\'');
    quoted
}

/// The home directory ssh uses, which is not necessarily `$HOME`.
fn passwd_home() -> Option<PathBuf> {
    let mut buffer = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: an all-zero passwd is valid; getpwuid_r fills it in with
    // pointers into `buffer`, whose length it is given.
    unsafe {
        let mut entry: libc::passwd = std::mem::zeroed();
        let mut found = std::ptr::null_mut();
        let uid = libc::getuid();
        let error = libc::getpwuid_r(
            uid,
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut found,
        );
        if error != 0 || found.is_null() || entry.pw_dir.is_null() {
            return None;
        }
        let dir = CStr::from_ptr(entry.pw_dir).to_bytes();
        Some(PathBuf::from(OsStr::from_bytes(dir))).filter(|dir| dir.is_absolute())
    }
}

fn create_dir(path: &Path) -> Result<()> {
    fs::create_dir(path).with_context(|| format!("cannot create {}", path.display()))
}

/// A new file with exactly these permissions, whatever the umask.
fn write(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    File::create_new(path)
        .and_then(|mut file| {
            file.write_all(bytes)?;
            file.set_permissions(fs::Permissions::from_mode(mode))
        })
        .with_context(|| format!("cannot write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("px-ssh-{}-{name}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir.canonicalize().unwrap())
        }

        fn file(&self, name: &str, contents: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, contents).unwrap();
            path
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = Command::new("chmod")
                .arg("-R")
                .arg("u+rwx")
                .arg(&self.0)
                .status();
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn args(line: &str) -> Option<Vec<String>> {
        let args = include_args(line.as_bytes())?;
        Some(
            args.into_iter()
                .map(|arg| String::from_utf8(arg).unwrap())
                .collect(),
        )
    }

    #[test]
    fn include_lines_are_split_as_ssh_does() {
        let cases: &[(&str, &[&str])] = &[
            ("Include a b", &["a", "b"]),
            ("  include=a", &["a"]),
            ("\tINCLUDE = \"a b\" 'c d'  \r", &["a b", "c d"]),
            ("Include a # b", &["a"]),
            ("Include a#b", &["a#b"]),
            (r"Include a\ b c\*", &["a b", r"c\*"]),
            (r#"Include "a\"b\\c" 'd\'e'"#, &[r#"a"b\c"#, "d'e"]),
            (r#"Include "x\ y""#, &[r"x\ y"]),
        ];
        for (line, expected) in cases {
            let expected: Vec<String> = expected.iter().map(|arg| arg.to_string()).collect();
            assert_eq!(args(line), Some(expected), "{line}");
        }
        for line in [
            "Includes a",
            "Host include",
            "# Include a",
            "",
            "   ",
            "Include \"a",
        ] {
            assert_eq!(args(line), None, "{line}");
        }
        for arg in [
            &b"plain"[..],
            b"with space",
            br#"q"uote"#,
            br"back\slash",
            b"\xff*",
        ] {
            let line = [&b"Include "[..], &quote_arg(arg)].concat();
            assert_eq!(include_args(&line), Some(vec![arg.to_vec()]));
        }
    }

    #[test]
    fn the_composed_config_reads_like_the_two_originals() {
        let system =
            "Host a\n  Include sub/*.conf /abs.conf \"x y\" ~/no %d/no\nInclude=/etc/z\n  User u";
        let config = compose(
            Some(Path::new("/home/a [b]")),
            Some(system.as_bytes()),
            "FALLBACK\n",
        );
        assert_eq!(
            String::from_utf8(config).unwrap(),
            "Include \"/home/a \\\\[b]/.ssh/config\"\n\
             Host a\n\
             Include \"/etc/ssh/sub/*.conf\" \"/abs.conf\" \"/etc/ssh/x y\" \"~/no\" \"%d/no\"\n\
             Include=/etc/z\n  User u\n\
             FALLBACK\n"
        );
        assert_eq!(compose(None, None, "FALLBACK\n"), b"FALLBACK\n");
        // The user config at a path that glob takes literally.
        let line = compose(Some(Path::new("/h*")), None, "");
        let args = include_args(&line).unwrap();
        assert_eq!(args, [br"/h\*/.ssh/config".to_vec()]);
    }

    #[test]
    fn the_fallback_calls_px_through_a_plain_link() {
        let dir = Dir::new("fallback");
        let text = fallback(&dir.0, 4321).unwrap();
        let link = dir.0.join("px");
        assert!(text.ends_with(&format!(
            "Host *\n\tProxyCommand {} __connect 4321 %h %p\n",
            link.display()
        )));
        let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), exe);
        let odd = Dir::new("odd dir");
        let error = fallback(&odd.0, 1).unwrap_err().to_string();
        assert!(error.contains("TMPDIR"), "{error}");
        assert!(!odd.0.join("px").exists());
    }

    #[test]
    fn wrappers_put_the_config_before_the_users_arguments() {
        let dir = Dir::new("wrappers");
        let echo = "#!/bin/sh\nprintf '%s|' \"$0\" \"$@\"\n";
        let first = dir.file("first/ssh", echo);
        dir.file("second/ssh", echo);
        let scp = dir.file("second/scp", echo);
        for path in [&first, &dir.0.join("second/ssh"), &scp] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = format!("{0}/first:{0}/second", dir.0.display());
        fs::create_dir_all(dir.0.join("px/ssh")).unwrap();
        let config = dir.0.join("it's.conf");
        let bin = wrappers(&dir.0.join("px"), &config, OsStr::new(&path)).unwrap();
        // A child that another test has just forked keeps the scripts open for
        // writing until it executes; running one fails with ETXTBSY meanwhile.
        let run = |name: &str| {
            for _ in 0..500 {
                let output = Command::new(bin.join(name))
                    .args(["-F", "mine", "host", "it's"])
                    .output();
                let busy = match &output {
                    Err(error) => error.raw_os_error() == Some(libc::ETXTBSY),
                    Ok(output) => {
                        String::from_utf8_lossy(&output.stderr).contains("Text file busy")
                    }
                };
                if !busy {
                    return String::from_utf8(output.unwrap().stdout).unwrap();
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            panic!("{name} stays busy");
        };
        let config = config.display();
        assert_eq!(
            run("ssh"),
            format!("{}|-F|{config}|-F|mine|host|it's|", first.display())
        );
        assert_eq!(
            run("scp"),
            format!("{}|-F|{config}|-F|mine|host|it's|", scp.display())
        );
        assert!(!bin.join("sftp").exists());

        let named = args_for(&first, Path::new("/c"));
        assert_eq!(named, ["-F", "/c"]);
        symlink(&first, dir.0.join("other-name")).unwrap();
        assert_eq!(
            args_for(&dir.0.join("other-name"), Path::new("/c")),
            ["-F", "/c"]
        );
        assert!(args_for(Path::new("/usr/bin/git"), Path::new("/c")).is_empty());
        assert_eq!(git_command(Path::new("/t/it's")), "ssh -F '/t/it'\\''s'");
    }

    #[test]
    fn the_home_comes_from_the_password_database() {
        assert!(passwd_home().is_some_and(|home| home.is_absolute()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_copy_has_what_the_user_can_read_and_the_fallback() {
        let dir = Dir::new("copy");
        let from = dir.0.join("etc");
        dir.file("etc/ssh_config", "Include /x");
        dir.file("etc/ssh_config.d/a.conf", "A\n");
        let secret = dir.file("etc/secret", "S");
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).unwrap();
        dir.file("etc/ssh_host_ed25519_key", "K");
        dir.file("etc/ssh_host_ed25519_key.pub", "P");
        let outside = dir.file("outside.conf", "O\n");
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o444)).unwrap();
        symlink(&outside, from.join("ssh_config.d/linked.conf")).unwrap();
        symlink("..", from.join("ssh_config.d/loop")).unwrap();
        symlink("nowhere", from.join("dangling")).unwrap();
        symlink("self", from.join("self")).unwrap();
        let fifo = std::ffi::CString::new(from.join("fifo").as_os_str().as_bytes()).unwrap();
        // SAFETY: a valid path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

        let to = dir.0.join("copy");
        copy_dir(&from, &to, Some(b"FALLBACK\n"), &mut Vec::new()).unwrap();
        let mut found = Vec::new();
        for entry in fs::read_dir(&to)
            .unwrap()
            .chain(fs::read_dir(to.join("ssh_config.d")).unwrap())
        {
            let path = entry.unwrap().path();
            found.push(path.strip_prefix(&to).unwrap().display().to_string());
        }
        found.sort();
        let mut expected = vec![
            "ssh_config",
            "ssh_config.d",
            "ssh_config.d/a.conf",
            "ssh_config.d/linked.conf",
            "ssh_host_ed25519_key.pub",
        ];
        // SAFETY: cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            expected.insert(0, "secret");
        }
        assert_eq!(found, expected);
        assert_eq!(
            fs::read_to_string(to.join("ssh_config")).unwrap(),
            "Include /x\nFALLBACK\n"
        );
        let linked = to.join("ssh_config.d/linked.conf");
        assert!(!linked.symlink_metadata().unwrap().is_symlink());
        assert_eq!(fs::read_to_string(&linked).unwrap(), "O\n");
        assert_eq!(
            linked.metadata().unwrap().permissions().mode() & 0o777,
            0o444
        );

        // Without a config of its own, the copy gets one with the fallback only,
        // also if the user cannot read the directory.
        fs::remove_file(from.join("ssh_config")).unwrap();
        let to = dir.0.join("copy2");
        copy_dir(&from, &to, Some(b"FALLBACK\n"), &mut Vec::new()).unwrap();
        let config = fs::read_to_string(to.join("ssh_config")).unwrap();
        assert_eq!(config, "FALLBACK\n");
        fs::set_permissions(&from, fs::Permissions::from_mode(0o300)).unwrap();
        let to = dir.0.join("copy3");
        copy_dir(&from, &to, Some(b"FALLBACK\n"), &mut Vec::new()).unwrap();
        let names: Vec<_> = fs::read_dir(&to)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        // SAFETY: cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(names, ["ssh_config"]);
        }
        let config = fs::read_to_string(to.join("ssh_config")).unwrap();
        assert_eq!(config, "FALLBACK\n");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn includes_are_followed_as_ssh_does() {
        let dir = Dir::new("walk");
        let home = dir.0.join("home");
        let system = dir.0.join("etc");
        let user = dir.file(
            "home/.ssh/config",
            "Host x\n  Include rel/*.conf ~/tilde.conf %d/token ${HOME}/var /missing\n",
        );
        dir.file("home/.ssh/rel/1.conf", "include rel/../config\n");
        dir.file("home/.ssh/rel/2.conf", "Include \"/etc/../abs one\"");
        dir.file("home/tilde.conf", "Include sub.conf\n");
        dir.file("home/.ssh/sub.conf", "");
        let main = dir.file("etc/main", "Include sys/*.conf\nInclude ~/not-for-system\n");
        dir.file("etc/sys/a.conf", "Include sys/../main\n");
        let mut walk = Walk::new(Some(home.clone()), system.clone());
        walk.visit(&user, true, 0);
        walk.visit(&main, false, 0);
        let seen: Vec<String> = walk
            .seen
            .iter()
            .map(|path| path.strip_prefix(&dir.0).unwrap().display().to_string())
            .collect();
        assert_eq!(
            seen,
            [
                "etc/main",
                "etc/sys/../main",
                "etc/sys/a.conf",
                "home/.ssh/config",
                "home/.ssh/rel/../config",
                "home/.ssh/rel/1.conf",
                "home/.ssh/rel/2.conf",
                "home/.ssh/sub.conf",
                "home/tilde.conf",
            ]
        );
    }
}
