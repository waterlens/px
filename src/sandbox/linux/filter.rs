//! The seccomp filter that stops network calls until the broker has answered.
//!
//! nono has such a filter too, but asks for `TSYNC_ESRCH` where it means
//! `WAIT_KILLABLE_RECV` (0.84.0). Without that flag a signal takes a caller out
//! of a connect that the broker has already made; the call then restarts and
//! fails with EISCONN.

use std::io;
use std::os::fd::{FromRawFd, OwnedFd};

use super::check;

const TRAPPED: [libc::c_long; 6] = [
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_sendto,
    libc::SYS_sendmsg,
    libc::SYS_sendmmsg,
];
/// Would do the same unseen, through a ring from outside the sandbox.
const REFUSED: [libc::c_long; 3] = [
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
];

/// Install the filter for this process and return the descriptor to answer on.
/// Socket types and foreign architectures are not looked at: nono's static
/// filter, which has to be there already, refuses those.
pub fn install() -> io::Result<OwnedFd> {
    let calls = TRAPPED.len() + REFUSED.len();
    let insn = |code: u32, jt, k| libc::sock_filter {
        code: code as u16,
        jt,
        jf: 0,
        k,
    };
    // Load the call number, compare, then one of three results.
    let mut program = vec![insn(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0)];
    for (index, number) in TRAPPED.iter().chain(&REFUSED).enumerate() {
        // `jt` counts from the next instruction to the results: the first lets
        // everything else pass, the second traps, the third refuses.
        let result = if index < TRAPPED.len() { 1 } else { 2 };
        let distance = (calls - 1 - index + result) as u8;
        program.push(insn(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            distance,
            *number as u32,
        ));
    }
    program.extend(
        [
            libc::SECCOMP_RET_ALLOW,
            libc::SECCOMP_RET_USER_NOTIF,
            libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
        ]
        .map(|result| insn(libc::BPF_RET | libc::BPF_K, 0, result)),
    );
    let program = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    let load = |flags: libc::c_ulong| -> io::Result<OwnedFd> {
        // SAFETY: the program and its instructions are live; on success the
        // result is a new descriptor.
        unsafe {
            let fd = libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                flags,
                &raw const program,
            );
            check(fd)?;
            Ok(OwnedFd::from_raw_fd(fd as i32))
        }
    };
    let listener = libc::SECCOMP_FILTER_FLAG_NEW_LISTENER;
    match load(listener | libc::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV) {
        // Before Linux 5.19. Just as tight, only signals can cause EISCONN.
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => load(listener),
        result => result,
    }
}
