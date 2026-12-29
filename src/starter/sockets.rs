//! No program in a yard makes a socket that could reach a socket file.
//!
//! A folder of the owner in a yard (`tool_dirs`, `--read-only`) can hold the socket of a program of
//! the owner, also one that is made while the yard runs, and a mount for reading only does not keep
//! anybody from connecting to it. nono's list of socket files refuses that, but it reads the address
//! first and the kernel reads it again, so a program that changes it in between gets through. This
//! list for the kernel looks only at numbers that no other thread can change: a yard gets no Unix
//! socket that could still be connected. What it keeps are the connected pairs, `SOCK_STREAM` and
//! `SOCK_SEQPACKET`, which the kernel never connects again. A pair of the kind `SOCK_DGRAM` can be
//! sent to another address at any time, and `SOCK_RAW` is the same for a Unix socket.
//!
//! nono needs such sockets for itself, so not the wall helper but the starter puts this list on. It
//! holds for all that the starter starts from then on, and nobody can take it off again.

use std::io;

/// What nono answers too, so that a program says the same as before.
const REFUSED: u32 = libc::SECCOMP_RET_ERRNO | libc::EACCES as u32;
const ALLOWED: u32 = libc::SECCOMP_RET_ALLOW;

const X86_64: u32 = 0xC000_003E;
const I386: u32 = 0x4000_0003;
/// Added to the numbers of x86-64 by programs of the kind "x32".
const X32: u32 = 0x4000_0000;
const UNIX: u32 = libc::AF_UNIX as u32;
/// The bits of the second number that hold the kind. The others are `SOCK_CLOEXEC` and
/// `SOCK_NONBLOCK`.
const KIND: u32 = 0xf;

const LOAD: u32 = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
const AND: u32 = libc::BPF_ALU | libc::BPF_AND | libc::BPF_K;
const EQUAL: u32 = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
const RETURN: u32 = libc::BPF_RET | libc::BPF_K;

/// The last two numbers of a line say how many lines to skip when the answer is yes, and when it is
/// no. The wall helper has refused `socketcall` of 32-bit programs already, and so does this.
const LINES: [libc::sock_filter; 23] = [
    line(LOAD, 4, 0, 0), // the processor type
    line(EQUAL, X86_64, 0, 5),
    line(LOAD, 0, 0, 0), // the number of the call
    line(AND, !X32, 0, 0),
    line(EQUAL, libc::SYS_socket as u32, 6, 0),
    line(EQUAL, libc::SYS_socketpair as u32, 9, 0),
    line(RETURN, ALLOWED, 0, 0),
    line(EQUAL, I386, 0, 14),
    line(LOAD, 0, 0, 0),
    line(EQUAL, 359, 1, 0), // socket
    line(EQUAL, 360, 4, 3), // socketpair
    // `socket`: no Unix socket at all.
    line(LOAD, 16, 0, 0), // the family
    line(EQUAL, UNIX, 9, 0),
    line(RETURN, ALLOWED, 0, 0),
    line(EQUAL, 102, 7, 6), // `socketcall`
    // `socketpair`: only the two kinds that stay connected.
    line(LOAD, 16, 0, 0), // the family
    line(EQUAL, UNIX, 0, 4),
    line(LOAD, 24, 0, 0), // the kind
    line(AND, KIND, 0, 0),
    line(EQUAL, libc::SOCK_STREAM as u32, 1, 0),
    line(EQUAL, libc::SOCK_SEQPACKET as u32, 0, 1),
    line(RETURN, ALLOWED, 0, 0),
    line(RETURN, REFUSED, 0, 0),
];

const fn line(code: u32, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    let code = code as u16;
    libc::sock_filter { code, jt, jf, k }
}

/// Puts the list on this thread and on everything that it starts from now on.
pub(super) fn refuse_unconnected() -> io::Result<()> {
    let mut lines = LINES;
    let list = libc::sock_fprog {
        len: lines.len() as u16,
        filter: lines.as_mut_ptr(),
    };
    // SAFETY: takes plain numbers. nono has set this already, and the kernel wants it for the list.
    super::check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) })?;
    // SAFETY: `list` names exactly the lines, which the kernel copies during the call.
    super::check(unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const list,
        )
    })
    .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::{
                ffi::OsStrExt,
                net::{UnixDatagram, UnixListener},
                process::CommandExt,
            },
        },
        path::Path,
        process::Command,
    };

    /// What the kernel answers to `call(first, second, …)`, by the list alone.
    fn verdict(processor: u32, call: u32, first: u32, second: u32) -> u32 {
        let (mut at, mut value) = (0, 0);
        loop {
            let line = LINES[at];
            at += 1;
            let equal = match u32::from(line.code) {
                LOAD => {
                    value = [call, processor, 0, 0, first, 0, second][line.k as usize / 4];
                    continue;
                }
                AND => {
                    value &= line.k;
                    continue;
                }
                RETURN => return line.k,
                EQUAL => value == line.k,
                other => panic!("{other}"),
            };
            at += usize::from(if equal { line.jt } else { line.jf });
        }
    }

    #[test]
    fn exactly_the_unix_sockets_that_can_be_connected_are_refused() {
        // The numbers of 32-bit programs, from <asm/unistd_32.h>: `socket`, `socketpair`, and
        // `socketcall`, which hides what it makes.
        let plain = [libc::SYS_socket as u32, libc::SYS_socketpair as u32];
        let kinds = [
            (X86_64, 0, plain),
            (X86_64, X32, plain),
            (I386, 0, [359, 360]),
        ];
        for (processor, bit, [socket, pair]) in kinds {
            // Every kind of socket, the numbers behind them, and what can be added to a kind.
            let flags = [0, libc::SOCK_CLOEXEC, libc::SOCK_NONBLOCK, !0xf];
            for kind in (0..16).flat_map(|kind| flags.map(|flag| kind | flag as u32)) {
                let stays =
                    [libc::SOCK_STREAM, libc::SOCK_SEQPACKET].contains(&(kind as i32 & 0xf));
                let wanted = if stays { ALLOWED } else { REFUSED };
                assert_eq!(verdict(processor, bit | socket, UNIX, kind), REFUSED);
                assert_eq!(verdict(processor, bit | pair, UNIX, kind), wanted, "{kind}");
                for family in (0..100).filter(|family| *family != UNIX) {
                    assert_eq!(verdict(processor, bit | socket, family, kind), ALLOWED);
                    assert_eq!(verdict(processor, bit | pair, family, kind), ALLOWED);
                }
            }
            let hidden = |call: u32| processor == I386 && call == 102;
            for call in (0..5000).filter(|call| ![socket, pair].contains(call)) {
                let wanted = if hidden(call) { REFUSED } else { ALLOWED };
                assert_eq!(verdict(processor, bit | call, UNIX, 1), wanted, "{call}");
            }
        }
        // ARM with 64 bits, and nothing at all.
        for other in [0xC000_00B7, 0] {
            for call in 0..5000 {
                assert_eq!(verdict(other, call, UNIX, 1), REFUSED);
            }
        }
    }

    /// Tries each way to a socket file that a program of the owner listens on.
    const TRY: &str = "
import errno, socket, sys
stream, packets, datagram = sys.argv[1:]
def attempt(name, action):
    try:
        print(name, action() or 'reached')
    except OSError as e:
        print(name, errno.errorcode[e.errno])
def alone(kind, path):
    with socket.socket(socket.AF_UNIX, kind) as s:
        s.connect(path)
        s.send(b'x')
def paired(kind, path, send):
    one, two = socket.socketpair(socket.AF_UNIX, kind)
    with one, two:
        one.send(b'y')
        assert two.recv(1) == b'y'
        if send:
            one.sendto(b'x', path)
            two.setblocking(False)
            try:
                two.recv(1)
                return 'only its partner'
            except BlockingIOError:
                pass
        else:
            one.connect(path)
            one.send(b'x')
for name, path in (('STREAM', stream), ('SEQPACKET', packets), ('DGRAM', datagram), ('RAW', datagram)):
    kind = getattr(socket, 'SOCK_' + name)
    attempt(name, lambda: alone(kind, path))
    attempt(name + ' pair', lambda: paired(kind, path, False))
    attempt(name + ' pair sends', lambda: paired(kind, path, True))
socket.create_server(('127.0.0.1', 0)).close()
print('network made')
";

    /// Listens for the kind that the standard library cannot make.
    fn packets(path: &Path) -> UnixListener {
        let mut name = libc::sockaddr_un {
            sun_family: libc::AF_UNIX as u16,
            sun_path: [0; 108],
        };
        for (to, from) in name.sun_path.iter_mut().zip(path.as_os_str().as_bytes()) {
            *to = *from as libc::c_char;
        }
        let size = size_of::<libc::sockaddr_un>() as libc::socklen_t;
        let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
        // SAFETY: the number is a new socket of this function alone, and `name` is a whole address.
        unsafe {
            let socket = libc::socket(libc::AF_UNIX, kind, 0);
            assert!(socket >= 0);
            let socket = OwnedFd::from_raw_fd(socket);
            assert_eq!(
                libc::bind(socket.as_raw_fd(), (&raw const name).cast(), size),
                0
            );
            assert_eq!(libc::listen(socket.as_raw_fd(), 8), 0);
            socket.into()
        }
    }

    /// On the real kernel, with everything that listens in a folder that the program sees.
    #[test]
    fn under_the_list_no_way_leads_to_a_socket_file() {
        std::fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let paths = ["s", "p", "d"].map(|name| dir.path().join(name));
        let listeners = [UnixListener::bind(&paths[0]).unwrap(), packets(&paths[1])];
        let inbox = UnixDatagram::bind(&paths[2]).unwrap();
        for listener in &listeners {
            listener.set_nonblocking(true).unwrap();
        }
        inbox.set_nonblocking(true).unwrap();
        let arrived = || {
            let letters = std::iter::from_fn(|| inbox.recv(&mut [0; 8]).ok()).count();
            let visits = |l: &UnixListener| std::iter::from_fn(|| l.accept().ok()).count();
            (visits(&listeners[0]), visits(&listeners[1]), letters)
        };
        let says = |listed: bool| {
            let mut command = Command::new("/usr/bin/python3");
            command.args(["-I", "-c", TRY]).args(&paths);
            if listed {
                // SAFETY: the function makes only two system calls, on numbers of its own stack.
                unsafe { command.pre_exec(refuse_unconnected) };
            }
            let out = command.output().unwrap();
            assert!(out.status.success(), "{out:?}");
            String::from_utf8(out.stdout).unwrap()
        };
        // The connected pairs of these two kinds are the ones that the list keeps. The kernel
        // itself never connects them again.
        let control = says(false);
        assert_eq!(
            control,
            "STREAM reached
STREAM pair EISCONN
STREAM pair sends EISCONN
SEQPACKET reached
SEQPACKET pair EISCONN
SEQPACKET pair sends only its partner
DGRAM reached
DGRAM pair reached
DGRAM pair sends reached
RAW reached
RAW pair reached
RAW pair sends reached
network made
"
        );
        assert_eq!(arrived(), (1, 1, 6), "the control");
        assert_eq!(says(true), control.replace("reached", "EACCES"));
        assert_eq!(arrived(), (0, 0, 0));
    }
}
