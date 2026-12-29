//! The wall helper: it makes the private network of one yard and then becomes bubblewrap.
//!
//! On Ubuntu this is the only part of Sandyard with a special permission, and every program of
//! the owner can start it. So it runs one fixed sequence of steps, with no flag to skip any:
//!
//! 1. compare the plan of the yard, word by word, with the fixed layout of its kind
//!    ([`check_plan`], [`offline_plan`]),
//! 2. make a network with nothing but loopback, and for a normal yard open one port,
//! 3. give the port to the filter, close the own copy, and wait for the filter's answer,
//! 4. close every file that the plan does not name,
//! 5. forbid the kernel's keyrings, new mounts and all sockets but [`FAMILIES`] for the whole yard
//!    ([`REFUSED_CALLS`]), and become bubblewrap.
//!
//! It is started as `sandyard-wall CHANNEL PLAN...`. CHANNEL is the number of an open file, the
//! socket to the filter. A yard with no filter has the name of its kind there instead, one of
//! [`OFFLINE`]. Other programs of the owner can read these words, so nothing secret is in them.

use std::convert::Infallible;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::Command;

#[path = "../nono_words.rs"]
mod nono_words;

const BWRAP: &str = "/usr/bin/bwrap";
/// No part of a start ends with this code by itself.
const REFUSED: i32 = 125;

/// `sandyard check` starts a yard with this instead of nono. It asks for rights in new
/// namespaces, which Ubuntu must refuse.
const CHECK: [&str; 4] = ["/usr/bin/unshare", "--user", "--net", "/usr/bin/true"];

/// The yards with no filter. The name decides what can be written, and no word of the plan can
/// change that:
///
/// - `offline` sees one folder, for reading only.
/// - `duplicate` sees one folder for reading only and can write to another. It runs only
///   [`nono_words::DUPLICATE`].
/// - `merge` can write to one folder, and sees no other. What it needs from outside comes through
///   its standard input.
const OFFLINE: [&str; 3] = ["offline", "duplicate", "merge"];

type Result<T> = std::result::Result<T, String>;

fn main() {
    let words: Vec<OsString> = env::args_os().skip(1).collect();
    let Err(reason) = start(&words);
    let _ = writeln!(io::stderr(), "sandyard-wall: refused: {reason}");
    std::process::exit(REFUSED);
}

fn start(words: &[OsString]) -> Result<Infallible> {
    let [channel, plan @ ..] = words else {
        return Err("this program is started by Sandyard, and needs its plan".to_owned());
    };
    let (filter, files) = if let Some(kind) = OFFLINE.iter().find(|kind| channel == **kind) {
        (None, offline_plan(kind, plan)?)
    } else {
        let channel = number(channel).ok_or("the channel is no open file")?;
        let files = check_plan(plan)?;
        // SAFETY: asks only whether the number is open.
        check(unsafe { libc::fcntl(channel, libc::F_GETFD) }).map_err(step("use the channel"))?;
        // SAFETY: the number is open, the supervisor passed it for this one use, and nothing else
        // in this process owns it, because the process has not opened any file yet.
        let filter = unsafe { UnixStream::from_raw_fd(channel) };
        (Some(filter), files)
    };
    // The kernel ends this process together with the supervisor. The filter answers only while
    // the supervisor lives, so one that died earlier is noticed. On Ubuntu this request ends when
    // the helper becomes bubblewrap, because the rule changes the permissions there. From then on
    // bubblewrap's own `--die-with-parent` holds, which every plan has.
    // SAFETY: takes plain numbers.
    check(unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) })
        .map_err(step("follow the supervisor"))?;
    // Check the outer network before nono can hide a missing namespace.
    let network = || fs::read_link("/proc/self/ns/net").map_err(step("identify the network"));
    let before = network()?;
    private_network()?;
    if before == network()? {
        return Err("the yard still shares the host network".into());
    }
    if let Some(filter) = filter {
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, nono_words::DOORWAY_PORT))
            .map_err(step("open the port"))?;
        hand_over(filter, port)?;
    }
    keep_only(&files)?;
    forbid_calls().map_err(step("forbid the keyrings, new mounts and other sockets"))?;
    let error = Command::new(BWRAP).args(plan).env_clear().exec();
    Err(format!("{BWRAP} does not start: {error}"))
}

/// Moves this process into a new network without any way out, before either layout runs. Only the
/// owner's own numbers exist in the new user namespace.
fn private_network() -> Result<()> {
    // SAFETY: these two take nothing and cannot fail.
    let (user, group) = unsafe { (libc::getuid(), libc::getgid()) };
    // SAFETY: takes a plain number. This process has one thread and no open network connection.
    check(unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) })
        .and_then(|()| fs::write("/proc/self/setgroups", "deny"))
        .and_then(|()| fs::write("/proc/self/uid_map", format!("{user} {user} 1")))
        .and_then(|()| fs::write("/proc/self/gid_map", format!("{group} {group} 1")))
        .map_err(|e| {
            let denied = e.kind() == io::ErrorKind::PermissionDenied;
            let help = if denied {
                ". On Ubuntu, run `sandyard setup`"
            } else {
                ""
            };
            format!("the system allows no private network: {e}{help}")
        })?;
    loopback().map_err(step("switch on loopback"))
}

fn loopback() -> io::Result<()> {
    let any = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    // SAFETY: the structure holds only numbers, for which zero is a valid value.
    let mut link: libc::ifreq = unsafe { std::mem::zeroed() };
    link.ifr_name[0] = b'l' as libc::c_char;
    link.ifr_name[1] = b'o' as libc::c_char;
    link.ifr_ifru.ifru_flags = libc::IFF_UP as libc::c_short;
    // SAFETY: `link` is a complete request with a name that ends with a zero, and it outlives
    // the call.
    check(unsafe { libc::ioctl(any.as_raw_fd(), libc::SIOCSIFFLAGS, &raw const link) })
}

/// Sends the port to the filter and waits until it has checked it. After this function nobody
/// but the filter holds the port, so it closes with the filter.
fn hand_over(mut filter: UnixStream, port: TcpListener) -> Result<()> {
    send(&filter, &port).map_err(step("hand over the port"))?;
    drop(port);
    let mut answer = [0];
    match filter.read(&mut answer) {
        Ok(1) if answer == *b"Y" => Ok(()),
        Ok(_) => Err("the filter did not accept the port".to_owned()),
        Err(e) => Err(step("hear from the filter")(e)),
    }
}

fn send(filter: &UnixStream, port: &TcpListener) -> io::Result<()> {
    const SIZE: u32 = size_of::<RawFd>() as u32;
    let mut byte = *b"L";
    let mut data = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut space = [0usize; 4];
    // SAFETY: `space` is aligned and larger than the one header with its one number. The kernel
    // reads `data` and `space` only during the call, and both live until then.
    unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &raw mut data;
        message.msg_iovlen = 1;
        message.msg_control = space.as_mut_ptr().cast();
        message.msg_controllen = libc::CMSG_SPACE(SIZE) as usize;
        let header = libc::CMSG_FIRSTHDR(&raw const message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(SIZE) as usize;
        libc::CMSG_DATA(header)
            .cast::<RawFd>()
            .write_unaligned(port.as_raw_fd());
        check(libc::sendmsg(filter.as_raw_fd(), &raw const message, libc::MSG_NOSIGNAL) as i32)
    }
}

/// Marks every file but 0, 1, 2 and these as closed for bubblewrap.
fn keep_only(files: &[RawFd]) -> Result<()> {
    let all = libc::CLOSE_RANGE_CLOEXEC as libc::c_int;
    // SAFETY: takes plain numbers and changes only what the next program inherits.
    check(unsafe { libc::close_range(3, libc::c_uint::MAX, all) }).map_err(step("close files"))?;
    for file in files {
        // SAFETY: takes plain numbers and changes only what the next program inherits.
        check(unsafe { libc::fcntl(*file, libc::F_SETFD, 0) })
            .map_err(|e| format!("the plan names the file {file}, which is not there: {e}"))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The keyrings, new mounts and sockets
// ---------------------------------------------------------------------------

pub const X86_64: u32 = 0xC000_003E;
pub const I386: u32 = 0x4000_0003;
/// Added to the numbers of x86-64 by programs of the kind "x32".
pub const X32: u32 = 0x4000_0000;
/// The answer of a kernel that has no keyrings, no `socketcall` or no `io_uring`. Programs know it
/// and go on without them, while some take "not permitted" for a failure and stop.
pub const NO_KEYRING: u32 = libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32;
/// The answer to a call that would make a new mount. Programs that mount know it from a process
/// without the right.
pub const NOT_PERMITTED: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;

/// The calls that make a mount which is not yet attached anywhere, with the same number for
/// x86-64, x32 and 32-bit programs: `open_tree`, `fsopen`, `fspick` and `open_tree_attr` (since
/// Linux 6.15, not yet named by `libc`). Landlock refuses only to attach a mount, so through these
/// a yard in a user namespace of its own could open its control group and change the modes and
/// `user.*` attributes there, such as the one that makes systemd-oomd spare a group. `fsmount`
/// and `mount_setattr` need a descriptor from one of these to reach a new mount, and are allowed.
pub const NEW_MOUNTS: [u32; 4] = [
    libc::SYS_open_tree as u32,
    libc::SYS_fsopen as u32,
    libc::SYS_fspick as u32,
    467,
];

/// The answer to a socket outside [`FAMILIES`], the one of a kernel that does not know the family.
/// Programs with another way go on.
pub const NO_FAMILY: u32 = libc::SECCOMP_RET_ERRNO | libc::EAFNOSUPPORT as u32;

/// The only kinds of socket in a yard, the same as in nono's own list. Not every other kind belongs
/// to a network namespace: `AF_VSOCK` reaches from a virtual machine to its host, and `AF_ALG` uses
/// keys of the kernel. So this names what is allowed, and a kind that Linux gets later is refused.
///
/// The kernel cuts the family to 32 bits, and the list reads the same 32. It cannot read what
/// `socketcall` of 32-bit programs points to, so that call is refused as a whole. It cannot see what
/// a ring of `io_uring` does, which can make sockets too, so nobody gets a [`NEW_RING`]. It does not
/// see a finished socket or ring that another process hands over.
pub const FAMILIES: [u32; 3] = [
    libc::AF_UNIX as u32,
    libc::AF_INET as u32,
    libc::AF_INET6 as u32,
];

/// `io_uring_setup`, with the same number for x86-64, x32 and 32-bit programs.
pub const NEW_RING: u32 = libc::SYS_io_uring_setup as u32;

/// The owner's keyrings belong to the user and not to a namespace, so every process of the owner
/// can read them, also in a yard. This list for the kernel refuses `add_key`, `request_key` and
/// `keyctl`, whose numbers follow each other, the [`NEW_MOUNTS`], a [`NEW_RING`], every `socket` and
/// `socketpair` outside [`FAMILIES`], and every call of an unknown processor type. It holds for
/// bubblewrap and all that it starts, also in namespaces made later, and nobody can take it off
/// again.
///
/// The last two numbers of a line say how many lines to skip when the answer is yes, and when
/// it is no.
pub const REFUSED_CALLS: [libc::sock_filter; 29] = [
    line(LOAD, 4, 0, 0), // the processor type
    line(EQUAL, X86_64, 0, 6),
    line(LOAD, 0, 0, 0), // the number of the call
    line(AND, !X32, 0, 0),
    line(EQUAL, 41, 11, 0), // socket
    line(EQUAL, 53, 10, 0), // socketpair
    line(AT_LEAST, 248, 0, 14),
    line(ABOVE, 250, 13, 7),
    line(EQUAL, I386, 0, 6),
    line(LOAD, 0, 0, 0),
    line(EQUAL, 359, 5, 0), // socket
    line(EQUAL, 360, 4, 0), // socketpair
    line(EQUAL, 102, 2, 0), // socketcall
    line(AT_LEAST, 286, 0, 7),
    line(ABOVE, 288, 6, 0),
    line(RETURN, NO_KEYRING, 0, 0),
    // Both processor types, for a new socket.
    line(LOAD, 16, 0, 0), // the family
    line(EQUAL, FAMILIES[0], 8, 0),
    line(EQUAL, FAMILIES[1], 7, 0),
    line(EQUAL, FAMILIES[2], 6, 0),
    line(RETURN, NO_FAMILY, 0, 0),
    // Both processor types, with the number of the call loaded.
    line(EQUAL, NEW_MOUNTS[0], 5, 0),
    line(EQUAL, NEW_MOUNTS[1], 4, 0),
    line(EQUAL, NEW_MOUNTS[2], 3, 0),
    line(EQUAL, NEW_MOUNTS[3], 2, 0),
    line(EQUAL, NEW_RING, 2, 0),
    line(RETURN, libc::SECCOMP_RET_ALLOW, 0, 0),
    line(RETURN, NOT_PERMITTED, 0, 0),
    line(RETURN, NO_KEYRING, 0, 0),
];

pub const LOAD: u32 = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
pub const AND: u32 = libc::BPF_ALU | libc::BPF_AND | libc::BPF_K;
pub const EQUAL: u32 = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
pub const AT_LEAST: u32 = libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K;
pub const ABOVE: u32 = libc::BPF_JMP | libc::BPF_JGT | libc::BPF_K;
pub const RETURN: u32 = libc::BPF_RET | libc::BPF_K;

const fn line(code: u32, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    let code = code as u16;
    libc::sock_filter { code, jt, jf, k }
}

/// The kernel allows this because the process has all rights in its own user namespace. The
/// other way, `no_new_privs`, would switch off Ubuntu's rule for everything in the yard.
fn forbid_calls() -> io::Result<()> {
    let mut lines = REFUSED_CALLS;
    let list = libc::sock_fprog {
        len: lines.len() as u16,
        filter: lines.as_mut_ptr(),
    };
    let mode = libc::SECCOMP_MODE_FILTER;
    // SAFETY: `list` names exactly the lines, which the kernel copies during the call.
    check(unsafe { libc::prctl(libc::PR_SET_SECCOMP, mode, &raw const list) })
}

// ---------------------------------------------------------------------------
// The plan
// ---------------------------------------------------------------------------

/// Offline commands have no filter, tools, yard home or caller-selected environment. See
/// [`OFFLINE`] for the kinds.
///
/// The caller can choose: the offline kind (`offline`, `duplicate`, or `merge`), the numbers of
/// open files for the fixed mounts, the `tmpfs` sizes, whether to bind `/run/nono` instead of
/// using `/usr/lib/sandyard/nono`, and — for `offline` and `merge` — any non-empty command after
/// `nono ... --` and [`nono_words::CLOSE`] (`duplicate` allows only [`nono_words::DUPLICATE`]).
fn offline_plan(kind: &str, words: &[OsString]) -> Result<Vec<RawFd>> {
    let mut p = Plan {
        words,
        files: vec![],
    };
    p.file("--ro-bind-fd", "/")?;
    p.fixed("--die-with-parent --unshare-pid --unshare-ipc --unshare-uts")?;
    p.fixed("--hostname yard --chdir /work/shop --clearenv")?;
    p.fixed(
        "--setenv HOME /run/nono-home --setenv XDG_STATE_HOME /run/nono-state --setenv TMPDIR /tmp",
    )?;
    p.fixed("--proc /proc --ro-bind /dev/null /proc/keys --ro-bind /dev/null /proc/key-users --dev /dev")?;
    p.temporary("/dev/shm")?;
    p.fixed("--remount-ro /dev --ro-bind /usr /usr")?;
    for place in ["/etc", "/home", "/root", "/run", "/tmp", "/var", "/work"] {
        p.temporary(place)?;
    }
    for name in [
        "passwd",
        "group",
        "nsswitch.conf",
        "ld.so.cache",
        "alternatives",
    ] {
        p.fixed(&format!("--ro-bind-try /etc/{name} /etc/{name}"))?;
    }
    p.fixed("--remount-ro /etc --dir /run/sandyard")?;
    p.temporary("/run/nono-home")?;
    p.temporary("/run/nono-state")?;
    p.file("--ro-bind-fd", "/run/profile.json")?;
    let program = if p.next_is("--ro-bind-fd") {
        p.file("--ro-bind-fd", "/run/nono")?;
        nono_words::PROGRAM[1]
    } else {
        nono_words::PROGRAM[0]
    };
    p.fixed("--remount-ro /run --dir /work/shop")?;
    if kind == "duplicate" {
        p.fixed("--dir /work/copy")?;
    }
    p.fixed("--remount-ro /work")?;
    let access = match kind {
        "duplicate" | "merge" => "--bind-fd",
        _ => "--ro-bind-fd",
    };
    p.file(access, "/work/shop")?;
    if kind == "duplicate" {
        p.file("--ro-bind-fd", nono_words::DUPLICATED)?;
    }
    p.all(&["--", program])?;
    p.all(&nono_words::BEFORE_PROFILE)?;
    p.fixed("/run/profile.json")?;
    p.all(&nono_words::AFTER_PROFILE)?;
    p.fixed("--")?;
    p.all(&nono_words::CLOSE)?;
    if kind == "duplicate" {
        p.all(&nono_words::DUPLICATE)?;
        if !p.words.is_empty() {
            return Err("unexpected words after the command".into());
        }
    } else {
        p.word()?;
    }
    Ok(p.files)
}

/// Compares the plan with the normal layout, and returns the files it names.
///
/// The caller can choose:
///
/// - numbers of open files for the fixed mounts and for the extra mounts below,
/// - zero or more `--setenv` name/value pairs,
/// - `tmpfs` sizes (ASCII digits),
/// - zero or more `--ro-bind-fd` mounts at plain lexical paths below `/home/`, `/root/`, `/var/`,
///   `/work/`, and `/run/`,
/// - zero or more `--bind-fd` (writable) or `--ro-bind-fd` (read-only) mounts at plain lexical
///   paths below `/home/yard/` and `/work/shop/`,
/// - after `--`, either [`CHECK`], or `nono` (`/usr/lib/sandyard/nono` or `/run/nono`) with a
///   profile path below `/run/` and either [`nono_words::PROBE_COMMAND`] or
///   [`nono_words::TO_THE_FILTER`] followed by [`nono_words::STARTER`] and any words for the
///   starter.
pub fn check_plan(words: &[OsString]) -> Result<Vec<RawFd>> {
    let mut plan = Plan {
        words,
        files: Vec::new(),
    };
    plan.file("--ro-bind-fd", "/")?;
    plan.fixed("--die-with-parent --unshare-pid --unshare-ipc --unshare-uts --unshare-cgroup")?;
    plan.fixed("--hostname yard --chdir /work/shop --clearenv")?;
    while plan.next_is("--setenv") {
        plan.fixed("--setenv")?;
        plan.word()?;
        plan.word()?;
    }
    // The two lists name the keys of the owner.
    plan.fixed("--proc /proc --ro-bind /dev/null /proc/keys")?;
    plan.fixed("--ro-bind /dev/null /proc/key-users --dev /dev")?;
    plan.temporary("/dev/shm")?;
    plan.fixed("--remount-ro /dev --ro-bind /usr /usr")?;
    for place in ["/etc", "/home", "/root", "/run", "/tmp", "/var", "/work"] {
        plan.temporary(place)?;
    }
    for name in "passwd group nsswitch.conf protocols services ld.so.cache alternatives".split(' ')
    {
        plan.fixed(&format!("--ro-bind-try /etc/{name} /etc/{name}"))?;
    }
    plan.file("--ro-bind-data", "/etc/hosts")?;
    plan.file("--ro-bind-fd", "/etc/ssl/certs/ca-certificates.crt")?;
    plan.fixed("--remount-ro /etc")?;
    plan.temporary("/run/nono-home")?;
    plan.temporary("/run/nono-state")?;
    // Tool folders of the owner.
    while plan.next_is("--ro-bind-fd") {
        plan.file_below("--ro-bind-fd", &["/home/", "/root/", "/var/", "/work/"])?;
    }
    plan.fixed("--dir /work/shop --remount-ro /work")?;
    // Files for nono and the starter.
    while plan.next_is("--ro-bind-fd") {
        plan.file_below("--ro-bind-fd", &["/run/"])?;
    }
    plan.fixed("--remount-ro /run")?;
    plan.file("--bind-fd", "/home/yard")?;
    plan.file("--bind-fd", "/work/shop")?;
    // The protected files, and the writable folders between them and the two above.
    while !plan.next_is("--") {
        let writable = plan.next_is("--bind-fd");
        let option = if writable {
            "--bind-fd"
        } else {
            "--ro-bind-fd"
        };
        plan.file_below(option, &["/home/yard/", "/work/shop/"])?;
    }
    plan.fixed("--")?;
    plan.command()?;
    Ok(plan.files)
}

struct Plan<'a> {
    words: &'a [OsString],
    files: Vec<RawFd>,
}

impl<'a> Plan<'a> {
    fn next_is(&self, word: &str) -> bool {
        self.words.first().is_some_and(|w| w == word)
    }

    fn word(&mut self) -> Result<&'a OsString> {
        let (word, rest) = self.words.split_first().ok_or("the plan ends too early")?;
        self.words = rest;
        Ok(word)
    }

    fn fixed(&mut self, expected: &str) -> Result<()> {
        self.all(&expected.split(' ').collect::<Vec<_>>())
    }

    fn all(&mut self, expected: &[&str]) -> Result<()> {
        for expected in expected {
            let word = self.word()?;
            if word != expected {
                return Err(format!("{word:?} in the plan should be {expected:?}"));
            }
        }
        Ok(())
    }

    fn open_file(&mut self) -> Result<()> {
        let word = self.word()?;
        let file = number(word).ok_or_else(|| format!("{word:?} should be an open file"))?;
        self.files.push(file);
        Ok(())
    }

    fn temporary(&mut self, place: &str) -> Result<()> {
        self.fixed("--size")?;
        let size = self.word()?;
        if !digits(size) {
            return Err(format!("{size:?} in the plan should be a size"));
        }
        self.fixed("--tmpfs")?;
        self.fixed(place)
    }

    fn file(&mut self, option: &str, place: &str) -> Result<()> {
        self.fixed(option)?;
        self.open_file()?;
        self.fixed(place)
    }

    fn file_below(&mut self, option: &str, places: &[&str]) -> Result<()> {
        self.fixed(option)?;
        self.open_file()?;
        self.place(places)
    }

    fn place(&mut self, places: &[&str]) -> Result<()> {
        let word = self.word()?;
        let below = |place: &&str| {
            let rest = word.as_bytes().strip_prefix(place.as_bytes());
            let plain = |name: &[u8]| !matches!(name, b"" | b"." | b"..");
            rest.is_some_and(|rest| rest.split(|b| *b == b'/').all(plain))
        };
        if places.iter().any(below) {
            return Ok(());
        }
        Err(format!("{word:?} is no place for a file in this yard"))
    }

    /// [`CHECK`], or `nono` (`/usr/lib/sandyard/nono` or `/run/nono`) with a profile below `/run/`
    /// and either [`nono_words::PROBE_COMMAND`] or the filter and starter words.
    fn command(&mut self) -> Result<()> {
        if self.words.iter().eq(CHECK) {
            return Ok(());
        }
        let program = self.word()?;
        if !nono_words::PROGRAM.iter().any(|nono| program == nono) {
            return Err(format!(
                "{program:?} is not nono, which starts every command"
            ));
        }
        self.all(&nono_words::BEFORE_PROFILE)?;
        self.place(&["/run/"])?;
        self.all(&nono_words::AFTER_PROFILE)?;
        if self.next_is("--") {
            self.fixed("--")?;
            self.all(&nono_words::PROBE_COMMAND)?;
            return self
                .words
                .is_empty()
                .then_some(())
                .ok_or_else(|| "unexpected words after the probe".into());
        }
        self.all(&nono_words::TO_THE_FILTER)?;
        // What follows is the command of the owner, which only the starter reads.
        self.all(&nono_words::STARTER)
    }
}

fn digits(word: &OsString) -> bool {
    !word.is_empty() && word.as_bytes().iter().all(u8::is_ascii_digit)
}

fn number(word: &OsString) -> Option<RawFd> {
    let file = word.to_str().filter(|_| digits(word))?.parse().ok();
    file.filter(|file| *file > 2)
}

fn check(result: libc::c_int) -> io::Result<()> {
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn step(what: &str) -> impl Fn(io::Error) -> String {
    move |e| format!("cannot {what}: {e}")
}

#[cfg(test)]
mod probe_tests {
    use super::*;
    use nono_words::*;

    #[test]
    fn offline_layout_has_no_doorway_or_yard_home() {
        let mut plan = String::from(
            "--ro-bind-fd 3 / --die-with-parent --unshare-pid --unshare-ipc --unshare-uts
        --hostname yard --chdir /work/shop --clearenv --setenv HOME /run/nono-home
        --setenv XDG_STATE_HOME /run/nono-state --setenv TMPDIR /tmp --proc /proc --ro-bind /dev/null /proc/keys --ro-bind /dev/null /proc/key-users --dev /dev
        --size 4096 --tmpfs /dev/shm --remount-ro /dev --ro-bind /usr /usr",
        );
        for dir in ["etc", "home", "root", "run", "tmp", "var", "work"] {
            plan.push_str(&format!(" --size 4096 --tmpfs /{dir}"));
        }
        for name in [
            "passwd",
            "group",
            "nsswitch.conf",
            "ld.so.cache",
            "alternatives",
        ] {
            plan.push_str(&format!(" --ro-bind-try /etc/{name} /etc/{name}"));
        }
        plan.push_str(" --remount-ro /etc --dir /run/sandyard --size 4096 --tmpfs /run/nono-home
            --size 4096 --tmpfs /run/nono-state --ro-bind-fd 4 /run/profile.json --ro-bind-fd 5 /run/nono
            --remount-ro /run --dir /work/shop --remount-ro /work --ro-bind-fd 6 /work/shop -- /run/nono run --silent --profile /run/profile.json
            --trust-override --no-rollback --no-rollback-prompt --suppress-save-prompt / -- CLOSE /usr/bin/true");
        // The words of `CLOSE` have spaces.
        let word = |word: &str| match word {
            "CLOSE" => CLOSE.map(OsString::from).to_vec(),
            word => vec![word.into()],
        };
        let words = |s: &str| s.split_whitespace().flat_map(word).collect::<Vec<_>>();
        let offline_plan = |plan: &[OsString]| offline_plan("offline", plan);
        assert_eq!(offline_plan(&words(&plan)).unwrap(), [3, 4, 5, 6]);
        assert!(check_plan(&words(&plan)).is_err());
        for (before, after) in [
            ("--unshare-pid", "--share-net"),
            ("/proc/keys", "/proc/missing"),
            ("/proc/key-users", "/proc/missing"),
            ("6 /work/shop", "6 /home/yard"),
            ("--ro-bind-fd 6", "--bind-fd 6"),
            ("-- CLOSE", "--upstream-proxy 127.0.0.1:3128 -- CLOSE"),
            ("-- /run/nono", "--bind-fd 7 /work/extra -- /run/nono"),
            ("--clearenv", "--clearenv --setenv HOME /home/yard"),
            ("--remount-ro /run ", ""),
            ("--size 4096 --tmpfs /run/nono-home", "--dir /run/nono-home"),
        ] {
            let error = offline_plan(&words(&plan.replace(before, after))).unwrap_err();
            assert!(error.contains("should be"), "{error}");
        }

        // The two kinds that can write. Nobody can turn one into another.
        let merge = plan.replace("--ro-bind-fd 6", "--bind-fd 6");
        let copy = DUPLICATE.join(" ");
        let duplicate = merge
            .replace("--dir /work/shop", "--dir /work/shop --dir /work/copy")
            .replace("6 /work/shop", "6 /work/shop --ro-bind-fd 7 /work/copy")
            .replace("/usr/bin/true", &copy);
        let plans = [
            ("offline", &plan),
            ("merge", &merge),
            ("duplicate", &duplicate),
        ];
        for (kind, _) in plans {
            for (other, plan) in plans {
                let passes = super::offline_plan(kind, &words(plan)).is_ok();
                assert_eq!(passes, kind == other, "{other} as {kind}");
            }
        }
        // None of them starts a command that gets the connection of nono.
        for (kind, plan) in plans {
            for less in ["", "/usr/bin/bash", "/usr/bin/bash -p -c true close"] {
                let changed = plan.replace("CLOSE", less);
                let error = super::offline_plan(kind, &words(&changed)).unwrap_err();
                assert!(error.contains("should be"), "{kind} {less:?}: {error}");
            }
        }
        for (before, after) in [
            ("--ro-bind-fd 7", "--bind-fd 7"),
            ("7 /work/copy", "7 /work/other"),
            ("/usr/bin/cp -a", "/usr/bin/cp -rL"),
            ("/usr/bin/cp", "/usr/bin/mv"),
            ("/work/copy/. /work/shop", "/work/copy/. /work/shop /tmp"),
        ] {
            let changed = duplicate.replace(before, after);
            assert_ne!(changed, duplicate);
            let error = super::offline_plan("duplicate", &words(&changed)).unwrap_err();
            let known = error.contains("should be") || error.contains("unexpected words");
            assert!(known, "{error}");
        }
    }

    #[test]
    fn only_the_exact_offline_probe_is_allowed() {
        let accepts = |tail: &[&str]| {
            let words: Vec<OsString> = [PROGRAM[1]]
                .into_iter()
                .chain(BEFORE_PROFILE)
                .chain(["/run/profile"])
                .chain(AFTER_PROFILE)
                .chain(tail.iter().copied())
                .map(Into::into)
                .collect();
            Plan {
                words: &words,
                files: vec![],
            }
            .command()
            .is_ok()
        };
        let [program, file, dir] = PROBE_COMMAND;
        assert!(accepts(&["--", program, file, dir]));
        assert!(!accepts(&["--", program, file, dir, "extra"]));
        assert!(!accepts(&["--", program, file]));
        assert!(!accepts(&["--", "/usr/bin/true", file, dir]));
        assert!(!accepts(&["--", program, dir, file]));
        assert!(!accepts(&[TO_THE_FILTER, PROBE_COMMAND].concat()));
    }
}
