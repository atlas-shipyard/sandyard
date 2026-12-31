//! The doorway: the private network of one yard, with one port that belongs to its filter.
//!
//! The wall helper (`src/bin/sandyard-wall.rs`) makes the network. This file starts it, and has
//! the check on the side of the filter. The supervisor goes through these steps:
//!
//! 1. [`create_handoff_socketpair`], one end for the helper and one for the filter,
//! 2. [`spawn_doorway_wall`], which starts the helper with the finished plan of mounts,
//! 3. `filter::spawn_filter`, with the number of exactly this helper in its `FilterSpec`,
//! 4. the filter checks the port ([`receive_and_verify_doorway`]), says "ready" to the
//!    supervisor, and only then tells the helper to go on ([`accept_doorway`]).
//!
//! The filter closes its end of the pair when it refuses or dies, and the helper then ends
//! without starting anything. The helper writes its reason to the error output of the yard.

use std::env;
use std::fs;
use std::io::{self, PipeReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::folders::{ensure_private_dir, remove_dir_no_follow};
use crate::terminal::{asked_to_end, read_in_time};
use crate::types::{
    CheckedDir, MountPlan, ProbeKind, ProbeReport, ProbeStatus, Refusal, RefusalKind,
    SandyardPaths, SandyardResult, WallInputs,
};
use crate::wall::{
    build_mount_plan, detect_ca_bundle, open_root_dir, prepare_placeholders,
    protected_paths_for_run,
};

const HELPER: &str = "sandyard-wall";
/// Where `sandyard setup` installs the helper and the empty root folder on Ubuntu.
const INSTALLED: &str = "/usr/lib/sandyard";
/// The helper needs some milliseconds to hand over its port.
const HANDOFF_TIME: Duration = Duration::from_secs(10);
const PROBE_TIME: Duration = Duration::from_secs(10);

/// The folder with the wall helper and the empty root folder: the installed one, or else the
/// one of this program.
pub fn programs_dir() -> SandyardResult<PathBuf> {
    let installed = Path::new(INSTALLED);
    if installed.join(HELPER).exists() {
        return Ok(installed.into());
    }
    let own = env::current_exe().map_err(|e| invalid(format!("Cannot find Sandyard: {e}")))?;
    Ok(own.parent().unwrap_or(Path::new("/")).into())
}

fn invalid(reason: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::DoorwayInvalid, reason)
}

fn failed(what: &str) -> impl Fn(io::Error) -> Refusal {
    move |e| Refusal::new(RefusalKind::InternalError, format!("{what}: {e}."))
}

fn check(result: libc::c_int) -> io::Result<()> {
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The supervisor's side
// ---------------------------------------------------------------------------

/// The running wall helper, which becomes bubblewrap under the same process number.
///
/// Retains the open handles of the [`MountPlan`] until the caller releases them after startup.
/// The yard ends when this handle is dropped.
#[derive(Debug)]
pub struct DoorwayProcess {
    child: Child,
    pidfd: OwnedFd,
    mount_plan: Option<MountPlan>,
}

impl DoorwayProcess {
    /// Any process in place of the wall. It needs a group of its own, because that group is ended.
    #[cfg(test)]
    pub(crate) fn stand_in(child: Child) -> Self {
        let pidfd = WallKiller::of(&child).0;
        Self {
            child,
            pidfd,
            mount_plan: None,
        }
    }

    /// Belongs into `FilterSpec::helper_pid`.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn poll_fd(&self) -> BorrowedFd<'_> {
        self.pidfd.as_fd()
    }

    /// Drops the supervisor's open handles of the [`MountPlan`].
    ///
    /// Call this only after `StartLink::wait_until_checked` has succeeded: keeping every source
    /// descriptor open until the starter has verified the mounts pins each kernel inode (`i_count >
    /// 0`), so no filesystem can free and reuse an expected `(dev, ino)` beforehand.
    pub fn release_mount_plan(&mut self) {
        self.mount_plan = None;
    }

    pub fn try_wait(&mut self) -> SandyardResult<Option<ExitStatus>> {
        let status = self.child.try_wait();
        status.map_err(failed("Cannot read the state of the outer wall"))
    }

    pub fn wait(&mut self) -> SandyardResult<ExitStatus> {
        let status = self.child.wait();
        status.map_err(failed("Cannot wait for the outer wall"))
    }

    /// For another thread, which may have to end the yard while the owner of this handle waits.
    pub(crate) fn killer(&self) -> SandyardResult<WallKiller> {
        let process = self.pidfd.try_clone();
        process
            .map(WallKiller)
            .map_err(failed("Cannot prepare the stop of the outer wall"))
    }

    /// Ends the yard. Everything in it is killed with bubblewrap, a moment later.
    pub fn stop(&mut self) -> SandyardResult<()> {
        crate::supervisor::end_group(&mut self.child).map_err(failed("Cannot stop the outer wall"))
    }
}

/// Can end the yard, and nothing else: it holds the process of the wall and not its number.
#[derive(Debug)]
pub(crate) struct WallKiller(OwnedFd);

impl WallKiller {
    #[cfg(test)]
    pub(crate) fn of(child: &Child) -> Self {
        // SAFETY: the child is not collected, and the new descriptor belongs to nobody else.
        Self(unsafe {
            let process = libc::syscall(libc::SYS_pidfd_open, child.id(), 0) as RawFd;
            assert!(process >= 0);
            OwnedFd::from_raw_fd(process)
        })
    }

    /// Everything in the yard is killed with bubblewrap, as in [`DoorwayProcess::stop`]. This does not
    /// wait for that, for a disk or for memory. A wall that has ended already is no error.
    pub(crate) fn kill(&self) {
        // SAFETY: the descriptor is open, and without details about the signal the call reads no
        // memory of this process.
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.0.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
    }

    /// Does not wait either.
    pub(crate) fn has_ended(&self) -> bool {
        let mut files = [crate::terminal::watch(Some(&self.0), libc::POLLIN)];
        crate::terminal::wait(&mut files, Some(std::time::Duration::ZERO), None).is_ok()
            && files[0].revents != 0
    }
}

impl Drop for DoorwayProcess {
    fn drop(&mut self) {
        let _ = crate::supervisor::end_group(&mut self.child);
    }
}

/// Creates the private pair of sockets between the wall helper and the filter.
pub fn create_handoff_socketpair() -> SandyardResult<(OwnedFd, OwnedFd)> {
    let pair = UnixStream::pair().map_err(failed("Cannot connect the filter and the helper"))?;
    Ok((pair.0.into(), pair.1.into()))
}

/// Starts the wall helper with the finished plan.
///
/// It inherits `handoff_fd`, exactly the open files of the plan, and `yard_output` as output and
/// error output. Its input is empty. This process keeps no copy of the first and the last, so the
/// other end of `yard_output` ends when the start fails. The kernel kills the yard when the
/// calling **thread** ends, so call this from a thread that lives as long as the run.
pub fn spawn_doorway_wall(
    plan: MountPlan,
    handoff_fd: OwnedFd,
    yard_output: OwnedFd,
) -> SandyardResult<DoorwayProcess> {
    spawn_wall_program(&programs_dir()?.join(HELPER), plan, handoff_fd, yard_output)
}

/// [`spawn_doorway_wall`] with the place of the helper. A test is not beside it.
#[doc(hidden)]
pub fn spawn_wall_program(
    helper: &Path,
    plan: MountPlan,
    handoff_fd: OwnedFd,
    yard_output: OwnedFd,
) -> SandyardResult<DoorwayProcess> {
    let errors = yard_output
        .try_clone()
        .map_err(failed("Cannot connect the output of the yard"))?;
    spawn_wall_with_outputs(helper, plan, handoff_fd, yard_output, errors)
}

pub(crate) fn spawn_wall_with_outputs(
    helper: &Path,
    plan: MountPlan,
    handoff_fd: OwnedFd,
    yard_output: OwnedFd,
    errors: OwnedFd,
) -> SandyardResult<DoorwayProcess> {
    let mut keep = plan.inherited_fds();
    keep.push(handoff_fd.as_raw_fd());
    let mut command = Command::new(helper);
    command
        .arg(handoff_fd.as_raw_fd().to_string())
        .args(plan.bwrap_args())
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(yard_output)
        .stderr(errors);
    // SAFETY: between fork and exec the closure only makes two kinds of system calls, which are
    // async-signal-safe, on numbers copied before the fork. `plan` and `handoff_fd` keep them
    // open until `spawn` has returned.
    unsafe {
        command.pre_exec(move || {
            // A group of its own, and a session of its own: that one has no terminal, whoever starts
            // the yard. nono asks on its terminal whether a command may open one more file.
            check(libc::setsid())?;
            for fd in &keep {
                check(libc::fcntl(*fd, libc::F_SETFD, 0))?;
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|e| {
        let reason = format!("The wall helper {helper:?} does not start: {e}");
        Refusal::new(RefusalKind::MissingProtection, reason).with_hint("Install Sandyard again.")
    })?;
    // Closes this process's copies of everything that the helper now owns.
    drop((command, handoff_fd));
    // SAFETY: the child is not waited for yet, so its number cannot belong to another process.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) } as RawFd;
    if let Err(e) = check(pidfd) {
        let _ = crate::supervisor::end_group(&mut child);
        return Err(failed("Cannot watch the wall helper")(e));
    }
    Ok(DoorwayProcess {
        child,
        // SAFETY: the call above returned this new descriptor, and nothing else owns it.
        pidfd: unsafe { OwnedFd::from_raw_fd(pidfd) },
        mount_plan: Some(plan),
    })
}

// ---------------------------------------------------------------------------
// The filter's side
// ---------------------------------------------------------------------------

/// Receives the port of the yard and accepts nothing else: exactly one file, a TCP socket that
/// listens on 127.0.0.1 and shares its port with nobody, in the network of exactly the process
/// `helper_pid` and not in the computer's own.
///
/// The kernel tells the network of a socket, and nobody can choose it. So the filter knows which
/// yard is calling and never has to ask.
pub fn receive_and_verify_doorway(
    handoff: &UnixStream,
    helper_pid: u32,
) -> SandyardResult<TcpListener> {
    let received = read_in_time(handoff, HANDOFF_TIME, || receive(handoff));
    let mut files = received.map_err(|e| match e.kind() {
        io::ErrorKind::WouldBlock => {
            invalid("The wall helper did not hand over its port in time").with_hint(BUSY)
        }
        io::ErrorKind::UnexpectedEof => {
            invalid("The wall helper ended before it handed over its port")
        }
        _ => invalid(format!("The port of the yard did not arrive: {e}")),
    })?;
    let (Some(port), true) = (files.pop(), files.is_empty()) else {
        return Err(invalid("The filter was not given exactly one port"));
    };
    for (option, want) in [
        (libc::SO_DOMAIN, libc::AF_INET),
        (libc::SO_PROTOCOL, libc::IPPROTO_TCP),
        (libc::SO_ACCEPTCONN, 1),
    ] {
        if socket_option(&port, option).ok() != Some(want) {
            return Err(invalid("The filter was not given a listening TCP socket"));
        }
    }
    if socket_option(&port, libc::SO_REUSEPORT).ok() != Some(0) {
        return Err(invalid("Another program could share the port of the yard"));
    }
    let port = TcpListener::from(port);
    let address = port.local_addr().map(|a| a.ip());
    if address.ok() != Some(Ipv4Addr::LOCALHOST.into()) {
        return Err(invalid("The port of the yard is not on 127.0.0.1"));
    }
    let of_process = |process: &str| {
        let network = fs::metadata(format!("/proc/{process}/ns/net"));
        network.map(|m| (m.dev(), m.ino()))
    };
    let own = of_process("self").map_err(failed("Cannot see the computer's own network"))?;
    let helper = of_process(&helper_pid.to_string())
        .map_err(|e| invalid(format!("The network of the wall helper is gone: {e}")))?;
    // The kernel answers only for a network that belongs to this user, and the computer's own
    // does not.
    let network = network_of(&port)
        .map_err(|e| invalid(format!("The port is in no network of a yard: {e}")))?;
    if network == own {
        return Err(invalid("The port is in the computer's own network"));
    }
    if network != helper {
        return Err(invalid("The port belongs to another yard"));
    }
    Ok(port)
}

/// Tells the wall helper that the filter holds its port, so that it starts the yard. Call this
/// after the supervisor has heard "ready": it is then certain that the supervisor still lived
/// when the helper had already asked the kernel to die with it.
pub fn accept_doorway(mut handoff: UnixStream) -> io::Result<()> {
    handoff.write_all(b"Y")
}

fn socket_option(socket: &OwnedFd, option: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = -1;
    let mut size = size_of_val(&value) as libc::socklen_t;
    // SAFETY: the kernel writes at most `size` bytes into `value`, and both live here.
    check(unsafe {
        let value = (&raw mut value).cast();
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            value,
            &mut size,
        )
    })?;
    Ok(value)
}

/// The device and number of the network that this socket was made in.
fn network_of(socket: &TcpListener) -> io::Result<(u64, u64)> {
    // From <linux/sockios.h>. The libc crate does not have it.
    const SIOCGSKNS: libc::Ioctl = 0x894C;
    // SAFETY: the request takes no argument.
    let fd = unsafe { libc::ioctl(socket.as_raw_fd(), SIOCGSKNS) };
    check(fd)?;
    // SAFETY: the call above returned this new descriptor, and nothing else owns it.
    let network = fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    network.metadata().map(|m| (m.dev(), m.ino()))
}

/// Takes one message and all files in it. A message that was cut off is an error.
fn receive(handoff: &UnixStream) -> io::Result<Vec<OwnedFd>> {
    let mut byte = [0u8];
    let mut data = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // Room for more than one file, so that a second one is seen.
    let mut space = [0usize; 8];
    let mut files = Vec::new();
    // SAFETY: `space` is aligned, and the kernel writes at most its stated size into it. `data`
    // and `space` live during the whole block. Each number in a message of this kind is a new
    // descriptor of this process, and becomes one `OwnedFd`.
    let (size, flags) = unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &raw mut data;
        message.msg_iovlen = 1;
        message.msg_control = space.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(&space);
        let size = libc::recvmsg(
            handoff.as_raw_fd(),
            &raw mut message,
            libc::MSG_CMSG_CLOEXEC,
        );
        check(size as libc::c_int)?;
        let mut header = libc::CMSG_FIRSTHDR(&raw const message);
        while !header.is_null() {
            if ((*header).cmsg_level, (*header).cmsg_type) == (libc::SOL_SOCKET, libc::SCM_RIGHTS) {
                let bytes = (*header).cmsg_len - libc::CMSG_LEN(0) as usize;
                let numbers = libc::CMSG_DATA(header).cast::<RawFd>();
                for i in 0..bytes / size_of::<RawFd>() {
                    files.push(OwnedFd::from_raw_fd(numbers.add(i).read_unaligned()));
                }
            }
            header = libc::CMSG_NXTHDR(&raw const message, header);
        }
        (size, message.msg_flags)
    };
    if size == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::other("the message was cut off"));
    }
    Ok(files)
}

// ---------------------------------------------------------------------------
// The check of the system
// ---------------------------------------------------------------------------

/// The only command that the wall helper starts instead of nono. It asks for rights in new
/// namespaces.
const ASK_FOR_RIGHTS: [&str; 4] = ["/usr/bin/unshare", "--user", "--net", "/usr/bin/true"];
/// Only Ubuntu's kernel has this setting.
const UBUNTU: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";

pub(crate) const BUSY: &str = "Try again when the computer is less busy.";

/// The step that helps against what the helper, bubblewrap or nono said. `sandyard setup`
/// repairs only the rule and what it has installed.
pub(crate) fn advice(said: &str) -> String {
    let denied = said.contains("Permission denied") || said.contains("not permitted");
    if denied && Path::new(UBUNTU).exists() {
        return crate::setup::advice();
    }
    let step = if said.contains("/usr/bin/bwrap does not start: No such file") {
        "Install the package bubblewrap."
    } else if said.contains("No space left on device") {
        "Allow more namespaces, for example with `sudo sysctl user.max_user_namespaces=10000`."
    } else if denied {
        "Allow namespaces for ordinary users, as the standard kernel of Arch does."
    } else if said.starts_with("sandyard-wall: ") {
        "Install Sandyard again."
    } else {
        crate::check::REPORT
    };
    step.into()
}

/// The filter knows what was wrong with the port, and the helper why there was none.
pub(crate) fn not_started(port: Option<Refusal>, said: &str) -> Refusal {
    // Where nobody else said a word, the advice of the port's refusal is the one that fits.
    let own = port
        .as_ref()
        .filter(|_| said.trim().is_empty())
        .and_then(|refusal| refusal.hint.clone());
    let reason = match port {
        Some(refusal) => format!("{}. {}", refusal.message, said.trim()),
        None => format!("A yard does not start: {}", said.trim()),
    };
    Refusal::new(RefusalKind::MissingProtection, reason.trim_end())
        .with_hint(own.unwrap_or_else(|| advice(said)))
}

pub(crate) fn open_root(programs: &Path) -> SandyardResult<CheckedDir> {
    open_root_dir(&programs.join("root")).map_err(|e| {
        let reason = format!("{:?}: {}", programs.join("root"), e.message);
        Refusal::new(e.kind, reason).with_hint(match programs == Path::new(INSTALLED) {
            true => crate::setup::advice(),
            false => "Install Sandyard again.".into(),
        })
    })
}

/// Starts a small yard with the real helper and the real plan of mounts, in a private network.
/// On Ubuntu a command in it must get no rights in a new namespace.
pub fn probe() -> ProbeReport {
    match SandyardPaths::from_env() {
        Ok(paths) => probe_at(&paths.runtime_dir),
        Err(refusal) => report(Err(refusal)),
    }
}

pub(crate) fn probe_at(runtime: &Path) -> ProbeReport {
    report(crate::check::with_probe_dir(runtime, |base| {
        probe_yard(&programs_dir()?, base)
    }))
}

/// [`probe`] with another folder for the helper and the empty root.
#[doc(hidden)]
pub fn probe_in(programs: &Path) -> ProbeReport {
    let time = SystemTime::now().duration_since(UNIX_EPOCH);
    let time = time.unwrap_or_default().as_nanos();
    let name = format!("sandyard-check-{}-{time}", std::process::id());
    let base = env::temp_dir().join(name);
    let found = probe_yard(programs, &base);
    let removed = remove_dir_no_follow(&base);
    report(found.and_then(|detail| removed.map(|()| detail)))
}

fn report(found: SandyardResult<&str>) -> ProbeReport {
    let status = match found {
        Ok(detail) => ProbeStatus::Pass {
            detail: detail.to_owned(),
        },
        Err(e) => ProbeStatus::Fail {
            reason: e.message,
            hint: e.hint,
        },
    };
    ProbeReport {
        kind: ProbeKind::Bubblewrap,
        status,
    }
}

fn probe_yard(programs: &Path, base: &Path) -> SandyardResult<&'static str> {
    let missing = |reason: &str| Refusal::new(RefusalKind::MissingProtection, reason);
    let problem = failed("Cannot check the outer wall");
    let home = ensure_private_dir(&base.join("home"))?;
    let copy = ensure_private_dir(&base.join("copy"))?;
    ensure_private_dir(&base.join("copy/.git"))?;
    let protected = protected_paths_for_run(None)?;
    let protected_mounts = prepare_placeholders(&copy, &home, &protected)?;
    let plan = build_mount_plan(WallInputs {
        root: open_root(programs)?,
        yard_home: home,
        copy_dir: copy,
        ca_bundle: detect_ca_bundle()?,
        run_files: Vec::new(),
        tool_dirs: Vec::new(),
        protected_mounts,
        protected,
        paths: SandyardPaths::with_base(base),
        tmpfs_size_bytes: 4 << 20,
        env: Vec::new(),
        inner_command: ASK_FOR_RIGHTS.map(Into::into).to_vec(),
    })?;

    let (ours, theirs) = create_handoff_socketpair()?;
    let (mut output, writer) = io::pipe().map_err(&problem)?;
    let mut wall = spawn_wall_program(&programs.join(HELPER), plan, theirs, writer.into())?;
    let handoff = UnixStream::from(ours);
    // Holds the port, like the filter, until the yard has ended. After a refusal the closed
    // socket ends the helper.
    let port = receive_and_verify_doorway(&handoff, wall.pid());
    if port.is_ok() {
        if crate::check::planted(ProbeKind::Bubblewrap, "hangs") {
            // The helper waits for the answer, so nothing of the yard has begun.
            // SAFETY: it is not waited for yet, so its group still has this number.
            unsafe { libc::kill(-(wall.pid() as i32), libc::SIGSTOP) };
        }
        let _ = accept_doorway(handoff);
    } else {
        drop(handoff);
    }
    let end = Instant::now() + PROBE_TIME;
    let status = loop {
        match wall.try_wait()? {
            Some(status) => break status,
            None if asked_to_end().is_err() => asked_to_end()?,
            None if Instant::now() > end => {
                port?;
                let reason = "A yard did not end in time. It was stopped.";
                return Err(missing(reason).with_hint(BUSY));
            }
            None => thread::sleep(Duration::from_millis(2)),
        }
    };
    let said = read_some(&mut output);
    if let Err(refusal) = port {
        return Err(not_started(Some(refusal), &said));
    }
    // These are the refusals of the kernel. A missing tool, a wall that does not start or a
    // full table of namespaces says something else.
    let refusals = ["Permission denied", "Operation not permitted"]
        .map(|r| format!("unshare: unshare failed: {r}\n"));
    let passed = if status.success() {
        if Path::new(UBUNTU).exists() {
            return Err(missing(
                "A command in a yard can get rights in a new namespace. The rule for AppArmor \
                 does not protect as it should.",
            )
            .with_hint(crate::setup::advice()));
        }
        "bubblewrap starts in a private network"
    } else if refusals.contains(&said) {
        "bubblewrap starts in a private network, and a command in it gets no rights"
    } else {
        return Err(not_started(None, &said));
    };
    // The yard starts then as on Arch, and this must not be silent.
    Ok(match crate::setup::ubuntu_without_apparmor() {
        true => {
            "bubblewrap starts in a private network. AppArmor is off, so its extra limit on new \
             namespaces in a yard is missing"
        }
        false => passed,
    })
}

/// Only a yard that has ended wrote into this pipe, and at most what a pipe holds.
fn read_some(output: &mut PipeReader) -> String {
    let mut said = Vec::new();
    let _ = output.take(4096).read_to_end(&mut said);
    String::from_utf8_lossy(&said).into_owned()
}

#[cfg(test)]
mod tests {
    use crate::nono_words::{DOORWAY_PORT, TO_THE_FILTER};

    /// Also one that stands still, for example because its owner has stopped it.
    #[test]
    fn a_killer_ends_only_its_own_process_and_may_come_too_late() {
        use std::os::unix::process::ExitStatusExt;
        let sleep = || {
            std::process::Command::new("/usr/bin/sleep")
                .arg("60")
                .spawn()
        };
        let start = || sleep().unwrap();
        let (mut mine, mut other) = (start(), start());
        let killer = super::WallKiller::of(&mine);
        // SAFETY: the number belongs to a child of this test that is not collected.
        assert_eq!(unsafe { libc::kill(mine.id() as i32, libc::SIGSTOP) }, 0);
        killer.kill();
        // Perhaps it has ended already, and here it is not collected yet.
        killer.kill();
        assert_eq!(mine.wait().unwrap().signal(), Some(libc::SIGKILL));
        killer.kill();
        assert!(other.try_wait().unwrap().is_none());
        other.kill().unwrap();
        other.wait().unwrap();
    }

    /// Waits for the whole time that a helper has, ten seconds.
    #[test]
    fn a_helper_that_is_too_slow_is_not_told_to_install_again() {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let refusal = super::receive_and_verify_doorway(&ours, std::process::id()).unwrap_err();
        assert!(refusal.message.ends_with("in time"), "{refusal}");
        let start = super::not_started(Some(refusal), "");
        assert_eq!(start.hint.as_deref(), Some(super::BUSY));
    }

    #[test]
    fn the_advice_to_install_again_is_only_for_what_the_helper_says() {
        let hint = |said: &str| super::not_started(None, said).hint.unwrap();
        let helper = hint("sandyard-wall: refused: the plan ends too early\n");
        assert_eq!(helper, "Install Sandyard again.");
        for said in ["", "bwrap: Can't make a folder: Invalid argument\n"] {
            assert_eq!(hint(said), crate::check::REPORT, "{said:?}");
        }
    }

    #[test]
    fn nono_finds_the_filter_at_the_port_of_the_doorway() {
        assert_eq!(TO_THE_FILTER[1], format!("127.0.0.1:{DOORWAY_PORT}"));
    }
}
