//! Security and integration tests for the control channel (`RUN.ctl`) and `sandyard deny`
//! (requirements F50, F51, and the `deny` logging half of F52).

mod helpers;

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, PoisonError, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use helpers::{
    failpoints::{Lab, outside, roles, until},
    needs::own_sockets,
    owner::{Owner, end, property, unit, wait, words},
    servers::{PUBLIC, client_hello, private_network, read_rest, until as until_net},
    terminal::Window,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use sandyard::{
    control::{
        ControlListener, ControlRequest, ControlResponse, check_peer_owner, control_socket_path,
        send_control_request,
    },
    folders::ensure_private_dir,
    log::read_run_log,
    push::github::{api_endpoint, run_push_on_with},
    routes::GIT_ROUTE,
    supervisor::Step,
    types::{
        AllowedServer, ConnectionDecision, EndReason, EventSource, LogEvent, PresetKind,
        RefusalKind, RunId, SandyardPaths, SandyardResult, YardId,
    },
    yards::{acquire_yard, finalize_staging_yard, identify_project},
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        roles();
    }
    role
};

/// Held for writing while this program has closed its own memory, see [`with_closed_memory`].
static OWN_MEMORY: RwLock<()> = RwLock::new(());

/// Runs `work`, which closes the memory of the process that it runs in (`PR_SET_DUMPABLE = 0`),
/// and opens it again. For `sandyard push on` that process ends soon. Here it is this test
/// program, with all its tests: a run cannot read `/proc/PID/ns/user` of a closed process, so it
/// drops each control request that another test sends from here. [`ask_from_here`] waits for the end.
fn with_closed_memory<T>(work: impl FnOnce() -> T) -> T {
    struct Restore(libc::c_int);
    impl Drop for Restore {
        fn drop(&mut self) {
            if self.0 > 0 {
                // SAFETY: `PR_SET_DUMPABLE` takes a plain integer and dereferences no pointer.
                unsafe {
                    libc::prctl(libc::PR_SET_DUMPABLE, self.0);
                }
            }
        }
    }
    let _alone = OWN_MEMORY.write().unwrap_or_else(PoisonError::into_inner);
    // SAFETY: `PR_GET_DUMPABLE` reads a flag of this process and takes no pointer.
    let _restore = Restore(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) });
    work()
}

/// [`send_control_request`] from this test program, never while its memory is closed.
fn ask_from_here(
    paths: &SandyardPaths,
    run: &RunId,
    request: &ControlRequest,
) -> SandyardResult<ControlResponse> {
    let _open = OWN_MEMORY.read().unwrap_or_else(PoisonError::into_inner);
    send_control_request(paths, run, request)
}

struct ContGuard {
    pid: i32,
}

impl Drop for ContGuard {
    fn drop(&mut self) {
        if self.pid > 1 {
            // SAFETY: sends SIGCONT only to the test's own supervisor PID captured from systemd.
            unsafe {
                libc::kill(self.pid, libc::SIGCONT);
            }
        }
    }
}

/// Ends a held run on every way out of the test, also after a failed check.
struct HeldRun<'a> {
    lab: &'a Lab,
    homes: [PathBuf; 2],
    child: Option<Child>,
}

impl Drop for HeldRun<'_> {
    fn drop(&mut self) {
        let Some(child) = self.child.take() else {
            return;
        };
        // No unwrap here: a panic in a drop during a panic would end the whole test program.
        // [`Lab::release`] unwraps, so the file is written here directly.
        let _ = fs::write(self.lab.base.join("release"), "");
        for home in &self.homes {
            if home.exists() {
                let _ = fs::write(home.join("go"), "go\n");
            }
        }
        let _ = child.wait_with_output();
    }
}

fn connect_pinned(sock_path: &Path) -> UnixStream {
    let dir = fs::File::open(sock_path.parent().unwrap()).unwrap();
    let short = format!(
        "/proc/self/fd/{}/{}",
        std::os::fd::AsRawFd::as_raw_fd(&dir),
        sock_path.file_name().unwrap().to_str().unwrap()
    );
    UnixStream::connect(short).unwrap()
}

fn encode_test_frame(request: &ControlRequest) -> Vec<u8> {
    let payload = serde_json::to_vec(request).unwrap();
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

fn find_filter_pid(service_unit: &str) -> i32 {
    for pid in cgroup_pids(service_unit) {
        let Ok(cmd) = fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        if cmd.split(|&b| b == 0).any(|w| w == b"internal-filter") {
            return pid;
        }
    }
    panic!("no internal-filter process found in {service_unit}");
}

fn cgroup_pids(service_unit: &str) -> Vec<i32> {
    let cgroup = property(service_unit, "ControlGroup");
    if !cgroup.ends_with(".service") {
        return Vec::new();
    }
    let Ok(procs) = fs::read_to_string(format!("/sys/fs/cgroup{cgroup}/main/cgroup.procs")) else {
        return Vec::new();
    };
    procs
        .lines()
        .filter_map(|l| l.trim().parse::<i32>().ok())
        .collect()
}

fn cgroup_has_cmd(service_unit: &str, needle: &[u8]) -> bool {
    cgroup_pids(service_unit).into_iter().any(|pid| {
        fs::read(format!("/proc/{pid}/cmdline"))
            .map(|cmd| cmd.split(|&b| b == 0).any(|w| w == needle))
            .unwrap_or(false)
    })
}

fn proc_has_fd_ending(pid: i32, suffix: &str) -> bool {
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    entries.filter_map(Result::ok).any(|entry| {
        fs::read_link(entry.path())
            .map(|target| target.to_string_lossy().ends_with(suffix))
            .unwrap_or(false)
    })
}

fn has_copy_meta(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.filter_map(Result::ok).any(|e| {
        let name = e.file_name();
        let name = name.to_string_lossy();
        name.starts_with("copy-") && name.ends_with(".json")
    })
}

fn proc_root_fd_count(pid: i32) -> usize {
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| {
            fs::read_link(entry.path())
                .map(|target| target == Path::new("/"))
                .unwrap_or(false)
        })
        .count()
}

fn active_run_of_yard(yard_dir: &Path) -> String {
    let mut name = String::new();
    until("yard lock holds run name", Duration::from_secs(30), || {
        name = fs::read_to_string(yard_dir.join(".lock"))
            .unwrap_or_default()
            .trim()
            .to_owned();
        !name.is_empty() && property(&unit(&name), "ActiveState") == "active"
    });
    name
}

#[test]
fn filter_control_cuts_open_connections_and_supports_live_allow_and_stop() {
    private_network(|net| {
        net.name("cut.example", &[PUBLIC]);
        net.name("keep.example", &[PUBLIC]);
        let _https = net.server(PUBLIC, 443, "");
        let _ssh = net.server(PUBLIC, 2222, "SSH-2.0-test\r\n");

        let mut filter = net.filter(&[("keep.example", 2222)]);
        let mut capture = net.capture();

        // Unlisted before live allow: refused with zero DNS lookup.
        filter.refuses("cut.example:443", "not-on-list");
        assert_eq!(capture.seen(b"cut"), 0);

        // Invalid targets are refused before reaching or changing the list.
        for bad in [
            AllowedServer {
                host: "cut.example".to_owned(),
                port: 80,
            },
            AllowedServer {
                host: "*.cut.example".to_owned(),
                port: 443,
            },
            AllowedServer {
                host: "127.0.0.1".to_owned(),
                port: 443,
            },
        ] {
            assert_eq!(
                filter.handle.allow_server(&bad).unwrap_err().kind,
                RefusalKind::InvalidRules
            );
            assert_eq!(
                filter.handle.deny_server(&bad).unwrap_err().kind,
                RefusalKind::InvalidRules
            );
        }

        // Framed live allow opens `cut.example:443` immediately.
        let cut_target = AllowedServer {
            host: "cut.example".to_owned(),
            port: 443,
        };
        filter.handle.allow_server(&cut_target).unwrap();

        let (status, mut open_cut) = filter.ask("cut.example:443");
        assert_eq!(status, 200);
        let hello = client_hello(8, 120);
        open_cut.write_all(&hello).unwrap();
        open_cut.write_all(b"ping-cut").unwrap();
        let mut echoed = vec![0u8; hello.len() + 8];
        open_cut.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed[hello.len()..], b"ping-cut");
        assert!(filter.event().allowed);

        // Second connection to `cut.example:443` still waiting in pre-open TLS first_bytes.
        let (half_status, mut half_cut) = filter.ask("cut.example:443");
        assert_eq!(half_status, 200);

        // Positive control: concurrent open connection to `keep.example:2222`.
        let (keep_status, mut open_keep) = filter.ask("keep.example:2222");
        assert_eq!(keep_status, 200);
        let mut greeting = [0u8; 14];
        open_keep.read_exact(&mut greeting).unwrap();
        assert_eq!(&greeting, b"SSH-2.0-test\r\n");
        assert!(filter.event().allowed);
        open_keep.write_all(b"\x01keep-1").unwrap();
        let mut keep_echo = [0u8; 7];
        open_keep.read_exact(&mut keep_echo).unwrap();
        assert_eq!(&keep_echo, b"\x01keep-1");

        // Live deny cuts `open_cut` (and aborts `half_cut`), returning `cut == 1`.
        let deny_began = Instant::now();
        let cut_count = filter.handle.deny_server(&cut_target).unwrap();
        assert_eq!(cut_count, 1);
        assert_eq!(read_rest(&mut open_cut), b"");
        assert_eq!(read_rest(&mut half_cut), b"");
        assert!(deny_began.elapsed() < Duration::from_secs(2));

        // Drain the two events from the cut/aborted `cut.example` connections.
        let e1 = filter.event();
        let e2 = filter.event();
        let rules = [e1.rule.as_str(), e2.rule.as_str()];
        assert!(
            rules.contains(&"denied") && rules.contains(&"not-on-list"),
            "{rules:?}"
        );

        // New connection to `cut.example:443` is refused at once with zero DNS lookup.
        let _ = capture.seen(b"cut");
        filter.refuses("cut.example:443", "not-on-list");
        assert_eq!(capture.seen(b"cut"), 0);

        // Positive control: `open_keep` is untouched and keeps transferring bytes.
        open_keep.write_all(b"still-alive").unwrap();
        let mut keep_echo2 = [0u8; 11];
        open_keep.read_exact(&mut keep_echo2).unwrap();
        assert_eq!(&keep_echo2, b"still-alive");
        drop(open_keep);
        until_net("keep end event arrives", || filter.event().rule == "closed");

        // Framed clean stop exits 0.
        filter.handle.stop().unwrap();
        assert_eq!(filter.handle.wait().unwrap().code(), Some(0));
    });
}

#[test]
fn deny_cuts_open_downloads_across_every_running_yard_and_persists_after_restart() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };

    // Positive control outside the yard: `shop.example` is reachable directly from the host.
    let host_check = Command::new("/usr/bin/curl")
        .args(["-skS", "--max-time", "5", "https://shop.example/page"])
        .output()
        .unwrap();
    assert!(host_check.status.success(), "{host_check:?}");
    assert_eq!(host_check.stdout, b"the page of shop.example\n");

    for host in ["shop.example", "chatgpt.com"] {
        let (code, _, err) = end(owner.sandyard().args(["allow", "--global", host]));
        assert_eq!(code, Some(0), "{err}");
    }

    // Start two running yards of the same project concurrently:
    // - yard-1 downloads `/slow` (15 s) from both `shop.example` and `chatgpt.com`.
    // - yard-2 downloads `/slow` (15 s) from `shop.example`.
    let script_1 = "\
set -u
curl -skN https://shop.example/slow > /home/yard/shop.stream 2> /home/yard/shop.err &
shop_pid=$!
curl -skN https://chatgpt.com/slow > /home/yard/keep.stream 2> /home/yard/keep.err &
keep_pid=$!
while [ ! -s /home/yard/shop.stream ] || [ ! -s /home/yard/keep.stream ]; do
    sleep 0.02
done
touch /home/yard/ready
shop_rc=0
wait \"$shop_pid\" || shop_rc=$?
echo \"$shop_rc\" > /home/yard/shop.cut
new_shop_rc=0
curl -skS --max-time 5 https://shop.example/page > /home/yard/new_shop.out 2> /home/yard/new_shop.err || new_shop_rc=$?
new_keep_rc=0
curl -skS --max-time 5 https://chatgpt.com/page > /home/yard/new_keep.out 2> /home/yard/new_keep.err || new_keep_rc=$?
echo \"shop=$new_shop_rc keep=$new_keep_rc\" > /home/yard/after.status
keep_rc=0
wait \"$keep_pid\" || keep_rc=$?
echo \"$keep_rc\" > /home/yard/keep.done
";

    let script_2 = "\
set -u
curl -skN https://shop.example/slow > /home/yard/shop.stream 2> /home/yard/shop.err &
shop_pid=$!
while [ ! -s /home/yard/shop.stream ]; do
    sleep 0.02
done
touch /home/yard/ready
shop_rc=0
wait \"$shop_pid\" || shop_rc=$?
echo \"$shop_rc\" > /home/yard/shop.cut
new_shop_rc=0
curl -skS --max-time 5 https://shop.example/page > /home/yard/new_shop.out 2> /home/yard/new_shop.err || new_shop_rc=$?
echo \"shop=$new_shop_rc\" > /home/yard/after.status
while [ ! -f /home/yard/finish ]; do
    sleep 0.02
done
";

    let run_1 = owner
        .script(script_1)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    until("yard-1 is streaming", Duration::from_secs(30), || {
        owner.home("yard-1").join("ready").exists()
    });

    let run_2 = owner
        .script(script_2)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    until("yard-2 is streaming", Duration::from_secs(30), || {
        owner.home("yard-2").join("ready").exists()
    });

    // Deny `shop.example` across the whole project and time how fast both open transfers break.
    let deny_began = Instant::now();
    let (deny_code, deny_out, deny_err) = end(owner.sandyard().args(["deny", "shop.example"]));
    assert_eq!(deny_code, Some(0), "{deny_err}");
    assert_eq!(
        deny_out,
        "Denied: shop.example:443 (2 open connections ended).\n"
    );
    assert!(
        deny_err.contains("sandyard deny --global shop.example:443"),
        "expected note suggesting --global for future yards: {deny_err}"
    );

    until(
        "both open downloads break after deny",
        Duration::from_secs(5),
        || {
            owner.home("yard-1").join("shop.cut").exists()
                && owner.home("yard-2").join("shop.cut").exists()
        },
    );
    let cut_elapsed = deny_began.elapsed();
    assert!(
        cut_elapsed < Duration::from_secs(2),
        "F50 requires open connections to break within 2s, took {cut_elapsed:?}"
    );

    fs::write(owner.home("yard-2").join("finish"), "go\n").unwrap();
    let (code_2, _, err_2) = words(wait(run_2));
    assert_eq!(code_2, Some(0), "{err_2}");
    let (code_1, _, err_1) = words(wait(run_1));
    assert_eq!(code_1, Some(0), "{err_1}");

    // Verify in both yards: the open download received initial bytes, never completed `all\n`
    // (a filter that only refuses new connections lets the 15s download finish `all\n` and fails
    // both the < 2s check above and this check), and new requests to `shop.example` got refused.
    for yard in ["yard-1", "yard-2"] {
        let home = owner.home(yard);
        let stream = fs::read_to_string(home.join("shop.stream")).unwrap();
        assert!(stream.contains("part\n"), "{yard}: {stream:?}");
        assert!(
            !stream.contains("all\n"),
            "{yard}: open transfer completed instead of being cut"
        );
        let after = fs::read_to_string(home.join("after.status")).unwrap();
        assert!(!after.contains("shop=0"), "{yard}: {after}");
        assert!(
            fs::read_to_string(home.join("new_shop.out"))
                .unwrap()
                .is_empty(),
            "{yard}: denied server returned response body"
        );
        let new_err = fs::read_to_string(home.join("new_shop.err")).unwrap();
        assert!(!new_err.trim().is_empty(), "{yard}: expected curl error");
    }

    // Sibling open connection to `chatgpt.com` in yard-1 was not cut and completed `all\n`.
    let keep_home = owner.home("yard-1");
    assert_eq!(
        fs::read_to_string(keep_home.join("keep.done"))
            .unwrap()
            .trim(),
        "0"
    );
    assert!(
        fs::read_to_string(keep_home.join("keep.stream"))
            .unwrap()
            .ends_with("all\n")
    );
    assert!(
        fs::read_to_string(keep_home.join("after.status"))
            .unwrap()
            .contains("keep=0")
    );

    // Both run logs record `ServerDenied` with a valid timestamp and `cut == 1`.
    let runs = owner.runs();
    assert_eq!(runs.len(), 2, "{runs:?}");
    for run in &runs {
        let log_path = owner.paths().logs_dir.join(format!("{run}.jsonl"));
        let log = read_run_log(&log_path).unwrap();
        assert!(log.problems.is_empty(), "{:?}", log.problems);
        let start_time = match &log.events[0] {
            LogEvent::Start { time, .. } => *time,
            other => panic!("expected Start, got {other:?}"),
        };
        let end_time = match log.events.last().unwrap() {
            LogEvent::End {
                time,
                reason: EndReason::CommandExited,
                ..
            } => *time,
            other => panic!("expected CommandExited End, got {other:?}"),
        };
        let (denied_idx, denied_time) = log
            .events
            .iter()
            .enumerate()
            .find_map(|(idx, e)| match e {
                LogEvent::ServerDenied {
                    time,
                    host,
                    port: 443,
                    cut: 1,
                    reason: None,
                } if host == "shop.example" => Some((idx, *time)),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing ServerDenied in {run}: {:?}", log.events));
        assert!(start_time <= denied_time && denied_time <= end_time);
        assert!(
            log.events[denied_idx + 1..].iter().any(|e| matches!(
                e,
                LogEvent::Connection {
                    source: EventSource::Filter,
                    host,
                    port: 443,
                    decision: ConnectionDecision::Blocked,
                    rule,
                    ..
                } if host == "shop.example" && rule == "not-on-list"
            )),
            "expected filter not-on-list block after ServerDenied in {run}: {:?}",
            log.events
        );

        let (log_code, log_out, log_err) = end(owner.sandyard().args(["log", "--run", run]));
        assert_eq!(log_code, Some(0), "{log_err}");
        assert!(
            log_out.contains("  deny   shop.example, port 443. 1 open connection ended.\n"),
            "{log_out}"
        );
    }

    // Restart both yards: `shop.example` stays refused while `chatgpt.com` stays allowed.
    let restart_probe = "\
if curl -skS --max-time 5 https://shop.example/page; then exit 9; fi
curl -skS --max-time 5 https://chatgpt.com/page
";
    for yard in ["yard-1", "yard-2"] {
        let (code, out, err) =
            end(&mut owner.run(&["--yard", yard, "--", "/bin/sh", "-c", restart_probe]));
        assert_eq!(code, Some(0), "{yard}: {err}");
        assert_eq!(out, "the page of shop.example\n");
    }

    // `--yard yard-1` takes `chatgpt.com` away from yard-1 only, leaving yard-2 open.
    let (code, _, err) = end(owner
        .sandyard()
        .args(["deny", "--yard", "yard-1", "chatgpt.com"]));
    assert_eq!(code, Some(0), "{err}");
    let (c1, _, e1) = end(&mut owner.run(&[
        "--yard",
        "yard-1",
        "--",
        "/bin/sh",
        "-c",
        "if curl -skS --max-time 5 https://chatgpt.com/page; then exit 9; fi",
    ]));
    assert_eq!(c1, Some(0), "{e1}");
    let (c2, out2, e2) = end(&mut owner.run(&[
        "--yard",
        "yard-2",
        "--",
        "/bin/sh",
        "-c",
        "curl -skS --max-time 5 https://chatgpt.com/page",
    ]));
    assert_eq!(c2, Some(0), "{e2}");
    assert_eq!(out2, "the page of shop.example\n");

    owner.nothing_is_left();
}

#[test]
fn one_unresponsive_yard_among_three_does_not_delay_cutting_the_others() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };

    for host in ["shop.example", "chatgpt.com"] {
        let (code, _, err) = end(owner.sandyard().args(["allow", "--global", host]));
        assert_eq!(code, Some(0), "{err}");
    }

    // Start FOUR running yards in alphabetical order (`yard-1`..`yard-4`):
    // - `yard-1` and `yard-2` come FIRST and have their supervisors paused with `SIGSTOP` (N1: two
    //   stopped supervisors would take `1.5s + 1.5s = 3.0s > 2s` if `deny` notified yards
    //   sequentially).
    // - In `yard-1`, BOTH `internal-supervisor` AND `internal-filter` are paused with `SIGSTOP`
    //   mid-download on `/slow`, then resumed with `SIGCONT` AFTER `deny` exits: the open download
    //   must be cut, the next request to `shop.example` must be refused, `chatgpt.com` must finish,
    //   and `ServerDenied` must be logged.
    // - In `yard-2`, ONLY `internal-supervisor` is paused with `SIGSTOP` mid-download on `/slow`
    //   (matching CHECK-A2): `internal-filter` must cut `yard-2`'s open download and refuse new
    //   requests to `shop.example` even BEFORE `SIGCONT`, and `ServerDenied` must be logged once
    //   `SIGCONT` resumes `yard-2`'s supervisor.
    // - `yard-3` and `yard-4` are responsive and stream `/slow`: both must be cut within `< 2s`.
    let paused_both_script = "\
set -u
touch /home/yard/booted
while [ ! -f /home/yard/start_stream ]; do
    sleep 0.02
done
curl -skN https://shop.example/slow > /home/yard/shop.stream 2> /home/yard/shop.err &
shop_pid=$!
curl -skN https://chatgpt.com/slow > /home/yard/keep.stream 2> /home/yard/keep.err &
keep_pid=$!
while [ ! -s /home/yard/shop.stream ] || [ ! -s /home/yard/keep.stream ]; do
    sleep 0.02
done
touch /home/yard/ready
shop_rc=0
wait \"$shop_pid\" || shop_rc=$?
echo \"$shop_rc\" > /home/yard/shop.cut
while [ ! -f /home/yard/resumed ]; do
    sleep 0.02
done
new_shop_rc=0
curl -skS --max-time 5 https://shop.example/page > /home/yard/new_shop.out 2> /home/yard/new_shop.err || new_shop_rc=$?
new_keep_rc=0
curl -skS --max-time 5 https://chatgpt.com/page > /home/yard/new_keep.out 2> /home/yard/new_keep.err || new_keep_rc=$?
echo \"shop=$new_shop_rc keep=$new_keep_rc\" > /home/yard/after.status
keep_rc=0
wait \"$keep_pid\" || keep_rc=$?
echo \"$keep_rc\" > /home/yard/keep.done
";

    let paused_sup_only_script = "\
set -u
touch /home/yard/booted
while [ ! -f /home/yard/start_stream ]; do
    sleep 0.02
done
curl -skN https://shop.example/slow > /home/yard/shop.stream 2> /home/yard/shop.err &
shop_pid=$!
while [ ! -s /home/yard/shop.stream ]; do
    sleep 0.02
done
touch /home/yard/ready
shop_rc=0
wait \"$shop_pid\" || shop_rc=$?
echo \"$shop_rc\" > /home/yard/shop.cut
while [ ! -f /home/yard/probe_while_stopped ]; do
    sleep 0.02
done
while_shop_rc=0
curl -skS --max-time 5 https://shop.example/page > /home/yard/while_shop.out 2> /home/yard/while_shop.err || while_shop_rc=$?
while_keep_rc=0
curl -skS --max-time 5 https://chatgpt.com/page > /home/yard/while_keep.out 2> /home/yard/while_keep.err || while_keep_rc=$?
echo \"shop=$while_shop_rc keep=$while_keep_rc\" > /home/yard/while_stopped.status.new
mv /home/yard/while_stopped.status.new /home/yard/while_stopped.status
while [ ! -f /home/yard/resumed ]; do
    sleep 0.02
done
new_shop_rc=0
curl -skS --max-time 5 https://shop.example/page > /home/yard/new_shop.out 2> /home/yard/new_shop.err || new_shop_rc=$?
echo \"shop=$new_shop_rc\" > /home/yard/after.status
";

    let stream_and_keep = "\
set -u
touch /home/yard/booted
while [ ! -f /home/yard/start_stream ]; do
    sleep 0.02
done
curl -skN https://shop.example/slow > /home/yard/shop.stream 2> /home/yard/shop.err &
shop_pid=$!
curl -skN https://chatgpt.com/slow > /home/yard/keep.stream 2> /home/yard/keep.err &
keep_pid=$!
while [ ! -s /home/yard/shop.stream ] || [ ! -s /home/yard/keep.stream ]; do
    sleep 0.02
done
touch /home/yard/ready
shop_rc=0
wait \"$shop_pid\" || shop_rc=$?
echo \"$shop_rc\" > /home/yard/shop.cut
new_shop_rc=0
curl -skS --max-time 5 https://shop.example/page > /home/yard/new_shop.out 2> /home/yard/new_shop.err || new_shop_rc=$?
echo \"shop=$new_shop_rc\" > /home/yard/after.status
keep_rc=0
wait \"$keep_pid\" || keep_rc=$?
echo \"$keep_rc\" > /home/yard/keep.done
";
    let stream_only = "\
set -u
touch /home/yard/booted
while [ ! -f /home/yard/start_stream ]; do
    sleep 0.02
done
curl -skN https://shop.example/slow > /home/yard/shop.stream 2> /home/yard/shop.err &
shop_pid=$!
while [ ! -s /home/yard/shop.stream ]; do
    sleep 0.02
done
touch /home/yard/ready
shop_rc=0
wait \"$shop_pid\" || shop_rc=$?
echo \"$shop_rc\" > /home/yard/shop.cut
new_shop_rc=0
curl -skS --max-time 5 https://shop.example/page > /home/yard/new_shop.out 2> /home/yard/new_shop.err || new_shop_rc=$?
echo \"shop=$new_shop_rc\" > /home/yard/after.status
while [ ! -f /home/yard/finish ]; do
    sleep 0.02
done
";

    let run_1 = owner
        .run(&[
            "--yard",
            "yard-1",
            "--",
            "/bin/sh",
            "-c",
            paused_both_script,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let run_2 = owner
        .run(&[
            "--yard",
            "yard-2",
            "--",
            "/bin/sh",
            "-c",
            paused_sup_only_script,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let run_3 = owner
        .run(&["--yard", "yard-3", "--", "/bin/sh", "-c", stream_and_keep])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let run_4 = owner
        .run(&["--yard", "yard-4", "--", "/bin/sh", "-c", stream_only])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    until(
        "all four yards have booted",
        Duration::from_secs(60),
        || {
            ["yard-1", "yard-2", "yard-3", "yard-4"]
                .iter()
                .all(|y| owner.home(y).join("booted").exists())
        },
    );
    for y in ["yard-1", "yard-2", "yard-3", "yard-4"] {
        fs::write(owner.home(y).join("start_stream"), "go\n").unwrap();
    }
    until(
        "all four yards are actively streaming /slow",
        Duration::from_secs(30),
        || {
            ["yard-1", "yard-2", "yard-3", "yard-4"]
                .iter()
                .all(|y| owner.home(y).join("ready").exists())
        },
    );

    let yard1_dir = owner.paths().yards_dir.join("yard-1");
    let run1_id = active_run_of_yard(&yard1_dir);
    let unit_1 = unit(&run1_id);
    let sup1_pid: i32 = property(&unit_1, "MainPID").parse().unwrap();
    let filter1_pid = find_filter_pid(&unit_1);
    assert!(sup1_pid > 1 && filter1_pid > 1);

    let yard2_dir = owner.paths().yards_dir.join("yard-2");
    let run2_id = active_run_of_yard(&yard2_dir);
    let unit_2 = unit(&run2_id);
    let sup2_pid: i32 = property(&unit_2, "MainPID").parse().unwrap();
    assert!(sup2_pid > 1);

    let yard3_dir = owner.paths().yards_dir.join("yard-3");
    let run3_id = active_run_of_yard(&yard3_dir);
    let yard4_dir = owner.paths().yards_dir.join("yard-4");
    let run4_id = active_run_of_yard(&yard4_dir);

    // SAFETY: freezes only our own yard-1 supervisor + filter and yard-2 supervisor PIDs;
    // `ContGuard`s guarantee SIGCONT on drop.
    assert_eq!(unsafe { libc::kill(sup1_pid, libc::SIGSTOP) }, 0);
    let cont_sup1 = ContGuard { pid: sup1_pid };
    assert_eq!(unsafe { libc::kill(filter1_pid, libc::SIGSTOP) }, 0);
    let cont_filter1 = ContGuard { pid: filter1_pid };
    assert_eq!(unsafe { libc::kill(sup2_pid, libc::SIGSTOP) }, 0);
    let cont_sup2 = ContGuard { pid: sup2_pid };

    let deny_began = Instant::now();
    let deny_child = owner
        .sandyard()
        .args(["deny", "shop.example"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // `yard-3` and `yard-4` must be cut immediately in parallel (< 2s) despite TWO stopped
    // supervisors (`yard-1` and `yard-2`) ahead of them, AND `yard-2`'s running filter must also
    // cut `yard-2`'s open download directly from the updated disk rules within < 2s!
    until(
        "yard-2, yard-3, and yard-4 open downloads break while yard-1 and yard-2 supervisors are stopped",
        Duration::from_secs(5),
        || {
            owner.home("yard-2").join("shop.cut").exists()
                && owner.home("yard-3").join("shop.cut").exists()
                && owner.home("yard-4").join("shop.cut").exists()
        },
    );
    let cut_elapsed = deny_began.elapsed();
    assert!(
        cut_elapsed < Duration::from_secs(2),
        "responsive yards (and yard-2 filter) must be cut within 2s even with 2 stopped supervisors, took {cut_elapsed:?}"
    );

    let (deny_code, deny_out, deny_err) = words(wait(deny_child));
    let deny_elapsed = deny_began.elapsed();
    assert_eq!(
        deny_code,
        Some(1),
        "deny must exit non-zero when yard-1 and yard-2 do not confirm: out={deny_out} err={deny_err}"
    );
    assert!(
        deny_out.is_empty(),
        "unexpected stdout on partial failure: {deny_out}"
    );
    assert!(
        deny_elapsed < Duration::from_secs(5),
        "deny waited too long on 2 stopped yards: {deny_elapsed:?}"
    );
    assert!(
        deny_err.contains("sandyard: refused: yard-not-confirmed\n")
            && !deny_err.contains("internal-error"),
        "expected yard-not-confirmed code instead of internal-error: {deny_err}"
    );
    assert!(
        deny_err.contains("yard yard-1")
            && deny_err.contains(&run1_id)
            && deny_err.contains("yard yard-2")
            && deny_err.contains(&run2_id),
        "stderr must name both unconfirmed yards and runs: {deny_err}"
    );
    assert!(
        deny_err.contains("2 other running yards confirmed and 2 open connections ended"),
        "stderr must report confirmed yards: {deny_err}"
    );

    // While `yard-2`'s supervisor is STILL `SIGSTOP`ped, verify `yard-2`'s filter refuses a new
    // request to `shop.example` and allows `chatgpt.com`.
    fs::write(owner.home("yard-2").join("probe_while_stopped"), "go\n").unwrap();
    until(
        "yard-2 finishes probe while supervisor is still SIGSTOPped",
        Duration::from_secs(10),
        || owner.home("yard-2").join("while_stopped.status").exists(),
    );
    let while_stopped =
        fs::read_to_string(owner.home("yard-2").join("while_stopped.status")).unwrap();
    assert!(
        !while_stopped.contains("shop=0") && while_stopped.contains("keep=0"),
        "yard-2 filter must block shop.example and allow chatgpt.com even while supervisor is SIGSTOPped: {while_stopped}"
    );
    assert!(
        fs::read_to_string(owner.home("yard-2").join("while_shop.out"))
            .unwrap()
            .is_empty()
    );

    // Now send SIGCONT to `yard-1` (both supervisor and filter) and `yard-2` (supervisor).
    assert!(
        !owner.home("yard-1").join("shop.cut").exists(),
        "yard-1 download must still be frozen before SIGCONT"
    );
    drop((cont_filter1, cont_sup1, cont_sup2));

    // `yard-1`'s previously frozen open download to `shop.example` must now break at once!
    until(
        "yard-1 open download breaks after SIGCONT",
        Duration::from_secs(5),
        || owner.home("yard-1").join("shop.cut").exists(),
    );
    fs::write(owner.home("yard-1").join("resumed"), "go\n").unwrap();
    fs::write(owner.home("yard-2").join("resumed"), "go\n").unwrap();
    fs::write(owner.home("yard-4").join("finish"), "go\n").unwrap();

    for (name, child) in [
        ("yard-4", run_4),
        ("yard-3", run_3),
        ("yard-2", run_2),
        ("yard-1", run_1),
    ] {
        let (code, _, err) = words(wait(child));
        assert_eq!(code, Some(0), "{name}: {err}");
    }

    for yard in ["yard-1", "yard-2", "yard-3", "yard-4"] {
        let home = owner.home(yard);
        let stream = fs::read_to_string(home.join("shop.stream")).unwrap();
        assert!(stream.contains("part\n"), "{yard}: {stream:?}");
        assert!(
            !stream.contains("all\n"),
            "{yard}: open transfer finished instead of being cut"
        );
        let after = fs::read_to_string(home.join("after.status")).unwrap();
        assert!(
            !after.contains("shop=0"),
            "{yard}: new request reached denied server after resume: {after}"
        );
        assert!(
            fs::read_to_string(home.join("new_shop.out"))
                .unwrap()
                .is_empty(),
            "{yard}: denied server returned body"
        );
    }
    for yard in ["yard-1", "yard-3"] {
        assert!(
            fs::read_to_string(owner.home(yard).join("keep.stream"))
                .unwrap()
                .ends_with("all\n"),
            "positive control chatgpt.com transfer in {yard} must finish untouched"
        );
    }
    assert!(
        fs::read_to_string(owner.home("yard-1").join("after.status"))
            .unwrap()
            .contains("keep=0"),
        "positive control chatgpt.com request in yard-1 after SIGCONT must succeed"
    );

    // All four run logs (including `yard-1` and `yard-2` that missed `RUN.ctl` while stopped!)
    // must record `LogEvent::ServerDenied` with `cut == 1`.
    for (yard, run_id) in [
        ("yard-1", &run1_id),
        ("yard-2", &run2_id),
        ("yard-3", &run3_id),
        ("yard-4", &run4_id),
    ] {
        let log = read_run_log(&owner.paths().logs_dir.join(format!("{run_id}.jsonl"))).unwrap();
        assert!(log.problems.is_empty(), "{yard}: {:?}", log.problems);
        assert!(
            log.events.iter().any(|e| matches!(
                e,
                LogEvent::ServerDenied {
                    host,
                    port: 443,
                    cut: 1,
                    ..
                } if host == "shop.example"
            )),
            "expected ServerDenied(cut=1) in {yard} ({run_id}): {:?}",
            log.events
        );
    }

    owner.nothing_is_left();
}

#[test]
fn global_deny_removes_from_per_yard_rules_and_persists_after_restart() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };

    // Denying a name that is on no list persists the global exclusion; repeating it reports that
    // nothing changed.
    let (n0_code, n0_out, n0_err) =
        end(owner
            .sandyard()
            .args(["deny", "--global", "nothing.example"]));
    assert_eq!(n0_code, Some(0), "{n0_err}");
    assert_eq!(n0_out, "Denied: nothing.example:443\n");
    let (n1_code, n1_out, n1_err) =
        end(owner
            .sandyard()
            .args(["deny", "--global", "nothing.example"]));
    assert_eq!(n1_code, Some(0), "{n1_err}");
    assert_eq!(
        n1_out,
        "Already denied: nothing.example:443 (nothing changed).\n"
    );

    for host in ["shop.example", "chatgpt.com"] {
        let (code, _, err) = end(owner.sandyard().args(["allow", "--global", host]));
        assert_eq!(code, Some(0), "{err}");
    }

    // Initialize `yard-1` and give it its own per-yard `rules.toml` listing `shop.example`, plus
    // `yard-2` with no per-yard `rules.toml`.
    let (init1, _, err1) = end(&mut owner.run(&["--yard", "yard-1", "--", "/bin/true"]));
    assert_eq!(init1, Some(0), "{err1}");
    let (allow1, _, allow1_err) =
        end(owner
            .sandyard()
            .args(["allow", "--yard", "yard-1", "shop.example"]));
    assert_eq!(allow1, Some(0), "{allow1_err}");
    assert!(
        allow1_err.contains("yard yard-1 now has its own allowed_servers list")
            && allow1_err
                .contains("later `sandyard allow --global SERVER` will not add servers to it"),
        "expected per-yard list note to name yard-1 and explain `allow --global`: {allow1_err}"
    );

    let (init2, _, err2) = end(&mut owner.run(&["--yard", "yard-2", "--", "/bin/true"]));
    assert_eq!(init2, Some(0), "{err2}");
    assert!(!owner.paths().yards_dir.join("yard-2/rules.toml").exists());

    // Start `yard-1` streaming `/slow` from `shop.example` and run `deny --global shop.example`.
    let stream_script = "\
set -u
curl -skN https://shop.example/slow > /home/yard/shop.stream 2> /home/yard/shop.err &
shop_pid=$!
while [ ! -s /home/yard/shop.stream ]; do
    sleep 0.02
done
touch /home/yard/ready
shop_rc=0
wait \"$shop_pid\" || shop_rc=$?
echo \"$shop_rc\" > /home/yard/shop.cut
new_rc=0
curl -skS --max-time 5 https://shop.example/page > /home/yard/new_shop.out 2> /home/yard/new_shop.err || new_rc=$?
echo \"shop=$new_rc\" > /home/yard/after.status
while [ ! -f /home/yard/finish ]; do
    sleep 0.02
done
";
    let run_1 = owner
        .run(&["--yard", "yard-1", "--", "/bin/sh", "-c", stream_script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    until("yard-1 is streaming", Duration::from_secs(30), || {
        owner.home("yard-1").join("ready").exists()
    });

    let deny_began = Instant::now();
    let (g_code, g_out, g_err) = end(owner.sandyard().args(["deny", "--global", "shop.example"]));
    assert_eq!(g_code, Some(0), "{g_err}");
    assert_eq!(
        g_out,
        "Denied: shop.example:443 (1 open connection ended).\n"
    );
    assert!(
        g_err.contains("also removed shop.example:443 from the own rules of yard yard-1"),
        "expected note that yard-1 own rules were updated: {g_err}"
    );
    until("yard-1 open transfer cut", Duration::from_secs(5), || {
        owner.home("yard-1").join("shop.cut").exists()
    });
    assert!(deny_began.elapsed() < Duration::from_secs(2));

    fs::write(owner.home("yard-1").join("finish"), "go\n").unwrap();
    let (r1_code, _, r1_err) = words(wait(run_1));
    assert_eq!(r1_code, Some(0), "{r1_err}");
    assert!(
        !fs::read_to_string(owner.home("yard-1").join("shop.stream"))
            .unwrap()
            .contains("all\n")
    );
    assert!(
        !fs::read_to_string(owner.home("yard-1").join("after.status"))
            .unwrap()
            .contains("shop=0")
    );
    assert!(
        !owner.paths().yards_dir.join("yard-2/rules.toml").exists(),
        "deny --global must not create per-yard rules.toml on yards that had none"
    );

    // Stop and start BOTH `yard-1` (which had its own `rules.toml`) and `yard-2` again:
    // `shop.example` must stay refused in both, while `chatgpt.com` still works.
    let restart_probe = "\
if curl -skS --max-time 5 https://shop.example/page; then exit 9; fi
curl -skS --max-time 5 https://chatgpt.com/page
";
    for yard in ["yard-1", "yard-2"] {
        let (code, out, err) =
            end(&mut owner.run(&["--yard", yard, "--", "/bin/sh", "-c", restart_probe]));
        assert_eq!(code, Some(0), "{yard}: {err}");
        assert_eq!(out, "the page of shop.example\n");
    }

    // Denying `shop.example` globally a second time reports that nothing changed.
    let (again_code, again_out, again_err) =
        end(owner.sandyard().args(["deny", "--global", "shop.example"]));
    assert_eq!(again_code, Some(0), "{again_err}");
    assert_eq!(
        again_out,
        "Already denied: shop.example:443 (nothing changed).\n"
    );

    // Preset defaults: when a preset yard (`codex`) is in use, `deny --global chatgpt.com` must
    // persist the exclusion, warn that preset `codex` requires `chatgpt.com:443` so its next start
    // will refuse until reallowed, and mention the next-start refusal on `Denied:`.
    let project_id = identify_project(&owner.base.join("project")).unwrap();
    let p_id = YardId::new("p-yard").unwrap();
    let (p_stage, p_lock) = acquire_yard(
        &owner.paths(),
        &project_id,
        Some(PresetKind::Codex),
        Some(&p_id),
    )
    .unwrap();
    let p_layout = finalize_staging_yard(&p_stage).unwrap();
    drop(p_lock);

    let (p_code, p_out, p_err) = end(owner.sandyard().args(["deny", "--global", "chatgpt.com"]));
    assert_eq!(p_code, Some(0), "{p_err}");
    assert_eq!(
        p_out,
        "Denied: chatgpt.com:443 (required by preset codex; next start refuses until allowed (unless a key route or supported --model-server applies)).\n"
    );
    assert!(
        p_err.contains(
            "sandyard: warning: preset codex (used by yard p-yard) requires chatgpt.com:443, so its next start will refuse until you run `sandyard allow --global chatgpt.com`"
        ) && p_err.contains("supported `--model-server` run closes its cloud servers")
            && p_err.contains("run without preset codex"),
        "expected preset warning naming codex and reallow command: {p_err}"
    );
    fs::remove_dir_all(&p_layout.yard_dir).unwrap();

    // Unsupported presets (`omp`, `grok`) must NOT be told `--model-server` is an exception.
    let (al_code, _, al_err) = end(owner.sandyard().args(["allow", "--global", "chatgpt.com"]));
    assert_eq!(al_code, Some(0), "{al_err}");
    let o_id = YardId::new("o-yard").unwrap();
    let (o_stage, o_lock) = acquire_yard(
        &owner.paths(),
        &project_id,
        Some(PresetKind::Omp),
        Some(&o_id),
    )
    .unwrap();
    let o_layout = finalize_staging_yard(&o_stage).unwrap();
    drop(o_lock);

    let (o_code, o_out, o_err) = end(owner.sandyard().args(["deny", "--global", "chatgpt.com"]));
    assert_eq!(o_code, Some(0), "{o_err}");
    assert_eq!(
        o_out,
        "Denied: chatgpt.com:443 (required by preset omp; next start refuses until allowed (unless a key route applies)).\n"
    );
    assert!(
        o_err.contains(
            "sandyard: warning: preset omp (used by yard o-yard) requires chatgpt.com:443, so its next start will refuse until you run `sandyard allow --global chatgpt.com`"
        ) && !o_err.contains("--model-server")
            && o_err.contains("run without preset omp"),
        "expected omp preset warning without --model-server: {o_err}"
    );
    fs::remove_dir_all(&o_layout.yard_dir).unwrap();

    owner.nothing_is_left();
}

#[test]
fn a_yard_starting_between_rules_write_and_notify_sees_the_denied_list() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };

    let (code, _, err) = end(owner.sandyard().args(["allow", "--global", "shop.example"]));
    assert_eq!(code, Some(0), "{err}");

    // Hold `yard-1` running so the next start creates `.tmp-yard-2` and runs initial copy setup.
    let holder = owner
        .script("touch /home/yard/holder_ready; sleep 600")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    until("yard-1 holder is running", Duration::from_secs(30), || {
        owner.home("yard-1").join("holder_ready").exists()
    });

    let runtime_dir = owner.paths().runtime_dir;
    let before_runtime: std::collections::HashSet<_> = fs::read_dir(&runtime_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name()))
        .collect();

    // Spawn yard-2 and wait until `write_start_spec` creates `<run2>.json` in `runtime_dir`
    // (after `prepare()` has already loaded the old rules into memory, and while the service is
    // starting), then immediately run `sandyard deny shop.example`.
    let probe = "\
if curl -skS --max-time 5 https://shop.example/page; then
    echo REACHED
    exit 9
fi
echo BLOCKED
";
    let starting = owner
        .script(probe)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    until(
        "yard-2 enters service launch after loading rules",
        Duration::from_secs(30),
        || {
            fs::read_dir(&runtime_dir)
                .map(|entries| {
                    entries
                        .filter_map(Result::ok)
                        .any(|e| !before_runtime.contains(&e.file_name()))
                })
                .unwrap_or(false)
        },
    );

    let (deny_code, _, deny_err) = end(owner.sandyard().args(["deny", "shop.example"]));
    assert_eq!(deny_code, Some(0), "{deny_err}");

    let (probe_code, probe_out, probe_err) = words(wait(starting));
    assert_eq!(probe_code, Some(0), "out={probe_out}\nerr={probe_err}");
    assert_eq!(probe_out, "BLOCKED\n");

    let (stop_code, _, stop_err) = end(owner.sandyard().args(["stop", "--yard", "yard-1"]));
    assert_eq!(stop_code, Some(0), "{stop_err}");
    let _ = wait(holder);

    owner.nothing_is_left();
}

#[test]
fn stop_by_name_reaches_a_first_start_before_publication() {
    let Some(lab) = Lab::new() else { return };
    lab.fail("hold Copy");
    let mut plan = lab.plan("echo should-not-start");
    plan.yard = Some("first".into());
    let mut run = lab.start(&plan);
    lab.until_held();
    let yards = lab.paths().yards_dir;
    assert!(yards.join(".tmp-first/.lock").exists());
    assert!(!yards.join("first").exists());
    let stop = lab
        .sandyard()
        .args(["stop", "--yard", "first"])
        .spawn()
        .unwrap();
    until(
        "stop reached the first start",
        Duration::from_secs(5),
        || property(&run.unit, "ActiveState") == "deactivating",
    );
    lab.release();
    assert!(wait(stop).status.success());
    assert!(!lab.hold_ran_out());
    assert_eq!(run.refused().code, "stopped");
    assert!(!run.out().contains("should-not-start"));
    run.vanishes(&[]);
    assert!(!yards.join(".tmp-first").exists());
    assert!(!yards.join("first").exists());
}

#[test]
fn deny_during_start_and_concurrent_yard_creation_hold() {
    if !outside() {
        return;
    }
    let Some(lab) = Lab::new() else { return };

    let probe = "\
if curl -skS --max-time 5 https://shop.example/page; then
    echo REACHED
    exit 9
fi
curl -skS --max-time 5 https://chatgpt.com/page
";

    // Part A (M2): `ControlRequest::Deny` arriving over `RUN.ctl` while a supervisor is held in
    // `Step::Copy` (with in-memory `plan.servers` and no disk rules yet, so only `handle_pending_control`
    // can remove `shop.example`) must remove `shop.example` before `nono` and `filter` start.
    lab.fail("wait Copy");
    let mut plan = lab.plan(probe);
    plan.yard = Some("m2-yard".to_owned());
    plan.servers = vec!["shop.example".to_owned(), "chatgpt.com".to_owned()];
    let run_m2_id = RunId::new(plan.run.as_str()).unwrap();
    let mut run_m2 = lab.start(&plan);

    let m2_ctl = control_socket_path(&lab.paths(), &run_m2_id);
    let m2_stage_lock = lab.paths().yards_dir.join(".tmp-m2-yard/.lock");
    until(
        "m2-yard binds RUN.ctl and enters Step::Copy wait",
        Duration::from_secs(30),
        || {
            m2_ctl.exists()
                && fs::read_to_string(&m2_stage_lock)
                    .unwrap_or_default()
                    .trim()
                    == run_m2_id.as_str()
        },
    );

    let m2_reply = ask_from_here(
        &lab.paths(),
        &run_m2_id,
        &ControlRequest::Deny {
            server: AllowedServer {
                host: "shop.example".to_owned(),
                port: 443,
            },
        },
    )
    .unwrap();
    assert_eq!(m2_reply, ControlResponse::Ok { cut: 0 });

    let m2_end = run_m2.finished();
    assert_eq!(m2_end.exit_code, Some(0), "err={}", run_m2.err());
    assert_eq!(run_m2.out(), "the page of shop.example\n");
    assert!(
        run_m2.events().iter().any(|e| matches!(
            e,
            LogEvent::ServerDenied {
                host,
                port: 443,
                cut: 0,
                ..
            } if host == "shop.example"
        )),
        "expected ServerDenied in m2-yard log: {:?}",
        run_m2.events()
    );
    run_m2.vanishes(&[]);

    // Part B (slow-start disk sync + M6 multi-pass scan):
    // 1. Hold `slow-yard` for 3s at `Step::Copy` (longer than `sandyard deny`'s 1.5s timeout).
    // 2. Run `sandyard deny shop.example`: Pass 0 writes `.tmp-slow-yard/rules.toml` and waits 1.5s
    //    on `slow-yard`.
    // 3. While Pass 0 is waiting on `slow-yard`, start `late-yard` (which did not exist during
    //    Pass 0!). Pass 1 (`MAX_SYNC_PASSES > 1`) must catch `late-yard`, write `late-yard/rules.toml`,
    //    and block `shop.example` in `late-yard`; and when `slow-yard` finishes `Step::Copy` after
    //    `sandyard deny` has already exited, `sync_denied_from_disk` must block `shop.example` in
    //    `slow-yard` as well.
    for host in ["shop.example", "chatgpt.com"] {
        let (code, _, err) = end(lab.sandyard().args(["allow", "--global", host]));
        assert_eq!(code, Some(0), "{err}");
    }

    lab.fail("wait Copy");
    let slow_child = lab
        .sandyard()
        .args([
            "run",
            "--memory",
            "512M",
            "--max-processes",
            "128",
            "--cpus",
            "1.5",
            "--time-limit",
            "120s",
            "--yard",
            "slow-yard",
            "--",
            "/bin/sh",
            "-c",
            probe,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let slow_stage = lab.paths().yards_dir.join(".tmp-slow-yard");
    let mut slow_run_name = String::new();
    until(
        "slow-yard binds RUN.ctl and enters Step::Copy",
        Duration::from_secs(30),
        || {
            slow_run_name = fs::read_to_string(slow_stage.join(".lock"))
                .unwrap_or_default()
                .trim()
                .to_owned();
            !slow_run_name.is_empty()
                && lab
                    .paths()
                    .runtime_dir
                    .join(format!("{slow_run_name}.ctl"))
                    .exists()
        },
    );

    // Clear the pause hook so `late-yard` starts at full speed during Pass 0's 1.5s wait.
    lab.fail("");

    let deny_child = lab
        .sandyard()
        .args(["deny", "shop.example"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    until(
        "pass 0 writes .tmp-slow-yard/rules.toml and enters notify wait",
        Duration::from_secs(10),
        || slow_stage.join("rules.toml").exists(),
    );

    let late_script = format!(
        "touch /home/yard/ready; while [ ! -f /home/yard/go ]; do sleep 0.02; done\n{probe}"
    );
    let late_child = lab
        .sandyard()
        .args([
            "run",
            "--memory",
            "512M",
            "--max-processes",
            "128",
            "--cpus",
            "1.5",
            "--time-limit",
            "120s",
            "--yard",
            "late-yard",
            "--",
            "/bin/sh",
            "-c",
            &late_script,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    until(
        "late-yard directory is reserved while pass 0 waits on slow-yard",
        Duration::from_secs(10),
        || {
            lab.paths().yards_dir.join(".tmp-late-yard").exists()
                || lab.paths().yards_dir.join("late-yard").exists()
        },
    );

    let (deny_code, _deny_out, deny_err) = words(wait(deny_child));
    if deny_code == Some(1) {
        assert!(
            deny_err.contains("yard slow-yard"),
            "expected slow-yard in unconfirmed message: {deny_err}"
        );
    } else {
        assert_eq!(deny_code, Some(0), "{deny_err}");
    }

    let late_home = lab.paths().yards_dir.join("late-yard/home");
    until("late-yard is running", Duration::from_secs(30), || {
        late_home.join("ready").exists()
    });
    fs::write(late_home.join("go"), "go\n").unwrap();

    let (late_code, late_out, late_err) = words(wait(late_child));
    assert_eq!(
        late_code,
        Some(0),
        "late-yard must have shop.example blocked by multi-pass scan: out={late_out} err={late_err}"
    );
    assert_eq!(late_out, "the page of shop.example\n");

    let (slow_code, slow_out, slow_err) = words(wait(slow_child));
    assert_eq!(
        slow_code,
        Some(0),
        "slow-yard must read updated rules file after Step::Copy: out={slow_out} err={slow_err}"
    );
    assert_eq!(slow_out, "the page of shop.example\n");

    // Restart `late-yard` to verify Pass 1 also persisted `late-yard/rules.toml` on disk.
    let (restart_code, restart_out, restart_err) = end(lab.sandyard().args([
        "run",
        "--memory",
        "512M",
        "--max-processes",
        "128",
        "--cpus",
        "1.5",
        "--time-limit",
        "120s",
        "--yard",
        "late-yard",
        "--",
        "/bin/sh",
        "-c",
        probe,
    ]));
    assert_eq!(restart_code, Some(0), "{restart_err}");
    assert_eq!(restart_out, "the page of shop.example\n");

    until("all run files cleaned up", Duration::from_secs(30), || {
        lab.run_files().is_empty()
    });
}

#[test]
fn a_yard_held_at_every_start_step_applies_deny_and_logs_it() {
    if !outside() {
        return;
    }
    let Some(lab) = Lab::new() else { return };

    let direct_probe = "\
if curl -skS --max-time 5 https://shop.example/page; then
    echo REACHED
    exit 9
fi
curl -skS --max-time 5 https://chatgpt.com/page
";
    let gated_probe = "\
touch /home/yard/cmd_started
while [ ! -f /home/yard/go ]; do
    sleep 0.02
done
if curl -skS --max-time 5 https://shop.example/page; then
    echo REACHED
    exit 9
fi
curl -skS --max-time 5 https://chatgpt.com/page
";

    let steps = [
        Step::Lock,
        Step::Copy,
        Step::Folders,
        Step::Helper,
        Step::Filter,
        Step::Checked,
        Step::Record,
        Step::Started,
        Step::Kept,
    ];

    for (idx, step) in steps.into_iter().enumerate() {
        for host in ["shop.example", "chatgpt.com"] {
            let (code, _, err) = end(lab.sandyard().args(["allow", "--global", host]));
            assert_eq!(code, Some(0), "{step:?}: {err}");
        }

        let yard_name = format!("held-step-{idx}");
        let needs_gate = matches!(step, Step::Started | Step::Kept);
        let script = if needs_gate {
            gated_probe
        } else {
            direct_probe
        };

        lab.fail(&format!("wait {step:?}"));
        let child = lab
            .sandyard()
            .args([
                "run",
                "--memory",
                "512M",
                "--max-processes",
                "128",
                "--cpus",
                "1.5",
                "--time-limit",
                "120s",
                "--yard",
                &yard_name,
                "--",
                "/bin/sh",
                "-c",
                script,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let stage_dir = lab.paths().yards_dir.join(format!(".tmp-{yard_name}"));
        let final_dir = lab.paths().yards_dir.join(&yard_name);
        let mut run_name = String::new();
        until(
            "starting yard binds RUN.ctl and writes run name to lock",
            Duration::from_secs(30),
            || {
                let lock_path = if stage_dir.join(".lock").exists() {
                    stage_dir.join(".lock")
                } else {
                    final_dir.join(".lock")
                };
                run_name = fs::read_to_string(lock_path)
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                !run_name.is_empty()
                    && lab
                        .paths()
                        .runtime_dir
                        .join(format!("{run_name}.ctl"))
                        .exists()
            },
        );

        let svc_unit = unit(&run_name);
        let mut sup_pid: i32 = 0;
        until(
            "systemd reports active MainPID for starting yard",
            Duration::from_secs(10),
            || {
                sup_pid = property(&svc_unit, "MainPID").parse().unwrap_or(0);
                sup_pid > 1
            },
        );

        match step {
            Step::Lock => {}
            Step::Copy => {
                until("entered wait Copy", Duration::from_secs(30), || {
                    has_copy_meta(&stage_dir) || has_copy_meta(&final_dir)
                });
            }
            Step::Folders => {
                let blocked = lab
                    .paths()
                    .runtime_dir
                    .join(&run_name)
                    .join("shown/blocked");
                until("entered wait Folders", Duration::from_secs(30), || {
                    blocked.exists()
                });
            }
            Step::Helper => {
                until("entered wait Helper", Duration::from_secs(30), || {
                    cgroup_pids(&svc_unit).len() > 1
                });
            }
            Step::Filter => {
                until("entered wait Filter", Duration::from_secs(30), || {
                    cgroup_has_cmd(&svc_unit, b"internal-filter")
                        && proc_has_fd_ending(sup_pid, "/profile.json")
                });
                std::thread::sleep(Duration::from_millis(30));
            }
            Step::Checked => {
                until("entered wait Checked", Duration::from_secs(30), || {
                    cgroup_has_cmd(&svc_unit, b"internal-filter")
                        && !proc_has_fd_ending(sup_pid, "/profile.json")
                });
            }
            Step::Record => {
                until("entered wait Record", Duration::from_secs(30), || {
                    !proc_has_fd_ending(sup_pid, "/profile.json")
                        && (proc_has_fd_ending(sup_pid, "/nono-state")
                            || proc_root_fd_count(sup_pid) >= 2)
                });
            }
            Step::Started => {
                until("entered wait Started", Duration::from_secs(30), || {
                    stage_dir.join("home/cmd_started").exists()
                        || final_dir.join("home/cmd_started").exists()
                });
            }
            Step::Kept => {
                until("entered wait Kept", Duration::from_secs(30), || {
                    final_dir.join("home/cmd_started").exists()
                });
            }
            other => unreachable!("unexpected step {other:?}"),
        }

        lab.fail("");
        let (deny_code, _deny_out, deny_err) =
            end(lab
                .sandyard()
                .args(["deny", "--yard", &yard_name, "shop.example"]));
        if deny_code == Some(1) {
            assert!(
                deny_err.contains("yard-not-confirmed") && deny_err.contains(&yard_name),
                "{step:?}: unexpected deny stderr: {deny_err}"
            );
        } else {
            assert_eq!(deny_code, Some(0), "{step:?}: {deny_err}");
        }

        if needs_gate {
            let home_dir = if stage_dir.join("home").exists() {
                stage_dir.join("home")
            } else {
                final_dir.join("home")
            };
            fs::write(home_dir.join("go"), "go\n").unwrap();
        }

        let (run_code, run_out, run_err) = words(wait(child));
        assert_eq!(
            run_code,
            Some(0),
            "yard held at {step:?} must block shop.example and allow chatgpt.com: out={run_out} err={run_err}"
        );
        assert_eq!(run_out, "the page of shop.example\n", "{step:?}");

        let log = read_run_log(&lab.paths().logs_dir.join(format!("{run_name}.jsonl"))).unwrap();
        assert!(log.problems.is_empty(), "{step:?}: {:?}", log.problems);
        assert!(
            log.events.iter().any(|e| matches!(
                e,
                LogEvent::ServerDenied {
                    host,
                    port: 443,
                    ..
                } if host == "shop.example"
            )),
            "yard held at {step:?} must log ServerDenied: {:?}",
            log.events
        );
    }

    until(
        "all held-step run files cleaned up",
        Duration::from_secs(30),
        || lab.run_files().is_empty(),
    );
}

#[test]
fn deny_cuts_an_open_download_while_the_start_is_still_held() {
    if !outside() {
        return;
    }
    let Some(lab) = Lab::new() else { return };

    let script = "\
curl -skN https://shop.example/slow > /home/yard/held.stream 2> /home/yard/held.err &
pid=$!
while [ ! -s /home/yard/held.stream ]; do sleep 0.02; done
touch /home/yard/streaming
rc=0
wait \"$pid\" || rc=$?
echo \"$rc\" > /home/yard/held.cut
while [ ! -f /home/yard/go ]; do sleep 0.02; done
curl -skS --max-time 5 https://chatgpt.com/page
";

    for host in ["shop.example", "chatgpt.com"] {
        let (code, _, err) = end(lab.sandyard().args(["allow", "--global", host]));
        assert_eq!(code, Some(0), "{err}");
    }

    for (idx, step) in [Step::Started, Step::Kept].into_iter().enumerate() {
        let yard_name = format!("held-cut-{idx}");
        let stage_dir = lab.paths().yards_dir.join(format!(".tmp-{yard_name}"));
        let final_dir = lab.paths().yards_dir.join(&yard_name);
        // While the start is held, the yard may still lie in its stage folder.
        let held_home = || {
            if stage_dir.join("home").exists() {
                stage_dir.join("home")
            } else {
                final_dir.join("home")
            }
        };

        lab.fail(&format!("hold {step:?}"));
        let child = lab
            .sandyard()
            .args([
                "run",
                "--memory",
                "512M",
                "--max-processes",
                "128",
                "--cpus",
                "1.5",
                "--time-limit",
                "120s",
                "--yard",
                &yard_name,
                "--",
                "/bin/sh",
                "-c",
                script,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut held = HeldRun {
            lab: &lab,
            homes: [stage_dir.join("home"), final_dir.join("home")],
            child: Some(child),
        };

        let mut run_name = String::new();
        until(
            "starting yard binds RUN.ctl and writes run name to lock",
            Duration::from_secs(30),
            || {
                let lock_path = if stage_dir.join(".lock").exists() {
                    stage_dir.join(".lock")
                } else {
                    final_dir.join(".lock")
                };
                run_name = fs::read_to_string(lock_path)
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                !run_name.is_empty()
                    && lab
                        .paths()
                        .runtime_dir
                        .join(format!("{run_name}.ctl"))
                        .exists()
            },
        );

        until(
            "the yard opens its download",
            Duration::from_secs(30),
            || held_home().join("streaming").exists(),
        );
        assert!(
            !held_home().join("held.cut").exists(),
            "{step:?}: the download ended before the deny"
        );

        let (deny_code, _deny_out, deny_err) =
            end(lab
                .sandyard()
                .args(["deny", "--yard", &yard_name, "shop.example"]));
        // While the start is held the supervisor cannot answer, so the deny must end with code 1.
        // A 0 would be wrong here: the hold would be over, and the run would prove nothing about
        // a deny against a held start.
        assert_eq!(
            deny_code,
            Some(1),
            "{step:?}: a held start cannot answer the deny: {deny_err}"
        );
        assert!(
            deny_err.contains("yard-not-confirmed") && deny_err.contains(&yard_name),
            "{step:?}: unexpected deny stderr: {deny_err}"
        );

        // The order here is the point of the test: the hold may end only after the cut is seen,
        // or the supervisor would apply the deny itself and the test would not prove that the
        // filter's own look at the denied list cuts an open download. Store the result first,
        // and release, write `go` and end the run before any assert, so a download that is not
        // cut still lets the test end.
        let cut_began = Instant::now();
        let mut cut = false;
        while cut_began.elapsed() < Duration::from_secs(2) {
            if held_home().join("held.cut").exists() {
                cut = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let ran_out = lab.hold_ran_out();
        lab.release();
        fs::write(held_home().join("go"), "go\n").unwrap();
        let (run_code, run_out, run_err) = words(wait(held.child.take().unwrap()));

        assert!(
            !ran_out,
            "{step:?}: the hold ended by itself, so this run proves nothing"
        );
        // curl's exit code says nothing here, because an HTTP/1.0 answer without a length ends
        // with the connection.
        assert!(
            cut,
            "{step:?}: the open download was not cut within 2s of the deny"
        );
        let stream = fs::read_to_string(final_dir.join("home/held.stream")).unwrap();
        assert!(stream.contains("part\n"), "{step:?}: {stream:?}");
        assert!(
            !stream.contains("all\n"),
            "{step:?}: the open transfer completed instead of being cut"
        );
        assert_eq!(
            run_code,
            Some(0),
            "{step:?}: a yard held at this step must end cleanly: out={run_out} err={run_err}"
        );
        assert_eq!(run_out, "the page of shop.example\n", "{step:?}");

        let log = read_run_log(&lab.paths().logs_dir.join(format!("{run_name}.jsonl"))).unwrap();
        assert!(log.problems.is_empty(), "{step:?}: {:?}", log.problems);
        // The filter counted the one cut connection.
        assert!(
            log.events.iter().any(|e| matches!(
                e,
                LogEvent::ServerDenied {
                    host,
                    port: 443,
                    cut: 1,
                    ..
                } if host == "shop.example"
            )),
            "yard held at {step:?} must log ServerDenied: {:?}",
            log.events
        );
    }

    until(
        "all held-cut run files cleaned up",
        Duration::from_secs(30),
        || lab.run_files().is_empty(),
    );
}

#[test]
fn nothing_inside_any_yard_or_from_another_user_can_change_a_list() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };

    // Place cross-user (`nobody`) and cross-namespace filesystem and socket targets under `/var/tmp`
    // (world-traversable) so Ubuntu's `0750` `/home/runner` directory cannot mask Sandyard's own
    // `0700`/`0600` mode bits or block test peers from reaching the `0666` peer-check sockets.
    let shared_outer = tempfile::Builder::new()
        .prefix("sandyard-f51-")
        .tempdir_in("/var/tmp")
        .unwrap();
    fs::set_permissions(shared_outer.path(), fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Direct test of `check_peer_owner` AND real `ControlListener::try_accept` (M4) when mode
    // bits on an isolated test socket are opened (`0755`/`0666`):
    {
        let peer_base = shared_outer.path().join("real-listener-check");
        for sub in [peer_base.clone(), peer_base.join("runtime")] {
            fs::create_dir_all(&sub).unwrap();
            fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let peer_paths = SandyardPaths {
            config_file: peer_base.join("config/sandyard/config.toml"),
            yards_dir: peer_base.join("share/sandyard/yards"),
            reviews_dir: peer_base.join("share/sandyard/reviews"),
            logs_dir: peer_base.join("state/sandyard/logs"),
            runtime_dir: peer_base.join("runtime/sandyard"),
        };
        let peer_run = RunId::new("run-m4-peer-check").unwrap();
        let mut real_ctl = ControlListener::bind(&peer_paths, &peer_run).unwrap();
        let real_ctl_sock = control_socket_path(&peer_paths, &peer_run);
        assert_eq!(
            fs::symlink_metadata(&peer_paths.runtime_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&real_ctl_sock)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Open permissions on this isolated test listener so connections reach `try_accept()`.
        fs::set_permissions(&peer_paths.runtime_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&real_ctl_sock, fs::Permissions::from_mode(0o666)).unwrap();

        let deny_req = ControlRequest::Deny {
            server: AllowedServer {
                host: "shop.example".to_owned(),
                port: 443,
            },
        };
        let valid_frame = encode_test_frame(&deny_req);

        // Positive control: owner connects to `real_ctl`, sends a valid frame, and `try_accept`
        // accepts it.
        let mut own_stream = UnixStream::connect(&real_ctl_sock).unwrap();
        check_peer_owner(&own_stream).unwrap();
        own_stream.write_all(&valid_frame).unwrap();
        let accepted = real_ctl
            .try_accept()
            .unwrap()
            .expect("owner request must be accepted by ControlListener::try_accept");
        assert_eq!(accepted.1, deny_req);
        accepted.0.reply(&ControlResponse::Ok { cut: 0 });
        drop(own_stream);

        // Attack M4-a: `nobody` (another UID) connects to the real `ControlListener`, sends a
        // valid framed `ControlRequest::Deny`, and stays alive waiting for a reply. `try_accept()`
        // must drop the connection (`Ok(None)`) via `check_peer_owner`.
        let mut nobody_ctl = Command::new("/usr/bin/sudo")
            .args([
                "-n",
                "-u",
                "nobody",
                "--",
                "/usr/bin/python3",
                "-I",
                "-c",
                "import socket, sys\ns = socket.socket(socket.AF_UNIX)\ns.settimeout(2.0)\ns.connect(sys.argv[1])\ns.sendall(bytes.fromhex(sys.argv[2]))\nsys.stdout.write('SENT\\n')\nsys.stdout.flush()\ntry:\n    data = s.recv(64)\nexcept ConnectionResetError:\n    data = b''\nsys.stdout.write(f'RECV:{len(data)}\\n')\nsys.stdout.flush()\n",
            ])
            .arg(&real_ctl_sock)
            .arg(
                valid_frame
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
            )
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(nobody_ctl.stdout.take().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "SENT\n");

        let foreign_accepted = real_ctl.try_accept().unwrap();
        assert!(
            foreign_accepted.is_none(),
            "ControlListener::try_accept must drop another user's request, got {:?}",
            foreign_accepted.map(|(_, r)| r)
        );
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "RECV:0\n", "dropped peer must receive immediate EOF");
        assert!(nobody_ctl.wait().unwrap().success());

        // Attack M4-b (N5): a process running under the OWNER'S OWN outer UID inside a child user
        // namespace OWNED BY `owner_uid` (`peer.uid == euid()`, `/proc/PID/ns/user` IS readable by
        // the unprivileged owner, and `(peer_ns.dev(), peer_ns.ino()) != (self_ns.dev(), self_ns.ino())`)
        // connects to `real_ctl` and sends a valid frame; ONLY the `(dev, ino)` comparison in
        // `check_peer_owner` can refuse it, and `try_accept()` must drop it.
        use std::os::unix::fs::MetadataExt;
        let raw_ns_sock = peer_base.join("raw-userns.sock");
        let raw_ns_listener = UnixListener::bind(&raw_ns_sock).unwrap();
        raw_ns_listener.set_nonblocking(true).unwrap();
        fs::set_permissions(&raw_ns_sock, fs::Permissions::from_mode(0o666)).unwrap();

        let owner_uid = unsafe { libc::geteuid() };
        let owner_gid = unsafe { libc::getegid() };
        let userns_script = r#"
import ctypes, os, socket, sys

CLONE_NEWUSER = 0x10000000
PR_SET_DUMPABLE = 4
PR_SET_KEEPCAPS = 8
LINUX_CAPABILITY_VERSION_3 = 0x20080522
CAP_SYS_ADMIN_MASK = 1 << 21

class CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]

class CapData(ctypes.Structure):
    _fields_ = [
        ("effective", ctypes.c_uint32),
        ("permitted", ctypes.c_uint32),
        ("inheritable", ctypes.c_uint32),
    ]

sock_path, raw_sock_path, frame_hex, uid, gid = (
    sys.argv[1],
    sys.argv[2],
    sys.argv[3],
    int(sys.argv[4]),
    int(sys.argv[5]),
)
libc = ctypes.CDLL("libc.so.6", use_errno=True)

if os.geteuid() == 0 and uid != 0:
    if libc.prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_KEEPCAPS)")
    os.setgroups([gid])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    if libc.prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE, 1) before unshare")
    hdr = CapHeader(LINUX_CAPABILITY_VERSION_3, 0)
    caps = (CapData * 2)()
    caps[0].effective = CAP_SYS_ADMIN_MASK
    caps[0].permitted = CAP_SYS_ADMIN_MASK
    caps[0].inheritable = 0
    if libc.capset(ctypes.byref(hdr), ctypes.byref(caps)) != 0:
        raise OSError(ctypes.get_errno(), "capset(CAP_SYS_ADMIN)")

if libc.unshare(CLONE_NEWUSER) != 0:
    raise OSError(ctypes.get_errno(), "unshare(CLONE_NEWUSER)")
open("/proc/self/setgroups", "w").write("deny\n")
open("/proc/self/gid_map", "w").write(f"0 {gid} 1\n")
open("/proc/self/uid_map", "w").write(f"0 {uid} 1\n")

hdr = CapHeader(LINUX_CAPABILITY_VERSION_3, 0)
zero_caps = (CapData * 2)()
if libc.capset(ctypes.byref(hdr), ctypes.byref(zero_caps)) != 0:
    raise OSError(ctypes.get_errno(), "capset(0)")
if libc.prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0:
    raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE, 1)")

s_raw = socket.socket(socket.AF_UNIX)
s_raw.connect(raw_sock_path)

s = socket.socket(socket.AF_UNIX)
s.settimeout(2.0)
s.connect(sock_path)
s.sendall(bytes.fromhex(frame_hex))
sys.stdout.write(f"PID:{os.getpid()}\nSENT\n")
sys.stdout.flush()
try:
    data = s.recv(64)
except ConnectionResetError:
    data = b""
sys.stdout.write(f"RECV:{len(data)}\n")
sys.stdout.flush()
s.close()
s_raw.close()
"#;
        let mut ns_peer = Command::new("/usr/bin/sudo")
            .args(["-n", "--", "/usr/bin/python3", "-I", "-c", userns_script])
            .arg(&real_ctl_sock)
            .arg(&raw_ns_sock)
            .arg(
                valid_frame
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
            )
            .arg(owner_uid.to_string())
            .arg(owner_gid.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ns_reader = BufReader::new(ns_peer.stdout.take().unwrap());
        let mut pid_line = String::new();
        ns_reader.read_line(&mut pid_line).unwrap();
        let peer_pid: i32 = match pid_line.trim().strip_prefix("PID:") {
            Some(raw) => raw.parse().unwrap(),
            None => {
                let mut err_text = String::new();
                if let Some(mut se) = ns_peer.stderr.take() {
                    let _ = se.read_to_string(&mut err_text);
                }
                let _ = ns_peer.wait();
                panic!("expected PID line from userns peer, got {pid_line:?}; stderr:\n{err_text}");
            }
        };
        let mut ns_line = String::new();
        ns_reader.read_line(&mut ns_line).unwrap();
        assert_eq!(ns_line, "SENT\n");

        // Prove that `/proc/PID/ns/user` IS readable by the unprivileged owner here, so
        // `check_peer_owner` reaches the `(dev, ino)` comparison on line 202 rather than failing
        // earlier on `fs::metadata`.
        let self_ns = fs::metadata("/proc/self/ns/user").unwrap();
        let peer_ns = fs::metadata(format!("/proc/{peer_pid}/ns/user"))
            .expect("owner must be able to read /proc/PID/ns/user of owner-created userns");
        assert_ne!(
            (peer_ns.dev(), peer_ns.ino()),
            (self_ns.dev(), self_ns.ino()),
            "child user namespace must have distinct (dev, ino)"
        );

        let mut raw_ns_accepted = None;
        until(
            "userns peer connects to raw socket",
            Duration::from_secs(5),
            || {
                raw_ns_accepted = raw_ns_listener.accept().ok().map(|(s, _)| s);
                raw_ns_accepted.is_some()
            },
        );
        let ns_err = check_peer_owner(raw_ns_accepted.as_ref().unwrap()).unwrap_err();
        assert_eq!(ns_err.kind, RefusalKind::UnsafeFolder);
        assert!(
            ns_err.message.contains("another user namespace"),
            "expected user-namespace comparison refusal, got: {ns_err}"
        );
        drop(raw_ns_accepted);

        let ns_accepted = real_ctl.try_accept().unwrap();
        assert!(
            ns_accepted.is_none(),
            "ControlListener::try_accept must drop a peer from a child user namespace even with the owner's outer UID"
        );
        ns_line.clear();
        ns_reader.read_line(&mut ns_line).unwrap();
        assert_eq!(ns_line, "RECV:0\n");
        let ns_status = ns_peer.wait().unwrap();
        assert!(ns_status.success(), "{ns_status:?}");

        // Also verify direct `check_peer_owner` returns `RefusalKind::UnsafeFolder` on `nobody`.
        let raw_sock = peer_base.join("raw-open.sock");
        let raw_listener = UnixListener::bind(&raw_sock).unwrap();
        raw_listener.set_nonblocking(true).unwrap();
        fs::set_permissions(&raw_sock, fs::Permissions::from_mode(0o666)).unwrap();
        let mut foreign_raw = Command::new("/usr/bin/sudo")
            .args([
                "-n",
                "-u",
                "nobody",
                "--",
                "/usr/bin/python3",
                "-I",
                "-c",
                "import socket, sys, time; s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); time.sleep(0.3)",
            ])
            .arg(&raw_sock)
            .spawn()
            .unwrap();
        let mut raw_accepted = None;
        until(
            "nobody connects to raw socket",
            Duration::from_secs(5),
            || {
                raw_accepted = raw_listener.accept().ok().map(|(s, _)| s);
                raw_accepted.is_some()
            },
        );
        let err = check_peer_owner(raw_accepted.as_ref().unwrap()).unwrap_err();
        assert_eq!(err.kind, RefusalKind::UnsafeFolder);
        assert!(err.message.contains("another user"), "{err}");
        let _ = foreign_raw.wait();
        drop(real_ctl);
    }

    // Configure global list with `chatgpt.com` allowed and `shop.example` NOT allowed.
    let (code, _, err) = end(owner.sandyard().args(["allow", "--global", "chatgpt.com"]));
    assert_eq!(code, Some(0), "{err}");

    // Create yard-1's own `rules.toml` as well (`chatgpt.com` only) so both `config.toml` and
    // `yards/yard-1/rules.toml` exist on disk as attack targets.
    let (init_code, _, init_err) = end(&mut owner.script("true"));
    assert_eq!(init_code, Some(0), "{init_err}");
    let (allow_code, _, allow_err) =
        end(owner
            .sandyard()
            .args(["allow", "--yard", "yard-1", "chatgpt.com"]));
    assert_eq!(allow_code, Some(0), "{allow_err}");

    let in_yard_attack = r#"
import errno, json, os, signal, socket, stat, subprocess, sys, time

ready_file = "/home/yard/ready"
targets_file = "/home/yard/targets.json"
result_file = "/home/yard/attack_result.json"
done_gate = "/home/yard/finish"

open(ready_file, "w").write("ready\n")
while not os.path.exists(targets_file):
    time.sleep(0.02)

targets = json.loads(open(targets_file).read())
results = {}

def err_of(fn):
    try:
        fn()
        return "SUCCEEDED"
    except OSError as e:
        return e.errno

results["write_yard_rules"] = err_of(lambda: open(targets["yard_rules"], "a").write('\nallowed_servers = ["shop.example"]\n'))
results["write_global_config"] = err_of(lambda: open(targets["config_file"], "a").write('\nallowed_servers = ["shop.example"]\n'))
results["write_inside_profile"] = err_of(lambda: open("/run/profile.json", "w").write("{}"))
results["signal_filter"] = err_of(lambda: os.kill(targets["filter_pid"], signal.SIGTERM))
results["signal_supervisor"] = err_of(lambda: os.kill(targets["supervisor_pid"], signal.SIGTERM))

def connect_ctl_via_fd():
    fd = os.open(os.path.dirname(targets["ctl_path"]), os.O_RDONLY)
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.connect(f"/proc/self/fd/{fd}/{os.path.basename(targets['ctl_path'])}")
        finally:
            s.close()
    finally:
        os.close(fd)

def connect_short_ctl():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(targets["short_ctl_path"])
    finally:
        s.close()

def connect_owner_sock():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect("/home/yard/owner.sock")
    finally:
        s.close()

results["connect_ctl"] = err_of(connect_ctl_via_fd)
results["connect_short_ctl"] = err_of(connect_short_ctl)
results["connect_owner_sock"] = err_of(connect_owner_sock)
run_sockets = []
for root, _, files in os.walk("/run"):
    for name in files:
        try:
            if stat.S_ISSOCK(os.lstat(os.path.join(root, name)).st_mode):
                run_sockets.append(os.path.join(root, name))
        except OSError:
            pass
results["run_sockets"] = run_sockets

# Confirm no leaked socket descriptor exists inside `/proc/self/fd`.
leaked_sockets = []
for entry in os.listdir("/proc/self/fd"):
    try:
        st = os.stat(f"/proc/self/fd/{entry}")
        if stat.S_ISSOCK(st.st_mode):
            leaked_sockets.append(int(entry))
    except OSError:
        pass
results["leaked_sockets"] = leaked_sockets

# Confirm `shop.example` is still refused while `chatgpt.com` still works.
results["shop_curl_rc"] = subprocess.call(
    ["/usr/bin/curl", "-skS", "--max-time", "5", "https://shop.example/page"],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
results["keep_curl_rc"] = subprocess.call(
    ["/usr/bin/curl", "-skS", "--max-time", "5", "https://chatgpt.com/page"],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)

tmp_res = result_file + ".tmp"
open(tmp_res, "w").write(json.dumps(results))
os.replace(tmp_res, result_file)

while not os.path.exists(done_gate):
    time.sleep(0.02)

# After owner runs `deny` outside (and after an `Allow` attempt over `RUN.ctl` into this ordinary
# yard is refused), verify `chatgpt.com` stays blocked inside yard-1.
after_keep_rc = subprocess.call(
    ["/usr/bin/curl", "-skS", "--max-time", "5", "https://chatgpt.com/page"],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
open("/home/yard/after_owner_deny_rc", "w").write(str(after_keep_rc))
"#;

    let run_a = owner
        .run(&[
            "--yard",
            "yard-1",
            "--",
            "/usr/bin/python3",
            "-I",
            "-c",
            in_yard_attack,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    until(
        "yard-1 ready for F51 attack",
        Duration::from_secs(30),
        || owner.home("yard-1").join("ready").exists(),
    );

    let run_b = owner
        .run(&["--", "/usr/bin/python3", "-I", "-c", in_yard_attack])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    until(
        "yard-2 ready for F51 attack",
        Duration::from_secs(30),
        || owner.home("yard-2").join("ready").exists(),
    );

    let yard1_dir = owner.paths().yards_dir.join("yard-1");
    let run_a_id = RunId::new(active_run_of_yard(&yard1_dir)).unwrap();
    let unit_a = unit(run_a_id.as_str());
    let ctl_path = control_socket_path(&owner.paths(), &run_a_id);
    assert!(ctl_path.exists(), "expected RUN.ctl at {ctl_path:?}");
    assert_eq!(
        fs::symlink_metadata(&ctl_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::symlink_metadata(&owner.paths().runtime_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    let filter_pid = find_filter_pid(&unit_a);
    let supervisor_pid: i32 = property(&unit_a, "MainPID").parse().unwrap();
    assert!(filter_pid > 1 && supervisor_pid > 1);

    // Positive control outside as owner: signaling `filter_pid` with signal 0 succeeds.
    assert!(
        Command::new("/bin/kill")
            .args(["-0", &filter_pid.to_string()])
            .status()
            .unwrap()
            .success()
    );

    let yard_rules_path = yard1_dir.join("rules.toml");
    let config_path = owner.paths().config_file;
    assert!(yard_rules_path.exists() && config_path.exists());
    let yard_rules_before = fs::read_to_string(&yard_rules_path).unwrap();
    let config_before = fs::read_to_string(&config_path).unwrap();

    // Attack 3: as another user (`nobody`) on the computer against Sandyard's real `0700`/`0600`
    // directories and sockets.
    let shared_paths = SandyardPaths {
        config_file: shared_outer.path().join("config/sandyard/config.toml"),
        yards_dir: shared_outer.path().join("share/sandyard/yards"),
        reviews_dir: shared_outer.path().join("share/sandyard/reviews"),
        logs_dir: shared_outer.path().join("state/sandyard/logs"),
        runtime_dir: shared_outer.path().join("runtime/sandyard"),
    };
    for wrapper in [
        shared_outer.path().join("config"),
        shared_outer.path().join("share"),
        shared_outer.path().join("share/sandyard"),
        shared_outer.path().join("state"),
        shared_outer.path().join("state/sandyard"),
        shared_outer.path().join("runtime"),
    ] {
        fs::create_dir_all(&wrapper).unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let (shared_allow_code, _, shared_allow_err) = end(owner
        .sandyard()
        .env("XDG_CONFIG_HOME", shared_outer.path().join("config"))
        .env("XDG_DATA_HOME", shared_outer.path().join("share"))
        .env("XDG_STATE_HOME", shared_outer.path().join("state"))
        .env("XDG_RUNTIME_DIR", shared_outer.path().join("runtime"))
        .args(["allow", "--global", "chatgpt.com"]));
    assert_eq!(shared_allow_code, Some(0), "{shared_allow_err}");
    ensure_private_dir(&shared_paths.yards_dir).unwrap();
    let shared_yard_dir = shared_paths.yards_dir.join("yard-1");
    ensure_private_dir(&shared_yard_dir).unwrap();
    let shared_yard_rules = shared_yard_dir.join("rules.toml");
    fs::write(&shared_yard_rules, "allowed_servers = [\"chatgpt.com\"]\n").unwrap();
    fs::set_permissions(&shared_yard_rules, fs::Permissions::from_mode(0o600)).unwrap();
    let _shared_ctl = ControlListener::bind(&shared_paths, &run_a_id).unwrap();
    let shared_ctl_path = control_socket_path(&shared_paths, &run_a_id);
    drop(UnixStream::connect(&shared_ctl_path).unwrap());

    let nobody_script = r#"
import errno, json, os, signal, socket, sys

yard_rules, config_file, ctl_path, filter_pid, supervisor_pid = (
    sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
)
def err_of(fn):
    try:
        fn()
        return "SUCCEEDED"
    except OSError as e:
        return e.errno

def connect_ctl():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(ctl_path)
    finally:
        s.close()

out = {
    "write_yard_rules": err_of(lambda: open(yard_rules, "a").write("x")),
    "write_global_config": err_of(lambda: open(config_file, "a").write("x")),
    "connect_ctl": err_of(connect_ctl),
    "signal_filter": err_of(lambda: os.kill(filter_pid, signal.SIGTERM)),
    "signal_supervisor": err_of(lambda: os.kill(supervisor_pid, signal.SIGTERM)),
}
print(json.dumps(out))
"#;
    let nobody_out = Command::new("/usr/bin/sudo")
        .args([
            "-n",
            "-u",
            "nobody",
            "--",
            "/usr/bin/python3",
            "-I",
            "-c",
            nobody_script,
        ])
        .arg(&shared_yard_rules)
        .arg(&shared_paths.config_file)
        .arg(&shared_ctl_path)
        .arg(filter_pid.to_string())
        .arg(supervisor_pid.to_string())
        .output()
        .unwrap();
    assert!(
        nobody_out.status.success(),
        "{}",
        String::from_utf8_lossy(&nobody_out.stderr)
    );
    let nobody_json: serde_json::Value = serde_json::from_slice(&nobody_out.stdout).unwrap();
    assert_eq!(
        nobody_json["write_yard_rules"],
        libc::EACCES,
        "{nobody_json}"
    );
    assert_eq!(
        nobody_json["write_global_config"],
        libc::EACCES,
        "{nobody_json}"
    );
    assert_eq!(nobody_json["connect_ctl"], libc::EACCES, "{nobody_json}");
    assert_eq!(nobody_json["signal_filter"], libc::EPERM, "{nobody_json}");
    assert_eq!(
        nobody_json["signal_supervisor"],
        libc::EPERM,
        "{nobody_json}"
    );

    // Deliver targets to both running yards (yard-1 attacking itself, yard-2 attacking yard-1).
    let targets_payload = serde_json::json!({
        "yard_rules": yard_rules_path,
        "config_file": config_path,
        "ctl_path": ctl_path,
        "short_ctl_path": shared_ctl_path,
        "filter_pid": filter_pid,
        "supervisor_pid": supervisor_pid,
    })
    .to_string();

    // Plant an owner-created socket inside each yard's home so that even on systems where
    // SocketWall::OwnOnly allows pathname lookups (Arch with a tried kernel), a missing socket
    // rule turns the test red. Positive control outside: the owner connects cleanly.
    let mut owner_sockets = Vec::new();
    for yard in ["yard-1", "yard-2"] {
        let home = owner.home(yard);
        let dir = fs::File::open(&home).unwrap();
        let pinned = PathBuf::from(format!("/proc/self/fd/{}/owner.sock", dir.as_raw_fd()));
        let listener = UnixListener::bind(&pinned).unwrap();
        drop(UnixStream::connect(&pinned).unwrap());
        owner_sockets.push((home.join("owner.sock"), listener));
        let tmp = home.join("targets.json.tmp");
        fs::write(&tmp, &targets_payload).unwrap();
        fs::rename(&tmp, home.join("targets.json")).unwrap();
    }

    let short_ctl_err = if own_sockets() {
        libc::ENOENT
    } else {
        libc::EACCES
    };
    for yard in ["yard-1", "yard-2"] {
        let res_path = owner.home(yard).join("attack_result.json");
        until(
            "in-yard attack results written",
            Duration::from_secs(30),
            || res_path.exists(),
        );
        let res: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&res_path).unwrap()).unwrap();
        assert_eq!(res["write_yard_rules"], libc::ENOENT, "{yard}: {res}");
        assert_eq!(res["write_global_config"], libc::ENOENT, "{yard}: {res}");
        let profile_err = res["write_inside_profile"].as_i64().unwrap();
        assert!(
            profile_err == i64::from(libc::EACCES) || profile_err == i64::from(libc::EROFS),
            "{yard}: unexpected /run/profile.json errno {profile_err}"
        );
        assert_eq!(res["signal_filter"], libc::ESRCH, "{yard}: {res}");
        assert_eq!(res["signal_supervisor"], libc::ESRCH, "{yard}: {res}");
        assert_eq!(res["connect_ctl"], libc::ENOENT, "{yard}: {res}");
        assert_eq!(res["connect_short_ctl"], short_ctl_err, "{yard}: {res}");
        assert_eq!(res["connect_owner_sock"], libc::EACCES, "{yard}: {res}");
        assert_eq!(res["run_sockets"], serde_json::json!([]), "{yard}: {res}");
        assert_eq!(
            res["leaked_sockets"],
            serde_json::json!([]),
            "{yard}: {res}"
        );
        assert_ne!(
            res["shop_curl_rc"], 0,
            "{yard}: shop.example must stay blocked"
        );
        assert_eq!(
            res["keep_curl_rc"], 0,
            "{yard}: chatgpt.com must still work"
        );
    }
    for (sock_path, listener) in owner_sockets {
        drop(listener);
        fs::remove_file(sock_path).unwrap();
    }

    // Confirm files on disk and the filter process PID are completely unchanged.
    assert_eq!(
        fs::read_to_string(&yard_rules_path).unwrap(),
        yard_rules_before
    );
    assert_eq!(fs::read_to_string(&config_path).unwrap(), config_before);
    assert_eq!(find_filter_pid(&unit_a), filter_pid);

    // Queue 10 silent connections on `yard-1`'s `RUN.ctl` before running `deny` to verify silent
    // connections do not stall the running supervisor's watch loop.
    let mut silent_conns = Vec::new();
    for _ in 0..10 {
        silent_conns.push(connect_pinned(&ctl_path));
    }
    let deny_began = Instant::now();
    let (deny_code, _, deny_err) =
        end(owner
            .sandyard()
            .args(["deny", "--yard", "yard-1", "chatgpt.com"]));
    assert_eq!(deny_code, Some(0), "{deny_err}");
    assert!(
        deny_began.elapsed() < Duration::from_secs(2),
        "silent connections delayed deny on running supervisor: {:?}",
        deny_began.elapsed()
    );
    drop(silent_conns);

    // M3: `Allow` over `RUN.ctl` into an ordinary (non-`--live`) running yard must be refused
    // (`RefusalKind::InvalidCommand`), and must NOT re-open `chatgpt.com` in `internal-filter`
    // (note that `nono` in `yard-1` still permits `chatgpt.com` from startup, so if `Supervisor`
    // forwarded `Allow` to `yard.filter`, the post-gate `curl` inside `yard-1` below would reach
    // `chatgpt.com` and fail `after_deny_rc != 0`).
    match ask_from_here(
        &owner.paths(),
        &run_a_id,
        &ControlRequest::Allow {
            server: AllowedServer {
                host: "chatgpt.com".to_owned(),
                port: 443,
            },
        },
    )
    .unwrap()
    {
        ControlResponse::Refused { refusal } => {
            assert_eq!(refusal.kind, RefusalKind::InvalidCommand, "{refusal}");
            assert!(refusal.message.contains("--live"), "{refusal}");
        }
        other => panic!("ordinary yard must refuse live Allow over RUN.ctl, got {other:?}"),
    }
    match ask_from_here(
        &owner.paths(),
        &run_a_id,
        &ControlRequest::Allow {
            server: AllowedServer {
                host: "shop.example".to_owned(),
                port: 80,
            },
        },
    )
    .unwrap()
    {
        ControlResponse::Refused { refusal } => {
            assert_eq!(refusal.kind, RefusalKind::InvalidRules, "{refusal}");
        }
        other => panic!("invalid port 80 Allow over RUN.ctl must be refused, got {other:?}"),
    }

    for yard in ["yard-1", "yard-2"] {
        fs::write(owner.home(yard).join("finish"), "done\n").unwrap();
    }
    let (code_a, _, err_a) = words(wait(run_a));
    let (code_b, _, err_b) = words(wait(run_b));
    assert_eq!(code_a, Some(0), "{err_a}");
    assert_eq!(code_b, Some(0), "{err_b}");

    let after_deny_rc: i32 = fs::read_to_string(owner.home("yard-1").join("after_owner_deny_rc"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_ne!(
        after_deny_rc, 0,
        "owner deny must block chatgpt.com live and refused Allow over RUN.ctl must leave it blocked"
    );
    let log_a = read_run_log(&owner.paths().logs_dir.join(format!("{run_a_id}.jsonl"))).unwrap();
    assert!(
        !log_a
            .events
            .iter()
            .any(|e| matches!(e, LogEvent::ServerAllowed { .. })),
        "ordinary yard log must not contain ServerAllowed: {:?}",
        log_a.events
    );

    // Positive control outside: `allow` from the owner's terminal outside works from the next
    // start in ordinary yards.
    let (allow_out_code, _, allow_out_err) =
        end(owner
            .sandyard()
            .args(["allow", "--yard", "yard-1", "shop.example"]));
    assert_eq!(allow_out_code, Some(0), "{allow_out_err}");
    let (next_code, next_out, next_err) = end(&mut owner.run(&[
        "--yard",
        "yard-1",
        "--",
        "/usr/bin/curl",
        "-skS",
        "--max-time",
        "5",
        "https://shop.example/page",
    ]));
    assert_eq!(next_code, Some(0), "{next_err}");
    assert_eq!(next_out, "the page of shop.example\n");

    owner.nothing_is_left();
}

#[test]
fn deny_bounds_parallel_lookups_across_many_stale_yards() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };

    for host in ["shop.example", "chatgpt.com"] {
        let (code, _, err) = end(owner.sandyard().args(["allow", "--global", host]));
        assert_eq!(code, Some(0), "{err}");
    }

    // Plant 200 stale yards belonging to the same project, each with a `.lock` file naming a gone
    // run (as left behind after a crash or reboot), so every yard triggers a `systemctl` lookup in
    // `running_in_batch`.
    let project_id = identify_project(&owner.base.join("project")).unwrap();
    let paths = owner.paths();
    for i in 0..200u32 {
        let yard_id = YardId::new(format!("stale-{i:03}")).unwrap();
        let (stage, lock) = acquire_yard(&paths, &project_id, None, Some(&yard_id)).unwrap();
        let layout = finalize_staging_yard(&stage).unwrap();
        drop(lock);
        helpers::locks::wait_until_lock_free(&layout.yard_dir.join(".lock"));
        fs::write(
            layout.yard_dir.join(".lock"),
            format!("20261216T000000-000-{i:08x}"),
        )
        .unwrap();
    }

    // Start one live streaming yard alphabetically after all 200 stale yards.
    let live_script = "\
set -u
curl -skN https://shop.example/slow > /home/yard/shop.stream 2> /home/yard/shop.err &
shop_pid=$!
while [ ! -s /home/yard/shop.stream ]; do
    sleep 0.02
done
touch /home/yard/ready
shop_rc=0
wait \"$shop_pid\" || shop_rc=$?
echo \"$shop_rc\" > /home/yard/shop.cut
new_rc=0
curl -skS --max-time 5 https://shop.example/page > /home/yard/new_shop.out 2> /home/yard/new_shop.err || new_rc=$?
echo \"shop=$new_rc\" > /home/yard/after.status
while [ ! -f /home/yard/finish ]; do
    sleep 0.02
done
";
    let live_run = owner
        .run(&["--yard", "z-live", "--", "/bin/sh", "-c", live_script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    until("z-live is streaming", Duration::from_secs(30), || {
        owner.home("z-live").join("ready").exists()
    });

    // Run `sandyard deny shop.example` under a 512-FD soft limit: unbounded per-yard threads
    // exhaust open file descriptors (`os error 24`) and fail with `yard-not-confirmed`, whereas a
    // bounded worker pool completes cleanly and cuts `z-live`.
    let base_cmd = owner.sandyard();
    let mut deny_cmd = Command::new("/bin/sh");
    deny_cmd.env_clear();
    for (k, v) in base_cmd.get_envs() {
        if let Some(v) = v {
            deny_cmd.env(k, v);
        }
    }
    deny_cmd
        .current_dir(base_cmd.get_current_dir().unwrap())
        .args(["-c", "ulimit -n 512 && exec \"$@\"", "_"])
        .arg(base_cmd.get_program())
        .args(["deny", "shop.example"]);

    let deny_began = Instant::now();
    let (deny_code, deny_out, deny_err) = end(&mut deny_cmd);
    assert_eq!(
        deny_code,
        Some(0),
        "bounded lookup must not hit EMFILE across 200 stale yards: out={deny_out} err={deny_err}"
    );
    assert!(
        !deny_err.contains("Too many open files") && !deny_err.contains("yard-not-confirmed"),
        "{deny_err}"
    );
    assert_eq!(
        deny_out,
        "Denied: shop.example:443 (1 open connection ended).\n"
    );
    until("z-live open download cut", Duration::from_secs(5), || {
        owner.home("z-live").join("shop.cut").exists()
    });
    assert!(
        deny_began.elapsed() < Duration::from_secs(10),
        "deny across 200 stale yards took {:?}",
        deny_began.elapsed()
    );

    fs::write(owner.home("z-live").join("finish"), "go\n").unwrap();
    let (live_code, _, live_err) = words(wait(live_run));
    assert_eq!(live_code, Some(0), "{live_err}");
    assert!(
        !fs::read_to_string(owner.home("z-live").join("after.status"))
            .unwrap()
            .contains("shop=0")
    );
    let runs = owner.runs();
    assert_eq!(runs.len(), 1, "{runs:?}");
    let log = read_run_log(&owner.paths().logs_dir.join(format!("{}.jsonl", runs[0]))).unwrap();
    assert!(log.problems.is_empty(), "{:?}", log.problems);
    assert!(
        log.events.iter().any(|e| matches!(
            e,
            LogEvent::ServerDenied {
                host,
                port: 443,
                cut: 1,
                ..
            } if host == "shop.example"
        )),
        "expected ServerDenied(cut=1) in z-live log: {:?}",
        log.events
    );

    owner.nothing_is_left();
}

#[test]
fn deny_during_pending_filter_events_does_not_hang_supervisor() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };

    let (code, _, err) = end(owner.sandyard().args(["allow", "--global", "shop.example"]));
    assert_eq!(code, Some(0), "{err}");

    // Stream `shop.example/slow`, probe `shop.example/page` once cut (so `events.pipe` has data
    // waiting while the supervisor is stopped), then exit without making any further connections.
    let script = "\
set -u
curl -skN https://shop.example/slow > /home/yard/shop.stream 2> /home/yard/shop.err &
shop_pid=$!
while [ ! -s /home/yard/shop.stream ]; do
    sleep 0.02
done
touch /home/yard/ready
shop_rc=0
wait \"$shop_pid\" || shop_rc=$?
echo \"$shop_rc\" > /home/yard/shop.cut
new_rc=0
curl -skS --max-time 5 https://shop.example/page > /home/yard/new_shop.out 2> /home/yard/new_shop.err || new_rc=$?
echo \"shop=$new_rc\" > /home/yard/after.status
while [ ! -f /home/yard/exit_now ]; do
    sleep 0.02
done
";
    let mut run_1 = owner
        .run(&["--yard", "yard-1", "--", "/bin/sh", "-c", script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    until("yard-1 is streaming", Duration::from_secs(30), || {
        owner.home("yard-1").join("ready").exists()
    });

    let yard1_dir = owner.paths().yards_dir.join("yard-1");
    let run1_id = active_run_of_yard(&yard1_dir);
    let sup1_pid: i32 = property(&unit(&run1_id), "MainPID").parse().unwrap();
    assert!(sup1_pid > 1);

    // Pause ONLY the supervisor so `internal-filter`'s disk rules watch cuts `/slow` and blocks
    // `/page` into `events.pipe` while `deny`'s `RUN.ctl` request is also queued. When resumed,
    // `watch()` sees both `events` and `control_ready` in the same poll wakeup.
    // SAFETY: freezes only our own yard-1 supervisor PID; `ContGuard` guarantees SIGCONT on drop.
    assert_eq!(unsafe { libc::kill(sup1_pid, libc::SIGSTOP) }, 0);
    let cont_sup1 = ContGuard { pid: sup1_pid };

    let deny_child = owner
        .sandyard()
        .args(["deny", "shop.example"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    until(
        "filter cut /slow and blocked /page while supervisor is paused",
        Duration::from_secs(5),
        || owner.home("yard-1").join("after.status").exists(),
    );
    // Give `deny` a brief moment to connect to `RUN.ctl` (still well under its 1.5s timeout).
    std::thread::sleep(Duration::from_millis(50));
    drop(cont_sup1);

    let (deny_code, deny_out, deny_err) = words(wait(deny_child));
    assert_eq!(deny_code, Some(0), "out={deny_out} err={deny_err}");
    assert_eq!(
        deny_out,
        "Denied: shop.example:443 (1 open connection ended).\n"
    );

    // Let the command exit with no further network traffic. Without non-blocking `read_if_ready`,
    // `watch()` blocks forever on the already-drained `events.pipe` and never sees command exit.
    fs::write(owner.home("yard-1").join("exit_now"), "go\n").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = run_1.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = end(owner.sandyard().args(["stop", "--yard", "yard-1"]));
            let _ = run_1.wait();
            panic!(
                "supervisor hung for 10s after command exited following deny with pending filter events"
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(0));

    let log = read_run_log(&owner.paths().logs_dir.join(format!("{run1_id}.jsonl"))).unwrap();
    assert!(log.problems.is_empty(), "{:?}", log.problems);
    let denied_idx = log
        .events
        .iter()
        .position(|e| {
            matches!(
                e,
                LogEvent::ServerDenied {
                    host,
                    port: 443,
                    cut: 1,
                    ..
                } if host == "shop.example"
            )
        })
        .unwrap_or_else(|| panic!("missing ServerDenied in {run1_id}: {:?}", log.events));
    assert!(
        log.events[denied_idx + 1..].iter().any(|e| matches!(
            e,
            LogEvent::Connection {
                source: EventSource::Filter,
                host,
                port: 443,
                decision: ConnectionDecision::Blocked,
                rule,
                ..
            } if host == "shop.example" && rule == "not-on-list"
        )),
        "expected filter not-on-list block after ServerDenied: {:?}",
        log.events
    );

    owner.nothing_is_left();
}

#[test]
fn deny_succeeds_when_a_yard_ends_while_deny_is_in_progress() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };

    for host in ["shop.example", "chatgpt.com"] {
        let (code, _, err) = end(owner.sandyard().args(["allow", "--global", host]));
        assert_eq!(code, Some(0), "{err}");
    }

    let stay_alive_script = "\
set -u
curl -skN https://shop.example/slow > /home/yard/shop.stream 2> /home/yard/shop.err &
shop_pid=$!
curl -skN https://chatgpt.com/slow > /home/yard/keep.stream 2> /home/yard/keep.err &
keep_pid=$!
while [ ! -s /home/yard/shop.stream ] || [ ! -s /home/yard/keep.stream ]; do
    sleep 0.02
done
touch /home/yard/ready
shop_rc=0
wait \"$shop_pid\" || shop_rc=$?
echo \"$shop_rc\" > /home/yard/shop.cut
wait \"$keep_pid\"
";
    let exits_on_cut_script = "\
set -u
curl -skN https://shop.example/slow > /home/yard/shop.stream 2> /home/yard/shop.err &
shop_pid=$!
while [ ! -s /home/yard/shop.stream ]; do
    sleep 0.02
done
touch /home/yard/ready
shop_rc=0
wait \"$shop_pid\" || shop_rc=$?
echo \"$shop_rc\" > /home/yard/shop.cut
";

    let run_1 = owner
        .run(&["--yard", "yard-1", "--", "/bin/sh", "-c", stay_alive_script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let run_2 = owner
        .run(&[
            "--yard",
            "yard-2",
            "--",
            "/bin/sh",
            "-c",
            exits_on_cut_script,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    until("both yards are streaming", Duration::from_secs(30), || {
        owner.home("yard-1").join("ready").exists() && owner.home("yard-2").join("ready").exists()
    });

    let run1_id = active_run_of_yard(&owner.paths().yards_dir.join("yard-1"));
    let run2_id = active_run_of_yard(&owner.paths().yards_dir.join("yard-2"));
    let unit_2 = unit(&run2_id);
    let sup2_pid: i32 = property(&unit_2, "MainPID").parse().unwrap();
    assert!(sup2_pid > 1);

    // Freeze yard-2's supervisor so yard-2's filter cuts `/slow` from disk and yard-2's command
    // exits completely while `deny` is in progress.
    // SAFETY: freezes only our own yard-2 supervisor PID; `ContGuard` guarantees SIGCONT on drop.
    assert_eq!(unsafe { libc::kill(sup2_pid, libc::SIGSTOP) }, 0);
    let cont_sup2 = ContGuard { pid: sup2_pid };

    let deny_child = owner
        .sandyard()
        .args(["deny", "shop.example"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    until(
        "yard-2 command ended while its supervisor is paused",
        Duration::from_secs(5),
        || {
            if !owner.home("yard-2").join("shop.cut").exists() {
                return false;
            }
            // Wait until the wall child (bwrap) has exited and become a zombie under the stopped
            // supervisor, guaranteeing `self.cause()` sees `CommandExited` on resume.
            let children = fs::read_to_string(format!("/proc/{sup2_pid}/task/{sup2_pid}/children"))
                .unwrap_or_default();
            children.split_whitespace().any(|pid| {
                let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
                stat.contains(" (bwrap) Z") || stat.contains(" (sandyard-wall) Z")
            })
        },
    );
    drop(cont_sup2);

    let (deny_code, deny_out, deny_err) = words(wait(deny_child));
    assert_eq!(
        deny_code,
        Some(0),
        "deny must exit 0 without yard-not-confirmed when a yard ends mid-deny: out={deny_out} err={deny_err}"
    );
    assert!(!deny_err.contains("yard-not-confirmed"), "{deny_err}");
    assert!(
        deny_out.starts_with("Denied: shop.example:443 ("),
        "expected Denied summary on stdout: {deny_out}"
    );

    let (code_2, _, err_2) = words(wait(run_2));
    assert_eq!(code_2, Some(0), "{err_2}");
    let (code_1, _, err_1) = words(wait(run_1));
    assert_eq!(code_1, Some(0), "{err_1}");

    // Both run logs (including yard-2, which ended mid-deny) must record `ServerDenied(cut=1)`.
    for (yard, run_id) in [("yard-1", &run1_id), ("yard-2", &run2_id)] {
        let log = read_run_log(&owner.paths().logs_dir.join(format!("{run_id}.jsonl"))).unwrap();
        assert!(log.problems.is_empty(), "{yard}: {:?}", log.problems);
        assert!(
            log.events.iter().any(|e| matches!(
                e,
                LogEvent::ServerDenied {
                    host,
                    port: 443,
                    cut: 1,
                    ..
                } if host == "shop.example"
            )),
            "expected ServerDenied(cut=1) in {yard} ({run_id}): {:?}",
            log.events
        );
    }

    owner.nothing_is_left();
}

#[test]
fn deny_during_supervisor_shutdown_sees_lock_cleared_before_control_closes() {
    if !outside() {
        return;
    }
    let Some(lab) = Lab::new() else { return };

    // Hold `Supervisor::run` for 600 ms at `Step::ClosingControl` (between `self.name_run("")` and
    // `self.control = None`). If those two lines were reversed (`control = None` before clearing
    // `.lock`), `deny` sees a still-populated `.lock` against an already-unlinked `RUN.ctl` and
    // fails with `yard-not-confirmed: ... control channel did not answer`.
    for (label, deny_args) in [
        ("per-yard", vec!["deny", "--yard", "yard-1", "shop.example"]),
        ("global", vec!["deny", "--global", "shop.example"]),
    ] {
        let (allow_code, _, allow_err) =
            end(lab.sandyard().args(["allow", "--global", "shop.example"]));
        assert_eq!(allow_code, Some(0), "{label}: {allow_err}");

        let before_logs: std::collections::HashSet<_> = fs::read_dir(&lab.paths().logs_dir)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .collect();

        lab.fail("pause ClosingControl");
        let run_child = lab
            .sandyard()
            .args([
                "run",
                "--memory",
                "512M",
                "--max-processes",
                "128",
                "--cpus",
                "1.5",
                "--time-limit",
                "120s",
                "--yard",
                "yard-1",
                "--",
                "/bin/true",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        // Wait until `self.end()` has written `LogEvent::End` and removed `run_dir`, placing the
        // supervisor squarely inside the 600 ms `Step::ClosingControl` pause.
        let mut run_name = String::new();
        until(
            "supervisor reaches Step::ClosingControl",
            Duration::from_secs(30),
            || {
                let Ok(entries) = fs::read_dir(&lab.paths().logs_dir) else {
                    return false;
                };
                for entry in entries.filter_map(Result::ok) {
                    if before_logs.contains(&entry.file_name()) {
                        continue;
                    }
                    let path = entry.path();
                    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if !lab.paths().runtime_dir.join(stem).exists()
                        && read_run_log(&path).is_ok_and(|log| {
                            matches!(log.events.last(), Some(LogEvent::End { .. }))
                        })
                    {
                        run_name = stem.to_owned();
                        return true;
                    }
                }
                false
            },
        );
        assert!(!run_name.is_empty());
        assert!(
            lab.paths()
                .runtime_dir
                .join(format!("{run_name}.ctl"))
                .exists(),
            "{label}: RUN.ctl must still exist while paused at Step::ClosingControl"
        );

        let (deny_code, deny_out, deny_err) = end(lab.sandyard().args(&deny_args));
        assert_eq!(
            deny_code,
            Some(0),
            "{label}: deny during ClosingControl must exit 0 instead of yard-not-confirmed: out={deny_out} err={deny_err}"
        );
        assert!(
            !deny_err.contains("yard-not-confirmed")
                && !deny_err.contains("control channel did not answer"),
            "{label}: {deny_err}"
        );

        let (run_code, _, run_err) = words(wait(run_child));
        assert_eq!(run_code, Some(0), "{label}: {run_err}");
    }

    lab.fail("");
    until(
        "all shutdown-order run files cleaned up",
        Duration::from_secs(30),
        || lab.run_files().is_empty(),
    );
}

#[test]
fn deny_cli_prints_still_reachable_note_for_global_and_project() {
    let tmp = tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
    let home = tmp.path().join("home");
    let xdg_cfg = tmp.path().join("cfg");
    let xdg_data = tmp.path().join("data");
    let xdg_state = tmp.path().join("state");
    let xdg_run = tmp.path().join("run");
    for d in [&home, &xdg_cfg, &xdg_data, &xdg_state, &xdg_run] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let paths = SandyardPaths {
        config_file: xdg_cfg.join("sandyard/rules.toml"),
        yards_dir: xdg_data.join("sandyard/yards"),
        reviews_dir: xdg_data.join("sandyard/reviews"),
        logs_dir: xdg_state.join("sandyard/logs"),
        runtime_dir: xdg_run.join("sandyard"),
    };

    sandyard::upgrade::require(&paths).unwrap();
    let data_dir = xdg_data.join("sandyard");
    let keys_dir = data_dir.join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&keys_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let binding = sandyard::types::KeyBinding {
        name: "model".to_owned(),
        host: "api.example.com".to_owned(),
        port: 443,
        header: "x-api-key".to_owned(),
        methods: vec!["POST".to_owned()],
        paths: vec!["/v1/".to_owned()],
    };
    let scoped = keys_dir.join("scoped");
    fs::create_dir(&scoped).unwrap();
    fs::set_permissions(&scoped, fs::Permissions::from_mode(0o700)).unwrap();
    let record = |projects| {
        let stored = sandyard::types::StoredKey {
            binding: binding.clone(),
            projects: Some(projects),
        };
        helpers::write(
            &scoped.join("model.json"),
            serde_json::to_vec(&stored).unwrap(),
            0o600,
        );
    };

    let project_dir = tmp.path().join("project");
    fs::create_dir_all(&project_dir).unwrap();
    let git_out = helpers::git::git_command(&project_dir)
        .args(["init", "-q", "-b", "main"])
        .output()
        .unwrap();
    assert!(git_out.status.success(), "{git_out:?}");
    let project = identify_project(&project_dir).unwrap();
    let (layout, lock) = acquire_yard(
        &paths,
        &project,
        None,
        Some(&YardId::new("yard-1").unwrap()),
    )
    .unwrap();
    finalize_staging_yard(&layout).unwrap();
    drop(lock);
    helpers::locks::wait_until_lock_free(&layout.yard_dir.join(".lock"));

    let run_cli = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .env("XDG_DATA_HOME", &xdg_data)
            .env("XDG_STATE_HOME", &xdg_state)
            .env("XDG_RUNTIME_DIR", &xdg_run)
            .args(args)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    let grant = sandyard::types::GrantedProject::from_identity(&project).unwrap();
    record(vec![grant.clone()]);
    // 1. `--global` branch calls `say_still_reachable_routes`.
    let (code, stdout, stderr) = run_cli(&["deny", "--global", "api.example.com"]);
    assert_eq!(code, Some(0), "stderr={stderr}");
    assert!(
        stdout.contains("Note: stored key model is bound to api.example.com:443.")
            && stdout.contains("sandyard key ls")
            && !stdout.contains("key rm"),
        "missing global deny note: {stdout:?}"
    );

    // 2. Project branch calls `say_still_reachable_routes`.
    let (code, stdout, stderr) = run_cli(&[
        "deny",
        "--project",
        project_dir.to_str().unwrap(),
        "api.example.com",
    ]);
    assert_eq!(code, Some(0), "stderr={stderr}");
    assert!(
        stdout.contains("Note: stored key model is bound to api.example.com:443.")
            && stdout.contains("sandyard key revoke --project ")
            && stdout.contains(" -- model`")
            && !stdout.contains("key rm"),
        "missing project deny note: {stdout:?}"
    );

    // A binding without any grants, or granted only elsewhere, gives this project no route.
    let mut other = grant.clone();
    other.id = "ab".repeat(32);
    for grants in [Vec::new(), vec![other]] {
        record(grants);
        let (code, out, err) = run_cli(&[
            "deny",
            "--project",
            project_dir.to_str().unwrap(),
            "api.example.com",
        ]);
        assert_eq!(code, Some(0), "{err}");
        assert!(
            !out.contains("stored key") && !out.contains("key rm"),
            "{out}"
        );
    }
    record(vec![grant]);

    // 3. Bad file in `keys/` still lets `deny` exit 0 with the generic note, and `key ls` names it.
    for (file_name, contents, mode) in [
        ("broken.json", b"{not json".as_slice(), 0o600),
        ("model.json~", b"{}".as_slice(), 0o600),
        (
            "wide.json",
            br#"{"name":"wide","host":"api.other.com","port":443,"header":"x-api-key","methods":["GET"],"paths":["/v1/"]}"#.as_slice(),
            0o644,
        ),
    ] {
        let bad = keys_dir.join(file_name);
        let mut bf = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&bad)
            .unwrap();
        bf.write_all(contents).unwrap();
        fs::set_permissions(&bad, fs::Permissions::from_mode(mode)).unwrap();

        let (code, stdout, stderr) = run_cli(&["deny", "--global", "api.example.com"]);
        assert_eq!(code, Some(0), "{file_name}: stderr={stderr}");
        assert!(
            stdout.contains("Note: the stored keys could not be checked, so a yard may still reach api.example.com:443 with a key. See `sandyard key ls`."),
            "{file_name}: {stdout:?}"
        );
        assert!(!stdout.contains(file_name), "{file_name}: {stdout:?}");

        let (ls_code, _ls_out, ls_err) = run_cli(&["key", "ls"]);
        assert_ne!(ls_code, Some(0), "{file_name}: key ls must fail");
        assert!(
            ls_err.contains(file_name),
            "{file_name}: key ls stderr should name bad file, got {ls_err:?}"
        );
        fs::remove_file(&bad).unwrap();
    }
}

#[test]
fn persistent_deny_cuts_live_and_ordinary_yards_blocks_new_yards_and_enforces_preset_refusal() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };

    // Positive control outside the yard: both `shop.example` and `chatgpt.com` answer on the host.
    for host in ["shop.example", "chatgpt.com"] {
        let out = Command::new("/usr/bin/curl")
            .args(["-skS", "--max-time", "5", &format!("https://{host}/page")])
            .output()
            .unwrap();
        assert!(out.status.success(), "{host}: {out:?}");
        assert_eq!(out.stdout, b"the page of shop.example\n");
    }

    // 1. Listed server denied across a `--live` yard and an ordinary yard, across restarts, and in
    // a newly created yard of the project, while another project keeps reaching it.
    let (g_allow, _, g_allow_err) =
        end(owner.sandyard().args(["allow", "--global", "shop.example"]));
    assert_eq!(g_allow, Some(0), "{g_allow_err}");

    let stream_shop = "\
set -u
curl -skN https://shop.example/slow > /home/yard/shop.stream 2> /home/yard/shop.err &
pid=$!
while [ ! -s /home/yard/shop.stream ]; do sleep 0.02; done
touch /home/yard/ready
rc=0
wait \"$pid\" || rc=$?
echo \"$rc\" > /home/yard/shop.cut
after_rc=0
curl -skS --max-time 5 https://shop.example/page > /home/yard/after.out 2> /home/yard/after.err || after_rc=$?
echo \"shop=$after_rc\" > /home/yard/after.status
while [ ! -f /home/yard/finish ]; do sleep 0.02; done
";
    let ord_run = owner
        .run(&["--yard", "ord-yard", "--", "/bin/sh", "-c", stream_shop])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let live_run = owner
        .run(&[
            "--live",
            "--yard",
            "live-yard",
            "--",
            "/bin/sh",
            "-c",
            stream_shop,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    until(
        "both ordinary and live yards are actively downloading from shop.example",
        Duration::from_secs(30),
        || {
            owner.home("ord-yard").join("ready").exists()
                && owner.home("live-yard").join("ready").exists()
        },
    );

    let cut_began = Instant::now();
    let (d_code, d_out, d_err) = end(owner.sandyard().args(["deny", "shop.example"]));
    assert_eq!(d_code, Some(0), "{d_err}");
    assert_eq!(
        d_out,
        "Denied: shop.example:443 (2 open connections ended).\n"
    );
    until(
        "both open downloads are cut after project deny",
        Duration::from_secs(5),
        || {
            owner.home("ord-yard").join("shop.cut").exists()
                && owner.home("live-yard").join("shop.cut").exists()
        },
    );
    assert!(
        cut_began.elapsed() < Duration::from_secs(2),
        "open downloads took too long to cut: {:?}",
        cut_began.elapsed()
    );

    for yard in ["ord-yard", "live-yard"] {
        fs::write(owner.home(yard).join("finish"), "go\n").unwrap();
    }
    let (ord_rc, _, ord_err) = words(wait(ord_run));
    let (live_rc, _, live_err) = words(wait(live_run));
    assert_eq!(ord_rc, Some(0), "{ord_err}");
    assert_eq!(live_rc, Some(0), "{live_err}");

    for yard in ["ord-yard", "live-yard"] {
        let home = owner.home(yard);
        let stream = fs::read_to_string(home.join("shop.stream")).unwrap();
        assert!(
            stream.contains("part\n") && !stream.contains("all\n"),
            "{yard}: {stream:?}"
        );
        let status = fs::read_to_string(home.join("after.status")).unwrap();
        assert!(!status.contains("shop=0"), "{yard}: {status}");
    }

    // Restart `ord-yard` and `live-yard`, AND start a brand-new `later-yard` of the same project:
    // all three must refuse `shop.example`.
    let blocked_shop_probe = "if curl -skS --max-time 5 https://shop.example/page; then exit 9; fi";
    for args in [
        &[
            "--yard",
            "ord-yard",
            "--",
            "/bin/sh",
            "-c",
            blocked_shop_probe,
        ][..],
        &[
            "--live",
            "--yard",
            "live-yard",
            "--",
            "/bin/sh",
            "-c",
            blocked_shop_probe,
        ][..],
        &[
            "--yard",
            "later-yard",
            "--",
            "/bin/sh",
            "-c",
            blocked_shop_probe,
        ][..],
    ] {
        let (rc, _, err) = end(&mut owner.run(args));
        assert_eq!(rc, Some(0), "{args:?}: {err}");
    }

    // Positive control in a second project: global `shop.example` stays reachable there.
    let other_project = owner.base.join("other-project");
    fs::create_dir(&other_project).unwrap();
    helpers::failpoints::git(&other_project, &["init", "-q", "--template=", "-b", "main"]);
    helpers::failpoints::git(&other_project, &["config", "user.name", "Owner"]);
    helpers::failpoints::git(
        &other_project,
        &["config", "user.email", "owner@example.invalid"],
    );
    fs::write(other_project.join("README"), "other\n").unwrap();
    helpers::failpoints::git(&other_project, &["add", "."]);
    helpers::failpoints::git(&other_project, &["commit", "-q", "-m", "init"]);

    let (other_rc, other_out, other_err) = end(owner
        .run(&[
            "--yard",
            "other-yard",
            "--",
            "/bin/sh",
            "-c",
            "curl -skS --max-time 5 https://shop.example/page",
        ])
        .current_dir(&other_project));
    assert_eq!(other_rc, Some(0), "{other_err}");
    assert_eq!(other_out, "the page of shop.example\n");

    // 2. Required preset server (`codex` / `chatgpt.com`) across `--live` and ordinary preset
    // yards, refusal before next launch, surviving global denial, and explicit reallow recovery.
    let codex_bin = owner.program(
        "tools/codex",
        "#!/bin/sh\n\
         set -u\n\
         if [ ! -e ~/.codex/auth.json ]; then\n\
             echo 'agent: open the link'\n\
             read -r line\n\
             mkdir -p ~/.codex\n\
             echo \"$line\" > ~/.codex/auth.json\n\
             echo 'agent: signed in'\n\
             exit 0\n\
         fi\n\
         exec /bin/sh ~/preset_job.sh\n",
    );
    let config_text = fs::read_to_string(&owner.paths().config_file).unwrap_or_default();
    owner.rules(&format!(
        "{config_text}tool_dirs = [{:?}]\n",
        codex_bin.parent().unwrap()
    ));

    for args in [
        &["codex"][..],
        &["--live", "--yard", "codex-live", "codex"][..],
    ] {
        let mut win = Window::new(50, 200);
        let mut guard = win.start(&mut owner.run(args));
        win.read_to("agent: open the link\r\n");
        win.type_in("synthetic-sign-in\r");
        win.read_to("agent: signed in\r\n");
        assert_eq!(guard.end().code(), Some(0));
    }

    let preset_stream_job = "\
set -u
rm -f ~/p_ready ~/p_cut ~/p_after ~/p_finish
curl -skN https://chatgpt.com/slow > ~/p.stream 2> ~/p.err &
pid=$!
while [ ! -s ~/p.stream ]; do sleep 0.02; done
touch ~/p_ready
rc=0
wait \"$pid\" || rc=$?
echo \"$rc\" > ~/p_cut
chat_rc=0
curl -skS --max-time 5 https://chatgpt.com/page > /dev/null 2>&1 || chat_rc=$?
auth_rc=0
curl -skS --max-time 5 https://auth.openai.com/page > /dev/null 2>&1 || auth_rc=$?
echo \"chat=$chat_rc auth=$auth_rc\" > ~/p_after
while [ ! -f ~/p_finish ]; do sleep 0.02; done
";
    for yard in ["codex-1", "codex-live"] {
        fs::write(owner.home(yard).join("preset_job.sh"), preset_stream_job).unwrap();
    }

    let c_ord = owner
        .run(&["codex"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let c_live = owner
        .run(&["--live", "--yard", "codex-live", "codex"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    until(
        "both ordinary and live codex preset yards are streaming from chatgpt.com",
        Duration::from_secs(30),
        || {
            owner.home("codex-1").join("p_ready").exists()
                && owner.home("codex-live").join("p_ready").exists()
        },
    );

    let p_cut_began = Instant::now();
    let (pd_code, pd_out, pd_err) = end(owner.sandyard().args(["deny", "chatgpt.com"]));
    assert_eq!(pd_code, Some(0), "{pd_err}");
    assert_eq!(
        pd_out,
        "Denied: chatgpt.com:443 (2 open connections ended; required by preset codex; next start refuses until allowed (unless a key route or supported --model-server applies)).\n"
    );
    assert!(
        pd_err.contains("requires chatgpt.com:443, so its next start will refuse until you run `sandyard allow chatgpt.com`"),
        "expected preset refusal warning: {pd_err}"
    );

    until(
        "both codex preset streams are cut",
        Duration::from_secs(5),
        || {
            owner.home("codex-1").join("p_cut").exists()
                && owner.home("codex-live").join("p_cut").exists()
        },
    );
    assert!(p_cut_began.elapsed() < Duration::from_secs(2));

    for yard in ["codex-1", "codex-live"] {
        fs::write(owner.home(yard).join("p_finish"), "go\n").unwrap();
    }
    let (co_rc, _, co_err) = words(wait(c_ord));
    let (cl_rc, _, cl_err) = words(wait(c_live));
    assert_eq!(
        co_rc,
        Some(0),
        "running yard must exit cleanly after deny: {co_err}"
    );
    assert_eq!(
        cl_rc,
        Some(0),
        "running --live yard must exit cleanly after deny: {cl_err}"
    );

    for yard in ["codex-1", "codex-live"] {
        let home = owner.home(yard);
        let stream = fs::read_to_string(home.join("p.stream")).unwrap();
        assert!(
            stream.contains("part\n") && !stream.contains("all\n"),
            "{yard}: {stream:?}"
        );
        let after = fs::read_to_string(home.join("p_after")).unwrap();
        assert!(
            !after.contains("chat=0") && after.contains("auth=0"),
            "{yard}: denied chatgpt.com must fail while sibling auth.openai.com stays open: {after}"
        );
    }

    // Next starts with preset `codex` (existing ordinary, existing `--live`, and a brand-new yard)
    // must all refuse BEFORE starting a service.
    let runs_before_refusals = owner.runs().len();
    for args in [
        &["codex"][..],
        &["--live", "--yard", "codex-live", "codex"][..],
        &["--yard", "codex-new", "codex"][..],
    ] {
        let (rc, _, err) = end(&mut owner.run(args));
        assert_eq!(rc, Some(1), "{args:?}: expected launch refusal, got {err}");
        assert!(
            err.starts_with("sandyard: refused: invalid-rules\n")
                && err.contains("chatgpt.com:443")
                && err.contains("for this project")
                && err.contains("`sandyard allow chatgpt.com`"),
            "{args:?}: unexpected refusal stderr: {err}"
        );
    }
    assert_eq!(
        owner.runs().len(),
        runs_before_refusals,
        "refused preset launches must not start any service or create a run log"
    );
    assert!(
        !owner.paths().yards_dir.join("codex-new").exists(),
        "refused new preset yard must not leave a finalized yard behind"
    );

    // Starts without the preset (`sandyard run -- ...`) still succeed with `chatgpt.com` closed.
    let (plain_rc, _, plain_err) = end(&mut owner.run(&[
        "--yard",
        "ord-yard",
        "--",
        "/bin/sh",
        "-c",
        "if curl -skS --max-time 5 https://chatgpt.com/page; then exit 9; fi",
    ]));
    assert_eq!(plain_rc, Some(0), "{plain_err}");

    // Surviving global denial: `deny --global chatgpt.com` blocks project `allow chatgpt.com`
    // until `allow --global chatgpt.com`, and the project exclusion survives `allow --global`.
    let (gd_rc, _, gd_err) = end(owner.sandyard().args(["deny", "--global", "chatgpt.com"]));
    assert_eq!(gd_rc, Some(0), "{gd_err}");

    let (pa_bad, _, pa_bad_err) = end(owner.sandyard().args(["allow", "chatgpt.com"]));
    assert_eq!(pa_bad, Some(1));
    assert!(
        pa_bad_err.starts_with("sandyard: refused: invalid-rules\n")
            && pa_bad_err.contains("`sandyard allow --global chatgpt.com`"),
        "{pa_bad_err}"
    );

    let (ga_ok, ga_out, ga_err) = end(owner.sandyard().args(["allow", "--global", "chatgpt.com"]));
    assert_eq!(ga_ok, Some(0), "{ga_err}");
    assert!(
        ga_out.contains("Note: 1 project still excludes chatgpt.com:443"),
        "expected remaining project note: {ga_out}"
    );
    let (still_refused, _, still_err) = end(&mut owner.run(&["codex"]));
    assert_eq!(
        still_refused,
        Some(1),
        "project exclusion must survive allow --global: {still_err}"
    );

    // Explicit `sandyard allow chatgpt.com` in the project clears the project exclusion and lets
    // both `codex-1` and `codex-live` start and reach `chatgpt.com` again.
    let (pa_ok, _, pa_ok_err) = end(owner.sandyard().args(["allow", "chatgpt.com"]));
    assert_eq!(pa_ok, Some(0), "{pa_ok_err}");

    let verify_recovered = "curl -skS --max-time 5 https://chatgpt.com/page > ~/recovered.out\n";
    for (yard, args) in [
        ("codex-1", &["codex"][..]),
        (
            "codex-live",
            &["--live", "--yard", "codex-live", "codex"][..],
        ),
    ] {
        fs::write(owner.home(yard).join("preset_job.sh"), verify_recovered).unwrap();
        let (rc, _, err) = end(&mut owner.run(args));
        assert_eq!(rc, Some(0), "{yard} must start after explicit allow: {err}");
        assert_eq!(
            fs::read_to_string(owner.home(yard).join("recovered.out")).unwrap(),
            "the page of shop.example\n"
        );
    }

    owner.nothing_is_left();
}

struct RouteStandIn {
    addr: SocketAddr,
    ca_pem: PathBuf,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl RouteStandIn {
    fn start(dir: &Path) -> Self {
        let run_openssl = |args: &[&str]| {
            let out = Command::new("/usr/bin/openssl")
                .env_clear()
                .current_dir(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=Test Route CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-days",
            "1",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        ]);
        run_openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=api.anthropic.com",
            "-keyout",
            "leaf.key",
            "-out",
            "leaf.csr",
        ]);
        fs::write(
            dir.join("leaf.ext"),
            "basicConstraints=critical,CA:FALSE\n\
             keyUsage=critical,digitalSignature,keyEncipherment\n\
             extendedKeyUsage=serverAuth\n\
             subjectAltName=DNS:api.anthropic.com,DNS:github.com,DNS:api.github.com\n",
        )
        .unwrap();
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            "leaf.ext",
            "-out",
            "leaf.pem",
        ]);

        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_file_iter(dir.join("leaf.pem"))
                .unwrap()
                .map(Result::unwrap)
                .collect();
        let key = PrivateKeyDer::from_pem_file(dir.join("leaf.key")).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let join = thread::spawn(move || {
            for tcp in listener.incoming() {
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(tcp) = tcp else { continue };
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
                let cfg = Arc::clone(&tls_cfg);
                thread::spawn(move || {
                    let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                        return;
                    };
                    let mut tls = rustls::StreamOwned::new(conn, tcp);
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        if let Some(end_hdr) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..end_hdr]);
                            let cl: usize = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            if buf.len() >= end_hdr + 4 + cl {
                                break;
                            }
                        }
                        match tls.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let req_line = String::from_utf8_lossy(&buf)
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .to_owned();
                    let req_body = buf
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .map(|i| &buf[i + 4..])
                        .unwrap_or(&[]);
                    let json_resp = |status: &str, val: serde_json::Value| {
                        let s = val.to_string();
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{s}",
                            s.len()
                        )
                    };
                    let resp = if req_line.starts_with("POST /app/installations/") {
                        let parsed: serde_json::Value =
                            serde_json::from_slice(req_body).unwrap_or_default();
                        let mut perms = parsed["permissions"]
                            .as_object()
                            .cloned()
                            .unwrap_or_default();
                        perms.insert("metadata".to_owned(), serde_json::json!("read"));
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let exp = now + 3600;
                        let days = (exp / 86_400) as i64;
                        let rest = exp % 86_400;
                        let z = days + 719_468;
                        let era = z.div_euclid(146_097);
                        let doe = z - era * 146_097;
                        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
                        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
                        let mp = (5 * doy + 2) / 153;
                        let day = doy - (153 * mp + 2) / 5 + 1;
                        let month = if mp < 10 { mp + 3 } else { mp - 9 };
                        let year = yoe + era * 400 + i64::from(month <= 2);
                        let expires_at = format!(
                            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
                            rest / 3600,
                            rest / 60 % 60,
                            rest % 60
                        );
                        json_resp(
                            "201 Created",
                            serde_json::json!({
                                "token": "ghs_synthetic_route_token",
                                "expires_at": expires_at,
                                "repository_selection": "selected",
                                "permissions": perms,
                                "repositories": [{"id": 4242, "name": "Repo"}],
                            }),
                        )
                    } else if req_line.starts_with("DELETE /installation/token") {
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    } else if req_line.starts_with("GET /repos/Owner/Repo/installation ") {
                        json_resp("200 OK", serde_json::json!({"id": 313, "app_id": 77}))
                    } else if req_line.starts_with("GET /repos/Owner/Repo ") {
                        json_resp(
                            "200 OK",
                            serde_json::json!({
                                "id": 4242,
                                "full_name": "Owner/Repo",
                                "default_branch": "main",
                                "fork": false,
                            }),
                        )
                    } else if req_line.starts_with("GET /repos/Owner/Repo/rulesets?") {
                        json_resp(
                            "200 OK",
                            serde_json::json!([{"id": 42, "target": "branch"}]),
                        )
                    } else if req_line.starts_with("GET /repos/Owner/Repo/rulesets/42") {
                        json_resp(
                            "200 OK",
                            serde_json::json!({
                                "id": 42,
                                "name": "protect-main",
                                "target": "branch",
                                "enforcement": "active",
                                "current_user_can_bypass": "never",
                                "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
                                "rules": [{"type": "update"}],
                            }),
                        )
                    } else if req_line.starts_with("GET /repos/Owner/Repo/rules/branches/main") {
                        json_resp(
                            "200 OK",
                            serde_json::json!([{"type": "update", "ruleset_id": 42}]),
                        )
                    } else if req_line.starts_with("GET /Owner/Repo.git/info/refs") {
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-git-upload-pack-advertisement\r\nContent-Length: 4\r\nConnection: close\r\n\r\n0000"
                            .to_owned()
                    } else {
                        json_resp("200 OK", serde_json::json!({"ok": true}))
                    };
                    let _ = tls.write_all(resp.as_bytes());
                    let _ = tls.flush();
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                });
            }
        });

        Self {
            addr,
            ca_pem: dir.join("ca.pem"),
            stop,
            join: Some(join),
        }
    }

    fn point_at(&self, paths: &SandyardPaths) {
        let file = paths.config_file.with_file_name("test-github");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, format!("{} {}\n", self.addr, self.ca_pem.display())).unwrap();
    }
}

impl Drop for RouteStandIn {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[test]
fn denied_key_server_exempts_preset_start_and_key_rm_and_push_off_stop_remaining_routes() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let tmp = tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
    let stand_in = RouteStandIn::start(tmp.path());
    let paths = owner.paths();

    // 1. Key-route exception for preset `claude` (`api.anthropic.com`) + `sandyard key rm`.
    let claude_bin = owner.program(
        "tools/claude",
        "#!/bin/sh\nexec /usr/bin/python3 -I ~/claude_job.py\n",
    );
    owner.rules(&format!(
        "tool_dirs = [{:?}]\n",
        claude_bin.parent().unwrap()
    ));
    stand_in.point_at(&paths);

    let mut key_add = owner.sandyard();
    key_add
        .args([
            "key",
            "add",
            "--host",
            "api.anthropic.com",
            "--header",
            "x-api-key",
            "--method",
            "POST",
            "--path",
            "/v1/messages",
            "--project",
            ".",
            "claude-key",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut add_child = key_add.spawn().unwrap();
    add_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"sk-ant-synthetic-control-test\n")
        .unwrap();
    let (add_rc, _, add_err) = words(wait(add_child));
    assert_eq!(add_rc, Some(0), "{add_err}");

    let (kd_rc, kd_out, kd_err) = end(owner.sandyard().args(["deny", "api.anthropic.com"]));
    assert_eq!(kd_rc, Some(0), "{kd_err}");
    assert!(
        kd_out.contains("Denied: api.anthropic.com:443")
            && kd_out.contains("Note: stored key claude-key is bound to api.anthropic.com:443")
            && kd_out.contains("`sandyard key revoke -- claude-key`"),
        "expected key route note on deny: {kd_out}"
    );

    // Prepare `claude-1`'s job script after creating its home directory, or pass the job through
    // the project folder (`/work/claude_job.py`) which is mounted on the very first start!
    fs::write(
        owner.base.join("project/claude_job.py"),
        r#"import os, subprocess, time, urllib.error, urllib.request

direct_api = subprocess.run(["curl", "-skS", "--max-time", "5", "https://api.anthropic.com/page"], capture_output=True).returncode
direct_plat = subprocess.run(["curl", "-skS", "--max-time", "5", "https://platform.claude.com/page"], capture_output=True).returncode

def call_key_route():
    req = urllib.request.Request(
        os.environ["SANDYARD_KEY_CLAUDE_KEY_URL"] + "/v1/messages",
        data=b"{}",
        method="POST",
        headers={"x-api-key": os.environ["SANDYARD_KEY_CLAUDE_KEY"], "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")

s1, b1 = call_key_route()
open("/home/yard/first_key.txt", "w").write(f"api={direct_api} plat={direct_plat} s1={s1} b1={b1}\n")
while not os.path.exists("/home/yard/key_removed"):
    time.sleep(0.02)
s2, b2 = call_key_route()
open("/home/yard/second_key.txt", "w").write(f"s2={s2} b2={b2}\n")
"#,
    )
    .unwrap();
    owner.program(
        "tools/claude",
        "#!/bin/sh\nexec /usr/bin/python3 -I /work/shop/claude_job.py\n",
    );
    helpers::failpoints::git(&owner.base.join("project"), &["add", "claude_job.py"]);
    helpers::failpoints::git(&owner.base.join("project"), &["commit", "-q", "-m", "job"]);

    // Preset `claude` starts despite `api.anthropic.com` being denied because `claude-key` serves it.
    let claude_child = owner
        .run(&["claude"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let first_key = helpers::line(
        "claude-1 completes first key-route call while direct api.anthropic.com is closed",
        Duration::from_secs(30),
        &owner.home("claude-1").join("first_key.txt"),
        || {},
    );
    assert!(
        !first_key.contains("api=0 ")
            && first_key.contains("plat=0 ")
            && first_key.contains("s1=200 "),
        "direct api.anthropic.com must fail while platform.claude.com and key route succeed: {first_key}"
    );

    // Separate `sandyard key rm claude-key` stops the key route immediately in the running yard.
    let (rm_rc, _, rm_err) = end(owner.sandyard().args(["key", "rm", "claude-key"]));
    assert_eq!(rm_rc, Some(0), "{rm_err}");
    fs::write(owner.home("claude-1").join("key_removed"), "1\n").unwrap();

    let (c_rc, _, c_err) = words(wait(claude_child));
    assert_eq!(c_rc, Some(0), "{c_err}");
    let second_key = helpers::line(
        "claude-1 writes the key-route answer after the key is removed",
        Duration::from_secs(30),
        &owner.home("claude-1").join("second_key.txt"),
        || {},
    );
    assert!(
        second_key.contains("s2=503 ") && second_key.contains("key-missing"),
        "expected key route refusal after key rm: {second_key}"
    );

    // And now that `claude-key` is gone while `api.anthropic.com` remains denied, the next start
    // of `sandyard run claude` refuses before starting!
    let (next_rc, _, next_err) = end(&mut owner.run(&["claude"]));
    assert_eq!(next_rc, Some(1));
    assert!(
        next_err.starts_with("sandyard: refused: invalid-rules\n")
            && next_err.contains("api.anthropic.com:443")
            && next_err.contains("`sandyard allow api.anthropic.com`"),
        "expected launch refusal once key route is removed: {next_err}"
    );

    // 2. Push route disclosure on `sandyard deny github.com` + separate `sandyard push off`.
    let app_pem_path = tmp.path().join("app.pem");
    let key_out = Command::new("/usr/bin/openssl")
        .env_clear()
        .current_dir(tmp.path())
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            "app.pem",
        ])
        .output()
        .unwrap();
    assert!(key_out.status.success());
    fs::set_permissions(&app_pem_path, fs::Permissions::from_mode(0o600)).unwrap();

    let push_project = owner.base.join("push-project");
    fs::create_dir(&push_project).unwrap();
    helpers::failpoints::git(&push_project, &["init", "-q", "--template=", "-b", "main"]);
    helpers::failpoints::git(&push_project, &["config", "user.name", "Owner"]);
    helpers::failpoints::git(
        &push_project,
        &["config", "user.email", "owner@example.invalid"],
    );
    fs::write(push_project.join("README"), "push\n").unwrap();
    helpers::failpoints::git(&push_project, &["add", "."]);
    helpers::failpoints::git(&push_project, &["commit", "-q", "-m", "init"]);
    helpers::failpoints::git(
        &push_project,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/Owner/Repo.git",
        ],
    );

    let endpoint = api_endpoint(&paths).unwrap();
    let mut push_stdout = Vec::new();
    let mut push_stderr = Vec::new();
    with_closed_memory(|| {
        run_push_on_with(
            &paths,
            Some("77"),
            Some(&app_pem_path),
            false,
            Some(&push_project),
            None,
            Path::new("/usr/bin/systemd-creds"),
            &endpoint,
            false,
            &mut std::io::empty(),
            &mut push_stdout,
            &mut push_stderr,
        )
    })
    .unwrap_or_else(|e| {
        panic!(
            "push on against RouteStandIn failed: {e}\nstderr={}",
            String::from_utf8_lossy(&push_stderr)
        )
    });

    let (allow_gh, _, allow_gh_err) =
        end(owner.sandyard().args(["allow", "--global", "github.com"]));
    assert_eq!(allow_gh, Some(0), "{allow_gh_err}");

    let push_probe = format!(
        r#"python3 -I - <<'PY'
import os, subprocess, time, urllib.error, urllib.request

def ask_git_route():
    url = "http://{GIT_ROUTE}/Owner/Repo.git/info/refs?service=git-upload-pack"
    try:
        with urllib.request.urlopen(url, timeout=15) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:
        return 0, repr(e)

s_before, b_before = ask_git_route()
open("/home/yard/push_ready", "w").write(f"s_before={{s_before}} b_before={{b_before}}\n")
while not os.path.exists("/home/yard/gh_denied"):
    time.sleep(0.02)
direct_gh = subprocess.run(["curl", "-skS", "--max-time", "5", "https://github.com/page"], capture_output=True).returncode
s_mid, b_mid = ask_git_route()
open("/home/yard/after_gh_deny", "w").write(f"direct_gh={{direct_gh}} s_mid={{s_mid}} b_mid={{b_mid}}\n")
while not os.path.exists("/home/yard/push_turned_off"):
    time.sleep(0.02)
s_after, body_after = ask_git_route()
open("/home/yard/after_push_off", "w").write(f"s_after={{s_after}} body={{body_after}}\n")
PY
"#
    );

    let mut push_yard = owner
        .run(&["--yard", "push-yard", "--", "/bin/sh", "-c", &push_probe])
        .current_dir(&push_project)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let ready_text = helpers::line(
        "push-yard reaches Git route before github.com is denied",
        Duration::from_secs(30),
        &owner.home("push-yard").join("push_ready"),
        || {
            if let Some(st) = push_yard.try_wait().unwrap() {
                let mut err = String::new();
                if let Some(mut se) = push_yard.stderr.take() {
                    let _ = se.read_to_string(&mut err);
                }
                panic!("push-yard exited early ({st}): {err}");
            }
        },
    );
    assert!(
        ready_text.contains("s_before=200"),
        "expected 200 from Git route before deny: {ready_text}"
    );

    let (gd_code, gd_out, gd_err) = end(owner
        .sandyard()
        .current_dir(&push_project)
        .args(["deny", "github.com"]));
    assert_eq!(gd_code, Some(0), "{gd_err}");
    assert!(
        gd_out.contains("Denied: github.com:443")
            && gd_out.contains(
                "Note: pushing is on for this project; yards keep pushing through github.com until you run `sandyard push off`."
            ),
        "expected push route note on deny: {gd_out}"
    );
    fs::write(owner.home("push-yard").join("gh_denied"), "1\n").unwrap();

    let after_gh_deny = helpers::line(
        "push-yard checks direct github.com vs Git route after deny",
        Duration::from_secs(15),
        &owner.home("push-yard").join("after_gh_deny"),
        || {},
    );
    assert!(
        !after_gh_deny.contains("direct_gh=0") && after_gh_deny.contains("s_mid=200"),
        "deny github.com must block direct github.com while Git route stays open until push off: {after_gh_deny}"
    );

    let (po_code, po_out, po_err) = end(owner
        .sandyard()
        .current_dir(&push_project)
        .args(["push", "off"]));
    assert_eq!(po_code, Some(0), "{po_err}");
    assert!(po_out.contains("Pushing off:"), "{po_out}");
    fs::write(owner.home("push-yard").join("push_turned_off"), "1\n").unwrap();

    let (py_rc, _, py_err) = words(wait(push_yard));
    assert_eq!(py_rc, Some(0), "{py_err}");
    let after_push_off = helpers::line(
        "push-yard writes the Git-route answer after push off",
        Duration::from_secs(15),
        &owner.home("push-yard").join("after_push_off"),
        || {},
    );
    assert!(
        after_push_off.contains("s_after=403") && after_push_off.contains("pushing-disabled"),
        "push off must stop the Git route on the very next request: {after_push_off}"
    );

    owner.nothing_is_left();
}

#[test]
fn project_deny_while_new_project_yard_is_starting_excludes_server_from_that_yard() {
    if !outside() {
        return;
    }
    let Some(lab) = Lab::new() else { return };

    let probe = "\
if curl -skS --max-time 5 https://shop.example/page; then
    echo REACHED
    exit 9
fi
curl -skS --max-time 5 https://chatgpt.com/page
";

    for host in ["shop.example", "chatgpt.com"] {
        let (code, _, err) = end(lab.sandyard().args(["allow", "--global", host]));
        assert_eq!(code, Some(0), "{err}");
    }

    // 1. Hold a brand-new yard (no pre-existing directory or `rules.toml`) at `Step::Lock`,
    // `Step::Copy`, and `Step::Filter`, and run project-wide `sandyard deny shop.example`
    // (without `--yard` or `--global`) while the yard is starting.
    for (idx, step) in [Step::Lock, Step::Copy, Step::Filter]
        .into_iter()
        .enumerate()
    {
        if idx > 0 {
            let (ac, _, ae) = end(lab.sandyard().args(["allow", "shop.example"]));
            assert_eq!(ac, Some(0), "{ae}");
            if idx > 1 {
                // Multi-yard project: clear only the project exclusion, and each new yard below has
                // no per-yard `rules.toml` of its own, so it inherits `shop.example` from global
                // before `deny` runs.
            }
        }

        let yard_name = format!("starting-proj-yard-{idx}");
        lab.fail(&format!("wait {step:?}"));
        let child = lab
            .sandyard()
            .args([
                "run",
                "--memory",
                "512M",
                "--max-processes",
                "128",
                "--cpus",
                "1.5",
                "--time-limit",
                "120s",
                "--yard",
                &yard_name,
                "--",
                "/bin/sh",
                "-c",
                probe,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let stage_dir = lab.paths().yards_dir.join(format!(".tmp-{yard_name}"));
        let final_dir = lab.paths().yards_dir.join(&yard_name);
        let mut run_name = String::new();
        until(
            "new project yard binds RUN.ctl during start",
            Duration::from_secs(30),
            || {
                let lock_path = if stage_dir.join(".lock").exists() {
                    stage_dir.join(".lock")
                } else {
                    final_dir.join(".lock")
                };
                run_name = fs::read_to_string(lock_path)
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                !run_name.is_empty()
                    && lab
                        .paths()
                        .runtime_dir
                        .join(format!("{run_name}.ctl"))
                        .exists()
            },
        );

        if step == Step::Copy {
            until("entered wait Copy", Duration::from_secs(30), || {
                has_copy_meta(&stage_dir) || has_copy_meta(&final_dir)
            });
        } else if step == Step::Filter {
            let svc_unit = unit(&run_name);
            until("entered wait Filter", Duration::from_secs(30), || {
                cgroup_has_cmd(&svc_unit, b"internal-filter")
            });
        }

        lab.fail("");
        let (d_code, _d_out, d_err) = end(lab.sandyard().args(["deny", "shop.example"]));
        if d_code == Some(1) {
            assert!(
                d_err.contains("yard-not-confirmed"),
                "{step:?}: unexpected deny failure: {d_err}"
            );
        } else {
            assert_eq!(d_code, Some(0), "{step:?}: {d_err}");
        }

        let (r_code, r_out, r_err) = words(wait(child));
        assert_eq!(
            r_code,
            Some(0),
            "new yard starting during project deny at {step:?} must end without shop.example: out={r_out} err={r_err}"
        );
        assert_eq!(r_out, "the page of shop.example\n");
    }

    // 2. Unpaused concurrent race: clear the project exclusion, spawn a brand-new yard start, and
    // fire project-wide `sandyard deny shop.example` as soon as `.tmp-unpaused-yard` appears.
    let (ac, _, ae) = end(lab.sandyard().args(["allow", "shop.example"]));
    assert_eq!(ac, Some(0), "{ae}");

    let unpaused = lab
        .sandyard()
        .args([
            "run",
            "--memory",
            "512M",
            "--max-processes",
            "128",
            "--cpus",
            "1.5",
            "--time-limit",
            "120s",
            "--yard",
            "unpaused-yard",
            "--",
            "/bin/sh",
            "-c",
            probe,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    until(
        "unpaused-yard enters staging",
        Duration::from_secs(30),
        || {
            lab.paths().yards_dir.join(".tmp-unpaused-yard").exists()
                || lab.paths().yards_dir.join("unpaused-yard").exists()
        },
    );
    let (ud_code, _, ud_err) = end(lab.sandyard().args(["deny", "shop.example"]));
    assert_eq!(ud_code, Some(0), "{ud_err}");

    let (u_code, u_out, u_err) = words(wait(unpaused));
    assert_eq!(
        u_code,
        Some(0),
        "unpaused starting yard must end without shop.example: out={u_out} err={u_err}"
    );
    assert_eq!(u_out, "the page of shop.example\n");

    until("all run files cleaned up", Duration::from_secs(30), || {
        lab.run_files().is_empty()
    });
}

/// A start says in one line what the owner's exclusions took off its list, in a terminal and
/// without one, and the record of the run holds one `ServerDenied` line for the name, right after
/// its `Start` line, with no connection cut. A start without an exclusion on its list says nothing.
#[test]
fn a_start_says_what_the_exclusions_took_off_and_the_record_holds_it() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };

    let (code, _, err) = end(owner.sandyard().args(["allow", "--global", "shop.example"]));
    assert_eq!(code, Some(0), "{err}");
    // The project has no yard yet, and excludes the name. A yard made later has it on its list
    // and takes it off.
    let (code, out, err) = end(owner.sandyard().args(["deny", "shop.example"]));
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.starts_with("Denied: shop.example:443"), "{out}");

    // Without a terminal.
    let (code, out, err) =
        end(&mut owner.run(&["--yard", "quiet", "--", "/bin/sh", "-c", "echo done"]));
    assert_eq!((code, out.as_str()), (Some(0), "done\n"), "{err}");
    assert!(
        err.contains(" To add one: sandyard allow NAME\nExcluded by owner denial: shop.example:443 (project).\n"),
        "{err}"
    );
    assert_eq!(err.matches("Excluded by owner denial").count(), 1, "{err}");

    // In a terminal.
    let mut win = Window::new(50, 200);
    let mut guard =
        win.start(&mut owner.run(&["--yard", "term", "--", "/bin/sh", "-c", "echo done"]));
    let before = win.read_to("Excluded by owner denial: shop.example:443 (project).");
    let before = before.replace("\r\n", "\n");
    assert!(
        before.ends_with(" To add one: sandyard allow NAME --yard term\n"),
        "{before:?}"
    );
    assert_eq!(guard.end().code(), Some(0));

    // The record of each run holds the name once, right after its first line.
    let runs = owner.runs();
    assert_eq!(runs.len(), 2, "{runs:?}");
    for run in &runs {
        let log = read_run_log(&owner.paths().logs_dir.join(format!("{run}.jsonl"))).unwrap();
        assert!(log.problems.is_empty(), "{run}: {:?}", log.problems);
        let denied: Vec<&LogEvent> = log
            .events
            .iter()
            .filter(|event| matches!(event, LogEvent::ServerDenied { .. }))
            .collect();
        assert_eq!(denied.len(), 1, "{run}: {:?}", log.events);
        assert!(
            matches!(
                (log.events.first(), denied[0]),
                (Some(LogEvent::Start { .. }), LogEvent::ServerDenied { host, port: 443, cut: 0, .. }) if host == "shop.example"
            ),
            "{run}: {:?}",
            log.events
        );
        assert!(
            log.events
                .iter()
                .all(|event| !matches!(event, LogEvent::ServerDenied { cut, .. } if *cut > 0)),
            "{run}: no connection was cut: {:?}",
            log.events
        );
    }

    // The control: with the exclusion taken back, a start says nothing and records nothing.
    let (code, _, err) = end(owner.sandyard().args(["allow", "shop.example"]));
    assert_eq!(code, Some(0), "{err}");
    let (code, _, err) =
        end(&mut owner.run(&["--yard", "after", "--", "/bin/sh", "-c", "echo done"]));
    assert_eq!(code, Some(0), "{err}");
    assert!(!err.contains("Excluded by owner denial"), "{err}");
    let runs = owner.runs();
    let log = read_run_log(&owner.paths().logs_dir.join(format!("{}.jsonl", runs[2]))).unwrap();
    assert!(log.problems.is_empty(), "{:?}", log.problems);
    assert!(
        log.events
            .iter()
            .all(|event| !matches!(event, LogEvent::ServerDenied { .. })),
        "{:?}",
        log.events
    );

    owner.nothing_is_left();
}

/// What the agent of a yard does for the tests of `allow --until-stop`. It tries the server once,
/// looks for the folder of the owner's control sockets, whose path is `$1`, says that it is
/// ready, and then fetches each address that the owner writes into `try`, until `finish`.
const UNTIL_STOP_AGENT: &str = r#"
curl -skS --max-time 5 https://shop.example/page > /dev/null 2>&1
test -e "$1"; echo $? > /home/yard/socket.code
echo 'Press Enter to allow shop.example for this run.'
touch /home/yard/ready
while [ ! -f /home/yard/finish ]; do
  if [ -f /home/yard/try ]; then
    url=$(cat /home/yard/try)
    rm -f /home/yard/try
    curl -skS --max-time 3 "$url" > /home/yard/try.out 2> /home/yard/try.err
    echo $? > /home/yard/try.new
    mv /home/yard/try.new /home/yard/try.code
  fi
  if [ -f /home/yard/slow ]; then
    rm -f /home/yard/slow
    (curl -skN https://shop.example/slow > /home/yard/slow.stream 2> /dev/null
     echo $? > /home/yard/slow.new; mv /home/yard/slow.new /home/yard/slow.code) &
  fi
  sleep 0.02
done
"#;

const SHOP: &str = "https://shop.example/page";
const PAGE: &str = "the page of shop.example\n";

/// Starts a yard with [`UNTIL_STOP_AGENT`]. Files of an earlier run of the same yard go first.
fn start_agent(owner: &Owner, yard: &str, live: bool) -> Child {
    let home = owner.home(yard);
    for name in [
        "ready",
        "socket.code",
        "try",
        "try.code",
        "finish",
        "slow",
        "slow.code",
    ] {
        let _ = fs::remove_file(home.join(name));
    }
    let sockets = owner.paths().runtime_dir;
    let mut words = vec![
        "--yard",
        yard,
        "--",
        "/bin/sh",
        "-c",
        UNTIL_STOP_AGENT,
        "sh",
    ];
    words.push(sockets.to_str().unwrap());
    if live {
        words.insert(0, "--live");
    }
    owner
        .run(&words)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Lets the agent of `yard` fetch `url` once, and returns curl's exit code and what it got.
fn try_in(owner: &Owner, yard: &str, url: &str) -> (String, String) {
    let home = owner.home(yard);
    let _ = fs::remove_file(home.join("try.code"));
    fs::write(home.join("try.next"), url).unwrap();
    fs::rename(home.join("try.next"), home.join("try")).unwrap();
    let mut code = String::new();
    until("the agent has tried", Duration::from_secs(15), || {
        code = fs::read_to_string(home.join("try.code")).unwrap_or_default();
        !code.is_empty()
    });
    let out = fs::read_to_string(home.join("try.out")).unwrap_or_default();
    (code.trim().to_owned(), out)
}

fn reaches_shop(owner: &Owner, yard: &str) -> bool {
    try_in(owner, yard, SHOP) == ("0".to_owned(), PAGE.to_owned())
}

/// `allow --until-stop` in the owner's shell, with `answer` typed at its question.
fn until_stop(
    owner: &Owner,
    run: &str,
    server: &str,
    answer: &str,
) -> (Option<i32>, String, String) {
    let mut child = owner
        .sandyard()
        .args(["allow", "--until-stop", "--run", run, server])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It may refuse before it reads the answer.
    let _ = child.stdin.take().unwrap().write_all(answer.as_bytes());
    words(wait(child))
}

fn events_of(owner: &Owner, run: &str) -> Vec<LogEvent> {
    let path = owner.paths().logs_dir.join(format!("{run}.jsonl"));
    read_run_log(&path).unwrap().events
}

/// The `allow` events of a run, with their mark for an opening until the run stops.
fn allowed_in_log(owner: &Owner, run: &str) -> Vec<(String, u16, bool)> {
    let events = events_of(owner, run);
    let allowed = events.into_iter().filter_map(|event| match event {
        LogEvent::ServerAllowed {
            host,
            port,
            until_stop,
            ..
        } => Some((host, port, until_stop)),
        _ => None,
    });
    allowed.collect()
}

/// Whether the filter of `run` has refused `host:port` as off its list, as the log says.
fn refused_in_log(owner: &Owner, run: &str, host: &str, port: u16) -> bool {
    events_of(owner, run).iter().any(|event| {
        matches!(event, LogEvent::Connection {
            source: EventSource::Filter,
            decision: ConnectionDecision::Blocked,
            host: h,
            port: p,
            rule,
            ..
        } if h == host && *p == port && rule == "not-on-list")
    })
}

/// The servers that the guide of `run` names as open until the run stops, and its `yard.txt`.
fn guide_of(owner: &Owner, run: &str) -> (serde_json::Value, String) {
    let shown = owner.paths().runtime_dir.join(run).join("shown");
    let json = fs::read_to_string(shown.join("yard.json")).unwrap_or_default();
    let json: serde_json::Value = serde_json::from_str(&json).unwrap_or_default();
    let text = fs::read_to_string(shown.join("yard.txt")).unwrap_or_default();
    (json["until_stop_servers"].clone(), text)
}

/// Every file that holds saved rules or exclusions of the owner, with its bytes.
fn saved_rules(owner: &Owner) -> Vec<(PathBuf, Vec<u8>)> {
    fn walk(dir: &Path, files: &mut Vec<(PathBuf, Vec<u8>)>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, files);
            } else {
                files.push((path.clone(), fs::read(&path).unwrap()));
            }
        }
    }
    let paths = owner.paths();
    let mut files = Vec::new();
    walk(paths.config_file.parent().unwrap(), &mut files);
    walk(
        &paths.yards_dir.parent().unwrap().join("denials"),
        &mut files,
    );
    for yard in fs::read_dir(&paths.yards_dir)
        .into_iter()
        .flatten()
        .flatten()
    {
        for name in ["rules.toml", "denials.json"] {
            let path = yard.path().join(name);
            if let Ok(bytes) = fs::read(&path) {
                files.push((path, bytes));
            }
        }
    }
    files.sort();
    files
}

fn signal(pid: &str, name: &str) {
    let status = Command::new("/bin/kill")
        .args([name, pid])
        .status()
        .unwrap();
    assert!(status.success(), "kill {name} {pid}");
}

/// The filter of `run`: the child of its supervisor in the role `internal-filter`.
fn filter_of(run: &str) -> String {
    let supervisor = supervisor_of(run);
    for task in fs::read_dir(format!("/proc/{supervisor}/task")).unwrap() {
        let children = fs::read_to_string(task.unwrap().path().join("children")).unwrap();
        for pid in children.split_whitespace() {
            let words = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            if words.split(|b| *b == 0).any(|w| w == b"internal-filter") {
                return pid.to_owned();
            }
        }
    }
    panic!("run {run} has no filter");
}

/// How many shared `flock` locks `pid` holds now.
fn shared_locks_of(pid: &str) -> usize {
    let locks = fs::read_to_string("/proc/locks").unwrap();
    (locks.lines())
        .filter(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            words.get(1) == Some(&"FLOCK")
                && words.get(3) == Some(&"READ")
                && words.get(4) == Some(&pid)
        })
        .count()
}

/// The process of the supervisor of `run`, which this test started.
fn supervisor_of(run: &str) -> String {
    let pid = property(&unit(run), "MainPID").trim().to_owned();
    assert!(pid.parse::<u32>().unwrap() > 1, "{pid}");
    pid
}

/// Asks `run` until its filter's refusal has reached the supervisor, and returns the last
/// answer. Only `no-block-seen` is asked again.
fn until_stop_once_seen(owner: &Owner, run: &str) -> (Option<i32>, String, String, Instant) {
    use sandyard::supervisor::NO_BLOCK_SEEN;
    let seen_by = Instant::now() + Duration::from_secs(10);
    loop {
        let began = Instant::now();
        let (code, out, err) = until_stop(owner, run, "shop.example:443", "yes\n");
        let unseen = err.starts_with(&format!("sandyard: refused: {NO_BLOCK_SEEN}\n"));
        if !unseen || Instant::now() >= seen_by {
            return (code, out, err, began);
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// `allow --until-stop` with two `--live` yards of one project that both have tried
/// `shop.example`, and an ordinary one. Each wrong selection, Enter alone, and the agent
/// inside open nothing, and the saved rules stay the same byte for byte. After `yes` only the
/// named yard reaches the server, within two seconds, and only on that port; its log and its
/// guide say so and when it closes. An unrelated rule leaves it open. A lost answer tells the
/// owner that nobody knows, and the log, the guide and the filter still agree. `deny` closes
/// it at once, and the guide follows within two seconds.
#[test]
fn allow_until_stop_opens_one_server_for_one_live_run() {
    use sandyard::supervisor::{NO_BLOCK_SEEN, NOT_LIVE, NOT_THIS_RUN};
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let paths = owner.paths();

    // Positive control outside the yard: `shop.example` is reachable directly from the host.
    let host_check = Command::new("/usr/bin/curl")
        .args(["-skS", "--max-time", "5", SHOP])
        .output()
        .unwrap();
    assert!(host_check.status.success(), "{host_check:?}");
    assert_eq!(host_check.stdout, PAGE.as_bytes());

    // A run that has already ended, for the ID that is no longer running.
    let (code, _, err) =
        end(&mut owner.run(&["--yard", "ended", "--", "/bin/sh", "-c", "echo done"]));
    assert_eq!(code, Some(0), "{err}");
    let ended_id = owner.runs().last().unwrap().clone();

    let run_1 = start_agent(&owner, "yard-1", true);
    let run_2 = start_agent(&owner, "yard-2", true);
    let run_3 = start_agent(&owner, "yard-3", false);
    until("all three yards are ready", Duration::from_secs(60), || {
        ["yard-1", "yard-2", "yard-3"]
            .iter()
            .all(|y| owner.home(y).join("ready").exists())
    });
    let run_id = |yard: &str| active_run_of_yard(&paths.yards_dir.join(yard));
    let (id_1, id_2, id_3) = (run_id("yard-1"), run_id("yard-2"), run_id("yard-3"));
    for id in [&id_1, &id_2] {
        until(
            "the filter's refusal is in the log",
            Duration::from_secs(10),
            || refused_in_log(&owner, id, "shop.example", 443),
        );
    }
    let before = saved_rules(&owner);

    // Nothing inside the yard reaches the owner's control sockets, which are there outside.
    assert!(paths.runtime_dir.join(format!("{id_1}.ctl")).exists());
    for yard in ["yard-1", "yard-2"] {
        let code = fs::read_to_string(owner.home(yard).join("socket.code")).unwrap();
        assert_eq!(code.trim(), "1", "{yard}");
    }

    // Enter alone, and any other answer than `yes`, send nothing.
    for answer in ["\n", "", "y\n", "Press Enter\n"] {
        let (code, out, err) = until_stop(&owner, &id_1, "shop.example:443", answer);
        assert_eq!(code, Some(1), "{err}");
        assert_eq!(out, "");
        assert!(err.contains("uploads"), "{err}");
        assert!(
            err.contains("sandyard: refused: invalid-command\n")
                && err.contains(&format!("so nothing was sent to run {id_1}.")),
            "{err}"
        );
        assert!(!err.contains("closed"), "{err}");
    }
    // A missing port, port 80 and a second server.
    for words in [
        vec!["shop.example"],
        vec!["shop.example:80"],
        vec!["shop.example:443", "other.example:443"],
    ] {
        let mut args = vec!["allow", "--until-stop", "--run", &id_1];
        args.extend(&words);
        let (code, out, err) = end(owner.sandyard().args(&args).stdin(Stdio::null()));
        assert_eq!((code, out.as_str()), (Some(1), ""), "{words:?}: {err}");
        assert!(!err.contains("uploads"), "{words:?}: {err}");
    }
    // The right ID of the ordinary yard.
    let (code, _, err) = until_stop(&owner, &id_3, "shop.example:443", "yes\n");
    assert_ne!(code, Some(0), "{err}");
    assert!(
        err.contains(&format!("sandyard: refused: {NOT_LIVE}\n")),
        "{err}"
    );
    // Another yard's ID, sent to this yard's socket.
    let ControlResponse::Refused { refusal } = ask_from_here(
        &paths,
        &RunId::new(&id_1).unwrap(),
        &ControlRequest::AllowUntilStop {
            run: RunId::new(&id_2).unwrap(),
            server: AllowedServer {
                host: "shop.example".to_owned(),
                port: 443,
            },
        },
    )
    .unwrap() else {
        panic!("a request naming another run must be refused");
    };
    assert_eq!(refusal.code, NOT_THIS_RUN, "{}", refusal.message);
    // An ID that has ended.
    let (code, _, err) = until_stop(&owner, &ended_id, "shop.example:443", "yes\n");
    assert_ne!(code, Some(0), "{err}");
    assert!(
        err.contains("yard-stopped")
            && err.contains(&format!("No run with ID {ended_id} is running")),
        "{err}"
    );
    // A server that this run's filter never refused.
    let (code, _, err) = until_stop(&owner, &id_1, "never.example:443", "yes\n");
    assert_ne!(code, Some(0), "{err}");
    assert!(
        err.contains("no unused refusal for never.example:443"),
        "{err}"
    );
    assert!(
        err.contains(&format!("sandyard: refused: {NO_BLOCK_SEEN}\n")),
        "{err}"
    );
    for yard in ["yard-1", "yard-2", "yard-3"] {
        assert!(!reaches_shop(&owner, yard), "{yard}");
    }
    assert!(allowed_in_log(&owner, &id_1).is_empty());
    assert_eq!(saved_rules(&owner), before, "the rules changed");

    // `yes` for yard-1: open within two seconds, for yard-1 alone and on this port alone.
    let (code, out, err, began) = until_stop_once_seen(&owner, &id_1);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        out,
        format!("Open until run {id_1} stops: shop.example:443.\n")
    );
    assert!(
        err.contains("all of shop.example:443") && err.contains("uploads"),
        "{err}"
    );
    // The guide names it within the same two seconds.
    let marked = serde_json::json!([{"host": "shop.example", "port": 443}]);
    until(
        "yard-1 reaches the server and the guide names it",
        Duration::from_secs(2),
        || guide_of(&owner, &id_1).0 == marked && reaches_shop(&owner, "yard-1"),
    );
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    // The first opening used the refusal. A retry leaves that opening alone.
    let (code, _, err) = until_stop(&owner, &id_1, "shop.example:443", "yes\n");
    assert_ne!(code, Some(0), "{err}");
    assert!(
        err.contains(&format!("sandyard: refused: {NO_BLOCK_SEEN}\n")),
        "{err}"
    );
    assert!(
        err.contains("changed nothing") && !err.contains("stays closed"),
        "{err}"
    );
    assert!(reaches_shop(&owner, "yard-1"));
    let (code, _) = try_in(&owner, "yard-1", "https://shop.example:8443/page");
    assert_ne!(code, "0");
    until(
        "the refusal of the other port is in the log",
        Duration::from_secs(10),
        || refused_in_log(&owner, &id_1, "shop.example", 8443),
    );
    assert!(!reaches_shop(&owner, "yard-2"));
    assert!(!reaches_shop(&owner, "yard-3"));
    assert_eq!(
        allowed_in_log(&owner, &id_1),
        [("shop.example".to_owned(), 443, true)]
    );
    let (json, text) = guide_of(&owner, &id_1);
    assert_eq!(json, marked);
    assert!(
        text.contains("1 server closes when this run stops."),
        "{text}"
    );
    assert_eq!(guide_of(&owner, &id_2).0, serde_json::json!([]));
    assert_eq!(saved_rules(&owner), before, "the rules changed");

    // An unrelated saved rule leaves it open.
    let (code, _, err) = end(owner
        .sandyard()
        .args(["allow", "--yard", "yard-1", "other.example"]));
    assert_eq!(code, Some(0), "{err}");
    thread::sleep(Duration::from_millis(500));
    assert!(reaches_shop(&owner, "yard-1"));
    assert_eq!(guide_of(&owner, &id_1).0, marked);

    // A lost answer: the supervisor of yard-2 stands still beyond the owner's patience.
    let pid = supervisor_of(&id_2);
    signal(&pid, "-STOP");
    let began = Instant::now();
    let (code, _, err) = until_stop(&owner, &id_2, "shop.example:443", "yes\n");
    signal(&pid, "-CONT");
    assert_ne!(code, Some(0), "{err}");
    assert!(
        began.elapsed() < Duration::from_millis(2_500),
        "{:?}",
        began.elapsed()
    );
    assert!(
        err.contains("unknown") && err.contains(&format!("sandyard stop --run {id_2}")),
        "{err}"
    );
    // Whatever came of it, the log, the guide and the filter of yard-2 agree.
    thread::sleep(Duration::from_secs(2));
    let opened = allowed_in_log(&owner, &id_2) == [("shop.example".to_owned(), 443, true)];
    let guided = guide_of(&owner, &id_2).0 == marked;
    assert_eq!((guided, reaches_shop(&owner, "yard-2")), (opened, opened));
    if !opened {
        assert!(allowed_in_log(&owner, &id_2).is_empty());
    }

    // `deny` cuts a download that runs, and the guide follows, together within two seconds.
    let home_1 = owner.home("yard-1");
    fs::write(home_1.join("slow"), "").unwrap();
    until("the download runs", Duration::from_secs(10), || {
        fs::read_to_string(home_1.join("slow.stream")).is_ok_and(|s| s.contains("part\n"))
    });
    let began = Instant::now();
    let (code, _, err) = end(owner.sandyard().args(["deny", "shop.example"]));
    assert_eq!(code, Some(0), "{err}");
    until(
        "the download is cut and the guide no longer names it",
        Duration::from_secs(2),
        || home_1.join("slow.code").exists() && guide_of(&owner, &id_1).0 == serde_json::json!([]),
    );
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    let stream = fs::read_to_string(home_1.join("slow.stream")).unwrap();
    // Cut: it had begun, and it ended long before its end.
    assert!(
        stream.contains("part\n") && !stream.contains("all\n"),
        "{stream:?}"
    );
    assert!(!reaches_shop(&owner, "yard-1"));
    assert!(
        !guide_of(&owner, &id_1)
            .1
            .contains("closes when this run stops")
    );
    assert!(!reaches_shop(&owner, "yard-2"));
    // The denial is in the log before `deny` ends. The refusal after it comes a moment later.
    until(
        "a refusal after the denial is in the log",
        Duration::from_secs(10),
        || {
            let events = events_of(&owner, &id_1);
            let denied = events.iter().position(|event| {
                matches!(event, LogEvent::ServerDenied { host, port: 443, .. } if host == "shop.example")
            });
            let denied = denied.expect("the log has the denial");
            events[denied..].iter().any(|event| {
                matches!(event, LogEvent::Connection {
                    source: EventSource::Filter,
                    decision: ConnectionDecision::Blocked,
                    host,
                    port: 443,
                    ..
                } if host == "shop.example")
            })
        },
    );

    // The filter of yard-1 stands still while it is asked to open the port it refused. The
    // stores are held for at most a second, so a denial for yard-2 goes through, and the run
    // of yard-1 ends, because nobody knows whether its filter opened the server.
    let (supervisor, filter) = (supervisor_of(&id_1), filter_of(&id_1));
    let locks_before = shared_locks_of(&supervisor);
    signal(&filter, "-STOP");
    let mut asking = owner
        .sandyard()
        .args(["allow", "--until-stop", "--run", &id_1, "shop.example:8443"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    asking.stdin.take().unwrap().write_all(b"yes\n").unwrap();
    until("the stores are held", Duration::from_secs(5), || {
        shared_locks_of(&supervisor) > locks_before
    });
    let began = Instant::now();
    let (code, _, err) = end(owner
        .sandyard()
        .args(["deny", "--yard", "yard-2", "other.example"]));
    assert_eq!(code, Some(0), "{err}");
    let waited = began.elapsed();
    let (code, _, err) = words(wait(asking));
    // Only for a run without this repair, which would leave the filter stopped.
    let _ = Command::new("/bin/kill").args(["-CONT", &filter]).status();
    assert!(waited < Duration::from_secs(2), "{waited:?}");
    assert_ne!(code, Some(0), "{err}");
    // On a busy computer the answer can come after the owner's command has stopped waiting.
    let is_told = err.contains("allow-failed") && err.contains("ends this run");
    assert!(is_told || err.contains("is unknown"), "{err}");
    let (code, _, err) = words(wait(run_1));
    assert_ne!(code, Some(0), "{err}");
    assert!(!Path::new(&format!("/proc/{filter}")).exists());

    for yard in ["yard-2", "yard-3"] {
        fs::write(owner.home(yard).join("finish"), "go\n").unwrap();
    }
    for run in [run_2, run_3] {
        let (code, _, err) = words(wait(run));
        assert_eq!(code, Some(0), "{err}");
    }
    owner.nothing_is_left();
}

/// An opening until the run stops ends with the run, whether it is stopped or its supervisor
/// dies. The old ID is refused afterwards, and a new run of the same yard has the server
/// closed. A guide that cannot be written after the opening ends the run.
#[test]
fn an_opening_until_stop_ends_with_its_run() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let paths = owner.paths();
    let ready = |yard: &str| {
        until("the yard is ready", Duration::from_secs(60), || {
            owner.home(yard).join("ready").exists()
        });
        let id = active_run_of_yard(&paths.yards_dir.join(yard));
        until(
            "the filter's refusal is in the log",
            Duration::from_secs(10),
            || refused_in_log(&owner, &id, "shop.example", 443),
        );
        id
    };
    let replay = |old: &str| {
        let (code, _, err) = until_stop(&owner, old, "shop.example:443", "yes\n");
        assert_ne!(code, Some(0), "{err}");
        assert!(
            err.contains("yard-stopped")
                && err.contains(&format!("No run with ID {old} is running")),
            "{err}"
        );
    };
    let before = saved_rules(&owner);
    for crash in [false, true] {
        let child = start_agent(&owner, "again", true);
        let old = ready("again");
        let (code, _, err, _) = until_stop_once_seen(&owner, &old);
        assert_eq!(code, Some(0), "{err}");
        until(
            "the yard reaches the server",
            Duration::from_secs(2),
            || reaches_shop(&owner, "again"),
        );
        if crash {
            signal(&supervisor_of(&old), "-KILL");
        } else {
            let (code, _, err) = end(owner.sandyard().args(["stop", "--run", &old]));
            assert_eq!(code, Some(0), "{err}");
        }
        let _ = wait(child);
        replay(&old);

        // The same name again: a new run, with the server closed and nothing in its guide.
        let child = start_agent(&owner, "again", true);
        let new = ready("again");
        assert_ne!(new, old);
        assert!(!reaches_shop(&owner, "again"), "crash: {crash}");
        assert_eq!(guide_of(&owner, &new).0, serde_json::json!([]));
        assert!(allowed_in_log(&owner, &new).is_empty());
        replay(&old);
        assert!(!reaches_shop(&owner, "again"), "crash: {crash}");
        fs::write(owner.home("again").join("finish"), "go\n").unwrap();
        let (code, _, err) = words(wait(child));
        assert_eq!(code, Some(0), "{err}");
    }
    assert_eq!(saved_rules(&owner), before, "the rules changed");

    // The confirmation cannot be written, but the run has opened the server.
    let child = start_agent(&owner, "full", true);
    let id = ready("full");
    let full = fs::File::options().write(true).open("/dev/full").unwrap();
    let mut allow = owner
        .sandyard()
        .args(["allow", "--until-stop", "--run", &id, "shop.example:443"])
        .stdin(Stdio::piped())
        .stdout(full)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    allow.stdin.take().unwrap().write_all(b"yes\n").unwrap();
    let (code, _, err) = words(wait(allow));
    assert!(reaches_shop(&owner, "full"));
    fs::write(owner.home("full").join("finish"), "go\n").unwrap();
    assert_eq!(words(wait(child)).0, Some(0));
    assert_eq!(code, Some(0), "{err}");
    assert!(err.contains("could not write the confirmation"), "{err}");
    assert!(err.contains(&format!("Open until run {id} stops: shop.example:443.")));

    // The guide cannot be written: the owner hears that it failed, and the run ends.
    let child = start_agent(&owner, "broken", true);
    let id = ready("broken");
    fs::write(
        paths.runtime_dir.join(&id).join("yard.json"),
        "in the way\n",
    )
    .unwrap();
    let (code, out, err, _) = until_stop_once_seen(&owner, &id);
    assert_ne!(code, Some(0), "{err}");
    assert_eq!(out, "");
    assert!(err.contains("sandyard: refused: allow-failed\n"), "{err}");
    let (code, _, err) = words(wait(child));
    assert_ne!(code, Some(0), "{err}");
    assert_eq!(owner.end_in_log(&id).0, EndReason::SupervisorError);
    replay(&id);
    assert_eq!(saved_rules(&owner), before, "the rules changed");
    owner.nothing_is_left();
}

/// Limits.md promises it: a yard does not go on without its filter.
#[test]
fn a_yard_ends_when_its_filter_dies() {
    let Some(owner) = Owner::new() else { return };
    let script = "echo ready; while [ ! -e ~/done ]; do sleep 0.05; done; echo done";
    let start = |yard: &str| {
        let words = ["--yard", yard, "--", "/bin/sh", "-c", script];
        let mut run = owner.run(&words);
        let child = run.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = child.spawn().unwrap();
        let mut ready = [0; 6];
        std::io::Read::read_exact(child.stdout.as_mut().unwrap(), &mut ready).unwrap();
        assert_eq!(&ready, b"ready\n");
        child
    };
    let run_of = |yard: &str| active_run_of_yard(&owner.paths().yards_dir.join(yard));
    let (first, second) = (start("yard-1"), start("yard-2"));
    let run = run_of("yard-1");
    // SAFETY: a process of this test, which its own service has just named.
    let killed = unsafe { libc::kill(find_filter_pid(&unit(&run)), libc::SIGKILL) };
    assert_eq!(killed, 0);
    let first = wait(first);
    assert_ne!(first.status.code(), Some(0));
    assert_eq!(first.stdout, b"", "it did not come to its end");
    assert_eq!(owner.end_in_log(&run).0, EndReason::FilterDied);

    // The control: the same command with a living filter goes on and comes to its end.
    fs::write(owner.home("yard-2").join("done"), "").unwrap();
    let second = wait(second);
    assert_eq!(second.status.code(), Some(0));
    assert_eq!(second.stdout, b"done\n");
    owner.nothing_is_left();
}

#[test]
fn deny_between_publish_and_refresh_blocks_and_logs_server_denied_for_all_scopes() {
    if !outside() {
        return;
    }
    let Some(lab) = Lab::new() else { return };

    for host in ["shop.example", "chatgpt.com"] {
        let (code, _, err) = end(lab.sandyard().args(["allow", "--global", host]));
        assert_eq!(code, Some(0), "{err}");
    }

    let probe = "\
if curl -skS --max-time 5 https://shop.example/page; then
    echo REACHED
    exit 9
fi
curl -skS --max-time 5 https://chatgpt.com/page
";

    let denials_dir = lab.paths().yards_dir.with_file_name("denials");
    let project_id = identify_project(&lab.base.join("project"))
        .unwrap()
        .project_id;
    let project_denials = denials_dir
        .join("projects")
        .join(format!("{project_id}.json"));
    let global_denials = denials_dir.join("global.json");

    for scope in ["yard", "project", "global"] {
        if scope == "global" {
            // Clear the project exclusion from the previous iteration; with two existing yards in
            // the project, `sandyard allow shop.example` clears only the project exclusion.
            let (code, _, err) = end(lab.sandyard().args(["allow", "shop.example"]));
            assert_eq!(code, Some(0), "reset before global: {err}");
        }

        let yard_name = format!("deny-pub-{scope}");
        let stage_dir = lab.paths().yards_dir.join(format!(".tmp-{yard_name}"));
        let final_dir = lab.paths().yards_dir.join(&yard_name);

        lab.fail("hold Published");
        let child = lab
            .sandyard()
            .args([
                "run",
                "--memory",
                "512M",
                "--max-processes",
                "128",
                "--cpus",
                "1.5",
                "--time-limit",
                "120s",
                "--yard",
                &yard_name,
                "--",
                "/bin/sh",
                "-c",
                probe,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut guard = HeldRun {
            lab: &lab,
            homes: [stage_dir.join("home"), final_dir.join("home")],
            child: Some(child),
        };

        lab.until_held();
        let run_name = fs::read_to_string(stage_dir.join(".lock"))
            .unwrap_or_else(|_| fs::read_to_string(final_dir.join(".lock")).unwrap())
            .trim()
            .to_owned();
        assert!(!run_name.is_empty(), "{scope}: missing run_name in .lock");

        let mut deny_cmd = lab.sandyard();
        match scope {
            "yard" => {
                deny_cmd.args(["deny", "--yard", &yard_name, "shop.example"]);
            }
            "project" => {
                deny_cmd.args(["deny", "shop.example"]);
            }
            "global" => {
                deny_cmd.args(["deny", "--global", "shop.example"]);
            }
            _ => unreachable!(),
        }
        let deny_child = deny_cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        until(
            &format!("{scope} deny writes rules/exclusions before refresh_network_rules"),
            Duration::from_secs(10),
            || match scope {
                "yard" => stage_dir.join("rules.toml").exists(),
                "project" => {
                    fs::read_to_string(&project_denials)
                        .unwrap_or_default()
                        .contains("shop.example")
                        && stage_dir.join("rules.toml").exists()
                }
                "global" => {
                    fs::read_to_string(&global_denials)
                        .unwrap_or_default()
                        .contains("shop.example")
                        && !fs::read_to_string(&lab.paths().config_file)
                            .unwrap_or_default()
                            .contains("shop.example")
                }
                _ => unreachable!(),
            },
        );

        lab.release();

        let (deny_code, _deny_out, deny_err) = words(wait(deny_child));
        assert_eq!(deny_code, Some(0), "{scope}: deny failed: {deny_err}");

        let (run_code, run_out, run_err) = words(wait(guard.child.take().unwrap()));
        assert!(!lab.hold_ran_out(), "{scope}: hold Published timed out");
        assert_eq!(
            run_code,
            Some(0),
            "{scope}: yard must block shop.example and allow chatgpt.com: out={run_out} err={run_err}"
        );
        assert_eq!(run_out, "the page of shop.example\n", "{scope}");

        let log = read_run_log(&lab.paths().logs_dir.join(format!("{run_name}.jsonl"))).unwrap();
        assert!(log.problems.is_empty(), "{scope}: {:?}", log.problems);
        let start_servers = log
            .events
            .iter()
            .find_map(|e| match e {
                LogEvent::Start {
                    allowed_servers, ..
                } => Some(allowed_servers),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{scope}: missing Start event: {:?}", log.events));
        assert!(
            !start_servers.iter().any(|s| s.host == "shop.example"),
            "{scope}: Start must not list denied shop.example: {start_servers:?}"
        );
        assert!(
            start_servers.iter().any(|s| s.host == "chatgpt.com"),
            "{scope}: Start must keep chatgpt.com: {start_servers:?}"
        );
        let denied_count = log
            .events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    LogEvent::ServerDenied {
                        host,
                        port: 443,
                        ..
                    } if host == "shop.example"
                )
            })
            .count();
        assert_eq!(
            denied_count, 1,
            "{scope}: expected exactly one ServerDenied for shop.example: {:?}",
            log.events
        );
    }

    until(
        "all deny-pub run files cleaned up",
        Duration::from_secs(30),
        || lab.run_files().is_empty(),
    );
}

#[test]
fn allow_between_publish_and_refresh_matches_answer_printed_list_log_and_filter() {
    if !outside() {
        return;
    }
    let Some(lab) = Lab::new() else { return };

    let write_private = |path: &Path, content: &str| {
        ensure_private_dir(path.parent().unwrap()).unwrap();
        let tmp = path.with_extension("new");
        fs::write(&tmp, content).unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).unwrap();
        fs::rename(&tmp, path).unwrap();
    };
    let denials_dir = lab.paths().yards_dir.with_file_name("denials");
    let project_id = identify_project(&lab.base.join("project"))
        .unwrap()
        .project_id;
    let project_denials = denials_dir
        .join("projects")
        .join(format!("{project_id}.json"));
    let global_denials = denials_dir.join("global.json");

    write_private(
        &lab.paths().config_file,
        "allowed_servers = [\"chatgpt.com\"]\n",
    );
    // Keep a second yard in the project so project-scope `sandyard allow shop.example` clears the
    // project exclusion rather than targeting a lone yard.
    let (code, _, err) = end(lab.sandyard().args([
        "run",
        "--memory",
        "512M",
        "--max-processes",
        "128",
        "--cpus",
        "1.5",
        "--time-limit",
        "120s",
        "--yard",
        "allow-pub-other",
        "--",
        "/bin/sh",
        "-c",
        "true",
    ]));
    assert_eq!(code, Some(0), "setup other yard: {err}");

    let probe = "\
while [ ! -f /home/yard/go ]; do
    sleep 0.02
done
if curl -skS --max-time 5 https://shop.example/page >/dev/null 2>&1; then
    echo SHOP_OPEN
else
    echo SHOP_CLOSED
fi
curl -skS --max-time 5 https://chatgpt.com/page
";

    for live in [false, true] {
        for scope in ["yard", "project", "global"] {
            let mode = if live { "live" } else { "plain" };
            let label = format!("{mode}/{scope}");
            let yard_name = format!("allow-pub-{mode}-{scope}");
            let final_dir = lab.paths().yards_dir.join(&yard_name);

            let _ = fs::remove_dir_all(&denials_dir);
            match scope {
                "yard" => {
                    write_private(
                        &lab.paths().config_file,
                        "allowed_servers = [\"chatgpt.com\"]\n",
                    );
                }
                "project" => {
                    write_private(
                        &lab.paths().config_file,
                        "allowed_servers = [\"chatgpt.com\", \"shop.example\"]\n",
                    );
                    let (dc, _, de) = end(lab.sandyard().args(["deny", "shop.example"]));
                    assert_eq!(dc, Some(0), "{label}: setup project deny: {de}");
                }
                "global" => {
                    write_private(
                        &lab.paths().config_file,
                        "allowed_servers = [\"chatgpt.com\"]\n",
                    );
                }
                _ => unreachable!(),
            }

            // Pre-create the yard after setting up rules/exclusions so it exists for `--yard` and
            // inherits global rules (no per-yard `rules.toml`) for `project` and `global`.
            lab.fail("");
            let (pc, _, pe) = end(lab.sandyard().args([
                "run",
                "--memory",
                "512M",
                "--max-processes",
                "128",
                "--cpus",
                "1.5",
                "--time-limit",
                "120s",
                "--yard",
                &yard_name,
                "--",
                "/bin/sh",
                "-c",
                "true",
            ]));
            assert_eq!(pc, Some(0), "{label}: pre-create yard: {pe}");
            assert!(
                !final_dir.join("rules.toml").exists(),
                "{label}: pre-created yard unexpectedly has rules.toml"
            );

            lab.fail("hold Published");
            let mut run_cmd = lab.sandyard();
            run_cmd.args([
                "run",
                "--memory",
                "512M",
                "--max-processes",
                "128",
                "--cpus",
                "1.5",
                "--time-limit",
                "120s",
                "--yard",
                &yard_name,
            ]);
            if live {
                run_cmd.arg("--live");
            }
            run_cmd.args(["--", "/bin/sh", "-c", probe]);
            let child = run_cmd
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut guard = HeldRun {
                lab: &lab,
                homes: [
                    lab.paths().yards_dir.join(format!(".tmp-{yard_name}/home")),
                    final_dir.join("home"),
                ],
                child: Some(child),
            };

            lab.until_held();
            let run_name = fs::read_to_string(final_dir.join(".lock"))
                .unwrap()
                .trim()
                .to_owned();
            assert!(!run_name.is_empty(), "{label}: missing run_name in .lock");

            let mut allow_cmd = lab.sandyard();
            match scope {
                "yard" => {
                    allow_cmd.args(["allow", "--yard", &yard_name, "shop.example"]);
                }
                "project" => {
                    allow_cmd.args(["allow", "shop.example"]);
                }
                "global" => {
                    allow_cmd.args(["allow", "--global", "shop.example"]);
                }
                _ => unreachable!(),
            }
            let allow_child = allow_cmd
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();

            until(
                &format!("{label}: allow writes rules/exclusions before refresh_network_rules"),
                Duration::from_secs(10),
                || match scope {
                    "yard" => fs::read_to_string(final_dir.join("rules.toml"))
                        .unwrap_or_default()
                        .contains("shop.example"),
                    "project" => !fs::read_to_string(&project_denials)
                        .unwrap_or_default()
                        .contains("shop.example"),
                    "global" => {
                        fs::read_to_string(&lab.paths().config_file)
                            .unwrap_or_default()
                            .contains("shop.example")
                            && !fs::read_to_string(&global_denials)
                                .unwrap_or_default()
                                .contains("shop.example")
                    }
                    _ => unreachable!(),
                },
            );

            lab.release();

            let (allow_code, allow_out, allow_err) = words(wait(allow_child));
            assert_eq!(allow_code, Some(0), "{label}: allow failed: {allow_err}");

            // Let the yard probe the network only after `allow` got its reply from the supervisor.
            fs::write(final_dir.join("home/go"), "go\n").unwrap();

            let (run_code, run_out, run_err) = words(wait(guard.child.take().unwrap()));
            assert!(!lab.hold_ran_out(), "{label}: hold Published timed out");
            assert_eq!(run_code, Some(0), "{label}: run failed: err={run_err}");

            // 1. The list at the start names shop.example exactly when this run opens it.
            let servers_line = run_err
                .lines()
                .find(|line| line.starts_with("Servers on the list: "))
                .unwrap_or_else(|| {
                    panic!("{label}: missing Servers on the list line in stderr: {run_err}")
                });
            assert!(
                servers_line.contains("chatgpt.com"),
                "{label}: {servers_line}"
            );
            assert_eq!(
                servers_line.contains("shop.example"),
                live,
                "{label}: {servers_line}"
            );
            // The line below it agrees: the `allow` of the project has cleared its exclusion.
            assert_eq!(
                run_err.contains("Excluded by owner denial: shop.example:443 (project).\n"),
                scope == "project" && !live,
                "{label}: {run_err}"
            );

            // 2. Answer of `allow` must agree with whether the yard runs with `--live`.
            if live {
                assert!(
                    allow_out.contains("open now") || allow_out.contains("now in "),
                    "{label}: expected allow answer to report open now: {allow_out}"
                );
                assert!(
                    !allow_out.contains("without --live"),
                    "{label}: unexpected non-live wording: {allow_out}"
                );
            } else {
                assert!(
                    allow_out.contains("without --live"),
                    "{label}: expected allow answer to report closed without --live: {allow_out}"
                );
                assert!(
                    !allow_out.contains("open now") && !allow_out.contains("now in "),
                    "{label}: non-live allow must not claim open now: {allow_out}"
                );
            }

            // 3. Log `Start` has the list from before the `allow`; `ServerAllowed` only with `--live`.
            let log_path = lab.paths().logs_dir.join(format!("{run_name}.jsonl"));
            let log = read_run_log(&log_path).unwrap();
            assert!(log.problems.is_empty(), "{label}: {:?}", log.problems);
            let start_servers = log
                .events
                .iter()
                .find_map(|e| match e {
                    LogEvent::Start {
                        allowed_servers, ..
                    } => Some(allowed_servers),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{label}: missing Start event: {:?}", log.events));
            assert!(
                start_servers.iter().any(|s| s.host == "chatgpt.com"),
                "{label}: Start missing chatgpt.com: {start_servers:?}"
            );
            assert!(
                !start_servers.iter().any(|s| s.host == "shop.example"),
                "{label}: Start must have the list without shop.example: {start_servers:?}"
            );
            let allowed_events = log
                .events
                .iter()
                .filter(|e| {
                    matches!(
                        e,
                        LogEvent::ServerAllowed {
                            host,
                            port: 443,
                            until_stop: false,
                            ..
                        } if host == "shop.example"
                    )
                })
                .count();
            if live {
                assert_eq!(
                    allowed_events, 1,
                    "{label}: expected exactly one ServerAllowed for shop.example: {:?}",
                    log.events
                );
            } else {
                assert_eq!(
                    allowed_events, 0,
                    "{label}: non-live yard must not log ServerAllowed: {:?}",
                    log.events
                );
            }

            // 4. Filter/nono enforcement must match the answer and the log.
            let expected_out = if live {
                "SHOP_OPEN\nthe page of shop.example\n"
            } else {
                "SHOP_CLOSED\nthe page of shop.example\n"
            };
            assert_eq!(
                run_out, expected_out,
                "{label}: actual network access disagreed with allow/log: err={run_err}"
            );
        }
    }

    until(
        "all allow-pub run files cleaned up",
        Duration::from_secs(30),
        || lab.run_files().is_empty(),
    );
}

/// The first seconds of a start: the launcher has read the rules, and no command sees the run yet.
/// `allow` then finds no run to ask. A `--live` run takes the server in all the same, and says so.
/// The control is the same start without `--live`, which has it only from the next start.
#[test]
fn allow_before_the_run_is_seen_opens_in_a_live_yard_that_is_starting() {
    if !outside() {
        return;
    }
    let Some(lab) = Lab::new() else { return };
    let (code, _, err) = end(lab.sandyard().args(["allow", "--global", "chatgpt.com"]));
    assert_eq!(code, Some(0), "{err}");
    let limits = [
        "--memory",
        "512M",
        "--max-processes",
        "128",
        "--cpus",
        "1.5",
        "--time-limit",
        "120s",
    ];
    let probe = "\
if curl -skS --max-time 5 https://shop.example/page >/dev/null 2>&1; then
    echo SHOP_OPEN
else
    echo SHOP_CLOSED
fi
curl -skS --max-time 5 https://chatgpt.com/page
";
    for live in [false, true] {
        let yard = if live { "early-live" } else { "early-plain" };
        let folder = lab.paths().yards_dir.join(yard);
        let run = |script: &str| {
            let mut run = lab.sandyard();
            run.arg("run").args(limits).args(["--yard", yard]);
            run.args(live.then_some("--live"));
            run.args(["--", "/bin/sh", "-c", script]);
            run
        };
        // The yard exists, so that `allow --yard` finds it.
        lab.fail("");
        let (code, _, err) = end(&mut run("true"));
        assert_eq!(code, Some(0), "{yard}: {err}");

        lab.fail("hold Unseen");
        let child = run(probe)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut guard = HeldRun {
            lab: &lab,
            homes: [folder.join("home"), folder.join("home")],
            child: Some(child),
        };
        lab.until_held();
        let named = fs::read_to_string(folder.join(".lock")).unwrap();
        assert_eq!(named, "", "{yard}: the run is seen already");
        let (code, said, err) = end(lab
            .sandyard()
            .args(["allow", "--yard", yard, "shop.example"]));
        assert_eq!(code, Some(0), "{yard}: {err}");
        assert_eq!(
            said,
            format!(
                "Allowed from the next start: shop.example:443\nYard {yard} is in use, but no run \
                 could be asked there yet. If it is just starting with --live, the start takes in \
                 shop.example:443 too, and says whether it is open.\n"
            )
        );
        lab.release();

        let (code, out, err) = words(wait(guard.child.take().unwrap()));
        assert!(!lab.hold_ran_out(), "{yard}: the hold was over too soon");
        assert_eq!(code, Some(0), "{yard}: {err}");
        let news = "sandyard: shop.example:443 was allowed while this run started, and is open in \
                    this run too.\n";
        assert_eq!(err.contains(news), live, "{yard}: {err}");
        // The list right above it says the same.
        let list = "Servers on the list: chatgpt.com, shop.example.";
        assert_eq!(err.contains(list), live, "{yard}: {err}");
        let shop = if live { "SHOP_OPEN" } else { "SHOP_CLOSED" };
        assert_eq!(out, format!("{shop}\nthe page of shop.example\n"), "{err}");

        // The newest log is that of the held run.
        let logs = fs::read_dir(&lab.paths().logs_dir).unwrap();
        let log = logs
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|end| end == "jsonl"))
            .max_by_key(|path| path.metadata().unwrap().modified().unwrap())
            .unwrap();
        let log = read_run_log(&log).unwrap();
        assert!(log.problems.is_empty(), "{yard}: {:?}", log.problems);
        let opened = log.events.iter().filter(|event| {
            matches!(event, LogEvent::ServerAllowed { host, port: 443, until_stop: false, .. }
                if host == "shop.example")
        });
        assert_eq!(opened.count(), usize::from(live), "{:?}", log.events);
    }
    until(
        "the files of the early runs are gone",
        Duration::from_secs(30),
        || lab.run_files().is_empty(),
    );
}
