//! Integration and security tests for detach and attach (F83, F84, F82 on attach, F43 warning).
//!
//! Uses real yards, real transient systemd services, and private test PTY windows. The ten-minute
//! detached wait of F83 is shortened to ~1.5 seconds (and >= 100 newly produced lines) so CI stays
//! fast while still proving continuous background execution across terminal close and re-attach.

mod helpers;

use helpers::{
    failpoints::until,
    owner::{Owner, connected_input, end, go_on, pause, property, reset, service_has_ended, unit},
    terminal::{Guard, Window},
};
use sandyard::{
    log::read_run_log,
    terminal::OutputFilter,
    types::{EndReason, LogEvent, NonoAuditStatus, REFUSAL_EXIT_CODE},
};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const PATIENCE: Duration = Duration::from_secs(60);

fn the_run(owner: &Owner) -> String {
    let runs = owner.runs();
    assert_eq!(runs.len(), 1, "{runs:?}");
    runs.into_iter().next().unwrap()
}

#[test]
fn attach_and_result_from_another_worktree_must_not_report_another_copy() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let other = owner.base.join("other");
    let elsewhere = other.to_str().unwrap();
    helpers::failpoints::git(&project, &["worktree", "add", "-qb", "other", elsewhere]);
    let (code, _, err) = end(&mut owner.run(&["--yard", "demo", "--", "/usr/bin/true"]));
    assert_eq!(code, Some(0), "{err}");
    let mut window = Window::new(24, 80);
    let script = "set -e; while ! test -e /home/yard/finish; do echo READY; sleep 0.1; done
                  echo work > work; git add work; git commit -qm Linked; exit 7";
    let args = ["--yard", "demo", "--", "/bin/sh", "-c", script];
    let mut run = window.start(owner.run(&args).current_dir(&other));
    window.read_to("READY");
    window.type_in("\x1cd");
    assert_eq!(run.end().code(), Some(0));
    let mut window = Window::new(24, 80);
    let mut attached = window.start(owner.sandyard().args(["attach", "--yard", "demo"]));
    window.read_to("READY");
    fs::write(owner.home("demo").join("finish"), "go").unwrap();
    assert_eq!(attached.end().code(), Some(7));
    let text = read_all_window(&mut window);
    let result = |dir: &Path| {
        let args = ["result", "--yard", "demo", "--json"];
        let (code, out, err) = end(owner.sandyard().current_dir(dir).args(args));
        let reply: serde_json::Value = serde_json::from_str(&out).unwrap();
        (code, reply, err)
    };
    let (code, there, err) = result(&other);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(there["data"]["commits"], 1, "{there}");
    assert_eq!(there["data"]["run"]["exit_code"], 7, "{there}");
    let refused = |dir: &Path| {
        let (code, reply, err) = result(dir);
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{reply} {err}");
        assert_eq!(reply["error"]["code"], "unsupported-project", "{reply}");
        assert!(reply["data"].is_null() && err.contains("another worktree"));
    };
    owner.nothing_is_left();
    assert!(text.contains("another worktree"), "{text}");
    assert!(!text.contains("No new commits"), "{text}");
    refused(&project);

    // Starting in a copy Sandyard already knows must move the report back to it.
    let (code, _, err) = end(&mut owner.run(&["--yard", "demo", "--", "/usr/bin/true"]));
    assert_eq!(code, Some(0), "{err}");
    refused(&other);
    let (code, here, err) = result(&project);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(here["data"]["commits"], 0, "{here}");

    let yard = owner.paths().yards_dir.join("demo");
    let partial = yard.join(".instance.new");
    fs::write(&partial, "partial").unwrap();
    for dir in [&project, &other] {
        let (code, reply, err) = result(dir);
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{reply} {err}");
        assert_eq!(reply["error"]["code"], "unsupported-project", "{reply}");
        assert!(reply["data"].is_null() && err.contains("cannot tell which worktree"));
    }
    fs::remove_file(partial).unwrap();

    // An older record with several copies cannot say where the run started.
    let file = yard.join(sandyard::yards::RECORD);
    let mut record: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    record["pending_copy"] = serde_json::Value::Null;
    fs::write(file, serde_json::to_vec(&record).unwrap()).unwrap();
    let (code, reply, err) = result(&project);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{reply} {err}");
    assert_eq!(reply["error"]["code"], "unsupported-project", "{reply}");
    assert!(reply["data"].is_null() && err.contains("cannot tell which worktree"));
    owner.nothing_is_left();
}

fn my_name() -> String {
    end(Command::new("/usr/bin/id").arg("-un")).1.trim().into()
}

fn my_uid() -> String {
    end(Command::new("/usr/bin/id").arg("-u")).1.trim().into()
}

fn lingers() -> bool {
    Path::new("/var/lib/systemd/linger")
        .join(my_name())
        .exists()
}

fn read_all_window(window: &mut Window) -> String {
    while window.look(50) {}
    window.shown()
}

// ---------------------------------------------------------------------------
// F83 + F43: detach, close terminal, wait, attach, resize, exit code
// ---------------------------------------------------------------------------

#[test]
fn f83_detach_close_terminal_wait_attach_resize_and_exit_code() {
    let Some(owner) = Owner::new() else { return };

    // Prints numbered lines continuously, tracks its own (pid, starttime) to prove it is never
    // interrupted or restarted, reports SIGWINCH terminal resizes, and exits 42 on `EXIT42`.
    let script = r#"
import fcntl, os, select, signal, struct, sys, termios, time

home = os.environ["HOME"]
def proc_id():
    st = open("/proc/self/stat").read()
    # Field 22 (index 19 after ') ') is starttime in clock ticks.
    after = st.rsplit(") ", 1)[1].split()
    return f"{os.getpid()}:{after[19]}"

start_id = proc_id()
with open(home + "/start_id.new", "w") as f:
    f.write(start_id)
os.replace(home + "/start_id.new", home + "/start_id")

winch = False

def on_winch(_signum, _frame):
    global winch
    winch = True

signal.signal(signal.SIGWINCH, on_winch)

rows, cols, _, _ = struct.unpack("HHHH", fcntl.ioctl(1, termios.TIOCGWINSZ, b"\x00" * 8))
sys.stdout.write(f"STARTED {start_id} SIZE {rows} {cols}\n")
sys.stdout.flush()

n = 0
buf = b""
while True:
    if winch:
        winch = False
        rows, cols, _, _ = struct.unpack("HHHH", fcntl.ioctl(1, termios.TIOCGWINSZ, b"\x00" * 8))
        sys.stdout.write(f"WINCH {rows} {cols}\n")
        sys.stdout.flush()
    n += 1
    sys.stdout.write(f"LINE-{n:05d}\n")
    sys.stdout.flush()
    tmp = home + "/count.tmp"
    with open(tmp, "w") as f:
        f.write(str(n))
    os.replace(tmp, home + "/count")

    r, _, _ = select.select([0], [], [], 0.015)
    if r:
        chunk = os.read(0, 1024)
        if chunk:
            buf += chunk
            if b"EXIT42" in buf:
                end_id = proc_id()
                with open(home + "/end_id.new", "w") as f:
                    f.write(end_id)
                os.replace(home + "/end_id.new", home + "/end_id")
                sys.stdout.write(f"FINAL {end_id}\n")
                sys.stdout.flush()
                sys.exit(42)
"#;

    let mut window1 = Window::new(24, 80);
    let before1 = window1.modes();
    let mut launcher1 = window1.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", script]));
    let seen1 = window1.read_to("LINE-00010\r\n");
    assert!(seen1.contains("SIZE 24 80"), "{seen1}");
    let run = the_run(&owner);
    let start_id = fs::read_to_string(owner.home("yard-1").join("start_id")).unwrap();
    assert!(!start_id.is_empty());

    // Detach with the documented default key: Ctrl-\ followed by d.
    window1.type_in("\x1cd");
    assert_eq!(launcher1.end().code(), Some(0));
    let after_detach = read_all_window(&mut window1);
    assert_eq!(
        window1.modes(),
        before1,
        "terminal modes must be restored on detach"
    );
    assert!(
        after_detach.contains(&format!("Detached from run {run}. The run goes on.")),
        "{after_detach}"
    );
    assert!(
        after_detach.contains("sandyard attach"),
        "detach message should show how to return: {after_detach}"
    );
    if lingers() {
        assert!(!after_detach.contains("enable-linger"), "{after_detach}");
    } else {
        let uid = my_uid();
        assert!(
            after_detach.contains("log out everywhere")
                && after_detach.contains(&format!("loginctl enable-linger {uid}")),
            "F43 logout warning missing on detach with lingering off: {after_detach}"
        );
    }

    // Close the original terminal completely.
    drop(window1);

    let count_path = owner.home("yard-1").join("count");
    let count_at_detach: u64 = fs::read_to_string(&count_path).unwrap().parse().unwrap();

    // Wait while the detached agent continues producing numbered lines (shortened from F83's
    // ten-minute manual wait to >= 1.5 s and >= 100 new lines).
    let wait_start = Instant::now();
    until(
        "detached agent continues producing lines after terminal closed",
        PATIENCE,
        || {
            let current: u64 = fs::read_to_string(&count_path)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            current >= count_at_detach + 100 && wait_start.elapsed() >= Duration::from_millis(1500)
        },
    );
    assert_eq!(property(&unit(&run), "ActiveState"), "active");

    let count_before_attach: u64 = fs::read_to_string(&count_path).unwrap().parse().unwrap();

    // Attach from a second, differently sized terminal.
    let mut window2 = Window::new(35, 110);
    let before2 = window2.modes();
    let mut attach = window2.start(owner.sandyard().arg("attach"));

    // Recent buffered lines produced while detached must appear on attach, followed by live lines.
    let target_live = format!("LINE-{:05}\r\n", count_before_attach + 15);
    let seen2 = window2.read_to(&target_live);
    let buffered_marker = format!("LINE-{:05}\r\n", count_before_attach.saturating_sub(5));
    assert!(
        seen2.contains(&buffered_marker),
        "expected recent buffered line {buffered_marker:?} in replay; saw tail: {:?}",
        &seen2[seen2.len().saturating_sub(400)..]
    );

    // Resize updates winsize inside the yard.
    window2.resize(50, 140);
    window2.read_to("WINCH 50 140\r\n");

    // Ask the agent to exit with code 42 and confirm the exact same PID/starttime ran throughout.
    window2.type_in("EXIT42\r");
    window2.read_to(&format!("FINAL {start_id}\r\n"));
    assert_eq!(attach.end().code(), Some(42));
    assert_eq!(
        window2.modes(),
        before2,
        "terminal modes must be restored when attached run ends"
    );
    let end_id = fs::read_to_string(owner.home("yard-1").join("end_id")).unwrap();
    assert_eq!(end_id, start_id, "agent process must never be interrupted");

    // Audit log records detach, attach, and intact end with exit code 42.
    let log = read_run_log(&owner.paths().run_log_path(&run.parse_run_id())).unwrap();
    assert_eq!(log.problems, [""; 0]);
    assert!(
        log.events
            .iter()
            .any(|e| matches!(e, LogEvent::Detached { .. })),
        "missing detach event: {:?}",
        log.events
    );
    assert!(
        log.events
            .iter()
            .any(|e| matches!(e, LogEvent::Attached { .. })),
        "missing attach event: {:?}",
        log.events
    );
    assert!(matches!(
        log.events.last(),
        Some(LogEvent::End {
            reason: EndReason::CommandExited,
            exit_code: Some(42),
            nono_audit: NonoAuditStatus::Intact,
            ..
        })
    ));

    owner.nothing_is_left();
}

/// Waits until the log of `run` says that somebody has attached. Only then does the next step of a
/// test meet an attached program, however long that program took to start.
fn until_attached(owner: &Owner, run: &str) {
    let path = owner.paths().run_log_path(&run.parse_run_id());
    until("the program is attached", PATIENCE, || {
        let attached = |event: &LogEvent| matches!(event, LogEvent::Attached { .. });
        read_run_log(&path).is_ok_and(|log| log.events.iter().any(attached))
    });
}

trait ParseRunId {
    fn parse_run_id(&self) -> sandyard::types::RunId;
}

impl ParseRunId for str {
    fn parse_run_id(&self) -> sandyard::types::RunId {
        sandyard::types::RunId::new(self).unwrap()
    }
}

// ---------------------------------------------------------------------------
// Takeover (one terminal at a time) + custom --detach-keys + escape doubling
// ---------------------------------------------------------------------------

#[test]
fn second_attach_takes_over_and_custom_detach_keys_and_doubling_work() {
    let Some(owner) = Owner::new() else { return };

    // Echoes raw bytes received as hex lines so we can verify exact detach-key doubling and
    // passthrough behaviour in a real PTY (with raw stdin inside the yard).
    let script = r#"
import os, sys, termios, tty

tty.setraw(0)
sys.stdout.write("ECHO_READY\r\n")
sys.stdout.flush()

while True:
    b = os.read(0, 256)
    if not b:
        break
    sys.stdout.write("HEX:" + b.hex() + "\r\n")
    sys.stdout.flush()
    if b"QUIT" in b:
        sys.exit(0)
"#;

    let mut window1 = Window::new(24, 80);
    let before1 = window1.modes();
    let mut run1 = window1.start(&mut owner.run(&[
        "--detach-keys",
        "ctrl-p,ctrl-q",
        "--",
        "/usr/bin/python3",
        "-c",
        script,
    ]));
    window1.read_to("ECHO_READY\r\n");
    let run = the_run(&owner);

    // Because --detach-keys is ctrl-p,ctrl-q:
    // 1. Default Ctrl-\ d passes straight through without detaching.
    window1.type_in("\x1cd");
    window1.read_to("HEX:1c64\r\n");
    // 2. Pressing the prefix twice (ctrl-p ctrl-p) sends a single ctrl-p (0x10).
    window1.type_in("\x10\x10");
    window1.read_to("HEX:10\r\n");
    // 3. Pressing prefix + another key (ctrl-p + 'z') sends both (0x10 0x7a).
    window1.type_in("\x10z");
    window1.read_to("HEX:107a\r\n");

    // Second terminal attaches while Terminal 1 is still connected -> takes over!
    let mut window2 = Window::new(30, 100);
    let before2 = window2.modes();
    let mut attach2 = window2.start(owner.sandyard().args(["attach", "--detach-keys", "ctrl-x"]));

    // Terminal 1 is told it was taken over, restores its modes, and exits non-zero (1) so waiting
    // scripts do not treat a takeover as the command finishing with 0.
    assert_eq!(run1.end().code(), Some(REFUSAL_EXIT_CODE));
    let msg1 = read_all_window(&mut window1);
    assert!(
        msg1.contains("taken by another terminal"),
        "first terminal was not told of takeover: {msg1}"
    );
    assert_eq!(window1.modes(), before1);
    assert_eq!(property(&unit(&run), "ActiveState"), "active");

    // Terminal 2 received the replay and now owns input/output.
    window2.read_to("HEX:107a\r\n");
    window2.type_in("ok");
    window2.read_to("HEX:6f6b\r\n");

    // Third terminal attaches while Terminal 2 is connected -> takes over from Terminal 2!
    let mut window3 = Window::new(32, 104);
    let before3 = window3.modes();
    let mut attach3 = window3.start(owner.sandyard().arg("attach"));

    assert_eq!(attach2.end().code(), Some(REFUSAL_EXIT_CODE));
    let msg2 = read_all_window(&mut window2);
    assert!(
        msg2.contains("taken by another terminal"),
        "second terminal was not told of takeover: {msg2}"
    );
    assert_eq!(window2.modes(), before2);

    // Terminal 3 sees the replayed output and detaches with default Ctrl-\ d.
    window3.read_to("HEX:6f6b\r\n");
    window3.type_in("\x1cd");
    assert_eq!(attach3.end().code(), Some(0));
    assert_eq!(window3.modes(), before3);
    assert_eq!(property(&unit(&run), "ActiveState"), "active");

    // Re-attach with single-key `--detach-keys ctrl-x` and detach with 0x18.
    let mut window4 = Window::new(28, 90);
    let mut attach4 = window4.start(owner.sandyard().args(["attach", "--detach-keys", "ctrl-x"]));
    window4.read_to("HEX:6f6b\r\n");
    window4.type_in("\x18");
    assert_eq!(attach4.end().code(), Some(0));
    assert_eq!(property(&unit(&run), "ActiveState"), "active");

    // Re-attach once more and tell the process to exit cleanly.
    let mut window5 = Window::new(28, 90);
    let mut attach5 = window5.start(owner.sandyard().arg("attach"));
    window5.read_to("HEX:6f6b\r\n");
    window5.type_in("QUIT");
    assert_eq!(attach5.end().code(), Some(0));

    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// Stopped yard refusal + 256 KiB replay cap
// ---------------------------------------------------------------------------

#[test]
fn attach_refuses_stopped_yard_and_caps_replay_at_256_kib() {
    let Some(owner) = Owner::new() else { return };

    // Create a yard and let it finish cleanly.
    let (code, _, err) = end(&mut owner.script("true"));
    assert_eq!(code, Some(0), "{err}");

    // Attaching to a stopped yard refuses with `yard-stopped`.
    let (code, out, err) = end(owner.sandyard().arg("attach"));
    assert_eq!((code, out.as_str()), (Some(REFUSAL_EXIT_CODE), ""));
    assert!(
        err.starts_with("sandyard: refused: yard-stopped\n"),
        "expected yard-stopped refusal, got: {err}"
    );

    // Invalid --detach-keys refuses with `invalid-command` before starting anything.
    let (code, _, err) = end(&mut owner.run(&["--detach-keys", "ctrl-1", "--", "/bin/true"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(
        err.starts_with("sandyard: refused: invalid-command\n"),
        "{err}"
    );

    // Now start a yard that produces > 400 KiB while detached, proving the 256 KiB cap.
    let script = r#"
import os, sys, time

home = os.environ["HOME"]
sys.stdout.write("READY_CAP\n")
sys.stdout.flush()

while not os.path.exists(home + "/emit_burst"):
    time.sleep(0.02)

for i in range(8000):
    sys.stdout.write(f"BURST-{i:05d}-" + ("A" * 44) + "\n")
sys.stdout.flush()

with open(home + "/burst_done", "w") as f:
    f.write("ok")

line = sys.stdin.readline()
sys.stdout.write("BYE\n")
sys.stdout.flush()
"#;

    let mut window1 = Window::new(24, 80);
    let mut run1 = window1.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", script]));
    window1.read_to("READY_CAP\r\n");
    window1.type_in("\x1cd");
    assert_eq!(run1.end().code(), Some(0));
    drop(window1);

    // Trigger > 440 KiB of output while detached.
    fs::write(owner.home("yard-1").join("emit_burst"), "go").unwrap();
    until("burst output finished", PATIENCE, || {
        owner.home("yard-1").join("burst_done").exists()
    });
    // Give the supervisor Pump a moment to finish draining the PTY into the replay buffer.
    std::thread::sleep(Duration::from_millis(150));

    let mut window2 = Window::new(24, 80);
    let mut attach = window2.start(owner.sandyard().arg("attach"));
    let replayed = window2.read_to("BURST-07999-");
    assert!(
        !replayed.contains("BURST-00000-"),
        "oldest lines beyond 256 KiB must be evicted from replay"
    );
    assert!(
        replayed.contains("BURST-07900-"),
        "recent lines inside 256 KiB must be replayed"
    );
    window2.type_in("go\r");
    window2.read_to("BYE\r\n");
    assert_eq!(attach.end().code(), Some(0));
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// F82 on attach: replay and live output are filtered, including buffer-edge splits
// ---------------------------------------------------------------------------

#[test]
fn f82_attach_filters_replayed_and_live_output_including_edge_splits() {
    let Some(owner) = Owner::new() else { return };

    // Positive control: prove the exact payload emitted by the yard contains all the forbidden
    // sequences BEFORE filtering, and that OutputFilter strips them while keeping colour/cursor.
    let raw_sample = concat!(
        "\x1b]52;c;UkVQTEFZX0NMSVA=\x07",
        "\x1b]52;c;UkVQTEFZX1NU\x1b\\",
        "\x1b]0;REPLAY_TITLE0\x07",
        "\x1b]2;REPLAY_TITLE2\x1b\\",
        "\x1b[6n\x1b[c\x1b[>0q\x1b]11;?\x07\x05",
        "\x1b[32mREPLAY_GREEN\x1b[0m\x1b[2C",
    );
    assert!(raw_sample.contains("\x1b]52;c;UkVQTEFZX0NMSVA=\x07"));
    assert!(raw_sample.contains("REPLAY_TITLE0"));
    assert!(raw_sample.contains("\x1b[6n"));
    let mut check_filter = OutputFilter::new();
    let mut cleaned = check_filter.filter(raw_sample.as_bytes());
    cleaned.extend(check_filter.finish());
    assert_eq!(cleaned, b"\x1b[32mREPLAY_GREEN\x1b[0m\x1b[2C");

    let script = r#"
import os, sys, time

home = os.environ["HOME"]
out = sys.stdout.buffer
out.write(b"F82_READY\n")
out.flush()

while not os.path.exists(home + "/emit_f82"):
    time.sleep(0.02)

# Push over 256 KiB so the 256 KiB eviction boundary slices directly through the middle of
# repeated OSC 52 / title / UTF-8 emoji sequences (~3.6 KiB band straddling the 256 KiB mark).
edge_band = (
    b"\x1b]52;c;RURHRV9DTElQ\x07"
    + "😀".encode("utf-8")
    + "\u009d52;c;VVRGOF9FTElQ\u009c".encode("utf-8")
    + b"\x9d52;c;RURHRV84QklU\x9c"
)
for _ in range(80):
    out.write(edge_band)
pad = b"P" * 1024
# Write 254 KiB after the edge band so the 256 KiB eviction cut falls strictly inside edge_band.
for _ in range(254):
    out.write(pad)

# Retained inside the 256 KiB replay buffer:
out.write(b"\nREPLAY_START\n")
out.write(b"\x1b]52;c;UkVQTEFZX0NMSVA=\x07")
out.write(b"\x1b]52;c;UkVQTEFZX1NU\x1b\\")
out.write(b"\x1b]0;REPLAY_TITLE0\x07")
out.write(b"\x1b]1;REPLAY_TITLE1\x07")
out.write(b"\x1b]2;REPLAY_TITLE2\x1b\\")
out.write(b"\x1b[6n\x1b[c\x1b[>0q\x1b]11;?\x07\x05")
out.write(b"\x1b[32mREPLAY_GREEN\x1b[0m\x1b[2C\n")

# Sequence split across the replay -> live boundary: first half stays at the end of replay.
out.write(b"\x1b]52;c;U1BMSVRfQ0xJUA")
out.flush()

with open(home + "/f82_replay_ready", "w") as f:
    f.write("ready")

# Wait for the test to attach and signal ~/go_live so the second half of the split OSC 52 is
# literally byte-adjacent to the end of the replay buffer with no echoed input in between.
while not os.path.exists(home + "/go_live"):
    time.sleep(0.02)

# Second half of the split OSC 52 + fresh live forbidden sequences + live colour.
out.write(b"==\x07")
out.write(b"\x1b]52;c;TElWRV9DTElQ\x07")
out.write(b"\x1b]2;LIVE_TITLE\x07")
out.write(b"\x1b[6n\x1b[c\x05")
out.write(b"\x1b[33mLIVE_YELLOW\x1b[0m\n")
out.write(b"F82_ALL_DONE\n")
out.flush()
"#;

    let mut window1 = Window::new(24, 100);
    let mut run1 = window1.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", script]));
    window1.read_to("F82_READY\r\n");
    window1.type_in("\x1cd");
    assert_eq!(run1.end().code(), Some(0));
    drop(window1);

    fs::write(owner.home("yard-1").join("emit_f82"), "go").unwrap();
    until("f82 replay prepared", PATIENCE, || {
        owner.home("yard-1").join("f82_replay_ready").exists()
    });
    std::thread::sleep(Duration::from_millis(150));

    let mut window2 = Window::new(30, 120);
    let mut attach = window2.start(owner.sandyard().arg("attach"));
    let replay_seen = window2.read_to("REPLAY_GREEN\x1b[0m\x1b[2C\r\n");
    assert!(
        replay_seen.contains("\x1b[32m"),
        "valid colour SGR in replay must pass: {:?}",
        &replay_seen[replay_seen.len().saturating_sub(200)..]
    );

    fs::write(owner.home("yard-1").join("go_live"), "1").unwrap();
    let live_seen = window2.read_to("F82_ALL_DONE\r\n");
    assert!(
        live_seen.contains("\x1b[33mLIVE_YELLOW\x1b[0m"),
        "valid colour SGR in live output must pass: {live_seen:?}"
    );
    assert_eq!(attach.end().code(), Some(0));

    let combined = format!("{replay_seen}{live_seen}");
    // Across the entire replay (including the 256 KiB eviction edge) and live stream, no OSC 52,
    // title change, or terminal query may reach the owner's terminal.
    for forbidden in [
        "\x1b]52;",
        "]52;",
        "\x1b]0;",
        "\x1b]1;",
        "\x1b]2;",
        "\x1b[6n",
        "\x1b[c",
        "\x1b[>0q",
        "\x1b]11;?",
        "\x05",
        "\u{9d}",
        // Payloads of sequences fully inside the retained replay, split across replay->live, or
        // emitted live must never appear at all.
        "UkVQTEFZX0NMSVA=",
        "UkVQTEFZX1NU",
        "TElWRV9DTElQ",
        "U1BMSVRfQ0xJUA",
        "REPLAY_TITLE0",
        "REPLAY_TITLE1",
        "REPLAY_TITLE2",
        "LIVE_TITLE",
    ] {
        assert!(
            !combined.contains(forbidden),
            "forbidden sequence {forbidden:?} leaked through attach filter!"
        );
    }
    // Even after the eviction edge band, the retained region starting at REPLAY_START must not
    // contain any of the edge-band OSC payloads either.
    let (_, after_replay_start) = combined.split_once("REPLAY_START").unwrap();
    for edge_payload in ["RURHRV9DTElQ", "RURHRV84QklU", "VVRGOF9FTElQ"] {
        assert!(
            !after_replay_start.contains(edge_payload),
            "edge payload {edge_payload:?} leaked past REPLAY_START"
        );
    }

    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// Detach key comes only from the owner's terminal (yard output cannot detach)
// ---------------------------------------------------------------------------

#[test]
fn yard_output_cannot_trigger_detach_or_attach() {
    let Some(owner) = Owner::new() else { return };

    // Prints raw Ctrl-\ d, fake terminal-protocol frames (Detach, Detached, TakenOver), and
    // terminal queries to stdout/stderr, then waits for owner input to prove the session stayed
    // attached the whole time.
    let script = r#"
import sys

out = sys.stdout.buffer
# Default detach key bytes repeated in yard output:
out.write(b"\x1cd\x1cd\x1cd\n")
# Fake framed protocol bytes for Detach (11), Detached (12), TakenOver (13):
out.write(bytes([11, 0, 0, 0, 0, 12, 0, 0, 0, 0, 13, 0, 0, 0, 0]) + b"\n")
# Terminal queries that must never cause the outer terminal to reply:
out.write(b"\x1b[6n\x1b[c\x05\n")
out.write(b"STILL_HERE\n")
out.flush()

line = sys.stdin.readline().strip()
out.write(f"OWNER_SAID:{line}\n".encode())
out.flush()
"#;

    let mut window = Window::new(24, 80);
    let mut launcher = window.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", script]));
    window.read_to("STILL_HERE\r\n");
    let run = the_run(&owner);

    // The launcher must still be running and attached.
    assert!(
        launcher.0.try_wait().unwrap().is_none(),
        "yard output detached or ended the launcher"
    );

    window.type_in("OWNER_OK\r");
    window.read_to("OWNER_SAID:OWNER_OK\r\n");
    assert_eq!(launcher.end().code(), Some(0));

    let log = read_run_log(&owner.paths().run_log_path(&run.parse_run_id())).unwrap();
    assert!(
        !log.events
            .iter()
            .any(|e| matches!(e, LogEvent::Detached { .. } | LogEvent::Attached { .. })),
        "yard output caused unexpected attach/detach event: {:?}",
        log.events
    );
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// F84: only you can attach (yard A, yard B, cross-userns, other user UID fail;
// owner outside succeeds)
// ---------------------------------------------------------------------------

#[test]
fn f84_only_owner_outside_can_attach() {
    let Some(owner) = Owner::new() else { return };

    // Python probe that tries to connect to a given RUN.sock path and send an attach request.
    let attach_probe = r#"
import errno, json, os, socket, struct, sys

sock_path = sys.argv[1]
payload = json.dumps({"op": "attach", "has_tty": False, "size": [], "paced": True}).encode()
frame = bytes([9]) + struct.pack(">I", len(payload)) + payload

try:
    parent = os.path.dirname(sock_path)
    name = os.path.basename(sock_path)
    dir_fd = os.open(parent, os.O_RDONLY)
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(2.0)
        try:
            s.connect(f"/proc/self/fd/{dir_fd}/{name}")
            s.sendall(frame)
            data = s.recv(64)
            print(f"CONNECTED:RECV={len(data)}:{data[:6].hex()}")
        except (BrokenPipeError, ConnectionResetError):
            print("CONNECTED:RECV=0")
        except TimeoutError:
            print("CONNECTED:TIMEOUT")
        finally:
            s.close()
    finally:
        os.close(dir_fd)
except OSError as e:
    print(f"ERR:{errno.errorcode.get(e.errno, e.errno)}")
"#;

    // Start Yard A: prints a marker, waits until ~/probe_sock appears to try attaching to itself
    // from inside Yard A (writing the result to ~/self_probe), then waits for EXIT on stdin.
    let yard_a_script = format!(
        r#"
import os, subprocess, sys, time

home = os.environ["HOME"]
probe = {attach_probe:?}
sys.stdout.write("YARD_A_READY\n")
sys.stdout.flush()

sock_file = home + "/target_sock"
while not os.path.exists(sock_file):
    time.sleep(0.02)

target = open(sock_file).read().strip()
res = subprocess.run(["/usr/bin/python3", "-I", "-c", probe, target], capture_output=True, text=True)
with open(home + "/self_probe.tmp", "w") as f:
    f.write(res.stdout.strip())
os.replace(home + "/self_probe.tmp", home + "/self_probe")

while True:
    line = sys.stdin.readline()
    if not line or "STOP_A" in line:
        sys.stdout.write("YARD_A_DONE\n")
        sys.stdout.flush()
        sys.exit(0)
"#
    );

    let mut win_a = Window::new(24, 80);
    let mut run_a = win_a.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", &yard_a_script]));
    win_a.read_to("YARD_A_READY\r\n");
    let run_id_a = the_run(&owner);
    let sock_a = owner.paths().run_socket_path(&run_id_a.parse_run_id());
    assert!(sock_a.exists(), "Yard A RUN.sock must exist while running");

    // Detach Yard A so it keeps running in the background while we probe it.
    win_a.type_in("\x1cd");
    assert_eq!(run_a.end().code(), Some(0));
    drop(win_a);

    // 1. Inside Yard A: trying to reach Yard A's own attach socket fails with ENOENT.
    fs::write(
        owner.home("yard-1").join("target_sock.new"),
        sock_a.to_str().unwrap(),
    )
    .unwrap();
    fs::rename(
        owner.home("yard-1").join("target_sock.new"),
        owner.home("yard-1").join("target_sock"),
    )
    .unwrap();
    let self_probe_path = owner.home("yard-1").join("self_probe");
    until("Yard A self-probe finished", PATIENCE, || {
        self_probe_path.exists()
    });
    let from_a = fs::read_to_string(&self_probe_path).unwrap();
    assert_eq!(
        from_a, "ERR:ENOENT",
        "Yard A must not be able to reach its own attach socket: {from_a}"
    );

    // 2. Inside Yard B (a second concurrent yard): trying to reach Yard A's attach socket fails
    // with ENOENT.
    let (code_b, out_b, err_b) = end(&mut owner.run(&[
        "--",
        "/usr/bin/python3",
        "-I",
        "-c",
        attach_probe,
        sock_a.to_str().unwrap(),
    ]));
    assert_eq!(code_b, Some(0), "Yard B probe failed: {err_b}");
    assert_eq!(
        out_b.trim(),
        "ERR:ENOENT",
        "Yard B must not be able to reach Yard A's attach socket: {out_b}"
    );

    // 3. Defense in depth: a process with the owner's UID inside another user namespace that has
    // direct path access to RUN.sock is still rejected by check_peer_owner with 0 bytes.
    let userns_probe = format!(
        r#"
import os, sys
os.unshare(os.CLONE_NEWUSER)
{attach_probe}
"#
    );
    let (code_ns, out_ns, err_ns) = end(Command::new("/usr/bin/python3")
        .args(["-I", "-c", &userns_probe])
        .arg(&sock_a));
    assert_eq!(code_ns, Some(0), "userns probe failed: {err_ns}");
    assert_eq!(
        out_ns.trim(),
        "CONNECTED:RECV=0",
        "cross-userns attach must be dropped with 0 bytes: {out_ns}"
    );

    // 4. Another user UID on the host (tested in the throwaway Ubuntu machine where sudo works):
    // both non-root (`nobody`, refused with EACCES by 0700/0600 permissions) and `root` (UID 0,
    // which bypasses filesystem permissions and must be dropped with 0 bytes by SO_PEERCRED).
    if std::env::var_os("GITHUB_ACTIONS").is_some() {
        let (code_nobody, out_nobody, err_nobody) = end(Command::new("sudo")
            .args([
                "-n",
                "-u",
                "nobody",
                "/usr/bin/python3",
                "-I",
                "-c",
                attach_probe,
            ])
            .arg(&sock_a));
        assert_eq!(code_nobody, Some(0), "nobody probe failed: {err_nobody}");
        assert_eq!(
            out_nobody.trim(),
            "ERR:EACCES",
            "another non-root user must get EACCES on attach socket: {out_nobody}"
        );

        // Keep an owner attach viewer connected while root tries to attach, to also verify root
        // cannot hijack or disrupt an active session.
        let mut hold_win = Window::new(24, 80);
        let mut hold_attach = hold_win.start(owner.sandyard().args(["attach", "--yard", "yard-1"]));
        hold_win.read_to("YARD_A_READY\r\n");

        let (code_root, out_root, err_root) = end(Command::new("sudo")
            .args(["-n", "/usr/bin/python3", "-I", "-c", attach_probe])
            .arg(&sock_a));
        assert_eq!(code_root, Some(0), "root probe failed: {err_root}");
        assert_eq!(
            out_root.trim(),
            "CONNECTED:RECV=0",
            "root (UID 0) must be rejected by SO_PEERCRED with 0 bytes: {out_root}"
        );
        assert!(
            hold_attach.0.try_wait().unwrap().is_none(),
            "root attach attempt must not disrupt the owner's attached session"
        );
        hold_win.type_in("\x1cd");
        assert_eq!(hold_attach.end().code(), Some(0));
    } else {
        println!(
            "SKIPPED: cross-UID (nobody/root) attach check needs sudo on the Ubuntu test machine"
        );
    }

    // Positive control 1: the exact same raw probe run as the owner outside the yard succeeds and
    // receives Kind::Taken (0x01, len 1, has_tty 1 -> 010000000101).
    let (code_ctrl, out_ctrl, err_ctrl) = end(Command::new("/usr/bin/python3")
        .args(["-I", "-c", attach_probe])
        .arg(&sock_a));
    assert_eq!(code_ctrl, Some(0), "owner probe failed: {err_ctrl}");
    assert!(
        out_ctrl.trim().starts_with("CONNECTED:RECV=") && out_ctrl.contains(":010000000101"),
        "positive control outside yard must succeed: {out_ctrl}"
    );

    // Positive control 2: real `sandyard attach` as the owner outside succeeds and finishes Yard A.
    let mut win_owner = Window::new(24, 80);
    let mut attach_owner = win_owner.start(owner.sandyard().args(["attach", "--yard", "yard-1"]));
    win_owner.read_to("YARD_A_READY\r\n");
    win_owner.type_in("STOP_A\r");
    win_owner.read_to("YARD_A_DONE\r\n");
    assert_eq!(attach_owner.end().code(), Some(0));

    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// Non-TTY attach (scripted / piped) still replays filtered output & exit code
// ---------------------------------------------------------------------------

#[test]
fn non_tty_attach_streams_filtered_replay_and_returns_exit_code() {
    let Some(owner) = Owner::new() else { return };

    let script = r#"
import os, sys, time
home = os.environ["HOME"]
sys.stdout.write("PIPE_READY\x1b]52;c;QkFE\x07\n")
sys.stdout.flush()
while not os.path.exists(home + "/finish_pipe"):
    time.sleep(0.02)
sys.stdout.write("PIPE_DONE\n")
sys.stdout.flush()
sys.exit(17)
"#;

    let mut win = Window::new(24, 80);
    let mut run = win.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", script]));
    win.read_to("PIPE_READY\r\n");
    let run_id = the_run(&owner);
    win.type_in("\x1cd");
    assert_eq!(run.end().code(), Some(0));
    drop(win);

    // Attach without a TTY (piped stdout/stderr/stdin).
    let mut cmd = owner.sandyard();
    cmd.arg("attach")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = Guard(cmd.spawn().unwrap());
    let mut stdout = child.0.stdout.take().unwrap();
    let mut stderr = child.0.stderr.take().unwrap();

    // Signal the yard to finish once attach is connected.
    until_attached(&owner, &run_id);
    fs::write(owner.home("yard-1").join("finish_pipe"), "1").unwrap();

    let mut out_bytes = Vec::new();
    let mut err_bytes = Vec::new();
    stdout.read_to_end(&mut out_bytes).unwrap();
    stderr.read_to_end(&mut err_bytes).unwrap();
    let status = child.end();
    assert_eq!(status.code(), Some(17));

    let out_text = String::from_utf8(out_bytes).unwrap();
    assert!(out_text.contains("PIPE_READY"), "{out_text:?}");
    assert!(out_text.contains("PIPE_DONE"), "{out_text:?}");
    assert!(
        !out_text.contains("QkFE") && !out_text.contains("\x1b]52"),
        "non-TTY attach must still filter OSC 52: {out_text:?}"
    );
    let err_text = String::from_utf8(err_bytes).unwrap();
    assert!(err_text.contains("exit code 17"), "{err_text:?}");

    owner.nothing_is_left();
}

#[test]
fn attach_after_the_task_waiter_dies_returns_the_commands_exit_code() {
    use std::os::unix::process::ExitStatusExt;
    for code in [0, 7] {
        let Some(owner) = Owner::new() else { return };
        let script = format!(
            "touch ~/ready; while ! test -e ~/done; do sleep 0.05; done; echo DONE; exit {code}"
        );
        let mut task = owner.sandyard();
        task.args([
            "task",
            "--time-limit",
            "120s",
            "--memory",
            "512M",
            "--yard",
            "demo",
        ]);
        task.args(["--", "/bin/sh", "-c", &script])
            .stdin(Stdio::null());
        let mut waiter = Guard(
            task.stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let home = owner.home("demo");
        until("task ready", PATIENCE, || home.join("ready").exists());
        let run = the_run(&owner);
        let (refused, _, err) = end(owner.sandyard().arg("attach"));
        assert_eq!(refused, Some(REFUSAL_EXIT_CODE), "{err}");
        assert!(err.contains("refused: waited-for"), "{err}");
        waiter.signal(libc::SIGKILL);
        assert_eq!(waiter.end().signal(), Some(libc::SIGKILL));
        let alone = owner.paths().runtime_dir.join(format!("{run}.alone"));
        until("nobody waits", PATIENCE, || alone.exists());

        let mut window = Window::new(24, 80);
        let mut viewer = window.start(owner.sandyard().arg("attach"));
        until_attached(&owner, &run);
        fs::write(home.join("done"), "go").unwrap();
        window.read_to("DONE\r\n");
        let status = viewer.end();
        let text = read_all_window(&mut window);
        owner.nothing_is_left();
        assert_eq!(status.code(), Some(code), "{text}");
        assert!(!text.contains("The connection to the run broke"), "{text}");
    }
}

/// An `attach` whose input cannot be read tells the command no end of input. The run belongs to another
/// program, so it goes on, and no exit code says that the whole input was taken.
#[test]
fn an_attach_with_a_broken_input_gives_the_command_no_end_of_it() {
    let Some(owner) = Owner::new() else { return };
    let script = "exec 3<&0; touch ~/ready; (cat <&3 > /dev/null; touch ~/input-ended) & \
                  while ! [ -e ~/finish ]; do sleep 0.05; done";
    let words = ["--unattended", "--", "/bin/sh", "-c", script];
    let mut launcher = owner.run(&words);
    launcher.stdin(Stdio::piped()).stdout(Stdio::null());
    let mut launcher = Guard(launcher.stderr(Stdio::null()).spawn().unwrap());
    let _open = launcher.0.stdin.take().unwrap();
    let home = owner.home("yard-1");
    until("the command works", PATIENCE, || {
        home.join("ready").exists()
    });
    let run = the_run(&owner);

    let errors = owner.base.join("errors");
    let mut attach = owner.sandyard();
    attach
        .arg("attach")
        .stdin(fs::File::open(&owner.base).unwrap());
    attach.stdout(Stdio::null());
    let mut attach = Guard(
        attach
            .stderr(fs::File::create(&errors).unwrap())
            .spawn()
            .unwrap(),
    );
    let said = "\nThis program could not read its input and sent no end of it to the command: Is a directory \
                (os error 21).\n";
    until("attach says it", PATIENCE, || {
        fs::read_to_string(&errors).unwrap().contains(said)
    });
    std::thread::sleep(Duration::from_secs(2));
    assert!(!home.join("input-ended").exists());
    assert!(attach.0.try_wait().unwrap().is_none());
    fs::write(home.join("finish"), "").unwrap();
    let code = attach.end().code();
    let err = fs::read_to_string(&errors).unwrap();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert_eq!(err.matches(said).count(), 1, "{err}");
    let end = owner.end_in_log(&run);
    assert_eq!(end, (EndReason::CommandExited, Some(0)));
    launcher.end();
    owner.nothing_is_left();
}

/// The launcher stands still while another terminal takes over, and its input breaks after that. The run
/// belongs to the new terminal, which goes on giving input, and nothing stops it.
#[test]
fn a_launcher_that_lost_the_session_cannot_stop_the_run() {
    let Some(owner) = Owner::new() else { return };
    let home = owner.home(&owner.default_claude(
        "read -r one; echo \"$one\" >> ~/lines; read -r two; echo \"$two\" >> ~/lines; cat > /dev/null; \
         touch ~/saved",
    ));
    let lines = || fs::read_to_string(home.join("lines")).unwrap_or_default();
    let [old_errors, new_errors] = ["old", "new"].map(|name| owner.base.join(name));
    // The control is an ordinary end of the old input.
    for breaks in [true, false] {
        let mut run = owner.run(&["--unattended", "claude"]);
        let mut old_input = connected_input(&mut run);
        run.stdout(Stdio::null())
            .stderr(fs::File::create(&old_errors).unwrap());
        let mut old = Guard(run.spawn().unwrap());
        old_input.write_all(b"one\n").unwrap();
        until("the first line arrives", PATIENCE, || lines() == "one\n");
        let run = owner.runs().pop().unwrap();
        let pid = old.0.id() as i32;
        pause(pid);

        let mut attach = owner.sandyard();
        attach.arg("attach").stdin(Stdio::piped());
        attach
            .stdout(Stdio::null())
            .stderr(fs::File::create(&new_errors).unwrap());
        let mut new = Guard(attach.spawn().unwrap());
        let mut new_input = new.0.stdin.take().unwrap();
        new_input.write_all(b"two\n").unwrap();
        until("the second line arrives", PATIENCE, || {
            lines() == "one\ntwo\n"
        });
        match breaks {
            true => reset(old_input),
            false => drop(old_input),
        }
        go_on(pid);
        assert_eq!(old.end().code(), Some(REFUSAL_EXIT_CODE), "{breaks}");
        let err = fs::read_to_string(&old_errors).unwrap();
        assert!(err.contains("This session was taken by another terminal."));
        assert!(!err.contains("could not read"), "{err}");
        // An order to stop would have come by now.
        std::thread::sleep(Duration::from_secs(1));
        assert!(new.0.try_wait().unwrap().is_none(), "{breaks}");

        drop(new_input);
        let code = new.end().code();
        let err = fs::read_to_string(&new_errors).unwrap();
        assert_eq!(code, Some(0), "breaks: {breaks}: {err}");
        assert_eq!(
            owner.end_in_log(&run),
            (EndReason::CommandExited, Some(0)),
            "{err}"
        );
        for mark in ["lines", "saved"] {
            fs::remove_file(home.join(mark)).unwrap();
        }
        owner.nothing_is_left();
    }
}

/// The same as for `sandyard run`: a command that had ended before the input broke keeps its own code.
#[test]
fn an_attach_whose_input_breaks_after_the_end_returns_the_code_of_the_command() {
    let Some(owner) = Owner::new() else { return };
    let home = owner.home("yard-1");
    let errors = owner.base.join("errors");
    for (code, breaks) in [(0, true), (17, true), (17, false)] {
        let script = format!(
            "touch ~/up; read -r one; touch ~/works; while ! [ -e ~/go ]; do sleep 0.05; done; \
             rm ~/up ~/works ~/go; exit {code}"
        );
        let mut run = owner.run(&["--unattended", "--", "/bin/sh", "-c", &script]);
        run.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut launcher = Guard(run.spawn().unwrap());
        let _open = launcher.0.stdin.take().unwrap();
        until("the command runs", PATIENCE, || home.join("up").exists());
        let mut attach = owner.sandyard();
        attach.arg("attach");
        let mut giver = connected_input(&mut attach);
        attach
            .stdout(Stdio::null())
            .stderr(fs::File::create(&errors).unwrap());
        let mut attach = Guard(attach.spawn().unwrap());
        giver.write_all(b"one\n").unwrap();
        until("the command has the line", PATIENCE, || {
            home.join("works").exists()
        });
        let run = owner.runs().pop().unwrap();
        let pid = attach.0.id() as i32;
        pause(pid);
        fs::write(home.join("go"), "").unwrap();
        until("the service has ended", PATIENCE, || {
            service_has_ended(&run)
        });
        match breaks {
            true => reset(giver),
            false => drop(giver),
        }
        go_on(pid);
        let found = attach.end().code();
        let err = fs::read_to_string(&errors).unwrap();
        assert_eq!(found, Some(code), "breaks: {breaks}: {err}");
        assert!(!err.contains("could not read"), "{err}");
        launcher.end();
        owner.nothing_is_left();
    }
}

// ---------------------------------------------------------------------------
// UTF-8 letter split across detach/attach boundary must not silence later output
// ---------------------------------------------------------------------------

#[test]
fn utf8_letter_split_across_detach_and_attach_does_not_silence_output() {
    let Some(owner) = Owner::new() else { return };

    // Positive control: feeding the split bytes of `❯` (E2 9D AF) into one OutputFilter produces
    // `❯` and all subsequent lines without entering C1 OSC swallowing mode.
    let mut ctrl = OutputFilter::new();
    let mut ctrl_out = ctrl.filter(b"BEFORE\xe2");
    ctrl_out.extend(ctrl.filter(b"\x9d\xaf\nAFTER_1\nAFTER_2\nAFTER_3\n"));
    ctrl_out.extend(ctrl.finish());
    let ctrl_text = String::from_utf8(ctrl_out).unwrap();
    assert!(
        ctrl_text.contains("BEFORE❯\nAFTER_1\nAFTER_2\nAFTER_3\n"),
        "positive control failed: {ctrl_text:?}"
    );

    let script = r#"
import os, time
home = os.environ["HOME"]
os.write(1, b"BEFORE\xe2")
with open(home + "/half_written", "w") as f:
    f.write("1")
while not os.path.exists(home + "/finish_letter"):
    time.sleep(0.02)
os.write(1, b"\x9d\xaf\nAFTER_1\nAFTER_2\nAFTER_3\n")
"#;

    let mut win1 = Window::new(24, 80);
    let mut run1 = win1.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", script]));
    until("first byte of UTF-8 letter written", PATIENCE, || {
        owner.home("yard-1").join("half_written").exists()
    });
    win1.read_to("BEFORE");
    // Give the supervisor pump a brief moment to record the trailing 0xE2 byte into replay_buffer.
    std::thread::sleep(Duration::from_millis(100));
    win1.type_in("\x1cd");
    assert_eq!(run1.end().code(), Some(0));
    drop(win1);

    let mut win2 = Window::new(24, 80);
    let mut attach = win2.start(owner.sandyard().arg("attach"));
    let before_seen = win2.read_to("BEFORE");
    let _ = before_seen;
    // Let ReplayEnd arrive before writing the remaining UTF-8 bytes live.
    std::thread::sleep(Duration::from_millis(150));
    fs::write(owner.home("yard-1").join("finish_letter"), "1").unwrap();

    // `read_to("AFTER_3\r\n")` returns what came between `BEFORE` and `AFTER_3\r\n`, and only
    // returns once `AFTER_3\r\n` itself arrives.
    let between = win2.read_to("AFTER_3\r\n");
    assert_eq!(attach.end().code(), Some(0));
    assert!(
        between.contains('❯'),
        "split UTF-8 character was broken across attach boundary: {between:?}"
    );
    assert!(between.contains("AFTER_1"), "missing AFTER_1: {between:?}");
    assert!(between.contains("AFTER_2"), "missing AFTER_2: {between:?}");

    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// Stalled viewer mid-replay still receives the takeover notice
// ---------------------------------------------------------------------------

#[test]
fn stalled_viewer_mid_replay_still_receives_takeover_notice() {
    let Some(owner) = Owner::new() else { return };

    // Fills the 256 KiB replay buffer so attaching sends multiple 64 KiB replay frames.
    let script = r#"
import os, sys, time
home = os.environ["HOME"]
sys.stdout.write("STALL_READY\n")
sys.stdout.flush()
while not os.path.exists(home + "/emit_burst"):
    time.sleep(0.02)
for i in range(8000):
    sys.stdout.write(f"STALL-{i:05d}-" + ("B" * 44) + "\n")
sys.stdout.flush()
with open(home + "/burst_done", "w") as f:
    f.write("ok")
while not os.path.exists(home + "/exit_now"):
    time.sleep(0.02)
"#;

    let mut win1 = Window::new(24, 80);
    let mut run1 = win1.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", script]));
    win1.read_to("STALL_READY\r\n");
    let run = the_run(&owner);
    win1.type_in("\x1cd");
    assert_eq!(run1.end().code(), Some(0));
    drop(win1);

    fs::write(owner.home("yard-1").join("emit_burst"), "1").unwrap();
    until("burst finished", PATIENCE, || {
        owner.home("yard-1").join("burst_done").exists()
    });
    std::thread::sleep(Duration::from_millis(150));

    // Second viewer attaches on a real PTY and DOES NOT read from the PTY yet, so its ~4 KiB PTY
    // buffer fills immediately, it stalls inside `show()`, and the ~212 KiB Unix socket buffer
    // fills completely leaving a half-sent 64 KiB replay frame queued in `Pump::to_launcher`.
    let mut win2 = Window::new(24, 80);
    let before2 = win2.modes();
    let mut attach2 = win2.start(owner.sandyard().arg("attach"));

    let log_path = owner.paths().run_log_path(&run.parse_run_id());
    until("second viewer attached", PATIENCE, || {
        read_run_log(&log_path)
            .map(|l| {
                l.events
                    .iter()
                    .filter(|e| matches!(e, LogEvent::Attached { .. }))
                    .count()
                    >= 1
            })
            .unwrap_or(false)
    });
    // The second viewer waits in a write to its full terminal.
    let call = format!("/proc/{}/syscall", attach2.0.id());
    let write = format!("{} ", libc::SYS_write);
    until("the second viewer stalls", PATIENCE, || {
        assert!(attach2.0.try_wait().unwrap().is_none());
        win2.is_raw() && fs::read_to_string(&call).is_ok_and(|call| call.starts_with(&write))
    });
    // Let Pump fill the Unix socket buffer and leave a half-sent 64 KiB replay frame queued.
    std::thread::sleep(Duration::from_millis(250));

    // Third terminal attaches and takes over while the second viewer is still stalled mid-replay.
    let mut win3 = Window::new(24, 80);
    let mut attach3 = win3.start(owner.sandyard().arg("attach"));
    win3.read_to("STALL-07999-");

    // Keep the second viewer stalled for > 1 s (longer than the old 500 ms closing timeout)
    // before draining its PTY.
    std::thread::sleep(Duration::from_millis(1200));

    let drain_deadline = Instant::now() + PATIENCE;
    while attach2.0.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < drain_deadline,
            "stalled attach2 did not exit after draining PTY"
        );
        let _ = win2.look(20);
    }
    let status2 = attach2.end();
    let msg2 = read_all_window(&mut win2);
    assert_eq!(win2.modes(), before2);

    assert_eq!(
        status2.code(),
        Some(REFUSAL_EXIT_CODE),
        "taken-over viewer must exit with 1: {:?}",
        &msg2[msg2.len().saturating_sub(400)..]
    );
    assert!(
        msg2.contains("taken by another terminal"),
        "stalled viewer mid-replay did not receive takeover notice: {:?}",
        &msg2[msg2.len().saturating_sub(400)..]
    );
    assert!(
        !msg2.contains("closed, and the run goes on"),
        "stalled viewer saw broken connection instead of takeover: {:?}",
        &msg2[msg2.len().saturating_sub(400)..]
    );

    fs::write(owner.home("yard-1").join("exit_now"), "1").unwrap();
    assert_eq!(attach3.end().code(), Some(0));
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// Typing after attaching to a non-TTY run (stdin closed) is ignored, not fatal
// ---------------------------------------------------------------------------

#[test]
fn typing_while_attached_to_non_tty_run_is_ignored_not_fatal() {
    let Some(owner) = Owner::new() else { return };

    let script = r#"
import os, sys, time
home = os.environ["HOME"]
sys.stdout.write("UNATTENDED_READY\n")
sys.stdout.flush()
with open(home + "/ready", "w") as f:
    f.write("1")
while not os.path.exists(home + "/done"):
    time.sleep(0.02)
sys.stdout.write("STILL_CONNECTED\n")
sys.stdout.flush()
sys.exit(19)
"#;

    // Start an unattended run with no terminal and stdin closed -> input_ended becomes true.
    let mut cmd = owner.run(&["--unattended", "--", "/usr/bin/python3", "-c", script]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut run = Guard(cmd.spawn().unwrap());
    until("unattended run ready", PATIENCE, || {
        owner.home("yard-1").join("ready").exists()
    });

    // Attach from a TTY and type input; the supervisor must ignore Input frames after input_ended
    // rather than closing the attach connection.
    let mut win = Window::new(24, 80);
    let mut attach = win.start(owner.sandyard().arg("attach"));
    win.read_to("UNATTENDED_READY");
    // Unattended launcher was taken over (exits non-zero).
    assert_eq!(run.end().code(), Some(REFUSAL_EXIT_CODE));

    win.type_in("x\rhello\r");
    std::thread::sleep(Duration::from_millis(250));
    assert!(
        attach.0.try_wait().unwrap().is_none(),
        "typing while attached to a non-TTY run must not drop attach"
    );

    fs::write(owner.home("yard-1").join("done"), "1").unwrap();
    win.read_to("STILL_CONNECTED");
    assert_eq!(attach.end().code(), Some(19));

    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// Direct attach takeover of a never-detached interactive run:
//   - first `run` exits non-zero (1) and prints F43 logout warning when lingering is off
//   - closing the attaching terminal leaves the yard alive (`detached_mode = true` in handle_attach)
//   - detaching from `attach` also prints F43 logout warning when lingering is off
//   - ending while attached prints the "what changed" report
// ---------------------------------------------------------------------------

#[test]
fn direct_attach_takeover_warns_survives_close_and_prints_report_on_end() {
    let Some(owner) = Owner::new() else { return };

    let script = r#"
import os, select, subprocess, sys, time

home = os.environ["HOME"]
count_path = home + "/count"
sys.stdout.write("INTERACTIVE_READY\n")
sys.stdout.flush()

n = 0
buf = b""
while True:
    n += 1
    with open(count_path + ".tmp", "w") as f:
        f.write(str(n))
    os.replace(count_path + ".tmp", count_path)
    sys.stdout.write(f"TICK-{n:05d}\n")
    sys.stdout.flush()

    r, _, _ = select.select([0], [], [], 0.02)
    if r:
        data = os.read(0, 1024)
        if data:
            buf += data
            if b"COMMIT_AND_EXIT" in buf:
                with open("attach_work.txt", "w") as f:
                    f.write("created inside yard\n")
                subprocess.run(["git", "add", "attach_work.txt"], check=True)
                subprocess.run(
                    [
                        "git",
                        "-c", "user.name=Test",
                        "-c", "user.email=test@example.invalid",
                        "commit",
                        "-m", "Add attach_work.txt",
                    ],
                    check=True,
                )
                sys.stdout.write("COMMITTED_OK\n")
                sys.stdout.flush()
                sys.exit(0)
"#;

    // 1. Start an interactive run and do NOT detach it.
    let mut win1 = Window::new(24, 80);
    let mut run1 = win1.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", script]));
    win1.read_to("INTERACTIVE_READY\r\n");
    let run = the_run(&owner);

    // 2. Attach directly from a second terminal (taking over a never-detached interactive run).
    let mut win2 = Window::new(24, 80);
    let mut attach2 = win2.start(owner.sandyard().arg("attach"));
    win2.read_to("INTERACTIVE_READY\r\n");

    assert_eq!(
        run1.end().code(),
        Some(REFUSAL_EXIT_CODE),
        "taken-over interactive run must exit non-zero (1)"
    );
    let msg1 = read_all_window(&mut win1);
    assert!(
        msg1.contains("taken by another terminal"),
        "missing takeover notice on first terminal: {msg1:?}"
    );
    if !lingers() {
        assert!(
            msg1.contains("loginctl enable-linger"),
            "F43 logout warning missing when interactive run is taken over with lingering off: {msg1:?}"
        );
    }

    // 3. Abruptly close Terminal 2 WITHOUT detaching. Because handle_attach enabled detached_mode,
    //    the yard must survive and keep producing lines.
    let count_path = owner.home("yard-1").join("count");
    let count_at_close: u64 = fs::read_to_string(&count_path).unwrap().parse().unwrap();
    drop(win2);
    let _ = attach2.end();

    let wait_start = Instant::now();
    until(
        "yard taken over by direct attach survives terminal close",
        PATIENCE,
        || {
            let current: u64 = fs::read_to_string(&count_path)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            current >= count_at_close + 40 && wait_start.elapsed() >= Duration::from_millis(600)
        },
    );
    assert_eq!(property(&unit(&run), "ActiveState"), "active");

    // 4. Attach from Terminal 3 and detach with Ctrl-\ d; verify F43 logout warning on attach's
    //    detach when lingering is off.
    let mut win3 = Window::new(24, 80);
    let mut attach3 = win3.start(owner.sandyard().arg("attach"));
    let latest: u64 = fs::read_to_string(&count_path).unwrap().parse().unwrap();
    win3.read_to(&format!("TICK-{:05}\r\n", latest + 5));
    win3.type_in("\x1cd");
    assert_eq!(attach3.end().code(), Some(0));
    let msg3 = read_all_window(&mut win3);
    assert!(
        msg3.contains("Detached from run"),
        "missing detach confirmation on attach: {msg3:?}"
    );
    if !lingers() {
        assert!(
            msg3.contains("loginctl enable-linger"),
            "F43 logout warning missing on detach from `sandyard attach` with lingering off: {msg3:?}"
        );
    }
    drop(win3);

    // 5. Attach from Terminal 4, commit a file inside the yard, exit 0, and verify the end report
    //    ("what changed" / `sandyard diff`) is printed just like `sandyard run`.
    let mut win4 = Window::new(24, 80);
    let mut attach4 = win4.start(owner.sandyard().arg("attach"));
    win4.read_to("TICK-");
    win4.type_in("COMMIT_AND_EXIT\r");
    win4.read_to("COMMITTED_OK\r\n");
    assert_eq!(attach4.end().code(), Some(0));
    let msg4 = read_all_window(&mut win4);
    assert!(
        msg4.contains("sandyard diff") && msg4.contains("Add attach_work.txt"),
        "expected end-of-run change report when finishing while attached, got: {msg4:?}"
    );

    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// Detach works even when > 100 KiB (and > 150 KiB) of input backs up unread
// ---------------------------------------------------------------------------

#[test]
fn detach_works_with_100_kib_stuck_input_on_never_attached_run() {
    let Some(owner) = Owner::new() else { return };

    // Disables PTY echo and never reads stdin until `~/start_reading` appears, while writing
    // periodic liveness lines and updating `~/count`.
    let script = r#"
import fcntl, os, sys, termios, time, tty

home = os.environ["HOME"]
count_path = home + "/count"
tty.setraw(0)
sys.stdout.write("STUCK_READY\r\n")
sys.stdout.flush()

n = 0
while not os.path.exists(home + "/start_reading"):
    n += 1
    with open(count_path + ".tmp", "w") as f:
        f.write(str(n))
    os.replace(count_path + ".tmp", count_path)
    sys.stdout.write(f"ALIVE-{n:05d}\r\n")
    sys.stdout.flush()
    time.sleep(0.03)

# Drain whatever buffered input arrived without blocking, then wait for exit trigger.
flags = fcntl.fcntl(0, fcntl.F_GETFL)
fcntl.fcntl(0, fcntl.F_SETFL, flags | os.O_NONBLOCK)
while True:
    try:
        chunk = os.read(0, 65536)
        if not chunk:
            break
    except BlockingIOError:
        break

sys.stdout.write("CAN_EXIT_NOW\r\n")
sys.stdout.flush()
while not os.path.exists(home + "/exit_now"):
    time.sleep(0.02)
"#;

    // 1. Start a never-attached interactive run, type 104 KiB (> 100 KiB, exceeding both the
    //    32 KiB in-flight window and the old 64 KiB Pump stall point).
    let mut win1 = Window::new(24, 80);
    let before1 = win1.modes();
    let mut run1 = win1.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", script]));
    win1.read_to("STUCK_READY\r\n");
    let run = the_run(&owner);

    let burst1 = "a".repeat(26 * 4096);
    win1.type_in_within(&burst1, Duration::from_secs(10));

    // Press Ctrl-\ d: must detach cleanly and never end the run.
    win1.type_in_within("\x1cd", Duration::from_secs(5));
    assert_eq!(
        run1.end().code(),
        Some(0),
        "detach with 104 KiB unread input must succeed with exit 0"
    );
    let msg1 = read_all_window(&mut win1);
    assert_eq!(win1.modes(), before1);
    assert!(
        msg1.contains("Detached from run"),
        "expected detach confirmation, got: {:?}",
        &msg1[msg1.len().saturating_sub(500)..]
    );
    assert!(
        msg1.contains("of unread input were dropped")
            && msg1.contains("the program had not read it"),
        "expected unread-input notice and dropped byte count on detach, got: {:?}",
        &msg1[msg1.len().saturating_sub(500)..]
    );
    assert!(
        !msg1.contains("more than 4 MiB"),
        "104 KiB must stay inside the 4 MiB stall buffer until detach: {:?}",
        &msg1[msg1.len().saturating_sub(500)..]
    );
    assert!(
        !msg1.contains("error in Sandyard"),
        "message must never blame an error in Sandyard: {:?}",
        &msg1[msg1.len().saturating_sub(500)..]
    );
    drop(win1);

    // 2. Confirm the yard stayed active and keeps running after the terminal closed.
    let count_path = owner.home("yard-1").join("count");
    let count_at_detach: u64 = fs::read_to_string(&count_path).unwrap().parse().unwrap();
    until(
        "yard stays active after detach with stuck input",
        PATIENCE,
        || {
            let current: u64 = fs::read_to_string(&count_path)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            current >= count_at_detach + 15
        },
    );
    assert_eq!(property(&unit(&run), "ActiveState"), "active");

    // 3. Attach from a second terminal, type 180 KiB (> 150 KiB, past the old client keyboard
    //    stall threshold) while the program still isn't reading, and press Ctrl-\ d again.
    let mut win2 = Window::new(24, 80);
    let mut attach2 = win2.start(owner.sandyard().arg("attach"));
    win2.read_to("ALIVE-");
    let burst2 = "a".repeat(45 * 4096);
    win2.type_in_within(&burst2, Duration::from_secs(10));
    win2.type_in_within("\x1cd", Duration::from_secs(5));
    assert_eq!(
        attach2.end().code(),
        Some(0),
        "attach detach with 180 KiB unread input must succeed with exit 0"
    );
    let msg2 = read_all_window(&mut win2);
    assert!(
        msg2.contains("Detached from run")
            && msg2.contains("of unread input were dropped")
            && msg2.contains("the program had not read it"),
        "expected detach confirmation and unread-input notice on attach: {:?}",
        &msg2[msg2.len().saturating_sub(500)..]
    );
    drop(win2);
    assert_eq!(property(&unit(&run), "ActiveState"), "active");

    // 4. Attach a third time, let the program drain stdin and exit cleanly.
    let mut win3 = Window::new(24, 80);
    let mut attach3 = win3.start(owner.sandyard().arg("attach"));
    win3.read_to("ALIVE-");
    fs::write(owner.home("yard-1").join("start_reading"), "1").unwrap();
    win3.read_to("CAN_EXIT_NOW\r\n");
    fs::write(owner.home("yard-1").join("exit_now"), "1").unwrap();
    assert_eq!(attach3.end().code(), Some(0));

    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// Second line of defence (`was_taken_over`): first `sandyard run` does not stop
// a taken-over yard even if its terminal closes before it reads `TakenOver`
// ---------------------------------------------------------------------------

#[test]
fn first_run_does_not_stop_taken_over_yard_when_taken_over_frame_is_missed() {
    let Some(owner) = Owner::new() else { return };

    let script = r#"
import os, select, sys
sys.stdout.write("RUN_READY\n")
sys.stdout.flush()
n = 0
buf = b""
while True:
    n += 1
    sys.stdout.write(f"LIVE-{n:05d}\n")
    sys.stdout.flush()
    r, _, _ = select.select([0], [], [], 0.05)
    if r:
        data = os.read(0, 1024)
        if data:
            buf += data
            if b"EXIT0" in buf:
                sys.stdout.write("DONE_OK\n")
                sys.stdout.flush()
                sys.exit(0)
"#;

    // Launch `sandyard run` with SIGHUP ignored (as under `nohup`) so closing `win1` delivers
    // EIO/EOF on `stdin` (`EndReason::TerminalClosed`) rather than terminating `run1` by signal.
    let inner = owner.run(&["--", "/usr/bin/python3", "-c", script]);
    let mut wrapped = Command::new("/bin/sh");
    wrapped
        .args(["-c", "trap '' HUP; exec \"$@\"", "--"])
        .arg(inner.get_program())
        .args(inner.get_args())
        .env_clear();
    for (k, v) in inner.get_envs() {
        if let Some(val) = v {
            wrapped.env(k, val);
        }
    }
    if let Some(dir) = inner.get_current_dir() {
        wrapped.current_dir(dir);
    }

    let mut win1 = Window::new(24, 80);
    let mut run1 = win1.start(&mut wrapped);
    win1.read_to("RUN_READY\r\n");
    let run = the_run(&owner);

    // Freeze `run1` with SIGSTOP before Terminal 2 attaches so `run1` cannot read `TakenOver` yet.
    let run1_pid = run1.0.id();
    let resume_run1 = ResumeOnDrop(run1_pid);
    let stopped = Command::new("/bin/kill")
        .args(["-STOP", &run1_pid.to_string()])
        .status()
        .unwrap();
    assert!(stopped.success(), "failed to SIGSTOP run1 {run1_pid}");
    wait_all_threads_stopped(run1_pid);

    // Terminal 2 attaches and takes over while `run1` is frozen. Wait for `LogEvent::Attached`
    // to be recorded in the run log.
    let mut win2 = Window::new(24, 80);
    let mut attach2 = win2.start(owner.sandyard().arg("attach"));
    win2.read_to("RUN_READY\r\n");
    let log_path = owner.paths().run_log_path(&run.parse_run_id());
    until("attach logged before run1 resumes", PATIENCE, || {
        read_run_log(&log_path)
            .map(|l| {
                l.events
                    .iter()
                    .any(|e| matches!(e, LogEvent::Attached { .. }))
            })
            .unwrap_or(false)
    });

    // Close `win1` before resuming `run1`: when `run1` resumes, `files[1]` (`stdin`) reports
    // POLLHUP/EIO first, so `connect_launcher_channel_inner` returns `EndReason::TerminalClosed`
    // without ever reading `TakenOver`, forcing `src/run.rs` to rely on `was_taken_over`.
    drop(win1);
    drop(resume_run1);

    let exit_deadline = Instant::now() + Duration::from_secs(10);
    while run1.0.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < exit_deadline,
            "run1 did not exit promptly after takeover (likely stuck in settle() trying to stop the yard)"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(run1.end().code(), Some(REFUSAL_EXIT_CODE));

    // The yard must still be active and Terminal 2 must still control it cleanly.
    assert_eq!(property(&unit(&run), "ActiveState"), "active");
    win2.read_to("LIVE-");
    win2.type_in("EXIT0\r");
    win2.read_to("DONE_OK\r\n");
    assert_eq!(attach2.end().code(), Some(0));

    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// Detach timeout without `Kind::Detached` ack must NOT falsely claim success
// ---------------------------------------------------------------------------

struct ResumeOnDrop(u32);

fn wait_all_threads_stopped(pid: u32) {
    let task_dir = format!("/proc/{pid}/task");
    until(&format!("all threads of {pid} stopped"), PATIENCE, || {
        let Ok(entries) = fs::read_dir(&task_dir) else {
            return false;
        };
        let mut saw_any = false;
        for entry in entries.flatten() {
            saw_any = true;
            let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
                return false;
            };
            let is_stopped = stat
                .rsplit_once(") ")
                .is_some_and(|(_, rest)| rest.starts_with('T'));
            if !is_stopped {
                return false;
            }
        }
        saw_any
    });
}

impl Drop for ResumeOnDrop {
    fn drop(&mut self) {
        let _ = Command::new("/bin/kill")
            .args(["-CONT", &self.0.to_string()])
            .status();
    }
}

#[test]
fn detach_timeout_without_ack_does_not_claim_detached() {
    let Some(owner) = Owner::new() else { return };

    let script = r#"
import sys
sys.stdout.write("READY_TIMEOUT\n")
sys.stdout.flush()
for line in sys.stdin:
    if "QUIT" in line:
        sys.stdout.write("BYE_TIMEOUT\n")
        sys.stdout.flush()
        break
"#;

    let mut win1 = Window::new(24, 80);
    let mut run1 = win1.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", script]));
    win1.read_to("READY_TIMEOUT\r\n");
    let run = the_run(&owner);
    win1.type_in("\x1cd");
    assert_eq!(run1.end().code(), Some(0));
    drop(win1);

    // Attach from a second terminal, then SIGSTOP only our own supervisor MainPID so Pump cannot
    // answer `Kind::Detach` with `Kind::Detached`.
    let mut win2 = Window::new(24, 80);
    let mut attach2 = win2.start(owner.sandyard().arg("attach"));
    win2.read_to("READY_TIMEOUT\r\n");

    let main_pid: u32 = property(&unit(&run), "MainPID")
        .trim()
        .parse()
        .expect("supervisor MainPID");
    assert!(main_pid > 1, "unexpected supervisor MainPID: {main_pid}");
    let resume = ResumeOnDrop(main_pid);
    let stopped = Command::new("/bin/kill")
        .args(["-STOP", &main_pid.to_string()])
        .status()
        .unwrap();
    assert!(stopped.success(), "failed to SIGSTOP supervisor {main_pid}");
    wait_all_threads_stopped(main_pid);

    // Press Ctrl-\ d while supervisor is frozen: after INTRODUCTION (5 s), attach must exit
    // non-zero and must NOT claim "Detached from run".
    win2.type_in("\x1cd");
    let deadline = Instant::now() + Duration::from_secs(20);
    while attach2.0.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "attach did not time out waiting for Detached ack"
        );
        let _ = win2.look(50);
    }
    let status2 = attach2.end();
    let msg2 = read_all_window(&mut win2);
    drop(resume);

    assert_eq!(
        status2.code(),
        Some(REFUSAL_EXIT_CODE),
        "timed-out detach without supervisor ack must exit 1, not 0: {msg2:?}"
    );
    assert!(
        !msg2.contains("Detached from run"),
        "timed-out detach must not falsely claim detach succeeded: {msg2:?}"
    );
    assert!(
        msg2.contains("closed, and the run goes on"),
        "expected lost-connection notice after detach timeout: {msg2:?}"
    );
    drop(win2);

    // Once resumed, the yard is still alive and accepts a fresh attach to finish cleanly.
    let mut win3 = Window::new(24, 80);
    let mut attach3 = win3.start(owner.sandyard().arg("attach"));
    win3.read_to("READY_TIMEOUT\r\n");
    win3.type_in("QUIT\r");
    win3.read_to("BYE_TIMEOUT\r\n");
    assert_eq!(attach3.end().code(), Some(0));

    owner.nothing_is_left();
}

/// The supervisor has ended and the command after the end is held, so the service is ending.
/// An attached viewer must hear why the yard ended, and must not be told that the run goes on.
#[test]
fn an_attached_viewer_hears_the_end_while_the_service_is_ending() {
    let Some(owner) = Owner::new() else { return };

    let script = r#"
import sys
sys.stdout.write("READY_END\n")
sys.stdout.flush()
for line in sys.stdin:
    if "QUIT" in line:
        break
"#;

    let mut win1 = Window::new(24, 80);
    let mut run1 = win1.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", script]));
    win1.read_to("READY_END\r\n");
    let run = the_run(&owner);
    win1.type_in("\x1cd");
    assert_eq!(run1.end().code(), Some(0));
    drop(win1);

    let mut win2 = Window::new(24, 80);
    let mut attach2 = win2.start(owner.sandyard().arg("attach"));
    win2.read_to("READY_END\r\n");

    let config = owner.base.join(".config/sandyard");
    fs::create_dir_all(&config).unwrap();
    fs::write(config.join("test-hold-cleanup"), "").unwrap();

    let main_pid: u32 = property(&unit(&run), "MainPID")
        .trim()
        .parse()
        .expect("supervisor MainPID");
    assert!(main_pid > 1, "unexpected supervisor MainPID: {main_pid}");
    let killed = Command::new("/bin/kill")
        .args(["-KILL", &main_pid.to_string()])
        .status()
        .unwrap();
    assert!(killed.success(), "failed to kill supervisor {main_pid}");

    until("the command after the end is held", PATIENCE, || {
        config.join("test-cleanup-held").exists()
    });
    assert_eq!(
        property(&unit(&run), "ActiveState"),
        "deactivating",
        "the service must still be ending while the command after the end is held"
    );
    // Long enough for an attach that treats ending as still running to answer and leave.
    let mut early = None;
    let seen_by = Instant::now() + Duration::from_secs(3);
    while Instant::now() < seen_by {
        let _ = win2.look(50);
        early = attach2.0.try_wait().unwrap();
        if early.is_some() {
            break;
        }
    }
    let shown = win2.shown();
    assert!(
        early.is_none(),
        "attach ended while the service was still ending: {shown:?}"
    );
    assert!(
        !shown.contains("the run goes on"),
        "attach said the run goes on while the service was ending: {shown:?}"
    );

    fs::remove_file(config.join("test-hold-cleanup")).unwrap();
    let status = attach2.end();
    let msg = read_all_window(&mut win2);
    assert!(
        !msg.contains("the run goes on"),
        "attach said the run goes on after the yard ended: {msg:?}"
    );
    assert!(
        msg.contains("The yard was ended because of an error in Sandyard."),
        "attach did not say why the yard ended: {msg:?}"
    );
    assert_eq!(
        status.code(),
        Some(REFUSAL_EXIT_CODE),
        "attach exit after the yard ended: {msg:?}"
    );

    // No launcher is there any more, so only `attach` can write the last line.
    assert_eq!(owner.end_in_log(&run), (EndReason::SupervisorError, None));
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// Pasting into a reading program (fast and slow) loses zero bytes in order
// ---------------------------------------------------------------------------

#[test]
fn large_paste_and_slow_reader_lose_no_bytes_and_keep_order() {
    let Some(owner) = Owner::new() else { return };

    let script = r#"
import os, select, sys, tty, time

total_records = int(sys.argv[1])
delay_ms = float(sys.argv[2])
expected_bytes = total_records * 8

tty.setraw(0)
sys.stdout.write("PASTE_READY\r\n")
sys.stdout.flush()

buf = bytearray()
while len(buf) < expected_bytes:
    r, _, _ = select.select([0], [], [], 3.0)
    if not r:
        break
    chunk = os.read(0, min(4096, expected_bytes - len(buf)))
    if not chunk:
        break
    buf.extend(chunk)
    if delay_ms > 0:
        time.sleep(delay_ms / 1000.0)

ok = len(buf) == expected_bytes
first_bad = -1
if ok:
    for i in range(total_records):
        rec = buf[i * 8 : (i + 1) * 8]
        if rec != f"{i:07x}\n".encode():
            ok = False
            first_bad = i
            break

sys.stdout.write(f"PASTE_RESULT ok={int(ok)} got={len(buf)} want={expected_bytes} bad={first_bad}\r\n")
sys.stdout.flush()
"#;

    // Case A: 1 MiB (131,072 numbered 8-byte records) pasted as fast as possible into a fast reader.
    // Case B: 128 KiB (16,384 numbered 8-byte records) pasted into a ~200 KB/s reader (4 KiB / 20 ms).
    for (label, records, delay_ms) in [
        ("fast-1mib", 131_072usize, "0"),
        ("slow-200kbs", 16_384, "20"),
    ] {
        let mut payload = Vec::with_capacity(records * 8);
        for i in 0..records {
            use std::fmt::Write as _;
            let mut line = String::with_capacity(8);
            let _ = writeln!(line, "{i:07x}");
            payload.extend_from_slice(line.as_bytes());
        }
        let payload_str = String::from_utf8(payload).unwrap();

        let mut win = Window::new(24, 80);
        let records_arg = records.to_string();
        let mut run = win.start(&mut owner.run(&[
            "--",
            "/usr/bin/python3",
            "-c",
            script,
            &records_arg,
            delay_ms,
        ]));
        win.read_to("PASTE_READY\r\n");

        for chunk in payload_str.as_bytes().chunks(4096) {
            win.type_in(std::str::from_utf8(chunk).unwrap());
            while win.look(0) {}
        }

        let want = format!(
            "PASTE_RESULT ok=1 got={} want={} bad=-1\r\n",
            records * 8,
            records * 8
        );
        let mut status = None;
        until(&format!("{label} run ends"), PATIENCE, || {
            while win.look(0) {}
            status = run.0.try_wait().unwrap();
            status.is_some()
        });
        assert_eq!(
            status.unwrap().code(),
            Some(0),
            "{label} run exited non-zero"
        );
        let output = read_all_window(&mut win);
        assert!(
            output.contains(&want),
            "{label} lost or reordered bytes: wanted {want:?}, got tail {:?}",
            &output[output.len().saturating_sub(400)..]
        );
        assert!(
            !output.contains("not reading its input") && !output.contains("were dropped"),
            "{label} falsely reported the program was not reading or dropped bytes: {:?}",
            &output[output.len().saturating_sub(400)..]
        );
    }

    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// Detach never drops typed input without a clear notice and exact byte count
// ---------------------------------------------------------------------------

#[test]
fn detach_never_drops_typed_input_without_notice() {
    let Some(owner) = Owner::new() else { return };

    // Subcase A: briefly busy program (waits 0.3 s, well below INPUT_STALL_TIMEOUT), 48 KiB typed
    // followed by Ctrl-\ d. Every byte must be delivered before detach with no drop notice.
    let brief_script = r#"
import os, select, sys, tty, time

home = os.environ["HOME"]
want = int(sys.argv[1])
tty.setraw(0)
sys.stdout.write("BRIEF_READY\r\n")
sys.stdout.flush()

time.sleep(0.3)
got = 0
while got < want:
    r, _, _ = select.select([0], [], [], 3.0)
    if not r:
        break
    chunk = os.read(0, min(4096, want - got))
    if not chunk:
        break
    got += len(chunk)

with open(home + "/brief_got.new", "w") as f:
    f.write(str(got))
os.replace(home + "/brief_got.new", home + "/brief_got")
while not os.path.exists(home + "/exit_now"):
    time.sleep(0.02)
"#;
    let brief_bytes = 48 * 1024;
    let mut win_a = Window::new(24, 80);
    let mut run_a = win_a.start(&mut owner.run(&[
        "--",
        "/usr/bin/python3",
        "-c",
        brief_script,
        &brief_bytes.to_string(),
    ]));
    win_a.read_to("BRIEF_READY\r\n");
    let run_a_id = the_run(&owner);
    let block = "b".repeat(4096);
    for _ in 0..12 {
        win_a.type_in(&block);
        while win_a.look(0) {}
    }
    win_a.type_in("\x1cd");
    assert_eq!(run_a.end().code(), Some(0));
    let out_a = read_all_window(&mut win_a);
    assert!(out_a.contains("Detached from run"), "{out_a:?}");
    assert!(
        !out_a.contains("were dropped"),
        "briefly busy program must not drop input: {out_a:?}"
    );
    drop(win_a);

    let got_path = owner.home("yard-1").join("brief_got");
    until("brief program received all 48 KiB", PATIENCE, || {
        got_path.exists()
    });
    let got: usize = fs::read_to_string(&got_path).unwrap().parse().unwrap();
    assert_eq!(got, brief_bytes, "expected all 48 KiB before detach");
    fs::write(owner.home("yard-1").join("exit_now"), "1").unwrap();
    until("yard-1 exits cleanly", PATIENCE, || {
        property(&unit(&run_a_id), "ActiveState") == "inactive"
    });

    // Subcase B: program does not read until signaled after detach; 60 KiB typed + Ctrl-\ d.
    // Every byte must be either delivered to the program or reported as dropped on detach.
    let stuck_script = r#"
import fcntl, os, select, sys, tty, time

home = os.environ["HOME"]
tty.setraw(0)
sys.stdout.write("STUCK2_READY\r\n")
sys.stdout.flush()

while not os.path.exists(home + "/drain_now"):
    time.sleep(0.02)

flags = fcntl.fcntl(0, fcntl.F_GETFL)
fcntl.fcntl(0, fcntl.F_SETFL, flags | os.O_NONBLOCK)
got = 0
idle_since = None
while True:
    r, _, _ = select.select([0], [], [], 0.05)
    if r:
        try:
            chunk = os.read(0, 65536)
        except BlockingIOError:
            chunk = b""
        if not chunk:
            break
        got += len(chunk)
        idle_since = None
    else:
        if idle_since is None:
            idle_since = time.monotonic()
        elif time.monotonic() - idle_since >= 0.4:
            break

with open(home + "/stuck_got.new", "w") as f:
    f.write(str(got))
os.replace(home + "/stuck_got.new", home + "/stuck_got")
"#;
    let total_sent = 60 * 1024;
    let mut win_b = Window::new(24, 80);
    let mut run_b = win_b.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", stuck_script]));
    win_b.read_to("STUCK2_READY\r\n");
    let run_b_id = owner
        .runs()
        .into_iter()
        .find(|id| id != &run_a_id)
        .expect("second run id");
    for _ in 0..15 {
        win_b.type_in(&block);
        while win_b.look(0) {}
    }
    win_b.type_in("\x1cd");
    assert_eq!(run_b.end().code(), Some(0));
    let out_b = read_all_window(&mut win_b);
    assert!(out_b.contains("Detached from run"), "{out_b:?}");
    let dropped: usize = out_b
        .lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("sandyard: ")?;
            let count = rest.split_whitespace().next()?.parse::<usize>().ok()?;
            (rest.contains("byte of unread input were dropped")
                || rest.contains("bytes of unread input were dropped"))
            .then_some(count)
        })
        .next_back()
        .unwrap_or(0);
    assert!(
        dropped > 0,
        "expected nonzero dropped byte count notice on detach, got: {out_b:?}"
    );
    drop(win_b);

    fs::write(owner.home("yard-1").join("drain_now"), "1").unwrap();
    let stuck_got_path = owner.home("yard-1").join("stuck_got");
    until("stuck program drained remaining bytes", PATIENCE, || {
        stuck_got_path.exists()
    });
    let received: usize = fs::read_to_string(&stuck_got_path)
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        received + dropped,
        total_sent,
        "received ({received}) + announced dropped ({dropped}) must equal total sent ({total_sent})"
    );
    until("yard-1 exits cleanly after subcase B", PATIENCE, || {
        property(&unit(&run_b_id), "ActiveState") == "inactive"
    });

    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// Piped (non-TTY) attach is paced so a later real TTY can still detach
// ---------------------------------------------------------------------------

#[test]
fn piped_attach_is_paced_so_later_tty_can_still_detach() {
    let Some(owner) = Owner::new() else { return };

    let script = r#"
import os, sys, tty, time

home = os.environ["HOME"]
tty.setraw(0)
sys.stdout.write("PIPED_READY\r\n")
sys.stdout.flush()
while not os.path.exists(home + "/exit_now"):
    time.sleep(0.02)
"#;
    let mut win1 = Window::new(24, 80);
    let mut run1 = win1.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", script]));
    win1.read_to("PIPED_READY\r\n");
    let run = the_run(&owner);
    win1.type_in("\x1cd");
    assert_eq!(run1.end().code(), Some(0));
    drop(win1);

    // Attach with piped stdin (no TTY) and try to push 128 KiB while the program does not read.
    let mut piped = owner
        .sandyard()
        .arg("attach")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut piped_in = piped.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        let _ = piped_in.write_all(&vec![b'p'; 128 * 1024]);
    });
    // Later it would take the yard from the second one.
    until_attached(&owner, &run);
    std::thread::sleep(Duration::from_millis(500));

    // A second, real TTY attaches (taking over from the piped attach) and presses Ctrl-\ d.
    let mut win2 = Window::new(24, 80);
    let mut attach2 = win2.start(owner.sandyard().arg("attach"));
    win2.read_to("PIPED_READY\r\n");
    win2.type_in("\x1cd");
    assert_eq!(
        attach2.end().code(),
        Some(0),
        "TTY attach must still detach cleanly after piped attach pushed 128 KiB"
    );
    let msg2 = read_all_window(&mut win2);
    assert!(msg2.contains("Detached from run"), "{msg2:?}");
    drop(win2);

    let _ = piped.wait();
    let _ = writer.join();
    assert_eq!(property(&unit(&run), "ActiveState"), "active");

    fs::write(owner.home("yard-1").join("exit_now"), "1").unwrap();
    until("yard exits cleanly", PATIENCE, || {
        property(&unit(&run), "ActiveState") == "inactive"
    });
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// Pausing and very slow readers keep every pasted byte in order (4 MiB stall buffer)
// ---------------------------------------------------------------------------

struct PasteCase<'a> {
    label: &'a str,
    records: usize,
    read_size: usize,
    delay_ms: &'a str,
    pause_after: usize,
    pause_secs: &'a str,
    write_limit: Duration,
}

fn run_numbered_paste_case(owner: &Owner, case: &PasteCase<'_>) {
    let PasteCase {
        label,
        records,
        read_size,
        delay_ms,
        pause_after,
        pause_secs,
        write_limit,
    } = *case;
    let script = r#"
import os, select, sys, tty, time

total_records = int(sys.argv[1])
read_size = int(sys.argv[2])
delay_ms = float(sys.argv[3])
pause_after = int(sys.argv[4])
pause_secs = float(sys.argv[5])
expected_bytes = total_records * 8

tty.setraw(0)
sys.stdout.write("PASTE2_READY\r\n")
sys.stdout.flush()

buf = bytearray()
paused = False
while len(buf) < expected_bytes:
    r, _, _ = select.select([0], [], [], 3.0)
    if not r:
        break
    chunk = os.read(0, min(read_size, expected_bytes - len(buf)))
    if not chunk:
        break
    buf.extend(chunk)
    if not paused and pause_secs > 0 and len(buf) >= pause_after:
        paused = True
        time.sleep(pause_secs)
    elif delay_ms > 0:
        time.sleep(delay_ms / 1000.0)

ok = len(buf) == expected_bytes
first_bad = -1
if ok:
    for i in range(total_records):
        rec = buf[i * 8 : (i + 1) * 8]
        if rec != f"{i:07x}\n".encode():
            ok = False
            first_bad = i
            break

sys.stdout.write(f"PASTE2_RESULT ok={int(ok)} got={len(buf)} want={expected_bytes} bad={first_bad}\r\n")
sys.stdout.flush()
"#;

    let mut payload = Vec::with_capacity(records * 8);
    for i in 0..records {
        use std::fmt::Write as _;
        let mut line = String::with_capacity(8);
        let _ = writeln!(line, "{i:07x}");
        payload.extend_from_slice(line.as_bytes());
    }
    let payload_str = String::from_utf8(payload).unwrap();

    let mut win = Window::new(24, 80);
    let mut run = win.start(&mut owner.run(&[
        "--",
        "/usr/bin/python3",
        "-c",
        script,
        &records.to_string(),
        &read_size.to_string(),
        delay_ms,
        &pause_after.to_string(),
        pause_secs,
    ]));
    win.read_to("PASTE2_READY\r\n");
    win.type_in_within(&payload_str, write_limit);

    let want = format!(
        "PASTE2_RESULT ok=1 got={} want={} bad=-1\r\n",
        records * 8,
        records * 8
    );
    let mut status = None;
    until(&format!("{label} run ends"), PATIENCE, || {
        while win.look(0) {}
        status = run.0.try_wait().unwrap();
        status.is_some()
    });
    assert_eq!(
        status.unwrap().code(),
        Some(0),
        "{label} run exited non-zero"
    );
    let output = read_all_window(&mut win);
    assert!(
        output.contains(&want),
        "{label} lost or reordered bytes: wanted {want:?}, got tail {:?}",
        &output[output.len().saturating_sub(400)..]
    );
    assert!(
        !output.contains("were dropped"),
        "{label} must not drop bytes or print a drop notice: {:?}",
        &output[output.len().saturating_sub(400)..]
    );
}

#[test]
fn pausing_readers_lose_no_bytes_and_keep_order() {
    let Some(owner) = Owner::new() else { return };
    // 200 KiB (25,600 8-byte records) with pauses longer than the 2 s stall timeout: 3 s and 10 s.
    run_numbered_paste_case(
        &owner,
        &PasteCase {
            label: "pause-3s",
            records: 25_600,
            read_size: 4096,
            delay_ms: "0",
            pause_after: 4096,
            pause_secs: "3.0",
            write_limit: Duration::from_secs(15),
        },
    );
    run_numbered_paste_case(
        &owner,
        &PasteCase {
            label: "pause-10s",
            records: 25_600,
            read_size: 4096,
            delay_ms: "0",
            pause_after: 4096,
            pause_secs: "10.0",
            write_limit: Duration::from_secs(20),
        },
    );
    owner.nothing_is_left();
}

#[test]
fn very_slow_reader_loses_no_bytes_and_keeps_order() {
    let Some(owner) = Owner::new() else { return };
    // 64 KiB (8,192 8-byte records) read at ~2.5 KB/s (512 bytes every 0.2 s), reproducing the
    // bursty-credit case that dropped input once credit stayed away for > 2 s.
    run_numbered_paste_case(
        &owner,
        &PasteCase {
            label: "slow-2.5kbs",
            records: 8_192,
            read_size: 512,
            delay_ms: "200",
            pause_after: 0,
            pause_secs: "0",
            write_limit: Duration::from_secs(15),
        },
    );
    owner.nothing_is_left();
}

#[test]
fn stall_buffer_drops_only_past_four_mib_with_exact_notice() {
    let Some(owner) = Owner::new() else { return };

    let script = r#"
import fcntl, os, select, sys, tty, time

home = os.environ["HOME"]
tty.setraw(0)
sys.stdout.write("OVERFLOW_READY\r\n")
sys.stdout.flush()

while not os.path.exists(home + "/drain_now"):
    time.sleep(0.02)

flags = fcntl.fcntl(0, fcntl.F_GETFL)
fcntl.fcntl(0, fcntl.F_SETFL, flags | os.O_NONBLOCK)
got = 0
idle_since = None
while True:
    r, _, _ = select.select([0], [], [], 0.05)
    if r:
        try:
            chunk = os.read(0, 65536)
        except BlockingIOError:
            chunk = b""
        if not chunk:
            break
        got += len(chunk)
        idle_since = None
    else:
        if idle_since is None:
            idle_since = time.monotonic()
        elif time.monotonic() - idle_since >= 0.4:
            break

with open(home + "/overflow_got.new", "w") as f:
    f.write(str(got))
os.replace(home + "/overflow_got.new", home + "/overflow_got")
"#;
    let total_sent = 4 * 1024 * 1024 + 512 * 1024; // 4.5 MiB
    let payload = "z".repeat(total_sent);
    let mut win = Window::new(24, 80);
    let mut run = win.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", script]));
    win.read_to("OVERFLOW_READY\r\n");
    let run_id = the_run(&owner);

    win.type_in_within(&payload, Duration::from_secs(20));
    win.type_in_within("\x1cd", Duration::from_secs(5));
    assert_eq!(run.end().code(), Some(0));
    let out = read_all_window(&mut win);
    assert!(out.contains("Detached from run"), "{out:?}");
    assert!(
        out.contains("more than 4 MiB of input is waiting because the program has not read it for"),
        "expected > 4 MiB stall buffer notice, got: {out:?}"
    );
    let dropped: usize = out
        .lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("sandyard: ")?;
            let count = rest.split_whitespace().next()?.parse::<usize>().ok()?;
            (rest.contains("byte of unread input were dropped")
                || rest.contains("bytes of unread input were dropped"))
            .then_some(count)
        })
        .next_back()
        .unwrap_or(0);
    assert!(
        dropped > 4 * 1024 * 1024,
        "expected dropped total > 4 MiB on detach, got {dropped} in {out:?}"
    );
    drop(win);

    fs::write(owner.home("yard-1").join("drain_now"), "1").unwrap();
    let got_path = owner.home("yard-1").join("overflow_got");
    until("overflow program drained remaining bytes", PATIENCE, || {
        got_path.exists()
    });
    let received: usize = fs::read_to_string(&got_path).unwrap().parse().unwrap();
    assert_eq!(
        received + dropped,
        total_sent,
        "received ({received}) + dropped ({dropped}) must equal total sent ({total_sent})"
    );
    until("yard exits cleanly after overflow", PATIENCE, || {
        property(&unit(&run_id), "ActiveState") == "inactive"
    });
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// Takeover with buffered unread input announces the exact dropped byte count
// ---------------------------------------------------------------------------

#[test]
fn takeover_counts_a_held_prefix_and_keys_ready_with_the_notice() {
    let Some(owner) = Owner::new() else { return };
    let mut first = Window::new(24, 80);
    // The count must stay on the screen, also when the program shows the second one.
    let script = "printf '\\033[?1049h'; echo READY; read -r line; echo GOT-$line; read -r next; \
                  echo NEXT-$next";
    let mut run =
        first.start(&mut owner.run(&["--detach-keys", "q,z", "--", "/bin/sh", "-c", script]));
    first.read_to("READY\r\n");
    first.type_in("ok\rq");
    first.read_to("GOT-ok\r\n");
    until("the prefix was read", PATIENCE, || {
        first.waiting_input() == 0
    });
    let pid = run.0.id() as i32;
    pause(pid);
    let mut second = Window::new(24, 80);
    let mut attached = second.start(owner.sandyard().arg("attach"));
    second.read_to("GOT-ok\r\n");
    // The first q joins abc in a frame. The last q stays with the detach detector.
    first.type_in("abcq");
    until("the four keys are waiting", PATIENCE, || {
        first.waiting_input() == 4
    });
    go_on(pid);
    assert_eq!(run.end().code(), Some(REFUSAL_EXIT_CODE));
    let text = read_all_window(&mut first);
    second.type_in("new\r");
    second.read_to("NEXT-new\r\n");
    assert_eq!(attached.end().code(), Some(0));
    owner.nothing_is_left();
    assert!(
        text.contains("5 bytes of unread input were dropped"),
        "{text}"
    );
    assert_eq!(text.matches("of unread input were dropped").count(), 1);
    let back = text
        .rfind("\x1b[?1049l")
        .expect("back from the second screen");
    assert!(
        back < text.find("5 bytes of unread input").unwrap(),
        "{text:?}"
    );
}

#[test]
fn takeover_with_buffered_input_announces_exact_dropped_count() {
    takeover_paste(false);
}

#[test]
fn takeover_during_paste_leaves_nothing_for_the_next_reader() {
    takeover_paste(true);
}

fn takeover_paste(still_writing: bool) {
    use std::os::unix::fs::OpenOptionsExt;
    let Some(owner) = Owner::new() else { return };

    let script = r#"
import fcntl, os, select, sys, tty, time

home = os.environ["HOME"]
tty.setraw(0)
sys.stdout.write("TAKEOVER_BUF_READY\r\n")
sys.stdout.flush()

while not os.path.exists(home + "/drain_now"):
    time.sleep(0.02)

flags = fcntl.fcntl(0, fcntl.F_GETFL)
fcntl.fcntl(0, fcntl.F_SETFL, flags | os.O_NONBLOCK)
got = 0
idle_since = None
while True:
    r, _, _ = select.select([0], [], [], 0.05)
    if r:
        try:
            chunk = os.read(0, 65536)
        except BlockingIOError:
            chunk = b""
        if not chunk:
            break
        got += len(chunk)
        idle_since = None
    else:
        if idle_since is None:
            idle_since = time.monotonic()
        elif time.monotonic() - idle_since >= 0.4:
            break

with open(home + "/takeover_got.new", "w") as f:
    f.write(str(got))
os.replace(home + "/takeover_got.new", home + "/takeover_got")
sys.stdout.write("TAKEOVER_BUF_DONE\r\n")
sys.stdout.flush()
"#;

    let total_sent = 90 * 1024; // 92,160 bytes
    let payload = (0..total_sent / 8)
        .map(|i| format!("{i:07}\n"))
        .collect::<String>();

    let mut win1 = Window::new(24, 80);
    let mut run1 = win1.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", script]));
    win1.read_to("TAKEOVER_BUF_READY\r\n");
    let run_id = the_run(&owner);

    let reader = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(win1.path())
        .unwrap();
    let writer = std::thread::spawn(move || {
        win1.type_in_within(&payload, Duration::from_secs(10));
        if !still_writing {
            until("run1 drained host PTY into pending_input", PATIENCE, || {
                win1.waiting_input() == 0
            });
        }
        win1
    });
    if still_writing {
        std::thread::sleep(Duration::from_secs(1));
        assert!(!writer.is_finished(), "paste ended before takeover");
    } else {
        until("paste reached the stall buffer", PATIENCE, || {
            writer.is_finished()
        });
        std::thread::sleep(Duration::from_millis(100));
    }

    let mut win2 = Window::new(24, 80);
    let mut attach2 = win2.start(owner.sandyard().arg("attach"));
    win2.read_to("TAKEOVER_BUF_READY\r\n");

    assert_eq!(run1.end().code(), Some(REFUSAL_EXIT_CODE));
    let mut win1 = check_next_reader(reader, writer);
    let out1 = read_all_window(&mut win1);
    assert!(
        out1.contains("taken by another terminal"),
        "missing takeover notice on first terminal: {out1:?}"
    );
    assert!(
        out1.contains("of unread input were dropped")
            && out1.contains("dropped because another terminal has taken over."),
        "takeover with buffered input must report dropped unread input: {out1:?}"
    );
    assert_eq!(out1.matches("of unread input were dropped").count(), 1);
    let dropped: usize = out1
        .lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("sandyard: ")?;
            let count = rest.split_whitespace().next()?.parse::<usize>().ok()?;
            (rest.contains("byte of unread input were dropped")
                || rest.contains("bytes of unread input were dropped"))
            .then_some(count)
        })
        .next_back()
        .unwrap_or(0);
    assert!(
        dropped > 0,
        "expected nonzero dropped count on takeover, got {dropped} in {out1:?}"
    );
    drop(win1);

    // A takeover when zero bytes are waiting must not print a drop notice.
    let mut win3 = Window::new(24, 80);
    let mut attach3 = win3.start(owner.sandyard().arg("attach"));
    win3.read_to("TAKEOVER_BUF_READY\r\n");
    assert_eq!(attach2.end().code(), Some(REFUSAL_EXIT_CODE));
    let out2 = read_all_window(&mut win2);
    assert!(out2.contains("taken by another terminal"), "{out2:?}");
    assert!(
        !out2.contains("were dropped"),
        "takeover with no buffered input must not print a drop notice: {out2:?}"
    );
    drop(win2);

    // Let the program drain what reached Pump/PTY and verify exact accounting.
    fs::write(owner.home("yard-1").join("drain_now"), "1").unwrap();
    let got_path = owner.home("yard-1").join("takeover_got");
    until("program drained bytes after takeover", PATIENCE, || {
        got_path.exists()
    });
    let received: usize = fs::read_to_string(&got_path).unwrap().parse().unwrap();
    assert_eq!(
        received + dropped,
        total_sent,
        "received ({received}) + dropped ({dropped}) must equal total sent ({total_sent})"
    );
    assert_eq!(attach3.end().code(), Some(0));
    drop(win3);

    until("yard exits cleanly after takeover test", PATIENCE, || {
        property(&unit(&run_id), "ActiveState") == "inactive"
    });
    owner.nothing_is_left();
}

fn check_next_reader(mut reader: fs::File, writer: std::thread::JoinHandle<Window>) -> Window {
    // A leaked paste can block the writer again in canonical mode. Read before joining.
    let mut byte = [0; 4096];
    let mut leaked = 0;
    let deadline = Instant::now() + Duration::from_secs(11);
    loop {
        match reader.read(&mut byte) {
            Ok(n) if n > 0 => leaked += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if writer.is_finished() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            other => panic!("unexpected PTY read {other:?}"),
        }
        assert!(Instant::now() < deadline);
    }
    let mut win1 = writer.join().unwrap();
    assert_eq!(leaked, 0, "paste reached the next reader");
    // Positive control after restoration, including any partial line left behind.
    win1.type_in("control\n");
    until("control line readable", PATIENCE, || {
        win1.waiting_input() > 0
    });
    let mut line = [0; 32];
    let n = reader.read(&mut line).unwrap();
    assert_eq!(&line[..n], b"control\n");
    drop(reader);
    win1
}

#[test]
fn program_exit_during_paste() {
    paste_at_exit(0);
}

#[test]
fn program_exit_between_paste_chunks() {
    paste_at_exit(20);
}

fn paste_at_exit(gap_ms: u64) {
    use std::os::unix::fs::OpenOptionsExt;
    let Some(owner) = Owner::new() else { return };
    let script = r#"
import os, time, tty
tty.setraw(0)
print("PASTE_READY", flush=True)
while not os.path.exists(os.environ["HOME"] + "/finish"):
    time.sleep(0.005)
"#;
    let mut window = Window::new(24, 80);
    let mut run = window.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", script]));
    window.read_to("PASTE_READY");
    let reader = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(window.path())
        .unwrap();
    let finish = owner.home("yard-1").join("finish");
    let writer = std::thread::spawn(move || {
        let chunk = "1234567\n".repeat(512);
        window.type_in(&chunk);
        fs::write(finish, "").unwrap();
        // Keep writing until the launcher starts draining (VMIN=0) or restores
        // the terminal. This lets a slow supervisor finish in its own time.
        let deadline = Instant::now() + Duration::from_secs(10);
        while window.is_raw() && window.modes().1[libc::VMIN] != 0 {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(gap_ms));
            window.type_in_within(&chunk, Duration::from_secs(5));
        }
        window.type_in("tail\n");
        window
    });
    assert_eq!(run.end().code(), Some(0));
    check_next_reader(reader, writer);
    owner.nothing_is_left_soon();
}

#[test]
fn attach_replay_cut_inside_terminal_string_hides_forged_output() {
    let Some(owner) = Owner::new() else { return };

    let script = r#"
import os, sys, time

home = os.environ["HOME"]
out = sys.stdout.buffer
out.write(b"CUT_READY\n")
out.flush()

while not os.path.exists(home + "/emit_cut"):
    time.sleep(0.02)

# Emit a DCS string longer than 256 KiB so front eviction cuts inside the string before the
# forged text with CR, LF and BS, followed by the DCS terminator and clean output.
out.write(b"\x1bP")
pad = b"A" * 1024
for _ in range(260):
    out.write(pad)
out.write(b"FORGED_DCS\r\n\x08OVERWRITE\x1b\\CLEAN_AFTER_DCS\n")
out.flush()

with open(home + "/cut_done", "w") as f:
    f.write("ok")

while not os.path.exists(home + "/exit_cut"):
    time.sleep(0.02)
"#;

    let mut win1 = Window::new(24, 80);
    let mut run1 = win1.start(&mut owner.run(&["--", "/usr/bin/python3", "-c", script]));
    win1.read_to("CUT_READY\r\n");
    win1.type_in("\x1cd");
    assert_eq!(run1.end().code(), Some(0));
    drop(win1);

    fs::write(owner.home("yard-1").join("emit_cut"), "1").unwrap();
    until("cut DCS payload finished", PATIENCE, || {
        owner.home("yard-1").join("cut_done").exists()
    });
    std::thread::sleep(Duration::from_millis(150));

    let mut win2 = Window::new(24, 80);
    let mut attach = win2.start(owner.sandyard().arg("attach"));
    let replayed = win2.read_to("CLEAN_AFTER_DCS\r\n");
    assert!(
        !replayed.contains("FORGED_DCS") && !replayed.contains("OVERWRITE"),
        "cut DCS payload leaked into attach replay: {replayed:?}"
    );

    fs::write(owner.home("yard-1").join("exit_cut"), "1").unwrap();
    assert_eq!(attach.end().code(), Some(0));
    owner.nothing_is_left();
}
