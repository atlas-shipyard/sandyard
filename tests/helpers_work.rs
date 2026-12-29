mod helpers;
use helpers::*;
use std::{ffi::OsString, net::TcpListener, time::Duration};

fn quick() -> Limits {
    Limits {
        grace: Duration::ZERO,
        ..Limits::default()
    }
}

#[test]
#[should_panic(expected = "missing tool")]
fn missing_tool() {
    let dir = scratch();
    quick().run(&[dir.path().join("missing").into()]);
}

#[test]
#[should_panic(expected = "launcher timeout")]
fn timeout() {
    Limits {
        timeout: Duration::from_millis(50),
        ..quick()
    }
    .run(&["sleep".into(), "3".into()]);
}

#[test]
#[should_panic(expected = "leftover process")]
fn detached_child() {
    quick().run(&["sh", "-c", "setsid env -i sleep 3 &"].map(Into::into));
}

#[test]
fn memory_limit() {
    assert_eq!(
        quick().run(&["sh", "-c", "ulimit -v"].map(Into::into)),
        b"98304\n"
    );
}

#[test]
fn exact_resources() {
    let dir = scratch();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut watch = Observer::default();
    watch.track(&listener);
    assert!(watch.leftover().unwrap().starts_with("listening socket "));
    drop(listener);
    watch.clean(Duration::from_secs(2));
    watch.folders.push(dir.path().to_owned());
    watch.observe();
    assert!(watch.leftover().unwrap().starts_with("folder "));
    dir.close().unwrap();
    watch.clean(Duration::ZERO);
    let mut watch = Observer::default();
    watch.mount_roots.push("/proc".into());
    watch.observe();
    assert!(watch.leftover().unwrap().starts_with("mount "));
}

fn fixture(expected: i32, hidden: bool, control: bool) {
    let dir = scratch();
    let binary = probe(dir.path());
    let path = marker(dir.path());
    if !control {
        std::fs::remove_file(&path).unwrap();
    }
    let attempt = [binary.into(), OsString::from("read"), path.into()];
    let script = ["sh", "-ec", r#"bin=$1; shift; test "$1" = --sealed; shift; mv "$2" "$2.hidden"; "$bin" "$@"; mv "$2.hidden" "$2""#, "launch"].map(Into::into);
    quick().prove(
        &attempt,
        if hidden { &script } else { &[] },
        b"probe ok\n",
        format!("probe errno {expected}\n").as_bytes(),
    );
}

#[test]
fn hidden_marker() {
    fixture(libc::ENOENT, true, true)
}

#[test]
#[should_panic(expected = "outside control failed")]
fn broken_control() {
    fixture(libc::ENOENT, true, false)
}

#[test]
#[should_panic(expected = "wrong refusal")]
fn wrong_reason() {
    fixture(libc::EACCES, true, true)
}

#[test]
#[should_panic(expected = "operation succeeded")]
fn disabled_wall() {
    fixture(libc::ENOENT, false, true)
}

#[test]
#[should_panic(expected = "unexpected launcher failure")]
fn early_exit() {
    quick().run(&["sh", "-c", "echo probe errno 2; exit 1"].map(Into::into));
}

#[test]
fn loopback() {
    let dir = scratch();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let attempt = [
        probe(dir.path()).into(),
        "tcp".into(),
        listener.local_addr().unwrap().to_string().into(),
    ];
    assert_eq!(quick().run(&attempt), b"probe ok\n");
}

use std::{
    fs,
    os::{
        fd::{AsFd, AsRawFd},
        unix::{fs::symlink, net::UnixListener},
    },
    path::Path,
    thread,
    time::Instant,
};

fn shell(s: &str) -> [OsString; 3] {
    ["sh", "-c", s].map(Into::into)
}

fn fails(reason: &str, run: impl FnOnce()) {
    let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run))
        .expect_err("unexpected success");
    let message = err
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| err.downcast_ref::<&str>().copied())
        .unwrap();
    assert!(
        message.contains(reason),
        "{message:?} did not contain {reason:?}"
    )
}

#[test]
fn start_refusals() {
    let l = quick();
    let d = scratch();
    let witness = d.path().join("witness");
    let attempt = ["touch".into(), witness.clone().into()];
    let check = |cmd: &str| l.refused_start(&shell(cmd), &[], &attempt, &witness, 1, "filter");
    check("echo 'sandyard: refused: filter' >&2; exit 1");
    fails("missing start witness", || {
        l.refused_start(
            &shell("exit 1"),
            &[],
            &["true".into()],
            &witness,
            1,
            "filter",
        )
    });
    fails("start witness present", || {
        check(r#""$0" "$@"; echo 'sandyard: refused: filter' >&2; exit 1"#)
    });
    fs::remove_file(&witness).unwrap();
    for (cmd, reason) in [
        ("exit 127", "wrong exit"),
        ("kill -KILL $$", "wrong exit"),
        (
            "echo 'sandyard: refused: filters' >&2; exit 1",
            "wrong start refusal",
        ),
        ("echo 'sandyard: refused: filter' >&2; exit 2", "wrong exit"),
    ] {
        fails(reason, || check(cmd))
    }
    let r = l.output(&shell(
        r#"printf '\377'; printf '\033' >&2; test ! -t 2 && test ! -r /dev/null/no"#,
    ));
    assert_eq!((r.code, r.stdout, r.stderr), (0, vec![255], vec![27]));
}

#[test]
fn output_bounds() {
    for cmd in ["head -c 65537 /dev/zero", "head -c 65537 /dev/zero >&2"] {
        fails("excessive output", || {
            quick().run(&shell(cmd));
        });
    }
    fails("late output", || {
        Limits::default().run(&shell("(sleep 0.3; echo late) &"));
    });
    fails("invalid refusal errno", || {
        quick().refused(&shell("true"), &[], libc::ETIMEDOUT)
    });
}

#[test]
fn descriptor_handoff() {
    let d = scratch();
    let f = fs::File::open(marker(d.path())).unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let args = [probe(d.path()).into(), "fds".into()];
    let r = quick().start(&args, &[f.as_fd(), socket.as_fd()]).wait();
    assert_eq!(r.code, 0);
    let text = String::from_utf8(r.stdout).unwrap();
    for fd in [f.as_raw_fd(), socket.as_raw_fd()] {
        assert!(
            text.lines().any(|line| line.starts_with(&format!("{fd} "))),
            "{text}"
        );
    }
    assert!(text.contains("2 pipe:["));
    let cmd = shell("echo \"$STATE\"");
    quick().prove_with(
        &cmd,
        &["env".into(), "STATE=open".into()],
        &["env".into(), "STATE=closed".into()],
        &[],
        b"open\n",
        b"closed\n",
    );
}

#[test]
fn four_running() {
    let jobs: Vec<_> = (0..4)
        .map(|_| quick().start(&["sleep".into(), "4".into()], &[]))
        .collect();
    for j in &jobs {
        assert!(Path::new(&format!("/proc/{}", j.pid)).exists())
    }
    for j in jobs {
        assert_eq!(j.stop().code, -libc::SIGKILL)
    }
}

fn pid_file(path: &Path) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Ok(s) = fs::read_to_string(path)
            && let Ok(pid) = s.trim().parse()
        {
            return pid;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn kill_part() {
    let dir = scratch();
    let file = dir.path().join("pid");
    let mut job = quick().start(
        &shell(&format!("sleep 4 & echo $! > {}; wait $!", file.display())),
        &[],
    );
    job.signal_part(pid_file(&file), libc::SIGKILL);
    assert_eq!(job.wait().code, 137);
}

#[test]
fn leftover_is_reaped() {
    let dir = scratch();
    let file = dir.path().join("pid");
    fails("leftover process", || {
        quick().run(&shell(&format!("sleep 4 & echo $! > {}", file.display())));
    });
    assert!(!Path::new(&format!("/proc/{}", pid_file(&file))).exists());
}

#[test]
fn watcher_signals() {
    for signal in ["-TERM", "-HUP"] {
        let job = quick().start(&["sleep".into(), "4".into()], &[]);
        let pid = job.pid;
        let parent = fs::read_to_string(format!("/proc/{pid}/stat"))
            .unwrap()
            .split_whitespace()
            .nth(3)
            .unwrap()
            .to_owned();
        assert!(
            std::process::Command::new("kill")
                .args([signal, &parent])
                .status()
                .unwrap()
                .success()
        );
        fails("watcher interrupted", || {
            job.wait();
        });
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }
}

#[test]
fn marker_and_payload_integrity() {
    let d = scratch();
    let bin = probe(d.path());
    let m = marker(d.path());
    assert_ne!(m, marker(d.path()));
    let args = [bin.clone().into(), "read".into(), m.clone().into()];
    assert_eq!(quick().run(&args), b"probe ok\n");
    fs::write(m, b"corrupt").unwrap();
    assert_ne!(quick().output(&args).code, 0);
    fs::remove_file(&bin).unwrap();
    let src = bin.with_extension("src");
    fs::write(&src, b"forged").unwrap();
    helpers::install(&src, &bin);
    fs::remove_file(&src).unwrap();
    fails("probe bytes changed", || {
        quick().run(&args);
    });
}

#[test]
fn sealed_probe_and_marker_location() {
    let d = tempfile::tempdir_in("/tmp").unwrap();
    let bin = probe(d.path());
    let m = marker(d.path());
    fails("outside temporary", || {
        quick().hidden(bin.as_os_str(), &m, &[])
    });
    let r = quick().output(&[bin.into(), "--sealed".into(), "read".into(), m.into()]);
    assert_ne!(r.code, 0);
    assert!(String::from_utf8_lossy(&r.stderr).contains("mounted read-only"));
}

#[test]
fn search_alias() {
    let d = scratch();
    let bin = probe(d.path());
    let m = named_marker(d.path(), ".env");
    assert_eq!(
        quick().run(&[bin.clone().into(), "read".into(), m.clone().into()]),
        b"probe ok\n"
    );
    let other = d.path().join("other");
    let nested = other.join("nested");
    fs::create_dir_all(&nested).unwrap();
    let mut args = search_args(bin.as_os_str(), &m);
    args[2] = other.clone().into();
    assert_eq!(quick().run(&args), b"absent\n");
    let alias = nested.join("alias");
    fs::hard_link(&m, &alias).unwrap();
    assert_eq!(quick().run(&args), b"found\n");
    fs::remove_file(&alias).unwrap();
    fs::write(nested.join(".env"), b"unrelated").unwrap();
    assert_eq!(quick().run(&args), b"found\n");
    fs::remove_file(nested.join(".env")).unwrap();
    fs::copy(&m, &alias).unwrap();
    assert_eq!(quick().run(&args), b"found\n");
    fs::write(&alias, vec![1; 1024 * 1024 + 1]).unwrap();
    let out = quick().output(&args);
    assert!(
        out.code != 0 && String::from_utf8_lossy(&out.stderr).contains("incomplete marker search")
    );
}

#[test]
fn one_shot_listener() {
    let dir = scratch();
    let bin = probe(dir.path());
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let attempt = [bin.into(), "tcp".into(), addr.to_string().into()];
    // Consume the one-shot listener between the first and second controls.
    let f = dir.path().join("ready");
    let prefix = [
        "sh".into(),
        "-c".into(),
        format!(
            "touch {}; sleep 0.2; bin=$1; shift 2; exec \"$bin\" \"$@\"",
            f.display()
        )
        .into(),
        "launch".into(),
    ];
    let waiter = thread::spawn(move || {
        let end = Instant::now() + Duration::from_secs(2);
        while !f.exists() {
            assert!(Instant::now() < end);
            thread::sleep(Duration::from_millis(5))
        }
        drop(socket)
    });
    fails("outside control failed", || {
        quick().refused(&attempt, &prefix, libc::ECONNREFUSED)
    });
    waiter.join().unwrap();
}

#[test]
fn file_and_socket_operations() {
    let d = scratch();
    let bin = probe(d.path());
    let file = d.path().join("file");
    let call = |op: &str| quick().run(&[bin.clone().into(), op.into(), file.clone().into()]);
    assert_eq!(call("append"), b"probe errno 2\n");
    for op in ["create", "write", "append", "replace"] {
        assert_eq!(call(op), b"probe ok\n")
    }
    assert_eq!(fs::read(&file).unwrap(), b"replacement");
    let to = d.path().join("to");
    assert_eq!(
        quick().run(&[
            bin.clone().into(),
            "rename".into(),
            file.clone().into(),
            to.clone().into()
        ]),
        b"probe ok\n"
    );
    assert!(to.exists());
    fs::rename(to, &file).unwrap();
    assert_eq!(call("delete"), b"probe ok\n");
    assert_eq!(call("unix"), b"probe errno 2\n");
    let listener = UnixListener::bind(&file).unwrap();
    assert_eq!(call("unix"), b"probe ok\n");
    drop(listener);
    fs::remove_file(&file).unwrap();
    assert_eq!(
        quick().run(&[
            bin.clone().into(),
            "fill".into(),
            file.clone().into(),
            "2".into()
        ]),
        b"probe ok\n"
    );
    assert_eq!(file.metadata().unwrap().len(), 8192);
    let lookup = quick().run(&[bin.clone().into(), "lookup".into(), "localhost".into()]);
    let text = std::str::from_utf8(&lookup).unwrap();
    assert!(
        text.split_whitespace()
            .next()
            .unwrap()
            .parse::<std::net::IpAddr>()
            .unwrap()
            .is_loopback()
    );
    assert!(text.split_whitespace().any(|s| s == "localhost"));
    assert_eq!(
        quick().run(&[
            "env".into(),
            "-i".into(),
            "MARK=fake".into(),
            bin.into(),
            "vars".into()
        ]),
        b"MARK\n"
    );
}

#[test]
fn observer_requires_evidence() {
    let mut o = Observer::default();
    fails("empty observer", || o.clean(Duration::ZERO));
    o.units.push("invalid".into());
    fails("exact .service", || o.clean(Duration::ZERO));
    o.units.clear();
    let d = scratch();
    o.folders.push(d.path().join("missing"));
    fails("unobserved", || o.clean(Duration::ZERO));
    fails("unseen folder", || o.observe());
    let mut o = Observer::default();
    o.parent(d.path());
    fails("missing control observation", || o.clean(Duration::ZERO));
    fails("unseen new entry", || o.observe());
    fs::create_dir(d.path().join("unknown")).unwrap();
    o.observe();
    fails("new entry", || o.clean(Duration::ZERO));
}

#[test]
fn mount_alias_and_descendant() {
    let d = scratch();
    let link = d.path().join("alias");
    symlink("/proc", &link).unwrap();
    let mut o = Observer::default();
    o.mount_roots.push(link);
    o.observe();
    assert_eq!(o.mount_roots[0], Path::new("/proc"));
    fails("leftover mount", || o.clean(Duration::ZERO));
}

#[test]
fn user_services() {
    // Isolate PATH from the other tests and exercise the real command parser
    // even on CI machines with no user manager.
    if let Some(dir) = std::env::var_os("T02_UNIT_FIXTURE") {
        let listing = Path::new(&dir).join("listing");
        fs::write(&listing, "").unwrap();
        let mut new = Observer::default();
        new.new_services("proof-");
        fails("missing control observation", || new.clean(Duration::ZERO));
        fails("unseen new service", || new.observe());
        let mut named = Observer::default();
        named.units.push("proof-test.service".to_string());
        fails("unseen unit", || named.observe());
        fs::write(&listing, "proof-test.service loaded active running test\n").unwrap();
        named.observe();
        new.observe();
        fails("leftover unit", || named.clean(Duration::ZERO));
        fails("new service", || new.clean(Duration::ZERO));
        fs::write(&listing, "").unwrap();
        named.clean(Duration::ZERO);
        new.clean(Duration::ZERO);
        return;
    }
    let dir = scratch();
    let script = dir.path().join("systemctl");
    helpers::write(
        &script,
        "#!/bin/sh\ncat \"$T02_UNIT_FIXTURE/listing\"\n",
        0o700,
    );
    let path = std::env::join_paths(
        std::iter::once(dir.path().to_owned())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    assert!(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "user_services"])
            .env("PATH", path)
            .env("T02_UNIT_FIXTURE", dir.path())
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn group_process_and_port() {
    let d = scratch();
    let child = d.path().join("leaf");
    fs::create_dir(&child).unwrap();
    fs::write(d.path().join("cgroup.procs"), "").unwrap();
    fs::write(d.path().join("cgroup.events"), "populated 1\n").unwrap();
    let file = d.path().join("ready");
    let job=quick().start(&["python3".into(),"-I".into(),"-c".into(),"import socket,sys,time; s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(); open(sys.argv[1],'w').write(str(s.getsockname()[1])); time.sleep(4)".into(),file.clone().into()],&[]);
    let port = pid_file(&file);
    fs::write(child.join("cgroup.procs"), job.pid.to_string()).unwrap();
    let mut o = Observer::default();
    let g = o.group(d.path());
    assert!(g.pids.contains(&job.pid));
    assert!(g.ports.iter().any(|s| s.ends_with(&format!(":{port:04X}"))));
    fs::write(d.path().join("cgroup.events"), "populated 0\n").unwrap();
    fails("leftover process", || o.clean(Duration::ZERO));
    assert_eq!(job.stop().code, -libc::SIGKILL);
    fails("leftover group", || o.clean(Duration::ZERO));
    d.close().unwrap();
    o.clean(Duration::from_secs(2));
}

#[test]
fn only_signal_our_descendants() {
    // Both processes belong to this test, but only one to each watcher.
    let other = quick().start(&["sleep".into(), "4".into()], &[]);
    let mut job = quick().start(&["sleep".into(), "4".into()], &[]);
    fails("signal not acknowledged", || {
        job.signal_part(other.pid, libc::SIGTERM)
    });
    fails("not a test descendant", || {
        job.wait();
    });
    assert_eq!(other.stop().code, -libc::SIGKILL);
}

#[test]
fn reject_signal_after_exit() {
    let mut job = Limits::default().start(&shell("sleep 0.5 &"), &[]);
    let end = Instant::now() + Duration::from_secs(2);
    while Path::new(&format!("/proc/{}", job.pid)).exists() {
        assert!(Instant::now() < end);
        thread::sleep(Duration::from_millis(5))
    }
    fails("signal not acknowledged", || job.signal(libc::SIGKILL));
    assert_eq!(job.wait().code, 0);
}

#[test]
fn private_session_and_disconnect() {
    let dir = scratch();
    let late = dir.path().join("late");
    let job = quick().start(
        &[
            "sh".into(),
            "-c".into(),
            r#"sleep 1; touch "$0""#.into(),
            late.clone().into(),
        ],
        &[],
    );
    let pid = job.pid;
    let stat = Path::new(&format!("/proc/{pid}/stat")).to_owned();
    assert_eq!(
        fs::read_to_string(&stat)
            .unwrap()
            .split_whitespace()
            .nth(5)
            .unwrap(),
        pid.to_string()
    );
    drop(job);
    assert!(!stat.exists());
    assert!(
        !late.try_exists().unwrap(),
        "job continued after disconnect"
    );
}

#[test]
fn private_paths_cannot_prove_absence() {
    for op in ["unix", "append", "read"] {
        for root in [
            "/tmp", "/dev/shm", "/var/tmp", "/home", "/root", "/run", "/sys", "/proc", "/etc",
        ] {
            fails("outside temporary", || {
                quick().refused(
                    &["test".into(), op.into(), format!("{root}/fixture").into()],
                    &[],
                    libc::ENOENT,
                )
            });
        }
    }
}

#[test]
fn hidden_requires_search() {
    let d = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let bin = probe(d.path());
    let file = named_marker(d.path(), ".env");
    let target = Path::new("/fixture/.env");
    // Redirect the control path and simulate two yard views on CI without
    // requiring access to user namespaces.
    let outside = [
        "sh".into(),
        "-ec".into(),
        r#"exec "$1" read "$0" "$4""#.into(),
        file.clone().into(),
    ];
    let root = d.path().join("yard");
    fs::create_dir(&root).unwrap();
    let inside=["sh".into(),"-ec".into(),r#"test "$2" = --sealed; if test "$3" = read; then echo 'probe errno 2'; else exec "$1" search "$0" "$5" "$6" "$7" "$8"; fi"#.into(),root.clone().into()];
    let check = || quick().hidden_at(bin.as_os_str(), &file, target, &outside, &inside);
    check();
    fs::copy(&file, root.join("renamed")).unwrap();
    fails("marker visible elsewhere", check);
}

#[test]
fn refused_read_requires_a_registered_marker() {
    fails("not a planted marker", || {
        quick().refused(
            &["test".into(), "read".into(), "/fixture/.env".into()],
            &[],
            libc::ENOENT,
        )
    });
}

#[test]
fn search_stops_on_home_or_direct_entry() {
    let d = scratch();
    let home = scratch();
    let bin = probe(d.path());
    let m = marker(d.path());
    let private = home.path().join(".ssh");
    fs::create_dir(&private).unwrap();
    let key = home.path().join("fake-key");
    // Either candidate would fail the size check if it were read.
    for path in [&key, &private.join("fake-key")] {
        fs::File::create_new(path)
            .unwrap()
            .set_len(2 << 20)
            .unwrap();
    }
    let mut args = search_args(bin.as_os_str(), &m);
    args[5] = home_ids(home.path());
    args[2] = home.path().into();
    assert_eq!(quick().run(&args), b"found\n");
    let view = home.path().join("view");
    fs::create_dir(&view).unwrap();
    args[2] = view.clone().into();
    for entry in [private, key] {
        let alias = view.join("renamed");
        fs::rename(&entry, &alias).unwrap();
        assert_eq!(quick().run(&args), b"found\n");
        fs::rename(alias, entry).unwrap();
    }
}

#[test]
fn search_reads_only_new_changes_even_with_preserved_mtime() {
    let home = scratch();
    let d = scratch();
    let bin = probe(d.path());
    let view = d.path().join("view");
    fs::create_dir(&view).unwrap();
    let old = fs::File::create_new(view.join("old")).unwrap();
    old.set_len(2 << 20).unwrap();
    let time = old.metadata().unwrap().modified().unwrap();
    thread::sleep(Duration::from_millis(25));
    let m = marker(d.path());
    let mut args = search_args(bin.as_os_str(), &m);
    args[5] = home_ids(home.path());
    args[2] = view.clone().into();
    assert_eq!(quick().run(&args), b"absent\n");
    let copy = view.join("copy");
    fs::copy(m, &copy).unwrap();
    fs::File::options()
        .write(true)
        .open(copy)
        .unwrap()
        .set_modified(time)
        .unwrap();
    assert_eq!(quick().run(&args), b"found\n");
}

#[test]
fn hidden_rejects_temporary_plant_even_with_external_target() {
    let home = tempfile::tempdir_in("/tmp").unwrap();
    let bin = probe(home.path());
    let file = named_marker(home.path(), ".env");
    fails("false home outside temporary", || {
        quick().hidden_at(bin.as_os_str(), &file, Path::new("/fixture/.env"), &[], &[])
    });
}

#[test]
fn search_budget_counts_entries_across_directories() {
    let home = scratch();
    let d = scratch();
    let bin = probe(d.path());
    let m = marker(d.path());
    let view = d.path().join("view");
    fs::create_dir_all(view.join("nested")).unwrap();
    for i in 0..4 {
        fs::File::create_new(view.join("nested").join(i.to_string())).unwrap();
    }
    let mut args = search_args(bin.as_os_str(), &m).to_vec();
    args[5] = home_ids(home.path());
    args[2] = view.into();
    args.push("5".into());
    assert_eq!(quick().run(&args), b"absent\n");
    args[7] = "4".into();
    let out = quick().output(&args);
    assert!(out.code > 0 && out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("marker search entry limit exceeded"));
}

#[test]
fn search_finds_immediate_copy_after_plant() {
    let payload = scratch();
    let home = scratch();
    let bin = probe(payload.path());
    let homes = home_ids(home.path());
    for _ in 0..50 {
        let d = scratch();
        let view = d.path().join("view");
        fs::create_dir(&view).unwrap();
        let m = marker(d.path());
        fs::copy(&m, view.join("copy")).unwrap();
        let mut args = search_args(bin.as_os_str(), &m);
        args[2] = view.into();
        args[5] = homes.clone();
        assert_eq!(quick().run(&args), b"found\n");
    }
}

/// Only the line about the wait goes, and only once. Everything else that a command says is compared.
#[test]
fn the_wait_for_a_place_is_the_only_line_that_goes() {
    use queue::{WAIT_MESSAGE, without_wait};
    let refused = "sandyard: refused: uncommitted-work\nNo.\n";
    for (said, left) in [
        (refused.to_owned(), refused.to_owned()),
        (format!("{WAIT_MESSAGE}\n"), String::new()),
        (format!("{WAIT_MESSAGE}\n{refused}"), refused.into()),
        (
            format!("first\n{WAIT_MESSAGE}\n\nlast"),
            "first\n\nlast".into(),
        ),
        // Twice is a fault of the program.
        (
            format!("{WAIT_MESSAGE}\n{WAIT_MESSAGE}\n"),
            format!("{WAIT_MESSAGE}\n"),
        ),
    ] {
        assert_eq!(without_wait(said), left);
    }
    for other in [
        format!("{WAIT_MESSAGE} \n"),
        format!("\"{WAIT_MESSAGE}\"\n"),
        format!("x{WAIT_MESSAGE}\n"),
        WAIT_MESSAGE.to_owned(),
    ] {
        assert_eq!(without_wait(&other), other);
    }
}
