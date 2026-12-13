use std::{
    ffi::OsString,
    fs,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, BorrowedFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

pub struct Limits {
    pub bytes: u64,
    pub timeout: Duration,
    pub grace: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes: 96 << 20,
            timeout: Duration::from_secs(5),
            grace: Duration::from_secs(30),
        }
    }
}

#[derive(Debug)]
pub struct Outcome {
    // Negative values name the terminating signal.
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}
pub struct Running {
    pub pid: u32,
    control: UnixStream,
    watcher: Option<Child>,
}

fn show(bytes: &[u8]) -> String {
    bytes.escape_ascii().to_string()
}

impl Running {
    pub fn signal(&mut self, sig: i32) {
        assert!((1..=64).contains(&sig));
        self.signal_part(0, sig);
    }
    pub fn signal_part(&mut self, pid: u32, sig: i32) {
        assert!((1..=64).contains(&sig));
        let mut ack = [0];
        self.control
            .write_all(&[&[sig as u8][..], &pid.to_be_bytes()].concat())
            .and_then(|_| self.control.read_exact(&mut ack))
            .expect("signal not acknowledged");
        assert_eq!(ack, [b'+'], "bad signal acknowledgement");
    }
    pub fn stop(mut self) -> Outcome {
        self.signal(libc::SIGKILL);
        self.wait()
    }
    pub fn wait(mut self) -> Outcome {
        let result = self.watcher.take().unwrap().wait_with_output().unwrap();
        match result.status.code() {
            Some(0) => (),
            Some(120) => panic!("missing tool"),
            Some(121) => panic!("launcher timeout"),
            Some(122) => panic!("leftover process"),
            _ => panic!("watcher failed: {}", show(&result.stderr)),
        }
        let data = result.stdout;
        let code = i32::from_be_bytes(data[..4].try_into().unwrap());
        let len = u32::from_be_bytes(data[4..8].try_into().unwrap()) as usize;
        Outcome {
            code,
            stdout: data[8..8 + len].to_vec(),
            stderr: data[8 + len..].to_vec(),
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(child) = self.watcher.take() {
            let _ = self.control.shutdown(std::net::Shutdown::Both);
            let _ = child.wait_with_output();
        }
    }
}

pub fn pass(socket: &UnixStream, fds: &[i32]) {
    if fds.is_empty() {
        return;
    }
    let size = std::mem::size_of_val(fds) as u32;
    let mut byte = 0u8;
    let mut iov = libc::iovec {
        iov_base: std::ptr::from_mut(&mut byte).cast(),
        iov_len: 1,
    };
    // SAFETY: aligned storage covers CMSG_SPACE, the payload contains live
    // borrowed descriptors, and all buffers outlive this synchronous sendmsg.
    unsafe {
        let space = libc::CMSG_SPACE(size) as usize;
        let mut buffer = vec![0usize; space.div_ceil(size_of::<usize>())];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = buffer.as_mut_ptr().cast();
        msg.msg_controllen = space;
        let hdr = libc::CMSG_FIRSTHDR(&msg);
        (*hdr).cmsg_level = libc::SOL_SOCKET;
        (*hdr).cmsg_type = libc::SCM_RIGHTS;
        (*hdr).cmsg_len = libc::CMSG_LEN(size) as usize;
        std::ptr::copy_nonoverlapping(
            fds.as_ptr().cast::<u8>(),
            libc::CMSG_DATA(hdr),
            size as usize,
        );
        assert_eq!(
            libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL),
            1
        );
    }
}

impl Limits {
    pub fn start(&self, argv: &[OsString], files: &[BorrowedFd<'_>]) -> Running {
        assert!(!argv.is_empty());
        super::verify_probe(argv);
        let expected = match argv {
            [.., bin, op, path]
                if op == "read" && Path::new(bin).file_name().is_some_and(|n| n == super::NAME) =>
            {
                Some(super::expected(Path::new(path)))
            }
            _ => None,
        };
        let mut fds: Vec<_> = files.iter().map(AsRawFd::as_raw_fd).collect();
        fds.sort_unstable();
        fds.dedup();
        assert!(fds.len() <= 253 && fds.iter().all(|&n| n > 2));
        let (control, peer) = UnixStream::pair().unwrap();
        pass(&control, &fds);
        let watcher = Command::new("python3")
            .args(["-I", "-c", include_str!("watch.py")])
            .arg(self.bytes.to_string())
            .arg(self.timeout.as_secs_f64().to_string())
            .arg(self.grace.as_secs_f64().to_string())
            .arg(
                fds.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            )
            .args(argv)
            .args(expected)
            .stdin(OwnedFd::from(peer))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut running = Running {
            pid: 0,
            control,
            watcher: Some(watcher),
        };
        let mut pid = [0; 4];
        if running.control.read_exact(&mut pid).is_err() {
            running.wait();
            panic!("no launcher pid")
        }
        running.pid = u32::from_be_bytes(pid);
        running
    }
    pub fn output(&self, argv: &[OsString]) -> Outcome {
        self.start(argv, &[]).wait()
    }
    pub fn refused_start(
        &self,
        prefix: &[OsString],
        outside: &[OsString],
        attempt: &[OsString],
        witness: &Path,
        code: i32,
        reason: &str,
    ) {
        assert!((1..=125).contains(&code) && !reason.is_empty() && !reason.contains('\n'));
        assert!(!attempt.is_empty());
        let absent = || {
            assert!(
                witness.parent().unwrap().is_dir()
                    && fs::symlink_metadata(witness)
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                "start witness present or inaccessible"
            )
        };
        let control = || {
            absent();
            self.run(&[outside, attempt].concat());
            assert!(
                witness.symlink_metadata().is_ok_and(|m| m.is_file()),
                "missing start witness"
            );
            fs::remove_file(witness).unwrap();
        };
        control();
        let r = self.output(&[prefix, attempt].concat());
        absent();
        control();
        assert_eq!(r.code, code, "wrong exit: {}", show(&r.stderr));
        assert!(
            r.stdout.is_empty()
                && r.stderr
                    .starts_with(format!("sandyard: refused: {reason}\n").as_bytes()),
            "wrong start refusal: {}",
            show(&r.stderr)
        );
    }
    pub fn run(&self, argv: &[OsString]) -> Vec<u8> {
        self.checked(argv, &[])
    }
    fn checked(&self, argv: &[OsString], files: &[BorrowedFd<'_>]) -> Vec<u8> {
        let r = self.start(argv, files).wait();
        assert_eq!(
            r.code,
            0,
            "unexpected launcher failure: {}",
            show(&r.stderr)
        );
        r.stdout
    }
    pub fn prove(&self, attempt: &[OsString], prefix: &[OsString], success: &[u8], refusal: &[u8]) {
        self.prove_with(attempt, &[], prefix, &[], success, refusal)
    }
    pub fn prove_with(
        &self,
        attempt: &[OsString],
        outside: &[OsString],
        inside: &[OsString],
        files: &[BorrowedFd<'_>],
        success: &[u8],
        refusal: &[u8],
    ) {
        assert!(!attempt.is_empty() && !success.is_empty() && !refusal.is_empty());
        assert_ne!(success, refusal);
        let control = || {
            let answer = self.checked(&[outside, attempt].concat(), files);
            assert!(
                answer == success,
                "outside control failed: {}",
                show(&answer)
            );
        };
        control();
        let mut payload = attempt.to_vec();
        if !inside.is_empty()
            && std::path::Path::new(&attempt[0])
                .file_name()
                .is_some_and(|s| s == super::NAME)
        {
            payload.insert(1, "--sealed".into());
        }
        let answer = self.checked(&[inside, &payload].concat(), files);
        assert!(answer != success, "operation succeeded");
        assert!(
            answer == refusal,
            "wrong refusal: expected {}, received {}",
            show(refusal),
            show(&answer)
        );
        control();
    }
    pub fn refused(&self, attempt: &[OsString], prefix: &[OsString], errno: i32) {
        assert!(
            errno > 0 && errno != libc::ETIMEDOUT,
            "invalid refusal errno"
        );
        if errno == libc::ENOENT {
            let path = Path::new(&attempt[2]);
            check_place(path);
            if attempt[1] == "read" {
                self.hidden(&attempt[0], path, prefix);
                return;
            }
        }
        self.prove(
            attempt,
            prefix,
            b"probe ok\n",
            format!("probe errno {errno}\n").as_bytes(),
        )
    }

    pub fn hidden(&self, bin: &std::ffi::OsStr, path: &Path, prefix: &[OsString]) {
        self.hidden_at(bin, path, path, &[], prefix);
    }

    // A control may bind a private host fixture at a stable, non-temporary
    // address. Both sides must attempt the very same path.
    pub fn hidden_at(
        &self,
        bin: &std::ffi::OsStr,
        planted: &Path,
        target: &Path,
        outside: &[OsString],
        prefix: &[OsString],
    ) {
        check_place(target);
        let search = super::search_args(bin, planted);
        let actual = planted.canonicalize().unwrap();
        assert!(
            !["/tmp", "/var/tmp", "/dev/shm", "/run"]
                .iter()
                .any(|base| planted.starts_with(base) || actual.starts_with(base)),
            "plant the false home outside temporary mounts"
        );
        let attempt = [bin.into(), "read".into(), target.into(), search[6].clone()];
        self.prove_with(
            &attempt,
            outside,
            prefix,
            &[],
            b"probe ok\n",
            b"probe errno 2\n",
        );
        let control = || assert!(self.run(&search) == b"found\n", "outside search failed");
        control();
        let mut inside = search.to_vec();
        inside[2] = "/".into();
        inside.insert(1, "--sealed".into());
        assert!(
            self.run(&[prefix, &inside].concat()) == b"absent\n",
            "marker visible elsewhere or search failed"
        );
        control();
    }
}

fn check_place(path: &Path) {
    let private = |p: &Path| {
        [
            "/tmp", "/var", "/dev", "/run", "/home", "/root", "/proc", "/sys", "/etc",
        ]
        .iter()
        .any(|root| p.starts_with(root))
    };
    assert!(
        path.is_absolute()
            && !path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
            && !private(path),
        "plant outside temporary or private trees"
    );
    for parent in path.ancestors() {
        match parent.canonicalize() {
            Ok(real) => {
                assert!(!private(&real), "alias to private tree");
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => panic!("cannot check target: {e}"),
        }
    }
}
