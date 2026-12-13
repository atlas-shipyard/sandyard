use super::Limits;
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs, io,
    net::TcpListener,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

type Names = BTreeSet<OsString>;

fn entries(parent: &Path) -> Names {
    fs::read_dir(parent)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect()
}

fn units(pattern: &str) -> Names {
    let out = Limits::default().run(
        &[
            "systemctl",
            "--user",
            "list-units",
            "--type=service",
            "--all",
            "--plain",
            "--no-legend",
            "--no-pager",
            "--full",
            "--",
            pattern,
        ]
        .map(Into::into),
    );
    std::str::from_utf8(&out)
        .unwrap()
        .lines()
        .map(|line| {
            let name = line.split_whitespace().next().unwrap();
            assert!(name.ends_with(".service"), "invalid unit listing");
            name.into()
        })
        .collect()
}

fn mounted(root: &Path) -> bool {
    let mut escaped = Vec::new();
    for &b in root.as_os_str().as_bytes() {
        match b {
            b' ' | b'\t' | b'\n' | b'\\' => escaped.extend(format!("\\{b:03o}").bytes()),
            _ => escaped.push(b),
        }
    }
    mount_below(&fs::read("/proc/self/mountinfo").unwrap(), &escaped)
}

fn mount_below(table: &[u8], escaped: &[u8]) -> bool {
    table
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .any(|line| {
            let path = line.split(|b| *b == b' ').nth(4).unwrap();
            path == escaped
                || escaped == b"/"
                || path
                    .strip_prefix(escaped)
                    .is_some_and(|s| s.starts_with(b"/"))
        })
}

fn ports(table: &Path, sockets: &BTreeSet<u64>) -> Vec<String> {
    let mut found = vec![];
    for protocol in ["tcp", "tcp6", "udp", "udp6"] {
        for row in fs::read_to_string(table.join(protocol))
            .unwrap()
            .lines()
            .skip(1)
        {
            let fields: Vec<_> = row.split_whitespace().collect();
            if (fields[3] == "0A" || protocol.starts_with("udp"))
                && sockets.contains(&fields[9].parse().unwrap())
            {
                found.push(format!("{protocol} {}", fields[1]))
            }
        }
    }
    found
}

#[derive(Default, Debug)]
pub struct Group {
    pub pids: BTreeSet<u32>,
    pub ports: Vec<String>,
    sockets: BTreeSet<u64>,
}

impl Group {
    pub fn inspect(root: &Path) -> Self {
        let mut group = Self::default();
        group.visit(root);
        for &pid in &group.pids {
            let base = PathBuf::from(format!("/proc/{pid}"));
            let mut local = BTreeSet::new();
            for file in fs::read_dir(base.join("fd")).unwrap() {
                let target = fs::read_link(file.unwrap().path()).unwrap();
                if let Some(n) = target
                    .to_str()
                    .and_then(|s| s.strip_prefix("socket:["))
                    .and_then(|s| s.strip_suffix(']'))
                {
                    local.insert(n.parse::<u64>().unwrap());
                }
            }
            if !local.is_empty() {
                group.ports.extend(ports(&base.join("net"), &local));
                group.sockets.extend(local);
            }
        }
        group
    }
    fn visit(&mut self, dir: &Path) {
        for pid in fs::read_to_string(dir.join("cgroup.procs"))
            .unwrap()
            .lines()
        {
            self.pids.insert(pid.parse().unwrap());
        }
        for item in fs::read_dir(dir).unwrap() {
            let entry = item.unwrap();
            if entry.file_type().unwrap().is_dir() {
                self.visit(&entry.path())
            }
        }
    }
}

#[derive(Default)]
pub struct Observer {
    pub folders: Vec<PathBuf>,
    pub mount_roots: Vec<PathBuf>,
    pub units: Vec<String>,
    sockets: BTreeSet<u64>,
    matched: bool,
    parents: Vec<(PathBuf, Names)>,
    services: Vec<(String, Names)>,
    groups: Vec<PathBuf>,
    processes: Vec<OwnedFd>,
    seen: Option<(Vec<PathBuf>, Vec<PathBuf>, Vec<String>)>,
}

fn exists(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => panic!("{path:?}: {e}"),
    }
}

impl Observer {
    pub fn track(&mut self, listener: &TcpListener) {
        let ino = fs::metadata(format!("/proc/self/fd/{}", listener.as_raw_fd()))
            .unwrap()
            .ino();
        assert!(
            !ports(Path::new("/proc/net"), &[ino].into()).is_empty(),
            "unseen socket"
        );
        self.sockets.insert(ino);
    }
    pub fn parent(&mut self, dir: &Path) {
        let dir = dir.canonicalize().unwrap();
        self.matched = false;
        self.parents.push((dir.clone(), entries(&dir)));
    }
    pub fn new_services(&mut self, prefix: &str) {
        assert!(
            !prefix.is_empty()
                && prefix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        );
        let pattern = format!("{prefix}*.service");
        let baseline = units(&pattern);
        self.matched = false;
        self.services.push((pattern, baseline));
    }
    pub fn group(&mut self, path: &Path) -> Group {
        let root = path.canonicalize().unwrap();
        let group = Group::inspect(&root);
        assert!(!group.pids.is_empty(), "unseen group processes");
        // Retain identities even if a worker moves out of the service.
        let pins: Vec<_> = group
            .pids
            .iter()
            .map(|&pid| {
                // SAFETY: pidfd_open takes integers only and returns a new descriptor
                // on success. Transfer ownership once, after checking the result.
                unsafe {
                    let fd = libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32;
                    assert!(fd >= 0, "pidfd_open failed: {}", io::Error::last_os_error());
                    OwnedFd::from_raw_fd(fd)
                }
            })
            .collect();
        let mut current = Group::default();
        current.visit(&root);
        assert!(
            group.pids.is_subset(&current.pids),
            "group changed during observation"
        );
        self.processes.extend(pins);
        self.groups.push(root);
        self.sockets.extend(&group.sockets);
        group
    }
    fn registration(&self) -> (Vec<PathBuf>, Vec<PathBuf>, Vec<String>) {
        (
            self.folders.clone(),
            self.mount_roots.clone(),
            self.units.clone(),
        )
    }
    fn validate(&self) {
        for unit in &self.units {
            assert!(
                unit.ends_with(".service") && !unit.contains(['*', '?', '[', ']']),
                "expected exact .service name"
            )
        }
        assert!(
            !(self.folders.is_empty()
                && self.mount_roots.is_empty()
                && self.units.is_empty()
                && self.groups.is_empty()
                && self.sockets.is_empty()
                && self.services.is_empty()
                && self.parents.is_empty()),
            "empty observer"
        );
    }
    // Register explicit resources only once they are live.
    pub fn observe(&mut self) {
        self.validate();
        for path in &self.folders {
            assert!(path.is_dir(), "unseen folder {path:?}")
        }
        for path in &mut self.mount_roots {
            *path = path.canonicalize().unwrap();
            assert!(mounted(path), "unseen mount {path:?}");
        }
        for unit in &self.units {
            assert!(
                units(unit).contains(std::ffi::OsStr::new(unit)),
                "unseen unit {unit}"
            );
        }
        for (path, before) in &self.parents {
            assert!(
                entries(path).difference(before).next().is_some(),
                "unseen new entry"
            );
        }
        for (pattern, before) in &self.services {
            assert!(
                units(pattern).difference(before).next().is_some(),
                "unseen new service"
            );
        }
        self.matched = true;
        self.seen = Some(self.registration());
    }
    pub fn leftover(&self) -> Option<String> {
        self.validate();
        assert!(
            self.matched || (self.parents.is_empty() && self.services.is_empty()),
            "missing control observation"
        );
        if !self.folders.is_empty() || !self.mount_roots.is_empty() || !self.units.is_empty() {
            assert_eq!(
                self.seen.as_ref(),
                Some(&self.registration()),
                "unobserved resources"
            );
        }
        for path in &self.folders {
            if exists(path) {
                return Some(format!("folder {path:?}"));
            }
        }
        for root in &self.mount_roots {
            if mounted(root) {
                return Some(format!("mount {root:?}"));
            }
        }
        for fd in &self.processes {
            let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).unwrap();
            let pid = info
                .lines()
                .find_map(|line| line.strip_prefix("Pid:"))
                .unwrap()
                .trim();
            if pid != "-1" {
                return Some(format!("process {pid}"));
            }
        }
        for path in &self.groups {
            if exists(path) {
                let events = fs::read_to_string(path.join("cgroup.events")).unwrap();
                if events.lines().any(|s| s == "populated 1") {
                    return Some(format!("process in {path:?}"));
                }
                return Some(format!("group {path:?}"));
            }
        }
        if !self.sockets.is_empty()
            && let Some(port) = ports(Path::new("/proc/net"), &self.sockets).first()
        {
            return Some(format!("listening socket {port}"));
        }
        for unit in &self.units {
            if units(unit).contains(std::ffi::OsStr::new(unit)) {
                return Some(format!("unit {unit}"));
            }
        }
        for (parent, baseline) in &self.parents {
            if let Some(name) = entries(parent).difference(baseline).next() {
                return Some(format!("new entry {name:?}"));
            }
        }
        for (pattern, baseline) in &self.services {
            if let Some(unit) = units(pattern).difference(baseline).next() {
                return Some(format!("new service {unit:?}"));
            }
        }
        None
    }
    pub fn clean(&self, grace: Duration) {
        let end = Instant::now() + grace;
        while let Some(item) = self.leftover() {
            assert!(Instant::now() < end, "leftover {item}");
            thread::sleep(Duration::from_millis(25));
        }
    }
}

#[test]
fn child_mount_without_root_mount() {
    let table = b"1 2 0:3 / /test/nested rw - tmpfs tmpfs rw\n";
    assert!(mount_below(table, b"/test"));
    assert!(!mount_below(table, b"/tes"));
}
