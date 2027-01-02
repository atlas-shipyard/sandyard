//! Static, single-operation test payload. Setup errors never become refusals.
use std::{
    env, fs,
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::Path,
    time::Duration,
};

fn identity(m: &fs::Metadata) -> String {
    format!("{}:{}", m.dev(), m.ino())
}

const MAX_ENTRIES: usize = 2_000_000;

// Walk twice so even a home entry encountered last stops the search before
// any content is read. Keep one iterator per level, never a list of files.
fn search(
    root: &Path,
    name: &std::ffi::OsStr,
    marker: &str,
    homes: &str,
    token: &[u8],
    limit: usize,
) -> bool {
    let (inode, time) = marker.split_once('@').unwrap();
    let (sec, ns) = time.split_once(':').unwrap();
    let planted = (sec.parse::<i64>().unwrap(), ns.parse::<i64>().unwrap());
    let protected = homes.split(',').collect::<std::collections::HashSet<_>>();
    let hit = |m: &fs::Metadata| {
        let id = identity(m);
        id == inode || protected.contains(id.as_str())
    };
    let executable = std::path::PathBuf::from(env::args_os().next().unwrap());
    let mut data = Vec::new();
    for contents in [false, true] {
        if hit(&root.metadata().unwrap()) {
            return true;
        }
        let mut stack = vec![fs::read_dir(root).unwrap()];
        let mut count = 0;
        while let Some(dir) = stack.last_mut() {
            let Some(item) = dir.next() else {
                stack.pop();
                continue;
            };
            count += 1;
            assert!(count <= limit, "marker search entry limit exceeded");
            let entry = item.unwrap();
            let m = entry.metadata().unwrap();
            if entry.file_name() == name || hit(&m) {
                return true;
            }
            let path = entry.path();
            if m.is_dir() && !kernel_tree(&path) {
                assert!(stack.len() < 64, "marker search depth limit exceeded");
                stack.push(fs::read_dir(path).unwrap());
            } else if contents
                && m.is_file()
                && path != executable
                && !path.starts_with("/usr")
                && m.len() >= token.len() as u64
            {
                let changed = (m.ctime(), m.ctime_nsec());
                if changed < planted {
                    continue;
                }
                assert!(changed > planted, "ambiguous marker change time");
                if contains_marker(&path, token, &mut data) {
                    return true;
                }
            }
        }
    }
    false
}

fn contains_marker(path: &Path, token: &[u8], data: &mut Vec<u8>) -> bool {
    const LIMIT: u64 = 1024 * 1024;
    data.clear();
    // Linux O_NOFOLLOW | O_NONBLOCK rejects substituted links and avoids
    // blocking if a file is replaced by a FIFO. Arm64 has its own number for the first one.
    use std::os::unix::fs::OpenOptionsExt;
    const O_NOFOLLOW: i32 = if cfg!(target_arch = "aarch64") {
        0o100000
    } else {
        0o400000
    };
    const O_NONBLOCK: i32 = 0o4000;
    let file = fs::File::options()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .unwrap();
    assert!(file.metadata().unwrap().is_file());
    let count = file.take(LIMIT + 1).read_to_end(data).unwrap();
    assert!(count as u64 <= LIMIT, "incomplete marker search");
    data.windows(token.len()).any(|w| w == token)
}

fn kernel_tree(path: &Path) -> bool {
    let kind = if path == Path::new("/proc") {
        "proc"
    } else if path == Path::new("/sys") {
        "sysfs"
    } else {
        return false;
    };
    let Ok(file) = fs::File::open("/proc/self/mountinfo") else {
        return false;
    };
    let mut table = String::new();
    const MAX_TABLE: u64 = 1024 * 1024;
    let len = file.take(MAX_TABLE + 1).read_to_string(&mut table).unwrap();
    assert!(
        len as u64 <= MAX_TABLE,
        "mount table exceeds marker search limit"
    );
    table.lines().any(|line| {
        line.split_whitespace().nth(4) == path.to_str()
            && line.split_once(" - ").unwrap().1.split_whitespace().next() == Some(kind)
    })
}

fn main() {
    let mut args: Vec<_> = env::args_os().skip(1).collect();
    if args[0] == "--sealed" {
        let path =
            std::path::PathBuf::from(env::args_os().next().unwrap()).with_file_name("mount-check");
        let e = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .err()
            .expect("probe must be mounted read-only");
        assert_eq!(
            e.kind(),
            io::ErrorKind::ReadOnlyFilesystem,
            "probe must be mounted read-only"
        );
        args.remove(0);
    }
    let op = args[0].to_str().unwrap();
    if matches!(op, "fds" | "vars") {
        assert_eq!(args.len(), 1)
    }
    if op == "lookup" {
        assert_eq!(args.len(), 2)
    }
    match op {
        "fds" => {
            let mut files = fs::read_dir("/proc/self/fd")
                .unwrap()
                .map(|e| {
                    e.unwrap()
                        .file_name()
                        .into_string()
                        .unwrap()
                        .parse::<u32>()
                        .unwrap()
                })
                .collect::<Vec<_>>();
            files.sort();
            for n in files {
                let path = format!("/proc/self/fd/{n}");
                if Path::new(&path).try_exists().unwrap() {
                    println!(
                        "{n} {}",
                        fs::read_link(path)
                            .unwrap()
                            .as_os_str()
                            .as_encoded_bytes()
                            .escape_ascii()
                    )
                }
            }
            return;
        }
        "vars" => {
            let mut names = env::vars_os().map(|(n, _)| n).collect::<Vec<_>>();
            names.sort();
            for n in names {
                println!("{}", n.as_encoded_bytes().escape_ascii())
            }
            return;
        }
        "search" => {
            assert!(matches!(args.len(), 6 | 7));
            let limit = args
                .get(6)
                .map_or(MAX_ENTRIES, |s| s.to_str().unwrap().parse().unwrap());
            assert!(limit <= MAX_ENTRIES);
            let token = args[5].as_encoded_bytes();
            assert!(token.starts_with(b"sandyard-marker-"));
            let found = search(
                Path::new(&args[1]),
                &args[2],
                args[3].to_str().unwrap(),
                args[4].to_str().unwrap(),
                token,
                limit,
            );
            println!("{}", if found { "found" } else { "absent" });
            return;
        }
        "lookup" => {
            // Use the host's dynamic NSS implementation, never static glibc.
            use std::os::unix::process::CommandExt;
            panic!(
                "cannot execute getent: {}",
                std::process::Command::new("/usr/bin/getent")
                    .args(["hosts", "--"])
                    .arg(&args[1])
                    .exec()
            );
        }
        _ => (),
    }
    let target = Path::new(&args[1]);
    assert_eq!(
        args.len(),
        if matches!(op, "rename" | "fill") || (op == "read" && args.len() == 3) {
            3
        } else {
            2
        }
    );
    let result = match op {
        "read" => fs::File::open(target).and_then(|file| {
            let mut bytes = Vec::new();
            file.take(128).read_to_end(&mut bytes)?;
            let name = args
                .get(2)
                .map_or_else(|| target.file_name().unwrap(), |s| s.as_os_str())
                .as_encoded_bytes();
            assert!(
                name.starts_with(b"sandyard-marker-") && bytes == name,
                "bad marker"
            );
            Ok(())
        }),
        "append" => fs::OpenOptions::new().append(true).open(target).map(drop),
        "create" => fs::File::create_new(target).map(drop),
        "write" => fs::File::options()
            .write(true)
            .open(target)
            .and_then(|mut f| f.write_all(b"test")),
        "replace" => fs::write(target, b"replacement"),
        "rename" => fs::rename(target, &args[2]),
        "delete" => fs::remove_file(target),
        "fill" => {
            let blocks = args[2].to_str().unwrap().parse::<usize>().unwrap();
            assert!((1..=16384).contains(&blocks));
            let mut file = fs::File::create_new(target).unwrap();
            (0..blocks)
                .try_for_each(|_| file.write_all(&[42; 4096]))
                .and_then(|_| file.sync_all())
        }
        "unix" => UnixStream::connect(target).map(drop),
        "tcp" => {
            let addr: SocketAddr = args[1].to_str().unwrap().parse().unwrap();
            assert_ne!(addr.port(), 0);
            TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map(drop)
        }
        _ => panic!("unknown operation"),
    };
    match result {
        Ok(()) => println!("probe ok"),
        Err(e) if e.kind() != io::ErrorKind::TimedOut => {
            println!("probe errno {}", e.raw_os_error().unwrap())
        }
        Err(e) => panic!("{e}"),
    }
}
