//! Verify kernel settings for a live transient service from outside the yard.
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Debug, PartialEq, Eq)]
pub struct ServiceLimits {
    pub memory_bytes: u64,
    pub swap_bytes: u64,
    pub tasks: u64,
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub oom_group: bool,
}

/// Call as `helpers::cgroup::assert_service_limits(unit, pid, expected)`
/// while the service is live. The returned path can be passed to
/// `Observer::group`. Only the kernel files represented by `ServiceLimits`
/// are checked. Check RuntimeMaxUSec, KillMode, stop timeout, signals and
/// restart policy separately with the user manager.
///
/// Require an exact service name and an observed member, so a stale path
/// or a sibling with the same settings cannot satisfy the check.
pub fn assert_service_limits(unit: &str, pid: u32, expected: ServiceLimits) -> PathBuf {
    assert!(unit.ends_with(".service") && !unit.starts_with('-'));
    assert!(
        unit.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b))
    );
    let output = Command::new("systemctl")
        .args(["--user", "show", "--property=ControlGroup", "--value", unit])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    let name = String::from_utf8(output.stdout).unwrap();
    let relative = Path::new(name.trim()).strip_prefix("/").unwrap();
    assert!(
        relative
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
    );
    assert_eq!(relative.file_name().unwrap(), unit);
    let path = Path::new("/sys/fs/cgroup").join(relative);
    let read = |file: &str| fs::read_to_string(path.join(file)).unwrap();
    let pid = pid.to_string();
    assert_eq!(read("memory.oom.group").trim(), "0");
    let member = || assert!(read("main/cgroup.procs").lines().any(|line| line == pid));
    member();
    let number = |file: &str| read(file).trim().parse::<u64>().unwrap();
    let cpu = read("cpu.max");
    let (quota, period) = cpu.trim().split_once(' ').unwrap();
    let actual = ServiceLimits {
        memory_bytes: number("memory.max"),
        swap_bytes: number("memory.swap.max"),
        tasks: number("pids.max"),
        cpu_quota_us: quota.parse().unwrap(),
        cpu_period_us: period.parse().unwrap(),
        oom_group: match number("main/memory.oom.group") {
            0 => false,
            1 => true,
            other => panic!("unexpected memory.oom.group {other}"),
        },
    };
    assert_eq!(actual, expected, "{path:?}");
    member();
    path
}
