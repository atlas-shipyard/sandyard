# Proving a refusal

Put `mod helpers;` in an integration test and import `helpers::*`. Use one
operation per proof. The same control must work before and after the attempt.
For destructive operations, use `prove_with` with an outside prefix that
restores the fixture. Disable the protection in a disposable copy and verify
the test fails for the intended reason.

## Hide a file

Plant the marker in the test's fake home or project, outside temporary
mounts. Never use a real home. This complete example needs Bubblewrap and
user namespaces. Keep the payload separate from all writable mounts.

```rust
mod helpers;
use helpers::*;

#[test]
fn hidden_file() {
    let limits = Limits::default();
    let payload = scratch();
    let bin = probe(payload.path());
    let home = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let secret = named_marker(home.path(), ".env");
    let mut yard = vec!["bwrap".into(), "--unshare-all".into()];
    yard.extend(read_only(&bin));
    let mut control = yard.clone();
    control.extend(["--ro-bind".into(), home.path().into(), "/fixture".into()]);
    limits.hidden_at(bin.as_os_str(), &secret, "/fixture/.env".as_ref(),
                     &control, &yard);
}
```

The probe verifies its read-only mount. The host checks its bytes before
launch. A hidden marker must return ENOENT and disappear from the yard's
file tree. Search checks names and inodes first and refuses a visible
host home or any direct entry. It checks regular files changed after
planting outside /usr, excluding the probe and kernel trees. Ambiguous
timestamps, candidates over 1 MiB and walks beyond 2,000,000 entries or
64 levels fail the check. Keep the test process’s HOME unchanged.
Use the same external path on both sides, outside the private /tmp, /var,
/home, /root, /run, /dev, /proc, /sys and /etc trees.

## Refuse a write

With the same setup, use a separate target since the controls modify it.

```rust
let file = marker(home.path());
yard.extend(["--ro-bind".into(), file.clone().into(), file.clone().into()]);
limits.refused(&[bin.into(), "write".into(), file.into()], &yard, libc::EROFS);
```

Other operations include `read`, `append` (open only), `create`, `replace`,
`rename`, `delete`, `fill PATH BLOCKS` (4 KiB each, up to 64 MiB on a
throwaway quota), `unix`, `tcp IP:PORT`, `lookup`, `fds` and `vars`. Use
local fixtures. Lookup needs the dynamic /usr/bin/getent and NSS libraries. A non-loopback address requires an explicit test target.
Use `prove` for exact byte responses and `prove_with` to supply different
launch prefixes and borrowed descriptors. Pass the executable as its own
argument. A script or installed CLI must forward the payload and its output.

## Check a refused start

```rust
let witness = home.path().join("started");
let command = ["touch".into(), witness.clone().into()];
limits.refused_start(&failing_prefix, &working_prefix, &command,
                     &witness, 1, "limits-not-enforced");
```

Make the witness path writable and visible in the working launch. Check
that it appears only in the controls, alongside the exact refusal line,
status and empty stdout.
Use `output` to inspect both byte streams or `run` for successful stdout.

## Kill one part of a running launch

```rust
let mut job = limits.start(&launch_args, &[]);
let pid = wait_for_test_child(job.pid); // supplied by your readiness fixture
job.signal_part(pid, libc::SIGKILL);
let result = job.wait();
assert_eq!(result.code, expected_exit);
```

Hold multiple jobs at once. Use `signal` or `stop` for the launcher.
The watcher reaps descendants. For services, snapshot a private parent with
`Observer::parent` and a unique test prefix with `new_services` before
launch. Call `observe` during a successful control that creates a new match
for each parent and prefix. While live, call `group` with the service cgroup, `track` for host
listeners and `observe` for explicit folders, mount roots and full service
names. Call `clean(Duration::from_secs(30))` before deleting fixtures.

Linux and Python 3.10+ are required. The static probe builds once per test
process with rustc and a linker. Set `SANDYARD_TEST_PROBE` to a trusted
prebuilt copy instead. Defaults are five seconds, 64 KiB per stream and
96 MiB of inherited address space per process. Raise `Limits::bytes` above
the tested service limit and runtime requirements for large agents.
