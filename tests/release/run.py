#!/usr/bin/env python3
"""Check the installed programs on a disposable Ubuntu machine.

Prepare the checked nono, pixi, Claude Code, Codex, Grok and OMP files under target as in ci.yml.
The isolated nono and preset tests need the same test profiles as in that job.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TABLE = Path(__file__).resolve().with_name("requirements.tsv")
DEFAULT_RESULTS = ROOT / "target" / "release-results.json"
PASSED_RE = re.compile(r"test result: ok\. 1 passed; 0 failed; 0 ignored;")


def detect_system(os_release: Path = Path("/etc/os-release")) -> tuple[str, str, str, str, str]:
    """Return (pretty_name, os_id, os_version_id, kernel, arch) with no host or user names."""
    fields: dict[str, str] = {}
    if os_release.is_file():
        for raw in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            fields[k.strip()] = v.strip().strip('"').strip("'")
    os_id = fields.get("ID", "unknown")
    version_id = fields.get("VERSION_ID", "")
    pretty = fields.get("PRETTY_NAME") or (f"{os_id} {version_id}".strip() or "unknown")
    uname = os.uname()
    return pretty, os_id, version_id, uname.release, uname.machine


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True,
        capture: bool = False, timeout: int | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd, cwd=ROOT, env=env, check=check, text=True, timeout=timeout,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
    )


def load_table(path: Path) -> list[tuple[str, str, set[str]]]:
    rows: list[tuple[str, str, set[str]]] = []
    with path.open(encoding="utf-8") as f:
        lines = [line.rstrip("\n") for line in f if line.strip() and not line.startswith("#")]
    for line in lines[1:]:
        parts = line.split("\t")
        req = parts[0].strip()
        tests = parts[1].strip() if len(parts) > 1 else ""
        tags = {t.strip() for t in (parts[2].split(",") if len(parts) > 2 else []) if t.strip()}
        rows.append((req, tests, tags))
    return rows


def build_tests() -> tuple[dict[str, Path], Path]:
    proc = run(
        ["cargo", "test", "--all-targets", "--no-run", "--message-format=json"],
        capture=True,
    )
    bins: dict[str, Path] = {}
    debug_dir: Path | None = None
    for line in proc.stdout.splitlines():
        if not line.startswith("{"):
            continue
        msg = json.loads(line)
        if msg.get("reason") != "compiler-artifact":
            continue
        exe = msg.get("executable")
        if not exe:
            continue
        p = Path(exe)
        target = msg.get("target", {})
        if "test" in target.get("kind", []):
            bins[target["name"]] = p
        if "lib" in target.get("kind", []) and msg.get("profile", {}).get("test", False):
            bins["lib"] = p
        if ("bin" in target.get("kind", []) and target.get("name") == "sandyard"
                and not msg.get("profile", {}).get("test", False)):
            debug_dir = p.parent
    if debug_dir is None:
        debug_dir = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug"
    return bins, debug_dir


def list_tests(exe: Path, ignored: bool) -> set[str]:
    cmd = [str(exe), "--list"]
    if ignored:
        cmd.append("--ignored")
    proc = run(cmd, capture=True)
    names: set[str] = set()
    for line in proc.stdout.splitlines():
        if line.endswith(": test"):
            names.add(line[:-6])
    return names


def parse_test(item: str) -> tuple[str, str, bool]:
    ign = item.endswith("[ignored]")
    clean = item[:-9] if ign else item
    crate, name = clean.split("::", 1)
    return crate, name, ign


def check_list(rows: list[tuple[str, str, set[str]]], bins: dict[str, Path]) -> int:
    cache: dict[tuple[str, bool], set[str]] = {}
    errors: list[str] = []
    for req, tests_str, _tags in rows:
        if tests_str.startswith("needs a person:"):
            continue
        if not tests_str:
            errors.append(f"no test named for: {req}")
            continue
        for item in [t.strip() for t in tests_str.split(",") if t.strip()]:
            if "::" not in item:
                errors.append(f"bad test spec '{item}' for: {req}")
                continue
            crate, name, ign = parse_test(item)
            if crate not in bins:
                errors.append(f"missing test binary '{crate}' for: {req}")
                continue
            key = (crate, ign)
            if key not in cache:
                cache[key] = list_tests(bins[crate], ign)
            if name not in cache[key]:
                errors.append(f"missing test '{item}' (ignored={ign}) for: {req}")
    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    print(f"All named tests exist ({len(rows)} requirements checked).")
    return 0


def find_nono() -> Path:
    for cand in [
        ROOT / "target" / "nono" / "nono",
        Path("/usr/lib/sandyard/nono"),
        Path("/usr/bin/nono"),
    ]:
        if cand.is_file():
            return cand
    found = shutil.which("nono")
    if found:
        return Path(found)
    raise RuntimeError("nono 0.83.0 binary not found")


def find_pixi() -> Path:
    for cand in [
        ROOT / "target" / "pixi" / "pixi",
        Path("/usr/lib/sandyard/pixi"),
        Path("/usr/bin/pixi"),
    ]:
        if cand.is_file():
            return cand
    found = shutil.which("pixi")
    if found:
        return Path(found)
    raise RuntimeError("pixi 0.87.0 binary not found")


def install_from_archive(archive: Path | None = None) -> tuple[Path, Path, Path, Path]:
    if archive is None:
        archive_dir = ROOT / "target" / "release-archive"
        if archive_dir.exists():
            shutil.rmtree(archive_dir)
        proc = run(["sh", "packaging/archive.sh", str(archive_dir)], capture=True)
        archive = Path(proc.stdout.strip().splitlines()[-1])
    run(["sh", "packaging/install.sh", str(archive)])
    current = Path.home() / ".local" / "lib" / "sandyard" / "current"
    sandyard = current / "sandyard"
    wall = current / "sandyard-wall"
    nono_dst = current / "nono"
    pixi_dst = current / "pixi"
    if not nono_dst.exists():
        shutil.copy2(find_nono(), nono_dst)
        nono_dst.chmod(0o755)
    if not pixi_dst.exists():
        shutil.copy2(find_pixi(), pixi_dst)
        pixi_dst.chmod(0o755)
    return sandyard, wall, nono_dst, pixi_dst


def place_and_verify(src_s: Path, src_w: Path, debug_dir: Path) -> tuple[str, str]:
    dst_s = debug_dir / "sandyard"
    dst_w = debug_dir / "sandyard-wall"
    shutil.copy2(src_s, dst_s)
    shutil.copy2(src_w, dst_w)
    return sha256(src_s), sha256(src_w)


def verify_checksums(debug_dir: Path, sum_s: str, sum_w: str) -> str | None:
    if sha256(debug_dir / "sandyard") != sum_s:
        return "sandyard binary at CARGO_BIN_EXE_sandyard changed"
    if sha256(debug_dir / "sandyard-wall") != sum_w:
        return "sandyard-wall binary at CARGO_BIN_EXE_sandyard-wall changed"
    return None


def start_outside_net() -> None:
    script = r"""
set -euo pipefail
sudo cp /etc/hosts target/release-hosts.before
sudo ip netns add outside
sudo ip link add v0 type veth peer name v1 netns outside
sudo ip addr add 10.77.0.1/24 dev v0
sudo ip addr add fd77::1/64 dev v0 nodad
sudo ip link set v0 up
in="sudo ip netns exec outside"
$in ip link set lo up
$in ip addr add 10.77.0.2/24 dev v1
$in ip addr add fd77::2/64 dev v1 nodad
$in ip link set v1 up
$in ip addr add 51.15.20.30/32 dev lo
$in ip addr add 2a01:e0a:1:2::30/128 dev lo nodad
sudo ip route add 51.15.20.30 via 10.77.0.2
sudo ip -6 route add 2a01:e0a:1:2::30 via fd77::2
echo '51.15.20.30 shop.example api.anthropic.com platform.claude.com api.openai.com auth.openai.com chatgpt.com api.x.ai auth.x.ai accounts.x.ai cli-chat-proxy.grok.com github.com ssh.github.com' | sudo tee -a /etc/hosts >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=shop.example -days 1 \
  -keyout target/release-key.pem -out target/release-cert.pem 2>/dev/null
cat > target/release-server.py <<'END'
import io, socket, ssl, threading, time, zipfile
wheel = io.BytesIO()
with zipfile.ZipFile(wheel, "w") as z:
    for name, text in [
        ("tiny.py", "WORD = 'the package'\n"),
        ("tiny-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: tiny\nVersion: 1.0\n"),
        ("tiny-1.0.dist-info/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"),
        ("tiny-1.0.dist-info/RECORD", "tiny.py,,\ntiny-1.0.dist-info/RECORD,,\n"),
    ]:
        z.writestr(zipfile.ZipInfo(name), text)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain("target/release-cert.pem", "target/release-key.pem")
def answer(c, port):
    try:
        with c if port == 22 else tls.wrap_socket(c, server_side=True) as s:
            asked = s.recv(4096)
            if port == 22:
                return s.sendall(b"HTTP/1.0 200 ok\r\n\r\n")
            s.sendall(b"HTTP/1.0 200 ok\r\n\r\n")
            if b"GET /tiny-" in asked:
                return s.sendall(wheel.getvalue())
            if b"GET /slow " in asked:
                for _ in range(150):
                    s.sendall(b"part\n")
                    time.sleep(0.1)
                return s.sendall(b"all\n")
            return s.sendall(b"the page of shop.example\n")
    except OSError:
        pass
def serve(port):
    s = socket.create_server(("::", port), family=socket.AF_INET6, dualstack_ipv6=True)
    while True:
        threading.Thread(target=answer, args=(s.accept()[0], port), daemon=True).start()
for p in (443, 22):
    threading.Thread(target=serve, args=(p,), daemon=True).start()
while True:
    time.sleep(3600)
END
$in python3 -I target/release-server.py > target/release-server.log 2>&1 </dev/null &
timeout 20 bash -c "until curl -skf https://shop.example/page >/dev/null; do sleep 0.2; done"
"""
    run(["bash", "-c", script])


def stop_outside_net() -> None:
    script = r"""
sudo ip netns pids outside 2>/dev/null | xargs -r sudo kill 2>/dev/null || true
sudo ip link del v0 2>/dev/null || true
sudo ip netns del outside 2>/dev/null || true
if [ -f target/release-hosts.before ]; then
  sudo cp target/release-hosts.before /etc/hosts
  rm -f target/release-hosts.before
fi
"""
    run(["bash", "-c", script], check=False)


def run_one_test(exe: Path, name: str, ign: bool, tags: set[str], debug_dir: Path,
                 sum_s: str, sum_w: str) -> tuple[bool, str]:
    err = verify_checksums(debug_dir, sum_s, sum_w)
    if err:
        return False, err
    env = os.environ.copy()
    env["XDG_RUNTIME_DIR"] = f"/run/user/{os.getuid()}"
    if "nono_rule" in tags or (exe.name.startswith("omp-") and name == "locks"):
        # As in ci.yml, these fixtures run Bubblewrap directly. Their small
        # mount plans are not the full plans accepted by the installed helper.
        env.pop("SANDYARD_TEST_DOOR", None)
    elif "door" in tags:
        env["SANDYARD_TEST_DOOR"] = "/usr/lib/sandyard/sandyard-wall"
    if "outside" in tags:
        env["SANDYARD_TEST_OUTSIDE"] = "1"
    if "handover" in tags:
        env["SANDYARD_HANDOVER_TRIAL"] = "1"
    if "check_normal" in tags:
        env["SANDYARD_CHECK_TRIAL"] = "normal"
    if "before_setup" in tags:
        env["SANDYARD_DISPOSABLE_SETUP"] = "1"
    if "install" in tags:
        env["SANDYARD_DISPOSABLE_INSTALL"] = "1"
    if exe.name.startswith("claude-"):
        env["SANDYARD_TEST_CLAUDE"] = str(ROOT / "target/claude-code/package/claude")
    if exe.name.startswith("codex-"):
        env["SANDYARD_TEST_CODEX"] = str(ROOT / "target/codex/package/vendor/x86_64-unknown-linux-musl/bin/codex")
    if exe.name.startswith("grok-"):
        env["SANDYARD_TEST_GROK"] = str(ROOT / "target/grok/bin/grok")
    if exe.name.startswith("omp-"):
        env["SANDYARD_TEST_OMP"] = str(ROOT / "target/omp/bin/omp")
    tiocsti_before = None
    if "tiocsti" in tags:
        tiocsti_before = run(["sysctl", "-n", "dev.tty.legacy_tiocsti"], capture=True).stdout.strip()
        run(["sudo", "sysctl", "-q", "-w", "dev.tty.legacy_tiocsti=1"])
    try:
        cmd = [str(exe), "--exact", name, "--nocapture"]
        if ign:
            cmd.append("--ignored")
        proc = run(cmd, env=env, check=False, capture=True, timeout=300)
    except subprocess.TimeoutExpired:
        return False, "timeout (300s)"
    finally:
        if tiocsti_before is not None:
            run(["sudo", "sysctl", "-q", "-w", f"dev.tty.legacy_tiocsti={tiocsti_before}"], check=False)
    err = verify_checksums(debug_dir, sum_s, sum_w)
    if err:
        return False, err
    out = proc.stdout or ""
    if proc.returncode != 0:
        lines = [l for l in out.splitlines() if l.strip()]
        tail = "\n".join(lines[:15])
        print(f"    --- {name} output ---\n{tail}\n    ---", flush=True)
        return False, f"exit {proc.returncode}"
    if "skipped" in out.lower():
        return False, "SKIPPED"
    if not PASSED_RE.search(out):
        return False, "did not run (no 1 passed)"
    return True, "passed"


def main() -> int:
    ap = argparse.ArgumentParser(description="Check every requirement against installed Sandyard.")
    ap.add_argument("--list", action="store_true", help="Check that every named test exists and exit.")
    ap.add_argument("--table", type=Path, default=TABLE, help="Path to requirements table.")
    ap.add_argument("--archive", type=Path, default=None,
                    help="Install and test an existing archive instead of building one.")
    ap.add_argument("--out", type=Path, default=DEFAULT_RESULTS,
                    help="Path to write machine-readable JSON results.")
    ap.add_argument("--this-computer-may-be-changed", action="store_true",
                    help="Allow running on a non-CI machine (runs sandyard setup).")
    args = ap.parse_args()

    rows = load_table(args.table)
    bins, debug_dir = build_tests()
    if args.list:
        return check_list(rows, bins)

    if os.environ.get("GITHUB_ACTIONS") != "true" and not args.this_computer_may_be_changed:
        print("Refusing to run on this computer: set GITHUB_ACTIONS=true or pass --this-computer-may-be-changed.",
              file=sys.stderr)
        return 2

    if check_list(rows, bins) != 0:
        return 1

    if run(["/usr/bin/python3", "-c", "import ensurepip"], check=False, capture=True).returncode != 0:
        print("Install the package python3-venv first: two tests make a virtual environment in a yard.",
              file=sys.stderr)
        return 2

    args.out.unlink(missing_ok=True)
    (ROOT / "target" / "tmp").mkdir(parents=True, exist_ok=True)
    programs = install_from_archive(args.archive)
    # Keep Cargo's binaries intact (they can be hard links into deps). Only the
    # local API fixtures and echo routes need the debug-only server overrides.
    with tempfile.TemporaryDirectory(dir=debug_dir) as saved:
        originals = Path(saved)
        try:
            for name in ("sandyard", "sandyard-wall"):
                (debug_dir / name).rename(originals / name)
            return check_installed(args, rows, bins, debug_dir, originals, programs)
        finally:
            for name in ("sandyard", "sandyard-wall"):
                original = originals / name
                if original.exists():
                    original.replace(debug_dir / name)


def check_installed(args: argparse.Namespace, rows: list[tuple[str, str, set[str]]],
                    bins: dict[str, Path], debug_dir: Path, originals: Path,
                    programs: tuple[Path, Path, Path, Path]) -> int:
    sandyard, wall, nono, pixi = programs
    sum_s, sum_w = place_and_verify(sandyard, wall, debug_dir)
    shutil.copy2(nono, debug_dir / "nono")
    shutil.copy2(pixi, debug_dir / "pixi")

    # Tests of nono alone, preset mounts and staged failures use their own
    # harnesses. Owner::with_patience also runs the test executable so it can
    # set a launcher timeout that the installed program does not expose.
    checked: dict[tuple[str, frozenset[str]], tuple[bool, str]] = {}
    fixture_sum = sha256(originals / "sandyard")

    def check(item: str, tags: set[str]) -> tuple[bool, str]:
        if item.startswith("live::in_an_ordinary_yard_"):
            tags = {"nono_rule"}
        key = item, frozenset(tags)
        if key in checked:
            return checked[key]
        crate, name, ign = parse_test(item)
        # Routed::start spawns internal-route even for isolated echo tests.
        # Only a test build understands RouteKind::Text.
        fixture = (crate in {"keyroute", "push_guard", "push_pr"}
                   or item in {"omp::real_omp[ignored]",
                               "claude::claude_code_uses_key_route_and_never_sends_sign_in_token[ignored]",
                               "codex::codex_uses_key_route_and_never_sends_sign_in_token[ignored]",
                               "grok::grok_with_a_key_or_a_sign_in[ignored]",
                               "routes::behind_nono_a_route_answers_and_plain_http_stays_refused[ignored]",
                               "routes::a_test_route_works_from_the_yard_and_an_unknown_one_is_refused",
                               "routes::a_route_of_the_run_is_handed_over_and_every_other_plain_request_is_refused",
                               "routes::a_route_fails_closed_and_a_bound_server_is_never_reached_directly"})
        if fixture:
            print(f"  Test build for local server: {item}", flush=True)
            if verify_checksums(debug_dir, sum_s, sum_w):
                return False, "installed binary changed before fixture"
            installed = debug_dir / "sandyard"
            saved = originals / "installed"
            installed.rename(saved)
            try:
                installed.hardlink_to(originals / "sandyard")
                checked[key] = run_one_test(bins[crate], name, ign, tags, debug_dir,
                                            fixture_sum, sum_w)
            finally:
                saved.replace(installed)
        else:
            checked[key] = run_one_test(bins[crate], name, ign, tags, debug_dir, sum_s, sum_w)
        return checked[key]

    results: list[tuple[str, str, str, float]] = []
    structured: dict[str, dict[str, object]] = {}

    def record(req: str, tests_str: str, status: str, result_code: str, detail: str, secs: float) -> None:
        results.append((req, tests_str, status, secs))
        test_names = (
            []
            if tests_str.startswith("needs a person:") or not tests_str
            else [t.strip() for t in tests_str.split(",") if t.strip()]
        )
        structured[req] = {
            "requirement": req,
            "result": result_code,
            "tests": test_names,
            "detail": detail,
            "seconds": round(secs, 2),
        }

    # Run before_setup requirements before `sandyard setup` installs the rule.
    for req, tests_str, tags in rows:
        if "before_setup" not in tags:
            continue
        t0 = time.monotonic()
        ok, msg = True, "passed"
        for item in [t.strip() for t in tests_str.split(",") if t.strip()]:
            ok, msg = check(item, tags)
            if not ok:
                break
        elapsed = time.monotonic() - t0
        result_code = "passed" if ok else ("skipped" if msg == "SKIPPED" else "failed")
        record(req, tests_str, "passed" if ok else f"FAILED ({msg})", result_code, msg, elapsed)
        if not ok:
            run(["sudo", "rm", "-rf", "/usr/lib/sandyard", "/etc/apparmor.d/sandyard"], check=False)

    run([str(sandyard), "setup"])
    session = f"sandyard-release-{os.getpid()}"
    user = os.environ.get("USER") or run(["id", "-un"], capture=True).stdout.strip()
    run(["sudo", "systemd-run", f"--unit={session}", f"-p", f"User={user}",
         "-p", "PAMName=login", "--collect", "/usr/bin/sleep", "3600"])
    runtime_bus = Path(f"/run/user/{os.getuid()}/bus")
    for _ in range(30):
        if runtime_bus.exists():
            break
        time.sleep(1)

    start_outside_net()
    try:
        for req, tests_str, tags in rows:
            if "before_setup" in tags:
                continue
            if tests_str.startswith("needs a person:"):
                record(req, tests_str, tests_str, "needs_person", tests_str, 0.0)
                continue
            if not tests_str:
                record(req, "-", "FAILED (no test)", "failed", "no test", 0.0)
                continue
            t0 = time.monotonic()
            ok, msg = True, "passed"
            for item in [t.strip() for t in tests_str.split(",") if t.strip()]:
                ok, msg = check(item, tags)
                if not ok:
                    break
            elapsed = time.monotonic() - t0
            status = "passed" if ok else f"FAILED ({msg})"
            result_code = "passed" if ok else ("skipped" if msg == "SKIPPED" else "failed")
            print(f"  [{status}] {req} ({elapsed:.1f}s)", flush=True)
            record(req, tests_str, status, result_code, msg, elapsed)
    finally:
        stop_outside_net()
        run(["sudo", "systemctl", "stop", session], check=False)

    pretty, os_id, os_version_id, kernel, arch = detect_system()
    payload = {
        "format_version": 1,
        "system": pretty,
        "os_id": os_id,
        "os_version_id": os_version_id,
        "kernel": kernel,
        "arch": arch,
        "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sandyard_sha256": sum_s,
        "sandyard_wall_sha256": sum_w,
        "results": [structured[req] for req, _tests, _tags in rows if req in structured],
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(f"\n{'Requirement':<60} | {'Tests':<45} | {'Result':<22} | {'Time':>6}")
    print("-" * 142)
    passed = failed = manual = 0
    for req, tests_str, status, secs in results:
        if status == "passed":
            passed += 1
        elif status.startswith("needs a person:"):
            manual += 1
        else:
            failed += 1
        t_col = "-" if tests_str.startswith("needs a person:") else tests_str
        print(f"{req[:60]:<60} | {t_col[:45]:<45} | {status[:22]:<22} | {secs:5.1f}s")
    print("-" * 142)
    print(f"Summary: {passed} passed, {failed} failed, {manual} needs a person")
    print(f"Results written to {args.out}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
