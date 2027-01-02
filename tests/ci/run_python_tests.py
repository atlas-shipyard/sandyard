"""Run Python unittest files side by side without losing or skipping any test.

  run_python_tests.py [--workers N] [--limit SECONDS] FILE [FILE ...]
                                         discover every test in each file and run them across worker processes
  run_python_tests.py --list FILE        print every unittest test id in FILE, one per line
  run_python_tests.py --worker FILE      internal worker: read test ids from stdin, run each, write JSON lines

Each worker process imports only one test file, with that file's folder at sys.path[0], just like
`python3 -B FILE -v`. Within each file tests are interleaved across classes so slow classes start early.
Every discovered test runs even if one fails. The exit code is 0 only when every discovered test ran,
passed, and nothing was skipped.

What a worker and its tests write outside the protocol goes to a file, so no pipe can fill up. Each test
has a time limit of its own (LIMIT seconds unless --limit says otherwise). After it, or when a worker ends
without an answer, the runner ends the whole process group of that worker, says at once which file and
test it was, with the end of what the worker wrote, and goes on with a new worker for the other tests.
"""

from __future__ import annotations

from collections import deque
import concurrent.futures
import importlib.util
import io
import json
import os
from pathlib import Path
import queue
import signal
import sys
import tempfile
import threading
import time
import unittest

# Seconds for one test. The slowest test of the release files took a few seconds.
LIMIT = 300
# How much of the end of what a worker wrote is shown when it had to be ended.
TAIL = 8192


def load_module(path: Path):
    folder = str(path.parent.resolve())
    if not sys.path or sys.path[0] != folder:
        sys.path.insert(0, folder)
    spec = importlib.util.spec_from_file_location(path.stem, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[path.stem] = module
    spec.loader.exec_module(module)
    return module


def iter_test_ids(suite: unittest.TestSuite, prefix: str) -> list[str]:
    found: list[str] = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            found.extend(iter_test_ids(item, prefix))
        else:
            tid = item.id()
            if tid.startswith(prefix):
                tid = tid[len(prefix):]
            found.append(tid)
    return found


def list_file_tests(path: Path) -> list[str]:
    module = load_module(path)
    suite = unittest.TestLoader().loadTestsFromModule(module)
    return iter_test_ids(suite, f"{path.stem}.")


def interleave_by_class(test_ids: list[str]) -> list[str]:
    """Order tests round-robin across classes so a slow class at the end of a file starts at once."""
    groups: dict[str, deque[str]] = {}
    for tid in test_ids:
        cls = tid.split(".", 1)[0]
        groups.setdefault(cls, deque()).append(tid)
    ordered: list[str] = []
    pending = deque(groups.values())
    while pending:
        bucket = pending.popleft()
        ordered.append(bucket.popleft())
        if bucket:
            pending.append(bucket)
    return ordered


def run_worker(path: Path) -> int:
    module = load_module(path)
    loader = unittest.TestLoader()
    # Keep real stdout for the JSON protocol so a noisy test cannot corrupt it.
    proto = os.fdopen(os.dup(sys.stdout.fileno()), "w", encoding="utf-8", buffering=1)
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
    for raw in sys.stdin:
        tid = raw.strip()
        if not tid:
            continue
        buf = io.StringIO()
        suite = loader.loadTestsFromName(tid, module)
        began = time.monotonic()
        runner = unittest.TextTestRunner(stream=buf, verbosity=2)
        result = runner.run(suite)
        took = time.monotonic() - began
        ok = result.wasSuccessful() and result.testsRun == 1 and not result.skipped
        record = {
            "test": tid,
            "run": result.testsRun,
            "ok": ok,
            "skipped": len(result.skipped),
            "failures": len(result.failures),
            "errors": len(result.errors),
            "took": round(took, 3),
            "output": buf.getvalue(),
        }
        proto.write(json.dumps(record) + "\n")
    proto.close()
    return 0


def discover(path: Path) -> list[str]:
    import subprocess
    done = subprocess.run(
        [sys.executable, "-B", str(Path(__file__).resolve()), "--list", str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=LIMIT,
    )
    if done.returncode != 0:
        raise RuntimeError(f"failed to list tests in {path}:\n{done.stderr}")
    ids = [line.strip() for line in done.stdout.splitlines() if line.strip()]
    if not ids or len(ids) != len(set(ids)):
        raise RuntimeError(f"unexpected test list in {path}: {len(ids)} entries")
    return ids


def run_files(files: list[Path], workers: int | None = None, limit: float = LIMIT) -> int:
    import subprocess
    if not files:
        print("usage: run_python_tests.py FILE [FILE ...]", file=sys.stderr)
        return 2
    began_all = time.monotonic()
    discovered: dict[Path, list[str]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(files), 8)) as pool:
        future_map = {pool.submit(discover, f): f for f in files}
        for fut in concurrent.futures.as_completed(future_map):
            f = future_map[fut]
            discovered[f] = fut.result()

    queues: dict[Path, queue.Queue[str]] = {}
    for f in files:
        q: queue.Queue[str] = queue.Queue()
        for tid in interleave_by_class(discovered[f]):
            q.put(tid)
        queues[f] = q

    # Start the largest files first so their queues drain alongside the smaller ones.
    file_order = sorted(files, key=lambda f: len(discovered[f]), reverse=True)
    max_workers = workers or min(8, os.cpu_count() or 1)
    total_tests = sum(len(v) for v in discovered.values())
    max_workers = max(1, min(max_workers, total_tests))

    lock = threading.Lock()
    results: dict[Path, dict[str, dict[str, object]]] = {f: {} for f in files}
    worker_errors: list[str] = []
    script = str(Path(__file__).resolve())

    def tail(written) -> str:
        written.flush()
        size = written.seek(0, os.SEEK_END)
        written.seek(max(0, size - TAIL))
        text = written.read().decode("utf-8", "replace")
        return ("[...]\n" if size > TAIL else "") + text

    def failed_now(f: Path, tid: str, said: str, written) -> None:
        """Records tid as not ok and says so at once, with the end of what its worker wrote."""
        rest = tail(written)
        with lock:
            results[f][tid] = {"test": tid, "ok": False, "output": f"{said}\n{rest}"}
            print(said, flush=True)
            print(f"The end of what the worker wrote:\n{rest}", file=sys.stderr, flush=True)

    def end(proc: subprocess.Popen, grace: float) -> int:
        """Waits up to `grace` seconds for the worker to exit, ends what is left of its process group, and
        reaps it. The worker is reaped only after that, so its number cannot name another group yet."""
        deadline = time.monotonic() + grace
        while os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
            if time.monotonic() >= deadline:
                break
            time.sleep(0.05)
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        return proc.wait()

    def read_lines(proc: subprocess.Popen, lines: queue.Queue[str]) -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            lines.put(line)
        lines.put("")

    def slot() -> None:
        for f in file_order:
            q = queues[f]
            while True:
                try:
                    tid: str | None = q.get_nowait()
                except queue.Empty:
                    break
                # Everything outside the protocol goes to a file, which never fills up like a pipe.
                written = tempfile.TemporaryFile()
                proc = subprocess.Popen(
                    [sys.executable, "-B", script, "--worker", str(f)],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=written,
                    text=True,
                    bufsize=1,
                    start_new_session=True,
                )
                assert proc.stdin is not None
                lines: queue.Queue[str] = queue.Queue()
                reader = threading.Thread(target=read_lines, args=(proc, lines), daemon=True)
                reader.start()
                ended = False
                try:
                    while tid is not None:
                        began = time.monotonic()
                        try:
                            proc.stdin.write(tid + "\n")
                            proc.stdin.flush()
                        except BrokenPipeError:
                            pass  # the worker has ended; its output says so below
                        try:
                            line = lines.get(timeout=limit)
                        except queue.Empty:
                            end(proc, 0)
                            ended = True
                            failed_now(f, tid, f"TIME LIMIT: {f} {tid} ran longer than {limit:g} s and was ended.", written)
                            break
                        if not line:
                            # The worker has closed its output: it has ended without an answer.
                            code = end(proc, limit)
                            ended = True
                            how = f"signal {-code}" if code < 0 else f"exit code {code}"
                            took = time.monotonic() - began
                            failed_now(f, tid, f"ENDED WITHOUT A RESULT: {f} {tid} ({how}, after {took:.1f} s).", written)
                            break
                        rec = json.loads(line)
                        with lock:
                            results[f][tid] = rec
                        try:
                            tid = q.get_nowait()
                        except queue.Empty:
                            tid = None
                finally:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass
                    if not ended:
                        code = end(proc, limit)
                        if code != 0:
                            with lock:
                                worker_errors.append(f"{f}: worker exited with {code}\n{tail(written)}")
                    reader.join(timeout=limit)
                    written.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = [pool.submit(slot) for _ in range(max_workers)]
        for fut in futs:
            fut.result()

    failed = bool(worker_errors)
    for err in worker_errors:
        print(err, file=sys.stderr)

    for f in files:
        expected = discovered[f]
        got = results[f]
        missing = [t for t in expected if t not in got]
        bad = [t for t in expected if t in got and not got[t]["ok"]]
        if missing or bad:
            failed = True
        print(f"=== {f}: {len(got)}/{len(expected)} tests ({len(bad)} not ok, {len(missing)} missing)", flush=True)
        for tid in expected:
            rec = got.get(tid)
            if rec is None:
                print(f"MISSING {tid}", file=sys.stderr)
                continue
            first_line = str(rec["output"]).splitlines()[0] if rec["output"] else tid
            if rec["ok"]:
                print(first_line, flush=True)
            else:
                print(rec["output"], file=sys.stderr, flush=True)

    took = time.monotonic() - began_all
    total_ok = sum(1 for f in files for rec in results[f].values() if rec["ok"])
    print(f"Ran {total_ok} of {total_tests} Python tests in {took:.2f}s ({max_workers} workers).", flush=True)
    if total_ok != total_tests:
        failed = True
    return 1 if failed else 0


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "--list":
        for tid in list_file_tests(Path(argv[1])):
            print(tid)
        return 0
    if len(argv) == 2 and argv[0] == "--worker":
        return run_worker(Path(argv[1]))
    workers = None
    limit: float = LIMIT
    args = list(argv)
    while len(args) >= 2 and args[0] in ("--workers", "--limit"):
        if args[0] == "--workers":
            workers = int(args[1])
        else:
            limit = float(args[1])
            if not limit > 0:
                raise SystemExit("--limit needs a number of seconds above 0")
        args = args[2:]
    return run_files([Path(a) for a in args], workers=workers, limit=limit)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
