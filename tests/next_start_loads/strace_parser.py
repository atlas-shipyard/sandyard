#!/usr/bin/env python3
"""Parses `strace -f -qq -s 512 -y -e trace=%file,read,pread64,splice,sendfile,copy_file_range,clone,clone3[,fork,vfork]` logs.

Handles `AT_FDCWD<...>` and numeric `<...>` dirfd annotations, tracks `chdir`/`fchdir` and
parent-to-child cwd inheritance across `clone`/`clone3`/`fork`/`vfork`, excludes `O_PATH` from
read opens, records non-ENOENT errors on probes and execs, requires matching syscall names when
resuming unfinished calls, classifies incomplete reads of regular files as unfinished file
syscalls, counts `splice`/`sendfile`/`copy_file_range` of a regular file as reading, and
counts/samples unresolved, unmatched, orphan-resumed, and unfinished records.
"""

from __future__ import annotations

import posixpath
import re
from typing import Any

LINE_RE = re.compile(r"^(?:\[pid\s+(\d+)\]\s+|(\d+)\s+)?(.*)$")
UNFINISHED_RE = re.compile(r"^(.*?)\s*<unfinished \.\.\.>$")
DETACHED_RE = re.compile(r"^(.*?)\s*<detached \.\.\.>$")
RESUMED_RE = re.compile(r"^<\.\.\.\s+([a-zA-Z0-9_]+)\s+resumed>(.*)$")
CALL_RE = re.compile(r"^([a-zA-Z0-9_]+)\((.*)\)\s+=\s+(-?\d+|\?)(.*)$")
AT_FDCWD_PATH_RE = re.compile(r"^AT_FDCWD<([^>]+)>$")
DIRFD_PATH_RE = re.compile(r"^\d+<([^>]+)>$")
RET_FD_PATH_RE = re.compile(r"^<([^>]+)>")
ERRNO_RE = re.compile(r"^\s+([A-Z0-9_]+)\b")
UNFINISHED_SYSCALL_RE = re.compile(r"^([a-zA-Z0-9_]+)\(")
VANISHED_CALL_RE = re.compile(r"^\?\?\?\(\)\s+=\s+\?$")
OPEN_FLAG_RE = re.compile(r"\bO_[A-Z0-9_]+\b")

MAX_SAMPLES = 20

DIRFD_FIRST_SYSCALLS = {
    "openat",
    "openat2",
    "newfstatat",
    "fstatat64",
    "statx",
    "faccessat",
    "faccessat2",
    "readlinkat",
    "execveat",
}

PATH_FIRST_SYSCALLS = {
    "open",
    "stat",
    "lstat",
    "access",
    "readlink",
    "execve",
}

FILE_SYSCALLS = DIRFD_FIRST_SYSCALLS | PATH_FIRST_SYSCALLS

OPEN_SYSCALLS = {"open", "openat", "openat2"}
EXEC_SYSCALLS = {"execve", "execveat"}
BUFFERED_READ_SYSCALLS = {"read", "pread64"}
TRANSFER_READ_SYSCALLS = {"splice", "sendfile", "sendfile64", "copy_file_range"}
READ_SYSCALLS = BUFFERED_READ_SYSCALLS | TRANSFER_READ_SYSCALLS
PROCESS_SYSCALLS = {"clone", "clone3", "fork", "vfork"}
PROBE_SYSCALLS = {
    "stat",
    "lstat",
    "newfstatat",
    "fstatat64",
    "statx",
    "access",
    "faccessat",
    "faccessat2",
    "readlink",
    "readlinkat",
}

NON_FS_FD_PREFIXES = ("pipe:", "socket:", "anon_inode:", "memfd:")
NON_REGULAR_READ_WAIT_PREFIXES = (
    "/dev/pts/",
    "/dev/tty",
    "/dev/ptmx",
    "/dev/null",
    "/dev/urandom",
    "/dev/random",
)


def _strip_deleted(path: str) -> str:
    if path.endswith(" (deleted)"):
        return path[: -len(" (deleted)")]
    return path


def _unescape_c_string(raw: str) -> str:
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = raw[i + 1]
        if nxt == "n":
            out.append("\n")
            i += 2
        elif nxt == "r":
            out.append("\r")
            i += 2
        elif nxt == "t":
            out.append("\t")
            i += 2
        elif nxt in ("\\", '"', "'"):
            out.append(nxt)
            i += 2
        elif nxt == "x" and i + 3 < n:
            try:
                out.append(chr(int(raw[i + 2 : i + 4], 16)))
                i += 4
            except ValueError:
                out.append(ch)
                i += 1
        elif "0" <= nxt <= "7":
            j = i + 1
            while j < n and j < i + 4 and "0" <= raw[j] <= "7":
                j += 1
            out.append(chr(int(raw[i + 1 : j], 8)))
            i = j
        else:
            out.append(nxt)
            i += 2
    return "".join(out)


def _split_top_args(arg_str: str) -> list[str]:
    """Splits a strace argument list on top-level commas, respecting quotes and nesting."""
    args: list[str] = []
    buf: list[str] = []
    depth = 0
    in_quote = False
    escape = False
    for ch in arg_str:
        if in_quote:
            buf.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_quote = False
            continue
        if ch == '"':
            in_quote = True
            buf.append(ch)
        elif ch in "([{<":
            depth += 1
            buf.append(ch)
        elif ch in ")]}>":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        args.append(tail)
    return args


def _extract_quoted(token: str) -> str | None:
    if len(token) >= 2 and token[0] == '"':
        # Handle strace truncation suffix like `"abc"...`
        clean = token[:-3] if token.endswith('"...') else token
        if len(clean) >= 2 and clean[-1] == '"':
            return _unescape_c_string(clean[1:-1])
    return None


def _parse_argv_list(token: str) -> list[str]:
    text = token.strip()
    if not (text.startswith("[") and text.endswith("]")):
        return []
    inner = text[1:-1].strip()
    if not inner:
        return []
    out: list[str] = []
    for item in _split_top_args(inner):
        q = _extract_quoted(item)
        if q is not None:
            out.append(q)
    return out


def _dirfd_base(dirfd_token: str | None, cwd: str | None) -> tuple[str | None, bool]:
    """Returns `(base_path, is_non_fs_fd)` for a dirfd token."""
    if dirfd_token is None or dirfd_token == "AT_FDCWD":
        if cwd is None:
            return None, False
        return posixpath.normpath(cwd), False
    m_cwd = AT_FDCWD_PATH_RE.match(dirfd_token)
    if m_cwd:
        base = _strip_deleted(m_cwd.group(1))
        if base.startswith("/"):
            return posixpath.normpath(base), False
        return None, False
    m_fd = DIRFD_PATH_RE.match(dirfd_token)
    if m_fd:
        inner = _strip_deleted(m_fd.group(1))
        if inner.startswith(NON_FS_FD_PREFIXES):
            return None, True
        if inner.startswith("/"):
            return posixpath.normpath(inner), False
        return None, False
    return None, False


def _resolve_path(
    dirfd_token: str | None,
    raw_path: str,
    cwd: str | None,
    flags_token: str = "",
) -> tuple[str | None, bool]:
    """Resolves `(abs_path, is_non_fs_fd)` from dirfd + path + flags."""
    if raw_path == "":
        if "AT_EMPTY_PATH" in flags_token:
            return _dirfd_base(dirfd_token, cwd)
        return None, False
    if raw_path.startswith("/"):
        return posixpath.normpath(raw_path), False
    base, non_fs = _dirfd_base(dirfd_token, cwd)
    if base is not None:
        return posixpath.normpath(posixpath.join(base, raw_path)), False
    return None, non_fs


def _source_fd_token(syscall: str, args: list[str]) -> str | None:
    """Returns the source fd token of a read or transfer-read syscall."""
    if syscall in ("sendfile", "sendfile64"):
        return args[1] if len(args) >= 2 else None
    if syscall in READ_SYSCALLS:
        return args[0] if args else None
    return None


def _fd_token_path(fd_tok: str | None) -> str | None:
    if not fd_tok:
        return None
    m_fd = DIRFD_PATH_RE.match(fd_tok)
    if not m_fd:
        return None
    return _strip_deleted(m_fd.group(1))


def _is_benign_unfinished_read(rem_body: str) -> bool:
    """True only when an unfinished read is clearly waiting on a non-regular wait fd."""
    open_paren = rem_body.find("(")
    if open_paren < 0:
        return False
    syscall = rem_body[:open_paren]
    after = rem_body[open_paren + 1 :]
    args = _split_top_args(after)
    inner = _fd_token_path(_source_fd_token(syscall, args))
    if inner is None:
        return False
    return inner.startswith(NON_FS_FD_PREFIXES) or inner.startswith(NON_REGULAR_READ_WAIT_PREFIXES)


def parse_strace_log(
    text: str,
    *,
    home_root: str = "/home/yard",
    copy_root: str = "/work/shop",
    initial_cwd: str = "/work/shop",
    ignore_paths: set[str] | None = None,
    canaries: list[str] | None = None,
) -> dict[str, Any]:
    """Parses strace output and summarizes all file accesses under `home_root` and `copy_root`."""
    ignored = set(ignore_paths or ())
    canary_list = list(canaries or ())
    pending: dict[str, str] = {}
    extra_unfinished: list[tuple[str, str]] = []
    completed: list[tuple[str, str, str, str, str, str]] = []
    parent_of: dict[str, tuple[str, bool]] = {}
    records: dict[tuple[str, str], dict[str, Any]] = {}
    canary_reads: dict[str, list[dict[str, str]]] = {c: [] for c in canary_list}
    exec_events: list[dict[str, Any]] = []

    unmatched_lines = 0
    unmatched_samples: list[str] = []
    orphan_resumed = 0
    orphan_resumed_samples: list[str] = []
    unresolved_paths = 0
    unresolved_samples: list[dict[str, str]] = []
    resolved_file_syscalls = 0

    non_empty_lines = [raw_line.strip() for raw_line in text.splitlines() if raw_line.strip()]
    last_idx = len(non_empty_lines) - 1

    # Pass 1: reassemble unfinished/resumed lines and collect process-creation edges.
    for idx, line in enumerate(non_empty_lines):
        if line.startswith("---") or line.startswith("+++"):
            continue
        m_pid = LINE_RE.match(line)
        if not m_pid:
            unmatched_lines += 1
            if len(unmatched_samples) < MAX_SAMPLES:
                unmatched_samples.append(line[:240])
            continue
        pid = m_pid.group(1) or m_pid.group(2) or "0"
        body = m_pid.group(3)
        if not body or body.startswith("---") or body.startswith("+++") or VANISHED_CALL_RE.match(body):
            continue

        m_res = RESUMED_RE.match(body)
        if m_res:
            resumed_sc = m_res.group(1)
            prev = pending.get(pid)
            prev_m = UNFINISHED_SYSCALL_RE.match(prev) if prev is not None else None
            prev_sc = prev_m.group(1) if prev_m else None
            if prev is None or prev_sc != resumed_sc:
                orphan_resumed += 1
                if len(orphan_resumed_samples) < MAX_SAMPLES:
                    orphan_resumed_samples.append(line[:240])
                continue
            pending.pop(pid)
            body = prev + m_res.group(2)
            if body.endswith("<unfinished ...>"):
                pending[pid] = UNFINISHED_RE.match(body).group(1)  # type: ignore[union-attr]
                continue
            if body.endswith("<detached ...>"):
                pending[pid] = DETACHED_RE.match(body).group(1)  # type: ignore[union-attr]
                continue

        m_unf = UNFINISHED_RE.match(body)
        if m_unf:
            if pid in pending:
                extra_unfinished.append((pid, pending[pid]))
            pending[pid] = m_unf.group(1)
            continue

        m_det = DETACHED_RE.match(body)
        if m_det:
            prefix = m_det.group(1).strip()
            if pid in pending:
                extra_unfinished.append((pid, pending[pid]))
            pending[pid] = prefix
            continue

        m_call = CALL_RE.match(body)
        if not m_call:
            if idx == last_idx and UNFINISHED_SYSCALL_RE.match(body):
                # strace prints the entering prefix of a blocking syscall before it
                # returns; if the yard cgroup is killed while that syscall is blocked,
                # the final line has no `<unfinished ...>` suffix. Classify it as
                # unfinished (file syscalls and regular-file reads still fail the judge).
                extra_unfinished.append((pid, body))
                continue
            unmatched_lines += 1
            if len(unmatched_samples) < MAX_SAMPLES:
                unmatched_samples.append(line[:240])
            continue
        syscall, arg_str, ret_str, tail = m_call.groups()
        if syscall in PROCESS_SYSCALLS and ret_str.isdigit() and int(ret_str) > 0:
            parent_of[ret_str] = (pid, "CLONE_FS" in arg_str)
        completed.append((pid, syscall, arg_str, ret_str, tail, line))

    def classify_root(path: str) -> tuple[str, str] | None:
        norm = posixpath.normpath(path)
        if norm in ignored:
            return None
        for root_name, prefix in (("home", home_root), ("copy", copy_root)):
            if norm == prefix:
                return (root_name, ".")
            if norm.startswith(prefix + "/"):
                rel = norm[len(prefix) + 1 :]
                return (root_name, rel)
        return None

    def record(path: str, kind: str, syscall: str, detail: str) -> None:
        hit = classify_root(path)
        if hit is None:
            return
        entry = records.setdefault(
            hit,
            {
                "root": hit[0],
                "path": hit[1],
                "opened_read_ok": False,
                "opened_write_ok": False,
                "opened_enoent": False,
                "opened_other_err": [],
                "probed_ok": False,
                "probed_enoent": False,
                "probed_other_err": [],
                "exec_ok": False,
                "exec_enoent": False,
                "exec_other_err": [],
                "content_read_ok": False,
                "syscalls": [],
            },
        )
        if syscall not in entry["syscalls"]:
            entry["syscalls"].append(syscall)
        if kind == "opened_read_ok":
            entry["opened_read_ok"] = True
        elif kind == "content_read_ok":
            entry["content_read_ok"] = True
        elif kind == "opened_write_ok":
            entry["opened_write_ok"] = True
        elif kind == "opened_enoent":
            entry["opened_enoent"] = True
        elif kind == "opened_other_err":
            if detail and detail not in entry["opened_other_err"]:
                entry["opened_other_err"].append(detail)
        elif kind == "probed_ok":
            entry["probed_ok"] = True
        elif kind == "probed_enoent":
            entry["probed_enoent"] = True
        elif kind == "probed_other_err":
            if detail and detail not in entry["probed_other_err"]:
                entry["probed_other_err"].append(detail)
        elif kind == "exec_ok":
            entry["exec_ok"] = True
        elif kind == "exec_enoent":
            entry["exec_enoent"] = True
        elif kind == "exec_other_err":
            if detail and detail not in entry["exec_other_err"]:
                entry["exec_other_err"].append(detail)

    # Pass 2: replay completed calls with parent->child cwd inheritance.
    pid_cwd: dict[str, list[str]] = {}
    root_pid: str | None = None

    def ensure_cwd_box(pid: str) -> list[str] | None:
        nonlocal root_pid
        if pid in pid_cwd:
            return pid_cwd[pid]
        if root_pid is None:
            root_pid = pid
            box = [posixpath.normpath(initial_cwd)]
            pid_cwd[pid] = box
            return box
        # Child may log before parent's `<... clone resumed>) = child_pid` line.
        edge = parent_of.get(pid)
        if edge is not None:
            parent_pid, shares_fs = edge
            parent_box = pid_cwd.get(parent_pid)
            if parent_box is not None:
                box = parent_box if shares_fs else [parent_box[0]]
                pid_cwd[pid] = box
                return box
        # strace -f omits the PID prefix until the first child is spawned, then switches
        # the original root process from unprefixed ("0") to its real numeric PID.
        if root_pid == "0" and pid != "0" and pid not in parent_of:
            root_pid = pid
            pid_cwd[pid] = pid_cwd["0"]
            return pid_cwd[pid]
        return None

    total_calls = len(completed)
    for pid, syscall, arg_str, ret_str, tail, line in completed:
        cwd_box = ensure_cwd_box(pid)
        cwd = cwd_box[0] if cwd_box is not None else None
        args = _split_top_args(arg_str)

        if syscall in PROCESS_SYSCALLS and ret_str.isdigit() and int(ret_str) > 0:
            if cwd_box is not None:
                shares_fs = "CLONE_FS" in arg_str
                if ret_str not in pid_cwd:
                    pid_cwd[ret_str] = cwd_box if shares_fs else [cwd_box[0]]
            continue

        if syscall == "chdir" and ret_str == "0" and args:
            p = _extract_quoted(args[0])
            if p:
                resolved, _ = _resolve_path(None, p, cwd)
                if resolved:
                    if cwd_box is not None:
                        cwd_box[0] = resolved
                    else:
                        pid_cwd[pid] = [resolved]
            continue

        if syscall == "fchdir" and ret_str == "0" and args:
            base, _ = _dirfd_base(args[0], cwd)
            if base:
                if cwd_box is not None:
                    cwd_box[0] = base
                else:
                    pid_cwd[pid] = [base]
            continue

        if syscall in READ_SYSCALLS:
            if ret_str == "?":
                extra_unfinished.append((pid, f"{syscall}({arg_str})"))
                continue
            src_path = _fd_token_path(_source_fd_token(syscall, args))
            succeeded = ret_str not in ("-1", "0", "?")
            if succeeded and src_path:
                hit = classify_root(src_path)
                if hit is not None:
                    record(src_path, "content_read_ok", syscall, "")
                    if syscall in BUFFERED_READ_SYSCALLS and len(args) >= 2 and canary_list:
                        buf_text = _extract_quoted(args[1]) or ""
                        for canary in canary_list:
                            if canary in buf_text:
                                pair = {"root": hit[0], "path": hit[1]}
                                if pair not in canary_reads[canary]:
                                    canary_reads[canary].append(pair)
            continue

        if syscall not in FILE_SYSCALLS:
            continue

        path: str | None = None
        non_fs = False
        flags_token = ""
        dirfd_tok: str | None = None
        raw_p: str | None = None

        if syscall in DIRFD_FIRST_SYSCALLS:
            if len(args) >= 2:
                dirfd_tok = args[0]
                raw_p = _extract_quoted(args[1])
            if syscall in ("newfstatat", "fstatat64") and len(args) >= 4:
                flags_token = args[3]
            elif syscall == "statx" and len(args) >= 3:
                flags_token = args[2]
            elif syscall == "execveat" and len(args) >= 5:
                flags_token = args[4]
            elif len(args) >= 3:
                flags_token = args[2]
            if raw_p is not None:
                path, non_fs = _resolve_path(dirfd_tok, raw_p, cwd, flags_token)
        else:
            if args:
                raw_p = _extract_quoted(args[0])
            if len(args) >= 2:
                flags_token = args[1]
            if raw_p is not None:
                path, non_fs = _resolve_path(None, raw_p, cwd, flags_token)

        ret_fd_match = RET_FD_PATH_RE.match(tail)
        if ret_fd_match and syscall in OPEN_SYSCALLS:
            fd_inner = _strip_deleted(ret_fd_match.group(1))
            if fd_inner.startswith("/"):
                path = posixpath.normpath(fd_inner)
                non_fs = False
            elif fd_inner.startswith(NON_FS_FD_PREFIXES):
                non_fs = True

        if path is None:
            if non_fs:
                continue
            # Ignore failed empty-path calls (e.g. stat("", ...)) that return ENOENT/EINVAL.
            if raw_p == "" and ret_str == "-1":
                continue
            unresolved_paths += 1
            if len(unresolved_samples) < MAX_SAMPLES:
                unresolved_samples.append(
                    {
                        "syscall": syscall,
                        "dirfd": dirfd_tok or "",
                        "raw_path": "" if raw_p is None else raw_p,
                        "line": line[:240],
                    }
                )
            continue

        resolved_file_syscalls += 1
        succeeded = ret_str != "-1" and ret_str != "?"
        err_m = ERRNO_RE.match(tail) if not succeeded else None
        errno_name = err_m.group(1) if err_m else ""

        if syscall in OPEN_SYSCALLS:
            if succeeded:
                flags = set(OPEN_FLAG_RE.findall(flags_token))
                if "O_PATH" in flags:
                    # O_PATH obtains a path reference only and cannot read file contents.
                    record(path, "probed_ok", syscall, "")
                elif "O_RDWR" in flags:
                    record(path, "opened_read_ok", syscall, "")
                    record(path, "opened_write_ok", syscall, "")
                elif flags & {"O_WRONLY", "O_CREAT", "O_TRUNC", "O_APPEND"}:
                    record(path, "opened_write_ok", syscall, "")
                    if "O_WRONLY" not in flags and "O_RDONLY" in flags:
                        record(path, "opened_read_ok", syscall, "")
                else:
                    record(path, "opened_read_ok", syscall, "")
            elif errno_name == "ENOENT":
                record(path, "opened_enoent", syscall, "ENOENT")
            else:
                record(path, "opened_other_err", syscall, errno_name or "ERR")
        elif syscall in EXEC_SYSCALLS:
            if succeeded:
                record(path, "exec_ok", syscall, "")
                argv_tok = args[2] if syscall == "execveat" and len(args) >= 3 else (args[1] if len(args) >= 2 else "")
                exec_events.append({"path": path, "argv": _parse_argv_list(argv_tok)})
            elif errno_name == "ENOENT":
                record(path, "exec_enoent", syscall, "ENOENT")
            else:
                record(path, "exec_other_err", syscall, errno_name or "ERR")
        elif syscall in PROBE_SYSCALLS:
            if succeeded:
                record(path, "probed_ok", syscall, "")
            elif errno_name == "ENOENT":
                record(path, "probed_enoent", syscall, "ENOENT")
            else:
                record(path, "probed_other_err", syscall, errno_name or "ERR")

    unfinished_file_syscalls = 0
    unfinished_file_samples: list[str] = []
    unfinished_other_syscalls = 0
    unfinished_other_samples: list[str] = []
    for rem_pid, rem_body in list(pending.items()) + extra_unfinished:
        m_sc = UNFINISHED_SYSCALL_RE.match(rem_body)
        sc = m_sc.group(1) if m_sc else ""
        sample = f"[pid {rem_pid}] {rem_body[:220]}"
        if sc in FILE_SYSCALLS or (sc in READ_SYSCALLS and not _is_benign_unfinished_read(rem_body)):
            unfinished_file_syscalls += 1
            if len(unfinished_file_samples) < MAX_SAMPLES:
                unfinished_file_samples.append(sample)
        else:
            unfinished_other_syscalls += 1
            if len(unfinished_other_samples) < MAX_SAMPLES:
                unfinished_other_samples.append(sample)

    entries = sorted(records.values(), key=lambda r: (r["root"], r["path"]))
    for e in entries:
        e["syscalls"].sort()
        e["opened_other_err"].sort()
        e["probed_other_err"].sort()
        e["exec_other_err"].sort()
    return {
        "total_syscalls": total_calls,
        "resolved_file_syscalls": resolved_file_syscalls,
        "unresolved_paths": unresolved_paths,
        "unresolved_samples": unresolved_samples,
        "unmatched_lines": unmatched_lines,
        "unmatched_samples": unmatched_samples,
        "orphan_resumed": orphan_resumed,
        "orphan_resumed_samples": orphan_resumed_samples,
        "unfinished_file_syscalls": unfinished_file_syscalls,
        "unfinished_file_samples": unfinished_file_samples,
        "unfinished_other_syscalls": unfinished_other_syscalls,
        "unfinished_other_samples": unfinished_other_samples,
        "entries": entries,
        "canary_reads": canary_reads,
        "exec_events": exec_events,
    }


if __name__ == "__main__":
    import json
    import sys

    data = open(sys.argv[1], encoding="utf-8", errors="replace").read()
    print(json.dumps(parse_strace_log(data), indent=2))
