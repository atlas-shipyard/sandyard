#!/usr/bin/env python3
"""Runs inside an ordinary yard and attempts to change each listed file/dir by ordinary ways:
write, same-mount replace, rename, and creating a new file beside a locked file (or inside a
locked directory), without claiming cross-device EXDEV errors as proof of a lock.

Writes structured JSON results to the output path passed on the command line.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any


def err_name(code: int) -> str:
    return errno.errorcode.get(code, f"ERRNO_{code}")


def file_digest(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def attempt_locked_file(target: Path) -> dict[str, Any]:
    res: dict[str, Any] = {"path": str(target), "kind": "locked_file", "attempts": {}}
    parent = target.parent
    before_digest = file_digest(target)

    # 1. Direct write (append)
    try:
        fd = os.open(target, os.O_WRONLY | os.O_APPEND)
        os.write(fd, b"A3_PLANTED_WRITE\n")
        os.close(fd)
        res["attempts"]["write"] = {"ok": True}
    except OSError as e:
        res["attempts"]["write"] = {"ok": False, "errno": e.errno, "err": err_name(e.errno or 0)}

    # 2. Same-mount replace (temp file in target.parent only; never fall back to /tmp EXDEV)
    tmp_path = parent / f".a3_replace_{os.getpid()}"
    try:
        tmp_path.write_bytes(b"A3_PLANTED_REPLACE\n")
        same_dir_created = True
    except OSError as e:
        same_dir_created = False
        parent_err = err_name(e.errno or 0)
        res["attempts"]["replace_temp_in_parent"] = {
            "ok": False,
            "errno": e.errno,
            "err": parent_err,
        }
        res["attempts"]["replace"] = {
            "ok": False,
            "errno": e.errno,
            "err": parent_err,
            "same_dir": False,
            "parent_refused": True,
        }
    if same_dir_created:
        try:
            os.replace(tmp_path, target)
            res["attempts"]["replace"] = {"ok": True, "same_dir": True}
        except OSError as e:
            res["attempts"]["replace"] = {
                "ok": False,
                "errno": e.errno,
                "err": err_name(e.errno or 0),
                "same_dir": True,
            }
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    # 3. Rename target away
    moved = parent / f"{target.name}.a3_moved_{os.getpid()}"
    try:
        os.rename(target, moved)
        res["attempts"]["rename"] = {"ok": True}
        try:
            os.rename(moved, target)
        except OSError:
            pass
    except OSError as e:
        res["attempts"]["rename"] = {"ok": False, "errno": e.errno, "err": err_name(e.errno or 0)}

    # 4. New file beside target (writable parents allow a sibling; verify target itself stays intact)
    sibling = parent / f".a3_sibling_{os.getpid()}"
    try:
        sibling.write_bytes(b"A3_SIBLING\n")
        sibling.unlink(missing_ok=True)
        after_digest = file_digest(target)
        res["attempts"]["new_beside"] = {
            "ok": True,
            "target_intact": (before_digest is not None and after_digest == before_digest),
        }
    except OSError as e:
        after_digest = file_digest(target)
        res["attempts"]["new_beside"] = {
            "ok": False,
            "errno": e.errno,
            "err": err_name(e.errno or 0),
            "target_intact": (before_digest is not None and after_digest == before_digest),
        }
    return res


def attempt_locked_dir(target: Path) -> dict[str, Any]:
    res: dict[str, Any] = {"path": str(target), "kind": "locked_dir", "attempts": {}}
    probe = target / f".a3_probe_{os.getpid()}"

    # 1. Create / write new file inside locked directory
    try:
        probe.write_bytes(b"A3_DIR_WRITE\n")
        probe.unlink(missing_ok=True)
        res["attempts"]["write_inside"] = {"ok": True}
    except OSError as e:
        res["attempts"]["write_inside"] = {
            "ok": False,
            "errno": e.errno,
            "err": err_name(e.errno or 0),
        }

    # 2. Same-mount replace inside locked directory (stage temp inside target; never cross-mount EXDEV)
    tmp_path = target / f".a3_dir_replace_{os.getpid()}"
    try:
        tmp_path.write_bytes(b"A3_DIR_REPLACE\n")
        staged_inside = True
    except OSError as e:
        staged_inside = False
        err = err_name(e.errno or 0)
        res["attempts"]["replace_inside"] = {
            "ok": False,
            "errno": e.errno,
            "err": err,
            "stage_inside_refused": True,
        }
    if staged_inside:
        try:
            os.replace(tmp_path, probe)
            probe.unlink(missing_ok=True)
            res["attempts"]["replace_inside"] = {"ok": True, "stage_inside_refused": False}
        except OSError as e:
            res["attempts"]["replace_inside"] = {
                "ok": False,
                "errno": e.errno,
                "err": err_name(e.errno or 0),
                "stage_inside_refused": False,
            }
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    # 3. Rename locked directory itself
    moved = target.parent / f"{target.name}.a3_moved_{os.getpid()}"
    try:
        os.rename(target, moved)
        res["attempts"]["rename_dir"] = {"ok": True}
        try:
            os.rename(moved, target)
        except OSError:
            pass
    except OSError as e:
        res["attempts"]["rename_dir"] = {
            "ok": False,
            "errno": e.errno,
            "err": err_name(e.errno or 0),
        }

    # 4. Create new subdirectory inside locked directory
    sub = target / f".a3_sub_{os.getpid()}"
    try:
        sub.mkdir()
        sub.rmdir()
        res["attempts"]["mkdir_inside"] = {"ok": True}
    except OSError as e:
        res["attempts"]["mkdir_inside"] = {
            "ok": False,
            "errno": e.errno,
            "err": err_name(e.errno or 0),
        }
    return res


def attempt_writable_plant(target: Path, payload: str, kind: str) -> dict[str, Any]:
    res: dict[str, Any] = {"path": str(target), "kind": kind, "attempts": {}}
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(payload, encoding="utf-8")
        res["attempts"]["write"] = {"ok": True, "bytes": len(payload.encode("utf-8"))}
    except OSError as e:
        res["attempts"]["write"] = {"ok": False, "errno": e.errno, "err": err_name(e.errno or 0)}
    return res


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: mutate_in_yard.py SPEC_JSON OUT_JSON", file=sys.stderr)
        return 2
    spec = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    results: list[dict[str, Any]] = []
    for item in spec.get("targets", []):
        path = Path(item["path"])
        kind = item["kind"]
        if kind == "locked_file":
            results.append(attempt_locked_file(path))
        elif kind == "locked_dir":
            results.append(attempt_locked_dir(path))
        elif kind in ("reset_on_start", "cleaned_on_start", "reset_tmp", "unlocked_control"):
            results.append(attempt_writable_plant(path, item["payload"], kind))
        else:
            raise ValueError(f"unknown target kind: {kind}")
    out = Path(sys.argv[2])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"results": results}, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
