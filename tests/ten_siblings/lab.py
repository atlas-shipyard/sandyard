#!/usr/bin/env python3
"""Isolated owner lab and independent plain-Git truth helpers for ten-siblings proofs.

This module never calls Sandyard's own sibling comparison code. Truth about changed files,
overlaps, and missing landings comes strictly from plain `/usr/bin/git` and recorded test actions.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time


GIT_NO_MAINT = (
    "export GIT_CONFIG_COUNT=2 "
    "GIT_CONFIG_KEY_0=maintenance.auto GIT_CONFIG_VALUE_0=false "
    "GIT_CONFIG_KEY_1=gc.auto GIT_CONFIG_VALUE_1=0; "
)


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent.parent


def find_sandyard_bin(explicit: str | None = None) -> Path:
    if explicit:
        path = Path(explicit).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"sandyard binary not found: {path}")
        return path
    env_bin = os.environ.get("CARGO_BIN_EXE_sandyard")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin).resolve()
    root = repo_root()
    for rel in ("target/debug/sandyard", "target/release/sandyard"):
        cand = root / rel
        if cand.is_file():
            return cand.resolve()
    raise FileNotFoundError("Could not find sandyard binary; pass --bin PATH")


def find_helper(name: str, near: Path) -> Path:
    env_key = f"CARGO_BIN_EXE_{name}"
    if name == "sandyard-wall" and os.environ.get(env_key):
        cand = Path(os.environ[env_key])
        if cand.is_file():
            return cand.resolve()
    for cand in (
        near.parent / name,
        repo_root() / "target" / name / name,
        repo_root() / "target/debug" / name,
        repo_root() / "target/release" / name,
    ):
        if cand.is_file():
            return cand.resolve()
    raise FileNotFoundError(f"Could not find helper binary `{name}` near {near}")


def git_run(
    cwd: Path,
    args: list[str],
    *,
    check: bool = True,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/nonexistent",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
    }
    if extra_env:
        env.update(extra_env)
    cmd = ["/usr/bin/git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args]
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"git {args!r} in {cwd} failed (exit {res.returncode}): "
            f"{res.stderr.decode('utf-8', 'replace')}"
        )
    return res


def git_head(cwd: Path) -> str:
    return git_run(cwd, ["rev-parse", "HEAD"]).stdout.decode().strip()


def git_branch_tip(owner_repo: Path, branch: str) -> str:
    return git_run(owner_repo, ["rev-parse", f"refs/heads/{branch}"]).stdout.decode().strip()


def git_merge_base(copy_dir: Path, owner_repo: Path, branch: str) -> str:
    """Compute the plain-Git merge base between `copy_dir`'s HEAD and `owner_repo`'s `branch`."""
    tip = git_branch_tip(owner_repo, branch)
    owner_objects = str((owner_repo / ".git/objects").resolve())
    res = git_run(
        copy_dir,
        ["merge-base", "HEAD", tip],
        extra_env={"GIT_ALTERNATE_OBJECT_DIRECTORIES": owner_objects},
    )
    return res.stdout.decode().strip()


def git_is_ancestor(repo: Path, ancestor: str, descendant: str) -> bool:
    if ancestor == descendant:
        return True
    res = git_run(repo, ["merge-base", "--is-ancestor", ancestor, descendant], check=False)
    return res.returncode == 0


def git_diff_tree_names(
    cwd: Path,
    base: str,
    tip: str,
    *,
    owner_repo: Path | None = None,
) -> set[str]:
    if base == tip:
        return set()
    extra = (
        {"GIT_ALTERNATE_OBJECT_DIRECTORIES": str((owner_repo / ".git/objects").resolve())}
        if owner_repo is not None
        else None
    )
    res = git_run(
        cwd,
        ["diff-tree", "-r", "-z", "--name-only", "--no-renames", base, tip, "--"],
        extra_env=extra,
    )
    return _split_nul_names(res.stdout)


def git_missing_commits(
    copy_dir: Path, owner_repo: Path, tip: str, *not_in: str
) -> set[str]:
    """Commits reachable from `tip` and from none of `not_in`, with the objects of both repositories."""
    res = git_run(
        copy_dir,
        ["rev-list", tip, "--not", *not_in, "--"],
        extra_env={"GIT_ALTERNATE_OBJECT_DIRECTORIES": str((owner_repo / ".git/objects").resolve())},
    )
    return set(res.stdout.decode().split())


def git_uncommitted_names(cwd: Path) -> set[str]:
    """Files changed or untracked (not ignored) in a copy, via plain Git."""
    res = git_run(cwd, ["status", "--porcelain=v1", "-z", "-uall"])
    out: set[str] = set()
    parts = res.stdout.split(b"\0")
    i = 0
    while i < len(parts):
        entry = parts[i]
        i += 1
        if not entry or len(entry) < 4:
            continue
        code = entry[:2]
        path = entry[3:].rstrip(b"/").decode("utf-8", "surrogateescape")
        if path:
            out.add(path)
        if code[0:1] in (b"R", b"C") or code[1:2] in (b"R", b"C"):
            if i < len(parts):
                old_path = parts[i].rstrip(b"/").decode("utf-8", "surrogateescape")
                i += 1
                if old_path:
                    out.add(old_path)
    return out


def git_missing_landed_names(
    owner_repo: Path,
    branch: str,
    landings: list[tuple[str, str]],
    *,
    every_parent: bool = False,
) -> set[str]:
    """Plain-Git files changed by recorded landings that `branch` does not have.

    If the branch has a part of a landing, a merge in the rest counts against its first parent, or against
    `every_parent`. The latter also names what the merge had brought from the branch itself.
    """
    tip = git_run(owner_repo, ["rev-parse", f"refs/heads/{branch}"]).stdout.decode().strip()
    out: set[str] = set()
    for frm, to in landings:
        if frm == to:
            continue
        all_revs = git_run(
            owner_repo,
            ["rev-list", to, "--not", frm, "--"],
            check=False,
        )
        miss_revs = git_run(
            owner_repo,
            ["rev-list", to, "--not", frm, tip, "--"],
            check=False,
        )
        if all_revs.returncode != 0 or miss_revs.returncode != 0:
            continue
        if not miss_revs.stdout.strip():
            continue
        if all_revs.stdout == miss_revs.stdout:
            # Whole landing range `frm..to` is missing from `branch`: diff tree `frm..to` directly
            # so merge commits inside the landing do not count owner commits already in `frm`.
            out |= git_diff_tree_names(owner_repo, frm, to)
            continue
        commits = [line for line in miss_revs.stdout.decode().splitlines() if line.strip()]
        for commit in commits:
            diff = git_run(
                owner_repo,
                [
                    "diff-tree",
                    "-r",
                    "-z",
                    "-m" if every_parent else "--first-parent",
                    "--root",
                    "--name-only",
                    "--no-commit-id",
                    "--no-renames",
                    commit,
                    "--",
                ],
            )
            out |= _split_nul_names(diff.stdout)
    return out


def _split_nul_names(raw: bytes) -> set[str]:
    out: set[str] = set()
    for part in raw.split(b"\0"):
        name = part.rstrip(b"/")
        if name:
            out.add(name.decode("utf-8", "surrogateescape"))
    return out


def path_meets(mine: set[str], other: set[str]) -> set[str]:
    """Component-prefix overlap matching file-vs-folder rules (`a/b` meets `a/b/c`, not `a/bc`)."""
    mine_parts = {p: p.split("/") for p in mine}
    shared: set[str] = set()
    for op in other:
        op_parts = op.split("/")
        for mp, mp_parts in mine_parts.items():
            if mp == op:
                shared.add(mp)
            elif len(mp_parts) < len(op_parts) and op_parts[: len(mp_parts)] == mp_parts:
                shared.add(mp)
            elif len(op_parts) < len(mp_parts) and mp_parts[: len(op_parts)] == op_parts:
                shared.add(op)
    return shared


def _link_or_copy(src: Path, dst: Path) -> None:
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def _make_empty_root(bin_dir: Path) -> None:
    root = bin_dir / "root"
    root.mkdir(mode=0o755)
    for name in ("dev", "etc", "home", "proc", "root", "run", "tmp", "usr", "var", "work"):
        (root / name).mkdir(mode=0o755)
    for name in ("bin", "lib", "lib64", "sbin"):
        os.symlink(Path("usr") / name, root / name)


SEED_FILES = [
    "seed_a.txt",
    "seed_b.txt",
    "seed_c.txt",
    "seed_d.txt",
    "seed_e.txt",
    "seed_f.txt",
]


def _init_git_repo(
    path: Path,
    initial_file: str = "file",
    content: str = "one\n",
    *,
    seed_files: bool = True,
) -> str:
    path.mkdir(parents=True, exist_ok=True)
    git_run(path, ["init", "-q", "--template=", "-b", "main"])
    git_run(path, ["config", "user.name", "Owner"])
    git_run(path, ["config", "user.email", "owner@example.invalid"])
    (path / initial_file).write_text(content)
    if seed_files:
        for name in SEED_FILES:
            (path / name).write_text(f"initial {name}\n")
    git_run(path, ["add", "."])
    git_run(path, ["commit", "-q", "-m", "first"])
    return git_head(path)


class Lab:
    """Isolated owner environment for running real Sandyard yards with automatic cleanup."""

    def __init__(
        self,
        sandyard_bin: Path,
        *,
        real_disk: bool = False,
        with_side_worktree: bool = True,
        with_land_worktree: bool = False,
        with_other_project: bool = True,
    ) -> None:
        self.sandyard_src = sandyard_bin.resolve()
        self.real_disk = real_disk
        tmp_parent = repo_root() / "target/tmp"
        if not tmp_parent.is_dir():
            tmp_parent = Path(tempfile.gettempdir())
        self._tmpdir = tempfile.TemporaryDirectory(prefix="ten-siblings-", dir=tmp_parent)
        self.base = Path(self._tmpdir.name).resolve()

        for name in ("bin", "runtime", "share", "state"):
            (self.base / name).mkdir(mode=0o700)
        self.bin_dir = self.base / "bin"
        self.bin_path = self.bin_dir / "sandyard"
        _link_or_copy(self.sandyard_src, self.bin_path)
        for helper in ("sandyard-wall", "nono", "pixi"):
            _link_or_copy(find_helper(helper, self.sandyard_src), self.bin_dir / helper)
        _make_empty_root(self.bin_dir)

        real_runtime = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}"))
        for name in ("bus", "systemd"):
            src = real_runtime / name
            if src.exists():
                os.symlink(src, self.base / "runtime" / name)

        # Mark store format current so the first command never probes older stores.
        upgrade_dir = self.base / "share/sandyard/upgrade"
        upgrade_dir.mkdir(parents=True, mode=0o700)
        state_file = upgrade_dir / "state"
        fd = os.open(state_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, b"0.3\n")
        finally:
            os.close(fd)

        self.yards_dir = self.base / "share/sandyard/yards"
        self.reviews_dir = self.base / "share/sandyard/reviews"
        self.logs_dir = self.base / "state/sandyard/logs"
        self.runtime_dir = self.base / "runtime/sandyard"

        self.project = self.base / "project"
        self.base_commit = _init_git_repo(self.project)

        self.side_wt: Path | None = None
        if with_side_worktree:
            self.side_wt = self.base / "side-wt"
            git_run(self.project, ["worktree", "add", "-q", "-b", "side", str(self.side_wt)])

        self.land_wt: Path | None = None
        if with_land_worktree:
            self.land_wt = self.base / "land-wt"
            git_run(self.project, ["worktree", "add", "-q", "-b", "land-br", str(self.land_wt)])

        self.other_project: Path | None = None
        if with_other_project:
            self.other_project = self.base / "other-project"
            _init_git_repo(self.other_project, "other_base", "other\n", seed_files=False)

        self._bg_procs: list[subprocess.Popen[bytes]] = []

    def env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.base),
            "XDG_RUNTIME_DIR": str(self.base / "runtime"),
            "XDG_DATA_HOME": str(self.base / "share"),
            "XDG_STATE_HOME": str(self.base / "state"),
        }
        if not self.real_disk:
            env["SANDYARD_TEST_DISK"] = "skip"
        door = os.environ.get("SANDYARD_TEST_DOOR")
        if door:
            env["SANDYARD_TEST_DOOR"] = door
        if extra:
            env.update(extra)
        return env

    def sandyard(
        self,
        args: list[str],
        *,
        cwd: Path | None = None,
        bin_override: Path | None = None,
        timeout: float = 120.0,
    ) -> subprocess.CompletedProcess[str]:
        exe = bin_override if bin_override is not None else self.bin_path
        return subprocess.run(
            [str(exe), *args],
            cwd=cwd or self.project,
            env=self.env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def run_yard(
        self,
        yard: str,
        script: str,
        *,
        project: Path | None = None,
        resolve: bool = False,
        time_limit: str = "120s",
        timeout: float = 120.0,
    ) -> subprocess.CompletedProcess[str]:
        proj = project or self.project
        args = [
            "run",
            "--memory",
            "512M",
            "--max-processes",
            "128",
            "--cpus",
            "1.5",
            "--time-limit",
            time_limit,
            "--project",
            str(proj),
            "--yard",
            yard,
        ]
        if resolve:
            args.append("--resolve")
        body = (GIT_NO_MAINT + script) if "git" in script else script
        args.extend(["--", "/bin/sh", "-ec", body])
        return self.sandyard(args, cwd=proj, timeout=timeout)

    def start_background(
        self,
        yard: str,
        script: str,
        *,
        project: Path | None = None,
        resolve: bool = False,
        time_limit: str = "30m",
    ) -> subprocess.Popen[bytes]:
        proj = project or self.project
        body = (GIT_NO_MAINT + script) if "git" in script else script
        args = [
            str(self.bin_path),
            "run",
            "--memory",
            "512M",
            "--max-processes",
            "128",
            "--cpus",
            "1.5",
            "--time-limit",
            time_limit,
            "--project",
            str(proj),
            "--yard",
            yard,
        ]
        if resolve:
            args.append("--resolve")
        args.extend(["--", "/bin/sh", "-ec", body])
        proc = subprocess.Popen(
            args,
            cwd=proj,
            env=self.env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self._bg_procs.append(proc)
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate()
                raise RuntimeError(
                    f"background yard {yard} exited early ({proc.returncode}): "
                    f"{out.decode('utf-8', 'replace')}{err.decode('utf-8', 'replace')}"
                )
            probe = self.sandyard(
                ["exec", "--project", str(proj), "--yard", yard, "--", "/bin/true"],
                cwd=proj,
                timeout=15.0,
            )
            if probe.returncode == 0:
                return proc
            time.sleep(0.1)
        raise TimeoutError(f"background yard {yard} did not accept exec in time")

    def single_copy_dir(self, yard: str) -> Path:
        """Locate the single `copy-*` directory of `yard` without reading any Sandyard JSON file."""
        ydir = self.yards_dir / yard
        dirs = [p for p in sorted(ydir.glob("copy-*")) if p.is_dir()]
        if len(dirs) != 1:
            raise FileNotFoundError(f"Expected 1 copy dir for yard {yard}, found {dirs}")
        return dirs[0]

    def copy_dir_for(self, yard: str, project: Path | None = None) -> Path:
        """Locate the copy directory for `yard` matching `project` via its `copy-*.json` metadata."""
        target = (project or self.project).resolve()
        ydir = self.yards_dir / yard
        for meta_file in sorted(ydir.glob("copy-*.json")):
            data = json.loads(meta_file.read_text())
            wt = Path(data["place"]["worktree"]).resolve()
            if wt == target:
                return meta_file.with_suffix("")
        raise FileNotFoundError(f"No copy metadata for yard {yard} at {target}")

    def copy_meta_file(self, yard: str, project: Path | None = None) -> Path:
        return self.copy_dir_for(yard, project).with_suffix(".json")

    def copy_note_file(self, yard: str, project: Path | None = None) -> Path:
        return self.copy_dir_for(yard, project).with_suffix(".looked")

    def cleanup(self) -> None:
        for proc in self._bg_procs:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        self._bg_procs.clear()

        runs: set[str] = set()
        if self.logs_dir.is_dir():
            for entry in self.logs_dir.iterdir():
                if entry.name.endswith(".jsonl"):
                    runs.add(entry.name[: -len(".jsonl")])
        if self.runtime_dir.is_dir():
            for entry in self.runtime_dir.iterdir():
                runs.add(entry.name.split(".")[0])
        for run_id in sorted(runs):
            unit = f"sandyard-{run_id}.service"
            for action in ("stop", "reset-failed"):
                subprocess.run(
                    ["/usr/bin/systemctl", "--user", action, unit],
                    env=self.env(),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
        self._tmpdir.cleanup()

    def __enter__(self) -> Lab:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.cleanup()
