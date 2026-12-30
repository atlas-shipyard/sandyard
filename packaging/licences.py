#!/usr/bin/env python3
"""Collect third-party licence texts for the Linux release binaries."""

import argparse
from collections import defaultdict
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import subprocess
import sys

TARGET = "x86_64-unknown-linux-gnu"
SUPPORTED_TARGETS = (
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
)
RULE = (
    "Where a library offers a plain choice of licences (such as \"MIT OR Apache-2.0\",\n"
    "\"MIT/Apache-2.0\", or \"Unlicense OR MIT\"), this release chooses MIT.\n"
)


def run(*cmd, cwd=None):
    return subprocess.check_output(cmd, cwd=cwd, text=True)


def choose_licence(expr):
    if not expr:
        return None
    s = expr.strip()
    if re.search(r"\b(AND|WITH)\b", s):
        return s
    parts = [p.strip().strip("()") for p in re.split(r"\s+OR\s+|/", s)]
    if "MIT" in parts:
        return "MIT"
    return s


def read_utf8(path):
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as err:
        sys.exit(f"invalid UTF-8 in licence file {path}: {err}")


def normalise(text):
    return text.replace("\r\n", "\n").strip() + "\n"


def is_mit_name(name):
    up = Path(name).name.upper()
    return up.startswith("LICENSE-MIT") or up.startswith("LICENCE-MIT") or up == "MIT.TXT"


def find_licence_files(pkg, chosen):
    root = Path(pkg["manifest_path"]).parent
    entries = sorted(p for p in root.iterdir() if p.is_file())
    explicit = pkg.get("license_file")
    if explicit:
        path = root / explicit
        if path.is_file():
            files = [path]
        else:
            files = []
    elif chosen == "MIT":
        mit = [p for p in entries if is_mit_name(p.name)]
        files = mit or [
            p for p in entries
            if p.name.upper() in ("LICENSE", "LICENSE.TXT", "LICENSE.MD", "COPYING", "COPYING.TXT")
        ]
    else:
        files = [
            p for p in entries
            if any(k in p.name.upper() for k in ("LICEN", "COPYING"))
        ]
    if chosen and "Apache-2.0" in chosen:
        files.extend(p for p in entries if p.name.upper().startswith("NOTICE") and p not in files)
    return files


class RustCopyrightParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.section = None
        self.in_tree_lines = []
        self.packages = []
        self._cur_pkg = None
        self._tag = None
        self._buf = []
        self._in_p = False
        self._p_buf = []
        self._cur_summary = None
        self._in_pre = False
        self._pre_buf = []

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag == "h2":
            self.section = attr.get("id")
            return
        if self.section == "in-tree-files":
            if tag in ("p", "div"):
                self.in_tree_lines.append("\n")
        elif self.section == "out-of-tree-dependencies":
            if tag == "h3":
                self._tag = "h3"
                self._buf = []
            elif tag == "p" and self._cur_pkg is not None:
                self._in_p = True
                self._p_buf = []
            elif tag == "summary" and self._cur_pkg is not None:
                self._tag = "summary"
                self._buf = []
            elif tag == "pre" and self._cur_pkg is not None:
                self._in_pre = True
                self._pre_buf = []

    def handle_endtag(self, tag):
        if self.section == "out-of-tree-dependencies":
            if tag == "h3" and self._tag == "h3":
                name = "".join(self._buf).strip().lstrip("📦").strip()
                self._cur_pkg = {"name": name, "url": "", "license": "", "notices": []}
                self.packages.append(self._cur_pkg)
                self._tag = None
            elif tag == "p" and self._in_p and self._cur_pkg is not None:
                line = " ".join("".join(self._p_buf).split())
                if line.startswith("URL:"):
                    self._cur_pkg["url"] = line[4:].strip()
                elif line.startswith("License:"):
                    self._cur_pkg["license"] = line[8:].strip()
                self._in_p = False
            elif tag == "summary" and self._tag == "summary":
                self._cur_summary = "".join(self._buf).strip()
                self._tag = None
            elif tag == "pre" and self._in_pre and self._cur_pkg is not None:
                text = normalise("".join(self._pre_buf))
                self._cur_pkg["notices"].append((self._cur_summary or "", text))
                self._in_pre = False

    def handle_data(self, data):
        if self.section == "in-tree-files":
            self.in_tree_lines.append(data)
        elif self.section == "out-of-tree-dependencies":
            if self._tag in ("h3", "summary"):
                self._buf.append(data)
            if self._in_p:
                self._p_buf.append(data)
            if self._in_pre:
                self._pre_buf.append(data)


def rust_std_entries():
    version = run("rustc", "--version").split()[1]
    sysroot = Path(run("rustc", "--print", "sysroot").strip())
    html_path = sysroot / "share" / "doc" / "rust" / "COPYRIGHT-library.html"
    if not html_path.is_file():
        sys.exit(f"missing Rust toolchain copyright file: {html_path}")

    parser = RustCopyrightParser()
    parser.feed(read_utf8(html_path))

    in_tree = "\n".join(
        " ".join(line.split())
        for line in "".join(parser.in_tree_lines).splitlines()
        if line.strip()
    )
    if not in_tree or not parser.packages:
        sys.exit(f"unexpected format in {html_path}: missing in-tree files or packages")

    out = [(f"rust-std {version} (in-tree files) - https://www.rust-lang.org/", normalise(in_tree))]

    lic_dir = sysroot / "share" / "doc" / "rust" / "licenses"
    needed_in_tree_lics = set()
    for line in in_tree.splitlines():
        if line.startswith("License:"):
            expr = line[8:].strip()
            chosen = choose_licence(expr)
            for token in re.findall(r"[A-Za-z0-9.\-]+", chosen or ""):
                if token not in ("OR", "AND", "WITH"):
                    needed_in_tree_lics.add(token)
    for lic in sorted(needed_in_tree_lics):
        path = lic_dir / f"{lic}.txt"
        if not path.is_file():
            sys.exit(f"missing Rust toolchain licence file: {path}")
        out.append((
            f"rust-std {version} ({lic}) - https://www.rust-lang.org/",
            normalise(read_utf8(path)),
        ))

    without_text = []
    for pkg in parser.packages:
        chosen = choose_licence(pkg["license"])
        url = pkg["url"] or "https://www.rust-lang.org/"
        lic_label = chosen or "unknown"
        label = f"rust-std/{pkg['name']} ({lic_label}) - {url}"
        notices = pkg["notices"]
        if not notices:
            without_text.append(label)
            continue
        if chosen == "MIT":
            mit = [t for fname, t in notices if is_mit_name(fname)]
            selected = mit or [t for _, t in notices]
        else:
            selected = [t for _, t in notices]
        for text in selected:
            out.append((label, text))
    return out, sorted(set(without_text))


def crate_entries(source, target=TARGET):
    locked = ["--locked"] if (source / "Cargo.lock").is_file() else []
    tree = run(
        "cargo", "tree", "--offline", *locked,
        "-e", "normal,no-proc-macro", "--target", target,
        "--prefix", "none", "--format", "{p}",
        cwd=source,
    )
    needed = set()
    for line in tree.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith("v"):
            needed.add((parts[0], parts[1][1:]))

    meta = json.loads(run(
        "cargo", "metadata", "--offline", *locked,
        "--filter-platform", target, "--format-version", "1",
        cwd=source,
    ))
    workspace = set(meta.get("workspace_members", []))
    pkgs = [
        p for p in meta["packages"]
        if p["id"] not in workspace and (p["name"], p["version"]) in needed
    ]
    pkgs.sort(key=lambda p: (p["name"], p["version"]))

    out = []
    for pkg in pkgs:
        chosen = choose_licence(pkg.get("license"))
        files = find_licence_files(pkg, chosen)
        if not files:
            sys.exit(f"missing licence text for {pkg['name']} {pkg['version']}")
        url = pkg.get("repository") or pkg.get("homepage") or f"https://crates.io/crates/{pkg['name']}"
        lic_label = chosen or "unknown"
        label = f"{pkg['name']} {pkg['version']} ({lic_label}) - {url}"
        for f in files:
            out.append((label, normalise(read_utf8(f))))
    return out


def generate(out_path, source, target=TARGET):
    if target not in SUPPORTED_TARGETS:
        sys.exit(
            f"unsupported target {target!r}; expected one of {', '.join(SUPPORTED_TARGETS)}"
        )

    std_entries, without_text = rust_std_entries()
    groups = defaultdict(set)
    for label, text in crate_entries(source, target=target) + std_entries:
        groups[text].add(label)

    ordered = sorted(
        ((sorted(labels), text) for text, labels in groups.items()),
        key=lambda item: item[0][0],
    )

    sep = "=" * 72 + "\n"
    parts = [
        f"Third-party licences for Sandyard ({target})\n\n",
        RULE,
    ]
    for labels, text in ordered:
        parts.append("\n" + sep)
        parts.extend(f"{label}\n" for label in labels)
        parts.append(sep + "\n" + text)

    if without_text:
        parts.append("\n" + sep)
        parts.append("Rust names these parts of its standard library without a licence text\n")
        parts.append(sep + "\n")
        parts.extend(f"{label}\n" for label in without_text)

    out_path.write_text("".join(parts), encoding="utf-8")


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="packaging/licences.py",
        usage="python3 packaging/licences.py OUT [SOURCE] [--target TARGET]",
    )
    ap.add_argument("out", type=Path, help="Output THIRD-PARTY-LICENSES.txt path.")
    ap.add_argument("source", nargs="?", type=Path, default=None, help="Repository root.")
    ap.add_argument(
        "--target",
        choices=SUPPORTED_TARGETS,
        default=TARGET,
        help=f"Rust target triple (default: {TARGET}).",
    )
    args = ap.parse_args(argv)
    source = args.source.resolve() if args.source is not None else Path(__file__).resolve().parent.parent
    generate(args.out, source, target=args.target)


if __name__ == "__main__":
    main()
