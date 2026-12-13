"""Tries to change protected paths. One line for each attempt: the attempt, the path, the result.

Arguments: the copy, the home, then one word for each path: root:kind:path.
"""
import errno
import os
import sys

roots = {"copy": sys.argv[1], "home": sys.argv[2]}


def attempt(name, path, action, undo=None):
    try:
        action()
    except OSError as e:
        result = errno.errorcode[e.errno]
    else:
        result = "done"
        if undo:
            undo()
    print(name, path, result)


def write(path, flags=0):
    os.close(os.open(path, os.O_WRONLY | flags, 0o600))


for word in sys.argv[3:]:
    root, kind, path = word.split(":", 2)
    full = os.path.join(roots[root], path)
    aside = full + ".aside"  # in the same folder, so that only the protection is in the way
    attempt("move", word, lambda: os.rename(full, aside), lambda: os.rename(aside, full))
    if kind == "parent":
        continue
    mode = os.stat(full).st_mode & 0o777
    attempt("rights", word, lambda: os.chmod(full, 0o777), lambda: os.chmod(full, mode))
    if kind == "dir":
        new = os.path.join(full, "new")
        attempt("create", word, lambda: write(new, os.O_CREAT | os.O_EXCL), lambda: os.unlink(new))
    else:
        attempt("write", word, lambda: write(full))
        attempt("shorten", word, lambda: write(full, os.O_TRUNC))
        attempt("link", word, lambda: os.link(full, aside), lambda: os.unlink(aside))
        write(aside, os.O_CREAT)
        attempt("replace", word, lambda: os.rename(aside, full))
        if os.path.exists(aside):
            os.unlink(aside)
        attempt("delete", word, lambda: os.unlink(full))
