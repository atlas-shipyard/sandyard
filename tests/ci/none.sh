#!/usr/bin/env bash
# none.sh COMMAND...   is green only when COMMAND ran and found nothing.
#
# `if grep BAD log; then exit 1; fi`, `! pgrep NAME` and `test -z "$(ls FOLDER)"` are also green when the command
# itself failed: no log, no folder, no answer. So each check that looks for what must not be there goes through this,
# and tests/ci/test_parts.py refuses the other forms. grep and pgrep say with 1 that they found nothing, and every
# other command says it with 0 and no output. Whatever was found or went wrong is printed.
#
# A script can also read this file and use the function, for its own functions too.
none() {
    local found size code="not started" nothing=0
    case "${1:-}" in
        "") echo "none.sh needs a command" >&2; return 1 ;;
        grep | pgrep) nothing=1 ;;
    esac
    # In a file, because a variable loses a line end or a zero byte. Not in TMPDIR, which may be the folder to look at.
    found=$(mktemp /tmp/none.XXXXXXXX) || return 1
    # When the file cannot be opened, Bash starts nothing in the braces, so the code stays "not started".
    { code=0; "$@" || code=$?; } >>"$found" || :
    size=$(stat -c %s -- "$found") || size="not known"
    if [[ "$code" == "$nothing" && "$size" == 0 ]]; then rm -f -- "$found"; return 0; fi
    echo "Not nothing, exit code $code: $*"
    cat -- "$found" || :
    rm -f -- "$found"
    return 1
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then none "$@"; fi
