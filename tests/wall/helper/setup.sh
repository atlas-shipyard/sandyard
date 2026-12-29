#!/bin/bash
# Builds, installs, and removes the test-only outer-wall helper on Ubuntu 24.04 and 26.04.
# Only on a throwaway machine: it uses sudo and changes /usr/lib and /etc/apparmor.d.
# This helper is for tests only and is never installed for a user.
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$dir/../../.." && pwd)"
dest=/usr/lib/sandyard-test-wall
active=/etc/apparmor.d/sandyard-test-wall

case "${1-}" in
    add)
        mkdir -p "$root/target/test-wall"
        gcc -static -Wall -Werror -O2 "$dir/door.c" -o "$root/target/test-wall/door"
        sudo install -d -o root -g root -m755 "$dest" "$dest/root"
        sudo install -o root -g root -m755 "$root/target/test-wall/door" "$root/target/nono/nono" "$dest"
        for name in dev etc home proc root run tmp usr var work; do
            sudo mkdir -p "$dest/root/$name"
        done
        for name in bin lib lib64 sbin; do
            sudo ln -sfn "usr/$name" "$dest/root/$name"
        done
        sudo chmod -R go-w "$dest/root"
        sudo install -o root -g root -m644 "${2:-$dir/rule}" "$active"
        sudo apparmor_parser -r "$active"
        ;;
    remove)
        if [[ -e $active ]]; then sudo apparmor_parser -R "$active"; fi
        sudo rm -rf "$dest" "$active"
        ;;
    *)
        echo "usage: $0 add [rule] | remove" >&2
        exit 2
        ;;
esac
