#!/bin/sh
# Builds a release: one archive for 64-bit PCs and its checksum file.
#
#   sh packaging/archive.sh OUT              builds the programs, then packs them into OUT
#   sh packaging/archive.sh OUT --reproduce  uses the source ID and time of a published release
#   sh packaging/archive.sh OUT PROGRAMS     packs the programs that are in the folder PROGRAMS
#
# The same commit gives the same bytes, with the same Rust (rust-toolchain.toml), C compiler and C
# library, tar and gzip. Build a release on Ubuntu 24.04: programs built there also run on Arch
# and Ubuntu 26.04, and not the other way round.
set -eu
umask 022

case $# in
1 | 2) ;;
*)
    echo "Usage: sh packaging/archive.sh OUT [PROGRAMS | --reproduce]" >&2
    exit 2
    ;;
esac
source=$(cd "$(dirname "$0")/.." && pwd -P)
# Never take the commit or time from a caller's repository or an enclosing checkout.
unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE
if [ ! -e "$source/.git" ] && [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    echo "Set SOURCE_DATE_EPOCH when building without a Git checkout." >&2
    exit 1
fi
mkdir -p "$1"
out=$(cd "$1" && pwd -P)
programs=${2-}
if [ -z "$programs" ] || [ "$programs" = --reproduce ]; then
    # The folders of this computer must not be part of the programs.
    flags=$(printf -- '--remap-path-prefix=%s=.\037--remap-path-prefix=%s=cargo' \
        "$source" "${CARGO_HOME:-$HOME/.cargo}")
    # `sandyard --version` names the commit, because the number stays the same between two releases.
    # Only what the commit alone decides may stand there: the same length everywhere, no date, no
    # tag, and no word about files that Git does not know.
    commit=
    if [ -e "$source/.git" ]; then
        # Each Git call stands alone in its line, because only then does its failure end the build.
        commit=$(git -c maintenance.auto=false -c gc.auto=0 -C "$source" rev-parse --verify HEAD)
        commit=$(printf '%.12s' "$commit")
        changed=$(git -c maintenance.auto=false -c gc.auto=0 --no-optional-locks -C "$source" \
            status --porcelain --untracked-files=no)
        [ -z "$changed" ] || commit="$commit, changed"
    fi
    if [ "$programs" = --reproduce ]; then
        # Only the exact public tree that publish.py recorded can name the release's build.
        if [ -z "$commit" ] || [ -n "$changed" ]; then
            echo "Rebuilding a release needs a clean Git checkout." >&2
            exit 1
        fi
        tree=$(git -c maintenance.auto=false -c gc.auto=0 -C "$source" rev-parse 'HEAD^{tree}')
        record=$(git -c maintenance.auto=false -c gc.auto=0 -C "$source" log -1 --format=%b)
        if ! printf '%s' "$record" | grep -zxEq "Sandyard-source: [0-9a-f]{12} [0-9]+ $tree"; then
            echo "Check out the published release commit to reproduce its archive." >&2
            exit 1
        fi
        values=${record#Sandyard-source: }
        commit=${values%% *}
        SOURCE_DATE_EPOCH=${values#* }
        SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH% *}
    fi
    # cargo build --bins fetches only the programs. The licence list also needs the packages of the tests.
    (cd "$source" && cargo fetch --locked --target x86_64-unknown-linux-gnu)
    (cd "$source" && CARGO_ENCODED_RUSTFLAGS=$flags SANDYARD_COMMIT=$commit \
        cargo build --release --locked --bins --target-dir target/dist)
    programs=$source/target/dist/release
fi

stage=$(mktemp -d "$out/stage.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM

# The program says which nono and pixi it needs, and only there.
read_pin() {
    code=$(tr '\n' ' ' <"$1")
    version=$(printf '%s' "$code" |
        sed -n "s/.*const $2: &str = *\"\\([0-9.]*\\)\".*/\\1/p")
    sum=$(printf '%s' "$code" |
        sed -n "s/.*const $3: &str = *\"\\([0-9a-f]*\\)\".*/\\1/p")
    if [ -z "$version" ] || [ ${#sum} != 64 ]; then
        echo "Cannot read the version and checksum from $1." >&2
        exit 1
    fi
    printf '%s %s\n' "$version" "$sum"
}
read_pin "$source/src/nono.rs" NONO_REQUIRED_VERSION NONO_BINARY_SHA256 >"$stage/nono-needed"
read_pin "$source/src/conda.rs" PIXI_REQUIRED_VERSION PIXI_BINARY_SHA256 >"$stage/pixi-needed"
python3 "$source/packaging/licences.py" "$stage/THIRD-PARTY-LICENSES.txt" "$source"
cp -- "$source/LICENSE" "$source/README.md" "$programs/sandyard" "$programs/sandyard-wall" "$stage/"
chmod 644 "$stage/LICENSE" "$stage/README.md" "$stage/THIRD-PARTY-LICENSES.txt" "$stage/nono-needed" "$stage/pixi-needed"
chmod 755 "$stage/sandyard" "$stage/sandyard-wall"

# Ubuntu 24.04 has version 2.39 of the C library. A program names the versions that it needs.
newest=$(grep -aho 'GLIBC_2\.[0-9]*' "$stage/sandyard" "$stage/sandyard-wall" | sort -uV | tail -n 1)
if [ -z "$newest" ]; then
    echo "The programs name no version of the C library (GLIBC_...). Nothing was packed." >&2
    exit 1
fi
if [ "$(printf '%s\n' GLIBC_2.39 "$newest" | sort -V | tail -n 1)" != GLIBC_2.39 ]; then
    echo "The programs need $newest, and Ubuntu 24.04 has GLIBC_2.39. Nothing was packed." >&2
    exit 1
fi

# Sorted names, the time of the commit, owner 0, and no name or time in the gzip header.
time=${SOURCE_DATE_EPOCH:-$(git -c maintenance.auto=false -c gc.auto=0 -C "$source" log -1 --format=%ct)}
(cd "$stage" && tar --format=gnu --owner=0 --group=0 --numeric-owner --mtime="@$time" \
    -cf archive.tar LICENSE README.md THIRD-PARTY-LICENSES.txt nono-needed pixi-needed sandyard sandyard-wall)
name=sandyard-x86_64-linux.tar.gz
gzip -n -9 <"$stage/archive.tar" >"$stage/$name"
(cd "$stage" && sha256sum "$name" >"$name.sha256")
mv -- "$stage/$name" "$stage/$name.sha256" "$out/"
echo "$out/$name"
