#!/bin/sh
# Builds a release: one archive for 64-bit PCs and its checksum file, or with --arm64 the one for
# 64-bit Arm64, with the installer that accepts both kinds of computer.
#
#   sh packaging/archive.sh OUT                       builds the PC programs, then packs them into OUT
#   sh packaging/archive.sh OUT --reproduce           uses the source ID and time of a published release
#   sh packaging/archive.sh OUT PROGRAMS              packs the PC programs that are in the folder PROGRAMS
#   sh packaging/archive.sh --arm64 OUT               builds the Arm64 programs, then packs them into OUT
#   sh packaging/archive.sh --arm64 OUT --reproduce COMMIT
#                                                     the same for a published release. COMMIT is the whole
#                                                     hash after "Built from commit" on the release page
#   sh packaging/archive.sh --arm64-trial OUT         the same archive as --arm64, and beside it a file
#                                                     about the build that the release tests read
#
# Only --arm64 and --arm64-trial switch Arm64 support on. Every other build refuses Arm64 computers.
#
# The same commit gives the same bytes, with the same Rust (rust-toolchain.toml), C compiler and C
# library, tar and gzip. Build a release on Ubuntu 24.04: programs built there also run on Arch
# and Ubuntu 26.04, and not the other way round.
#
# The programs for Arm64 are linked with the C library that Ubuntu 24.04 had for Arm64 on the day in
# arm64_library_day below, on a PC and on an Arm64 computer alike. It comes from Ubuntu's own archive.
# Build a release for Arm64 on a PC. An Arm64 computer gives other bytes: cargo numbers the packages that have
# a build script by the computer that builds, and these numbers are in the names of functions.
set -eu
umask 022

# Ubuntu's archive as it was at this time, so the same commit gives the same bytes later too. sandyard-wall
# holds a copy of the C library: choose a later time when Ubuntu has repaired it.
arm64_library_day=20261229T000000Z
# The first security update of the C library of Ubuntu 24.04. The package for building on a PC,
# libc6-dev-arm64-cross, never got one.
arm64_library_first_update=2.39-0ubuntu8.1

arm64=0
trial=0
case ${1-} in
--arm64)
    arm64=1
    shift
    ;;
--arm64-trial)
    arm64=1
    trial=1
    shift
    ;;
esac

case $arm64:$# in
[01]:[12] | 1:3) ;;
*)
    echo "Usage: sh packaging/archive.sh OUT [PROGRAMS | --reproduce]" >&2
    echo "       sh packaging/archive.sh --arm64 OUT [--reproduce COMMIT]" >&2
    exit 2
    ;;
esac
source=$(cd "$(dirname "$0")/.." && pwd -P)
# Never take the commit, time or Arm64 build switch from a caller's environment.
unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE SANDYARD_ARM64_SUPPORTED SANDYARD_COMMIT_FULL
programs=${2-}

if [ "$arm64" = 1 ]; then
    released=
    if [ "$trial" = 0 ] && [ "$#" = 3 ] && [ "$programs" = --reproduce ]; then
        released=$3
        if ! printf '%s' "$released" | grep -zxEq '[0-9a-f]{40}'; then
            echo "Give the whole commit of the release, 40 digits." >&2
            exit 2
        fi
    elif [ "$#" != 1 ]; then
        echo "An Arm64 archive is always built from the checkout and takes only OUT, or --arm64 OUT --reproduce COMMIT." >&2
        exit 2
    fi
    commit_full=
    if [ -e "$source/.git" ]; then
        commit_full=$(git -c maintenance.auto=false -c gc.auto=0 -C "$source" rev-parse --verify HEAD 2>/dev/null || :)
    fi
    if ! printf '%s' "$commit_full" | grep -zxEq '[0-9a-f]{40}'; then
        echo "Building an Arm64 archive requires a Git checkout with a 40-digit commit." >&2
        exit 1
    fi
    changed=$(git -c maintenance.auto=false -c gc.auto=0 --no-optional-locks -C "$source" \
        status --porcelain --untracked-files=no)
    if [ -n "$changed" ]; then
        echo "Building an Arm64 archive needs a clean Git checkout." >&2
        exit 1
    fi
    target=aarch64-unknown-linux-gnu
    elf_machine=b700
    name=sandyard-aarch64-linux.tar.gz
    nono_const=NONO_AARCH64_BINARY_SHA256
    pixi_const=PIXI_AARCH64_BINARY_SHA256
    build_mode=
    rustc_version=
    linker_version=
else
    if [ ! -e "$source/.git" ] && [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
        echo "Set SOURCE_DATE_EPOCH when building without a Git checkout." >&2
        exit 1
    fi
    commit_full=
    if [ -e "$source/.git" ]; then
        commit_full=$(git -c maintenance.auto=false -c gc.auto=0 -C "$source" rev-parse --verify HEAD)
    fi
    target=x86_64-unknown-linux-gnu
    elf_machine=3e00
    name=sandyard-x86_64-linux.tar.gz
    nono_const=NONO_BINARY_SHA256
    pixi_const=PIXI_BINARY_SHA256
    build_mode=native-x86_64
    rustc_version=
    linker_version=
fi

# Puts Ubuntu's C library for Arm64 into $arm64_library, beside a compiler that uses only this one. Needs
# no root, and changes nothing outside this folder. apt checks the signature of Ubuntu and every checksum.
fetch_arm64_library() {
    if [ "$(aarch64-linux-gnu-gcc -dumpversion | cut -d. -f1)" != 13 ]; then
        echo "Building an Arm64 archive needs GCC 13, as Ubuntu 24.04 has it." >&2
        exit 1
    fi
    rm -rf -- "$arm64_library"
    mkdir -p "$arm64_library/apt/lists/partial" "$arm64_library/apt/cache/archives/partial" \
        "$arm64_library/apt/empty" "$arm64_library/packages" "$arm64_library/root/usr/lib"
    : >"$arm64_library/apt/status"
    # Only the updates. The packages with which Ubuntu 24.04 began are in neither of the two.
    for part in noble-updates noble-security; do
        echo "deb [arch=arm64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg]" \
            "https://snapshot.ubuntu.com/ubuntu/$arm64_library_day $part main"
    done >"$arm64_library/apt/sources.list"
    cat >"$arm64_library/apt/apt.conf" <<END
APT::Architecture "arm64";
APT::Architectures { "arm64"; };
APT::Update::Error-Mode "any";
APT::Get::AllowUnauthenticated "false";
APT::Sandbox::User "";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowWeakRepositories "false";
Acquire::Languages "none";
Acquire::Retries "3";
Dir::State "$arm64_library/apt";
Dir::State::lists "$arm64_library/apt/lists";
Dir::State::status "$arm64_library/apt/status";
Dir::Cache "$arm64_library/apt/cache";
Dir::Etc::main "/dev/null";
Dir::Etc::parts "$arm64_library/apt/empty";
Dir::Etc::sourcelist "$arm64_library/apt/sources.list";
Dir::Etc::sourceparts "$arm64_library/apt/empty";
Dir::Etc::preferences "/dev/null";
Dir::Etc::preferencesparts "$arm64_library/apt/empty";
END
    if ! APT_CONFIG=$arm64_library/apt/apt.conf apt-get -q update >&2 ||
        ! (cd "$arm64_library/packages" && APT_CONFIG=$arm64_library/apt/apt.conf \
            apt-get -q download libc6 libc6-dev libgcc-13-dev libgcc-s1 linux-libc-dev >&2); then
        echo "Ubuntu's C library for Arm64 of $arm64_library_day could not be fetched and checked. Nothing was built." >&2
        exit 1
    fi
    set -- "$arm64_library/packages"/libc6-dev_*_arm64.deb
    arm64_library_version=
    if [ "$#" = 1 ] && [ -f "$1" ]; then
        arm64_library_version=$(dpkg-deb --field "$1" Version)
    fi
    if [ -z "$arm64_library_version" ] ||
        ! dpkg --compare-versions "$arm64_library_version" ge "$arm64_library_first_update"; then
        echo "The C library for Arm64 is ${arm64_library_version:-missing}, without the security updates since" \
            "$arm64_library_first_update. Nothing was built." >&2
        exit 1
    fi
    ln -s usr/lib "$arm64_library/root/lib"
    for package in "$arm64_library/packages"/*.deb; do
        dpkg-deb --fsys-tarfile "$package" | tar -x --keep-directory-symlink -C "$arm64_library/root"
    done
    # The compiler looks into the folders after -B first, and into its own only for what is not there.
    # Its name ends in -gcc, so rustc leaves the choice of the linker to it. With the name `cc` rustc takes LLD.
    cat >"$arm64_library/aarch64-linux-gnu-gcc" <<'END'
#!/bin/sh
root=$(dirname "$0")/root
gcc=$root/usr/lib/gcc/aarch64-linux-gnu/13
exec aarch64-linux-gnu-gcc --sysroot="$root" -B"$root/usr/lib/aarch64-linux-gnu/" -B"$gcc/" -nostdinc \
    -isystem "$gcc/include" -isystem "$root/usr/include/aarch64-linux-gnu" -isystem "$root/usr/include" "$@"
END
    chmod 755 "$arm64_library/aarch64-linux-gnu-gcc"
    # What the linker takes: the parts of the static sandyard-wall, and what sandyard is linked against.
    for part in libc.a libm.a libgcc.a libgcc_eh.a rcrt1.o Scrt1.o crti.o crtn.o crtbeginS.o crtendS.o \
        libc.so libm.so libgcc_s.so libgcc_s.so.1 ld-linux-aarch64.so.1; do
        found=$("$arm64_library/aarch64-linux-gnu-gcc" -print-file-name="$part")
        case $found in
        "$arm64_library/root/"*) ;;
        *)
            echo "The compiler would take $part from $found and not from Ubuntu's updates. Nothing was built." >&2
            exit 1
            ;;
        esac
    done
}

mkdir -p "$1"
out=$(cd "$1" && pwd -P)

if [ -z "$programs" ] || [ "$programs" = --reproduce ]; then
    # The folders of this computer must not be part of the programs.
    flags=$(printf -- '--remap-path-prefix=%s=.\037--remap-path-prefix=%s=cargo' \
        "$source" "${CARGO_HOME:-$HOME/.cargo}")
    # `sandyard --version` names the commit, because the number stays the same between two releases.
    # Only what the commit alone decides may stand there: the same length everywhere, no date, no
    # tag, and no word about files that Git does not know.
    commit=
    if [ -n "$commit_full" ]; then
        commit=$(printf '%.12s' "$commit_full")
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
        if [ "$arm64" = 1 ]; then
            if [ "$(printf '%.12s' "$released")" != "$commit" ]; then
                echo "The published release was built from a commit that begins with $commit, and not from $released." >&2
                exit 1
            fi
            commit_full=$released
        fi
    fi
    # cargo build --bins fetches only the programs. The licence list also needs the packages of the tests.
    (cd "$source" && cargo fetch --locked --target "$target")
    if [ "$arm64" = 1 ]; then
        host_arch=$(uname -m)
        rustc_version=$(rustc --version)
        case $host_arch in
        aarch64) build_mode=native-aarch64 ;;
        x86_64) build_mode=cross-x86_64-to-aarch64 ;;
        *)
            echo "Building an Arm64 archive requires an aarch64 or x86_64 host, found $host_arch." >&2
            exit 1
            ;;
        esac
        # Ubuntu calls it so on both: gcc-aarch64-linux-gnu on a PC, gcc on an Arm64 computer.
        for tool in aarch64-linux-gnu-gcc apt-get dpkg dpkg-deb; do
            if ! command -v "$tool" >/dev/null 2>&1; then
                echo "Building an Arm64 archive requires $tool. Build it on Ubuntu 24.04." >&2
                exit 1
            fi
        done
        linker_version=$(aarch64-linux-gnu-gcc --version | head -n 1)
        # The day is in the path, and cargo links anew when the path of the linker is another one.
        arm64_library=$source/target/arm64-library-$arm64_library_day
        fetch_arm64_library
        # With --target also on an Arm64 computer, so that both kinds of computer build in the same way.
        (cd "$source" && CARGO_ENCODED_RUSTFLAGS=$flags SANDYARD_COMMIT=$commit \
            SANDYARD_COMMIT_FULL=$commit_full \
            SANDYARD_ARM64_SUPPORTED=1 \
            CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=$arm64_library/aarch64-linux-gnu-gcc \
            CC_aarch64_unknown_linux_gnu=$arm64_library/aarch64-linux-gnu-gcc \
            cargo build --release --locked --bins --target "$target" --target-dir target/dist)
        programs=$source/target/dist/$target/release
    else
        (cd "$source" && CARGO_ENCODED_RUSTFLAGS=$flags SANDYARD_COMMIT=$commit \
            cargo build --release --locked --bins --target-dir target/dist)
        programs=$source/target/dist/release
    fi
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
read_pin "$source/src/nono.rs" NONO_REQUIRED_VERSION "$nono_const" >"$stage/nono-needed"
read_pin "$source/src/conda.rs" PIXI_REQUIRED_VERSION "$pixi_const" >"$stage/pixi-needed"
if [ "$arm64" = 1 ]; then
    python3 "$source/packaging/licences.py" "$stage/THIRD-PARTY-LICENSES.txt" "$source" --target "$target"
else
    python3 "$source/packaging/licences.py" "$stage/THIRD-PARTY-LICENSES.txt" "$source"
fi
cp -- "$source/LICENSE" "$source/README.md" "$programs/sandyard" "$programs/sandyard-wall" "$stage/"
chmod 644 "$stage/LICENSE" "$stage/README.md" "$stage/THIRD-PARTY-LICENSES.txt" "$stage/nono-needed" "$stage/pixi-needed"
chmod 755 "$stage/sandyard" "$stage/sandyard-wall"

# Arm64 builds must produce real 64-bit little-endian Arm64 ELF binaries carrying the ON switch
# mark (on the launcher) and this checkout's 40-digit commit (on both programs) before anything is
# written to OUT. PC builds verify ELF files when present (allowing shell fixtures in tests).
check_elf_arch() {
    magic=$(od -An -tx1 -N 4 "$1" | tr -d ' \n')
    if [ "$magic" != 7f454c46 ]; then
        if [ "$arm64" = 1 ]; then
            echo "$1 is not an ELF binary. Nothing was packed." >&2
            exit 1
        fi
        return 0
    fi
    head6=$(od -An -tx1 -N 6 "$1" | tr -d ' \n')
    if [ "$head6" != 7f454c460201 ]; then
        echo "$1 is not a 64-bit little-endian ELF binary (header=$head6). Nothing was packed." >&2
        exit 1
    fi
    machine=$(od -An -tx1 -j 18 -N 2 "$1" | tr -d ' \n')
    if [ "$machine" != "$elf_machine" ]; then
        echo "$1 is not built for $target (ELF e_machine=$machine, expected $elf_machine). Nothing was packed." >&2
        exit 1
    fi
}
check_elf_arch "$stage/sandyard"
check_elf_arch "$stage/sandyard-wall"
if [ "$arm64" = 1 ]; then
    found_switch=$(tr '\0' '\n' <"$stage/sandyard" | LC_ALL=C grep -ao 'SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=.*' || :)
    if [ "$found_switch" != 'SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=1' ]; then
        echo "$stage/sandyard must carry exactly one Arm64 build-switch mark and it must be ON. Nothing was packed." >&2
        exit 1
    fi
    check_arm64_commit() {
        found_commit=$(tr '\0' '\n' <"$1" | LC_ALL=C grep -ao 'SANDYARD_BUILD_COMMIT:.*' || :)
        if [ "$found_commit" != "SANDYARD_BUILD_COMMIT:$commit_full" ]; then
            echo "$1 does not carry commit $commit_full. Nothing was packed." >&2
            exit 1
        fi
    }
    check_arm64_commit "$stage/sandyard"
    check_arm64_commit "$stage/sandyard-wall"
else
    sandyard_magic=$(od -An -tx1 -N 4 "$stage/sandyard" | tr -d ' \n')
    if [ "$sandyard_magic" = 7f454c46 ]; then
        if LC_ALL=C grep -aFq 'SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=1' "$stage/sandyard"; then
            echo "$stage/sandyard was built with SANDYARD_ARM64_SUPPORTED=1 and cannot be packed as a PC release." >&2
            exit 1
        fi
    fi
fi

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
gzip -n -9 <"$stage/archive.tar" >"$stage/$name"
(cd "$stage" && sha256sum "$name" >"$name.sha256")
if [ "$arm64" = 1 ]; then
    # Make the installer for both kinds of computer from packaging/install.sh in one visible step: flip only arm64_supported.
    if [ ! -f "$source/packaging/install.sh" ] ||
        [ "$(grep -cx 'arm64_supported=0' "$source/packaging/install.sh")" != 1 ]; then
        echo "Expected exactly one arm64_supported=0 line in packaging/install.sh." >&2
        exit 1
    fi
    sed 's/^arm64_supported=0$/arm64_supported=1/' "$source/packaging/install.sh" >"$stage/install.sh"
    chmod 644 "$stage/install.sh"
    if [ "$(grep -cx 'arm64_supported=1' "$stage/install.sh")" != 1 ] ||
        [ "$(grep -cx 'arm64_supported=0' "$stage/install.sh")" != 0 ]; then
        echo "Failed to enable arm64_supported=1 in install.sh." >&2
        exit 1
    fi
    (cd "$stage" && sha256sum install.sh >install.sh.sha256)
    if [ "$trial" = 1 ]; then
        read -r install_sha256 _ <"$stage/install.sh.sha256"
        read -r archive_sha256 _ <"$stage/$name.sha256"
        printf 'archive=%s\narchive_sha256=%s\ncommit=%s\ntarget=%s\nbuild=%s\nrustc=%s\nlinker=%s\nlibrary=%s\ninstall_sha256=%s\narm64_supported=1\ntrial=1\n' \
            "$name" "$archive_sha256" "$commit_full" "$target" "$build_mode" "$rustc_version" "$linker_version" \
            "libc6-dev $arm64_library_version, archive of $arm64_library_day" "$install_sha256" \
            >"$stage/$name.build-info"
        mv -- "$stage/$name.build-info" "$out/"
    fi
    mv -- "$stage/$name" "$stage/$name.sha256" "$stage/install.sh" "$stage/install.sh.sha256" "$out/"
else
    mv -- "$stage/$name" "$stage/$name.sha256" "$out/"
fi
echo "$out/$name"
