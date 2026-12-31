#!/bin/sh
# Builds a release: one archive for 64-bit PCs and its checksum file, or with --arm64 the one for
# 64-bit Arm64, with the installer that accepts both kinds of computer.
#
#   sh packaging/archive.sh OUT                       builds the PC programs, then packs them into OUT
#   sh packaging/archive.sh OUT --reproduce           the same, only from the commit of a release
#   sh packaging/archive.sh OUT PROGRAMS              packs the PC programs that are in the folder PROGRAMS
#   sh packaging/archive.sh --arm64 OUT               builds the Arm64 programs, then packs them into OUT
#   sh packaging/archive.sh --arm64 OUT --reproduce   the same, only from the commit of a release
#   sh packaging/archive.sh --arm64-trial OUT         the same archive as --arm64, and beside it a file
#                                                     about the build that the release tests read
#   sh packaging/archive.sh --source [COMMIT]         prints the checksum of what COMMIT (HEAD) is built from
#
# Only --arm64 and --arm64-trial switch Arm64 support on. Every other build refuses Arm64 computers.
#
# Only the files in packaging/program-files.txt are copied, and only the copy is built and packed. They
# alone decide the bytes, with the same Rust (rust-toolchain.toml), C compiler and C library, tar and gzip.
# No setting of the caller or of this computer reaches cargo or a compiler, except those in `clean` below.
# So two commits with the same files there give the same archive. Build a release on Ubuntu 24.04:
# programs built there also run on Arch and Ubuntu 26.04, and not the other way round.
#
# The programs for Arm64 are linked with the C library that Ubuntu 24.04 had for Arm64 on the day in
# arm64_library_day below, on a PC and on an Arm64 computer alike. It comes from Ubuntu's own archive.
# Build a release for Arm64 on a PC. An Arm64 computer gives other bytes: cargo numbers the packages that have
# a build script by the computer that builds, and these numbers are in the names of functions.
set -eu
umask 022

# Ubuntu's archive as it was at this time, so the same files give the same bytes later too. sandyard-wall
# holds a copy of the C library: choose a later time when Ubuntu has repaired it.
arm64_library_day=20261229T000000Z
# The first security update of the C library of Ubuntu 24.04. The package for building on a PC,
# libc6-dev-arm64-cross, never got one.
arm64_library_first_update=2.39-0ubuntu8.1

# The time of every file in the archive, 1 January 2026. The time of a commit would change the bytes.
time=1767225600

arm64=0
trial=0
only_source=0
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
--source)
    only_source=1
    shift
    ;;
esac

case $only_source$arm64:$# in
0[01]:[12] | 10:[01]) ;;
*)
    echo "Usage: sh packaging/archive.sh OUT [PROGRAMS | --reproduce]" >&2
    echo "       sh packaging/archive.sh --arm64 OUT [--reproduce]" >&2
    echo "       sh packaging/archive.sh --source [COMMIT]" >&2
    exit 2
    ;;
esac
source=$(cd "$(dirname "$0")/.." && pwd -P)
# Never take the source, time, archiver options or Arm64 build switch from a caller's environment.
unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE TAR_OPTIONS GZIP SANDYARD_ARM64_SUPPORTED SANDYARD_SOURCE SANDYARD_SOURCE_FULL
SOURCE_DATE_EPOCH=$time
export SOURCE_DATE_EPOCH

git_here() {
    git -c maintenance.auto=false -c gc.auto=0 -c core.autocrlf=false --no-optional-locks --literal-pathspecs -C "$source" "$@"
}

# Starts a command with only these settings of the caller: where the tools and their downloads are, how to
# reach the network, and how many jobs run at once. Every other one could change the programs. Settings that
# the build itself needs stand before the command.
clean() (
    for name in HOME TMPDIR CARGO_HOME RUSTUP_HOME CARGO_BUILD_JOBS CARGO_NET_OFFLINE CARGO_HTTP_CAINFO \
        SSL_CERT_FILE SSL_CERT_DIR HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy; do
        eval "value=\${$name-}"
        [ -z "$value" ] || set -- "$name=$value" "$@"
    done
    exec env -i PATH="$PATH" LC_ALL=C SOURCE_DATE_EPOCH="$time" "$@"
)

# Whether grep ran and found nothing. It says that with 1, and an error with 2.
none() {
    code=0
    LC_ALL=C grep "$@" >/dev/null || code=$?
    [ "$code" = 1 ]
}

# The names in a program-files.txt. They go unquoted into commands, so no other characters are allowed.
read_list() {
    list=$(grep -v -e '^#' -e '^$' "$1") || list=
    if [ -z "$list" ] || ! printf '%s\n' "$list" | none -Ev '^[A-Za-z0-9_][A-Za-z0-9._/-]*$' ||
        ! printf '%s\n' "$list" | none -E '(^|/)\.\.?(/|$)|//|/$'; then
        echo "Cannot read the names in packaging/program-files.txt." >&2
        exit 1
    fi
}

# Sets digest: the first 40 digits of the SHA-256 of what Git says about the files of $1. Mode, checksum and
# name of each, in Git's order, so every clone gives the same. $2 is an empty folder for its own files.
read_digest() {
    if ! git_here cat-file blob "$1:packaging/program-files.txt" >"$2/list"; then
        echo "$1 has no packaging/program-files.txt, so nothing says what it is built from." >&2
        exit 1
    fi
    read_list "$2/list"
    for file in $list; do
        if ! git_here cat-file -e "$1:$file" 2>/dev/null; then
            echo "packaging/program-files.txt names $file, and $1 does not have it." >&2
            exit 1
        fi
    done
    # shellcheck disable=SC2086 # read_list lets no space and no pattern through.
    git_here ls-tree -r -z --full-tree "$1" -- $list >"$2/entries"
    tr '\0' '\n' <"$2/entries" >"$2/lines"
    if ! none -Ev '^100(644|755) blob ' "$2/lines"; then
        echo "packaging/program-files.txt names a link or a submodule." >&2
        exit 1
    fi
    digest=$(sha256sum <"$2/entries" | cut -c1-40)
}

if [ "$only_source" = 1 ]; then
    commit=$(git_here rev-parse --verify --end-of-options "${1:-HEAD}^{commit}")
    small=$(mktemp -d)
    trap 'rm -rf -- "$small"' EXIT
    read_digest "$commit" "$small"
    printf '%s\n' "$digest"
    exit
fi
programs=${2-}

commit_full=
if [ -e "$source/.git" ]; then
    commit_full=$(git_here rev-parse --verify HEAD)
fi
if [ "$arm64" = 1 ]; then
    if [ "$#" = 2 ] && { [ "$trial" = 1 ] || [ "$programs" != --reproduce ]; }; then
        echo "An Arm64 archive is always built from the checkout and takes only OUT, or --arm64 OUT --reproduce." >&2
        exit 2
    fi
    if [ -z "$commit_full" ]; then
        echo "Building an Arm64 archive requires a Git checkout." >&2
        exit 1
    fi
    changed=$(git_here status --porcelain --untracked-files=no)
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
    if [ "$(clean aarch64-linux-gnu-gcc -dumpversion | cut -d. -f1)" != 13 ]; then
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
        found=$(clean "$arm64_library/aarch64-linux-gnu-gcc" -print-file-name="$part")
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
stage=$(mktemp -d "$out/stage.XXXXXXXX")
tree=
trap 'rm -rf -- "$stage" ${tree:+"$tree"}' EXIT
trap 'exit 1' HUP INT TERM

if [ -z "$programs" ] || [ "$programs" = --reproduce ]; then
    # Always the same folder, because its name is in the flags, and with other flags cargo builds everything again.
    mkdir -p "$source/target"
    exec 9>"$source/target/dist-source.lock"
    flock 9
    tree=$source/target/dist-source
    rm -rf -- "$tree"
else
    tree=$stage/source
fi
mkdir "$tree" "$stage/look"

# Fills $tree, the copy that is built and packed, with the files of program-files.txt and nothing else.
# `sandyard --version` names these files, because the number stays the same between two releases. Only what
# they alone decide may stand there: the same length everywhere, no date, no tag, and no word about files
# that Git does not know.
digest=
says=
if [ -n "$commit_full" ]; then
    read_digest "$commit_full" "$stage/look"
    says=$(printf '%.12s' "$digest")
    # shellcheck disable=SC2086 # read_list lets no space and no pattern through.
    changed=$(git_here status --porcelain --untracked-files=no -- $list)
    if [ -z "$changed" ]; then
        # shellcheck disable=SC2086
        git_here archive --format=tar "$commit_full" -- $list >"$stage/look/source.tar"
    else
        says="$says, changed"
        read_list "$source/packaging/program-files.txt"
        # shellcheck disable=SC2086
        git_here ls-files -z -- $list >"$stage/look/names"
        if ! tar -C "$source" --null --verbatim-files-from -T "$stage/look/names" -cf "$stage/look/source.tar"; then
            echo "A file of packaging/program-files.txt is gone. Remove its name there and the file in Git, or bring it back." >&2
            exit 1
        fi
    fi
else
    read_list "$source/packaging/program-files.txt"
    # shellcheck disable=SC2086
    tar -C "$source" -cf "$stage/look/source.tar" -- $list
fi
# With the time of now, or cargo would take changed files for the ones it has built.
tar -x -m -f "$stage/look/source.tar" -C "$tree"
if [ -n "$says" ] && [ -z "$changed" ]; then
    # Settings of Git on this computer can change files on their way out. Then the checksum would name others.
    # Whole paths: Git counts others from the top of the repository, and not from this folder.
    find "$tree" -type f | LC_ALL=C sort >"$stage/look/names"
    git_here hash-object --no-filters --stdin-paths <"$stage/look/names" >"$stage/look/found"
    tr '\0' '\n' <"$stage/look/entries" | cut -d' ' -f3 | cut -f1 >"$stage/look/wanted"
    if ! cmp -s "$stage/look/wanted" "$stage/look/found"; then
        echo "The files that Git gives out are not those of the commit. Look at its attributes and filters." >&2
        exit 1
    fi
fi
rm -rf -- "$stage/look"
for file in $list; do
    if [ ! -e "$tree/$file" ]; then
        echo "packaging/program-files.txt names $file, and it is not there." >&2
        exit 1
    fi
done

# cargo takes settings from its own folder and from every folder above the copy. They can change the programs,
# and no checksum names them.
refuse_settings() {
    for file in "$1/config" "$1/config.toml"; do
        if [ -e "$file" ] || [ -L "$file" ]; then
            echo "cargo would read $file, which is no part of the source. Move it away. Nothing was built." >&2
            exit 1
        fi
    done
}

if [ -z "$programs" ] || [ "$programs" = --reproduce ]; then
    folder=$tree
    while [ "$folder" != / ]; do
        folder=$(dirname "$folder")
        refuse_settings "${folder%/}/.cargo"
    done
    refuse_settings "${CARGO_HOME:-$HOME/.cargo}"
    # The folders of this computer must not be part of the programs.
    flags=$(printf -- '--remap-path-prefix=%s=.\037--remap-path-prefix=%s=.\037--remap-path-prefix=%s=cargo' \
        "$source" "$tree" "${CARGO_HOME:-$HOME/.cargo}")
    if [ "$programs" = --reproduce ]; then
        # Only from the commit of a release, and never from a later one with other pages beside the same program.
        if [ -n "$commit_full" ]; then
            changed=$(git_here status --porcelain --untracked-files=no)
        fi
        if [ -z "$commit_full" ] || [ -n "$changed" ]; then
            echo "Rebuilding a release needs a clean Git checkout." >&2
            exit 1
        fi
        message=$(git_here log -1 --format=%B)
        record=$(printf '%s\n' "$message" | tr '[:upper:]' '[:lower:]' | sed -n '/^[[:space:]]*sandyard-source/p')
        if [ -n "$record" ]; then
            # Up to 0.7.0 the commit of a release records its source and all its files. No tag stands for a wrong record.
            public=$(git_here rev-parse 'HEAD^{tree}')
            if ! git_here log -1 --format=%b |
                grep -xEq "Sandyard-source: [0-9a-f]{12} $digest $public"; then
                echo "Check out the published release commit to reproduce its archive." >&2
                exit 1
            fi
        else
            # Later ones are ordinary commits, and the tag of their own version leads to them.
            version=$(git_here show HEAD:./Cargo.toml |
                sed -n '/^\[package\]/,/^\[/s/^version = "\(.*\)"$/\1/p')
            case $version in
            '' | *[!0-9.]*)
                echo "This commit has the version ${version:-unknown}, which is no release. Check out the tag of a release." >&2
                exit 1
                ;;
            esac
            if [ "$(git_here rev-parse --verify --quiet "refs/tags/v$version^{commit}")" != "$commit_full" ]; then
                echo "The tag v$version does not lead to this commit. Fetch the tags and check out v$version, as docs/install.md says." >&2
                exit 1
            fi
        fi
    fi
    # cargo build --bins fetches only the programs. The licence list also needs the packages of the tests.
    (cd "$tree" && clean cargo fetch --locked --target "$target")
    if [ "$arm64" = 1 ]; then
        host_arch=$(uname -m)
        rustc_version=$(cd "$tree" && clean rustc --version)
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
        linker_version=$(clean aarch64-linux-gnu-gcc --version | head -n 1)
        # The day is in the path, and cargo links anew when the path of the linker is another one.
        arm64_library=$source/target/arm64-library-$arm64_library_day
        fetch_arm64_library
        # With --target also on an Arm64 computer, so that both kinds of computer build in the same way.
        (cd "$tree" && clean CARGO_ENCODED_RUSTFLAGS="$flags" SANDYARD_SOURCE="$says" \
            SANDYARD_SOURCE_FULL="$digest" \
            SANDYARD_ARM64_SUPPORTED=1 \
            CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$arm64_library/aarch64-linux-gnu-gcc" \
            CC_aarch64_unknown_linux_gnu="$arm64_library/aarch64-linux-gnu-gcc" \
            cargo build --release --locked --bins --target "$target" --target-dir "$source/target/dist")
        programs=$source/target/dist/$target/release
    else
        (cd "$tree" && clean CARGO_ENCODED_RUSTFLAGS="$flags" SANDYARD_SOURCE="$says" \
            cargo build --release --locked --bins --target-dir "$source/target/dist")
        programs=$source/target/dist/release
    fi
fi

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
read_pin "$tree/src/nono.rs" NONO_REQUIRED_VERSION "$nono_const" >"$stage/nono-needed"
read_pin "$tree/src/conda.rs" PIXI_REQUIRED_VERSION "$pixi_const" >"$stage/pixi-needed"
if [ "$arm64" = 1 ]; then
    (cd "$tree" && clean python3 "$tree/packaging/licences.py" "$stage/THIRD-PARTY-LICENSES.txt" "$tree" --target "$target")
else
    (cd "$tree" && clean python3 "$tree/packaging/licences.py" "$stage/THIRD-PARTY-LICENSES.txt" "$tree")
fi
# The README.md of the repository changes with the pages, and a page must not change the archive. The name
# stays, because the installers up to 0.6 refuse an archive without it.
cat >"$stage/README.md" <<'END'
# Sandyard

Sandyard keeps a coding agent in a yard: a copy of your project, behind walls.

This folder holds its programs. How to use them stands in the documentation:

- <https://github.com/atlas-shipyard/sandyard/blob/main/README.md>
- <https://github.com/atlas-shipyard/sandyard/tree/main/docs>

Every version has a tag there, such as `v1.2.3`, with the pages and the source of that version.
`sandyard --version` prints the version, and `sandyard --help` the commands.

The licence is in `LICENSE`, and those of the libraries in the programs are in `THIRD-PARTY-LICENSES.txt`.
END
cp -- "$tree/LICENSE" "$programs/sandyard" "$programs/sandyard-wall" "$stage/"
chmod 644 "$stage/LICENSE" "$stage/README.md" "$stage/THIRD-PARTY-LICENSES.txt" "$stage/nono-needed" "$stage/pixi-needed"
chmod 755 "$stage/sandyard" "$stage/sandyard-wall"

# Arm64 builds must produce real 64-bit little-endian Arm64 ELF binaries carrying the ON switch
# mark (on the launcher) and the 40-digit checksum of their source (on both programs) before anything is
# written to OUT. PC builds verify ELF files when present (allowing shell fixtures in tests).
# The bytes that od reads with these options, as digits. A file that cannot be read ends everything.
bytes_of() {
    digits=$(od -An -tx1 "$@") || { echo "Cannot read a program. Nothing was packed." >&2; exit 1; }
    printf '%s' "$digits" | tr -d ' \n'
}
check_elf_arch() {
    magic=$(bytes_of -N 4 "$1")
    if [ "$magic" != 7f454c46 ]; then
        if [ "$arm64" = 1 ]; then
            echo "$1 is not an ELF binary. Nothing was packed." >&2
            exit 1
        fi
        return 0
    fi
    head6=$(bytes_of -N 6 "$1")
    if [ "$head6" != 7f454c460201 ]; then
        echo "$1 is not a 64-bit little-endian ELF binary (header=$head6). Nothing was packed." >&2
        exit 1
    fi
    machine=$(bytes_of -j 18 -N 2 "$1")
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
    check_arm64_source() {
        found_source=$(tr '\0' '\n' <"$1" | LC_ALL=C grep -ao 'SANDYARD_BUILD_SOURCE:.*' || :)
        if [ "$found_source" != "SANDYARD_BUILD_SOURCE:$digest" ]; then
            echo "$1 does not carry its source $digest. Nothing was packed." >&2
            exit 1
        fi
    }
    check_arm64_source "$stage/sandyard"
    check_arm64_source "$stage/sandyard-wall"
else
    sandyard_magic=$(bytes_of -N 4 "$stage/sandyard")
    if [ "$sandyard_magic" = 7f454c46 ]; then
        if ! none -aF 'SANDYARD_BUILD_SWITCH:ARM64_SUPPORTED=1' "$stage/sandyard"; then
            echo "$stage/sandyard was built with SANDYARD_ARM64_SUPPORTED=1, or was not searched, and cannot be packed as a PC release." >&2
            exit 1
        fi
    fi
fi

# Ubuntu 24.04 has version 2.39 of the C library. A program names the versions that it needs.
versions=$(grep -aho 'GLIBC_2\.[0-9]*' "$stage/sandyard" "$stage/sandyard-wall") || versions=
newest=$(printf '%s\n' "$versions" | sort -uV | tail -n 1)
if [ -z "$newest" ]; then
    echo "The programs name no version of the C library (GLIBC_...). Nothing was packed." >&2
    exit 1
fi
if [ "$(printf '%s\n' GLIBC_2.39 "$newest" | sort -V | tail -n 1)" != GLIBC_2.39 ]; then
    echo "The programs need $newest, and Ubuntu 24.04 has GLIBC_2.39. Nothing was packed." >&2
    exit 1
fi

# Sorted names, the same time always, owner 0, and no name or time in the gzip header.
(cd "$stage" && tar --format=gnu --owner=0 --group=0 --numeric-owner --mtime="@$time" \
    -cf archive.tar LICENSE README.md THIRD-PARTY-LICENSES.txt nono-needed pixi-needed sandyard sandyard-wall)
gzip -n -9 <"$stage/archive.tar" >"$stage/$name"
(cd "$stage" && sha256sum "$name" >"$name.sha256")
if [ "$arm64" = 1 ]; then
    # Make the installer for both kinds of computer from packaging/install.sh in one visible step: flip only arm64_supported.
    if [ ! -f "$tree/packaging/install.sh" ] ||
        [ "$(grep -cx 'arm64_supported=0' "$tree/packaging/install.sh")" != 1 ]; then
        echo "Expected exactly one arm64_supported=0 line in packaging/install.sh." >&2
        exit 1
    fi
    sed 's/^arm64_supported=0$/arm64_supported=1/' "$tree/packaging/install.sh" >"$stage/install.sh"
    chmod 644 "$stage/install.sh"
    if [ "$(grep -cx 'arm64_supported=1' "$stage/install.sh")" != 1 ] ||
        ! none -x 'arm64_supported=0' "$stage/install.sh"; then
        echo "Failed to enable arm64_supported=1 in install.sh." >&2
        exit 1
    fi
    (cd "$stage" && sha256sum install.sh >install.sh.sha256)
    if [ "$trial" = 1 ]; then
        read -r install_sha256 _ <"$stage/install.sh.sha256"
        read -r archive_sha256 _ <"$stage/$name.sha256"
        printf 'archive=%s\narchive_sha256=%s\nsource=%s\ntarget=%s\nbuild=%s\nrustc=%s\nlinker=%s\nlibrary=%s\ninstall_sha256=%s\narm64_supported=1\ntrial=1\n' \
            "$name" "$archive_sha256" "$digest" "$target" "$build_mode" "$rustc_version" "$linker_version" \
            "libc6-dev $arm64_library_version, archive of $arm64_library_day" "$install_sha256" \
            >"$stage/$name.build-info"
        mv -- "$stage/$name.build-info" "$out/"
    fi
    mv -- "$stage/$name" "$stage/$name.sha256" "$stage/install.sh" "$stage/install.sh.sha256" "$out/"
else
    mv -- "$stage/$name" "$stage/$name.sha256" "$out/"
fi
echo "$out/$name"
