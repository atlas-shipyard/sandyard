#!/bin/sh
# Installs, updates and removes Sandyard, nono and pixi for your own user. Read it before you run it.
#
#   sh install.sh                       installs or updates Sandyard, nono and pixi from their release pages
#   sh install.sh ARCHIVE [NONO [PIXI]] the same from files or https addresses, with ARCHIVE.sha256
#   sh install.sh --remove              removes Sandyard and keeps your yards; asks first if you have any
#   sh install.sh --remove --yes        the same without asking
#   sh install.sh --remove --keep-administrator-files
#                                       removes your own only: what `sandyard setup` installed stays
#
# It needs no administrator rights and changes no file of your shell. Installing starts nothing
# that it has downloaded. Removing starts the installed sandyard: to look for work in your yards,
# and to take away what `sandyard setup` has installed. SANDYARD_LOOK_SECONDS says how long the
# look into one yard may take (120). It writes, and later deletes, only these:
#
#   ~/.local/lib/sandyard/v.XXXXXXXX/   one folder for each version (with nono and pixi), marked with .sandyard
#   ~/.local/lib/sandyard/current       a link to the folder that counts
#   ~/.local/lib/sandyard/look          while removing: what the look into one yard says
#   ~/.local/lib/sandyard/next          only deleted, by a removal: installers up to 0.5 can have left it
#   ~/.local/bin/sandyard               a link to current/sandyard
#
# Until a new version stands, a run deletes only the version folder that it made itself. After that
# only the new version and the one before it stay. If it is not certain which one that was, all stay.
set -eu
umask 022

os_release=/etc/os-release
wsl_osrelease=/proc/sys/kernel/osrelease
wsl_version=/proc/version
# Arm64 support stays off until the trial on a real Arm64 server passes.
arm64_supported=0
release=https://github.com/atlas-shipyard/sandyard/releases/latest/download/sandyard-x86_64-linux.tar.gz
# Everything that the archive may hold, in the order of `LC_ALL=C sort`.
contents='LICENSE
README.md
THIRD-PARTY-LICENSES.txt
nono-needed
pixi-needed
sandyard
sandyard-wall'

say() { printf '%s\n' "$*"; }
die() {
    printf 'sandyard: refused: %s\n' "$*" >&2
    exit 1
}
# One word for the shell. A long quoted form is left empty, and the caller sends the reader to the page.
shell_word() {
    word=$1
    case $word in
    *[!A-Za-z0-9/._+@%,:=-]*)
        quoted=\'
        rest=$word
        while [ -n "$rest" ]; do
            case $rest in
            *\'*)
                quoted=$quoted${rest%%\'*}\'\\\'\'
                rest=${rest#*\'}
                ;;
            *)
                quoted=$quoted$rest
                rest=
                ;;
            esac
        done
        word=$quoted\'
        ;;
    esac
    if [ "${#word}" -gt 160 ]; then
        printf ''
    else
        printf '%s' "$word"
    fi
}
checksum() {
    sum=$(sha256sum <"$1") && printf '%s' "${sum%% *}"
}

# A version folder that this script made. It is empty if a run ended right after it made it.
ours() {
    case ${1##*/} in v.????????) ;; *) return 1 ;; esac
    [ -d "$1" ] && [ ! -L "$1" ] && { [ -f "$1/.sandyard" ] || [ -z "$(ls -A "$1")" ]; }
}
# The mark goes last, so that a folder that is half gone is still known.
drop() {
    rm -rf -- "$1"/[!.]* && rm -f -- "$1/.sandyard" && { rmdir -- "$1" 2>/dev/null || :; }
}

# If the version folders were removed by hand, accept only dangling installer
# links. Keep a sentinel after the link text so trailing newlines cannot vanish.
only_version_links() {
    found_link=
    for item in "$lib"/* "$lib"/.[!.]* "$lib"/..?*; do
        [ -L "$item" ] || { [ ! -e "$item" ] && continue; return 1; }
        case ${item##*/} in current|next) ;; *) return 1 ;; esac
        [ ! -e "$item" ] || return 1
        dest=$(readlink -n -- "$item" && printf x) || return 1
        case $dest in
            v.????????x) case ${dest#v.} in *[!a-zA-Z0-9]*) return 1 ;; esac ;;
            *) return 1 ;;
        esac
        found_link=1
    done
    [ -n "$found_link" ]
}

# Only one install or removal at a time, and only in a folder of our own.
lock() {
    { [ -d "$lib" ] && [ ! -L "$lib" ]; } || die "$lib is not a folder. Move it away first."
    exec 9<"$lib"
    flock -n 9 || die "Another installation or removal is running."
    # The lock counts only for the folder that is there now.
    { locked=$(stat -L -c %d:%i "/proc/$$/fd/9") && there=$(stat -c %d:%i -- "$lib") &&
        [ "$locked" = "$there" ]; } || die "$lib was replaced while this script started. Run this again."
    [ -n "$(ls -A "$lib")" ] || return 0
    for old in "$lib"/v.*; do
        ! ours "$old" || return 0
    done
    only_version_links || die "$lib holds files that this script did not make. Move them away first."
}

# True only for a plain yard folder name (or .tmp-NAME), with nothing that can steer a terminal.
yard_name_ok() {
    case ${1#.tmp-} in
    '' | *[!A-Za-z0-9._-]*) return 1 ;;
    esac
}

no_yard_runs() {
    # What cannot be read could be a yard that runs.
    for folder in "${data%/*}" "$data" "$data/upgrade" "$data/yards" "$data"/yards/* "$data"/yards/.tmp-*; do
        { [ -d "$folder" ] && [ ! -L "$folder" ]; } || continue
        { [ -r "$folder" ] && [ -x "$folder" ]; } ||
            die "Cannot look for running yards in all of $data. Make it, its folders and the folder above it readable for you."
    done
    # A run holds the lock of its yard, and so does a command that works on the yard.
    for file in "$data"/yards/*/.lock "$data"/yards/.tmp-*/.lock; do
        [ -e "$file" ] || [ -L "$file" ] || continue
        yard=${file%/.lock}
        name=${yard##*/}
        if yard_name_ok "$name"; then
            shown_yard=$yard
            shown_lock=$file
            name=${name#.tmp-}
        else
            shown_yard="a folder in $data/yards"
            shown_lock="in a folder of $data/yards"
            name=NAME
        fi
        { [ -f "$file" ] && [ ! -L "$file" ]; } ||
            die "The lock file $shown_lock is not an ordinary file."
        flock -n 8 8<"$file" ||
            die "A yard is running or in use: $shown_yard. If a run is going, end it with 'sandyard stop --yard=$name' in the folder of its project, or with 'sandyard stop --run NAME' from the first message of a first start. If another Sandyard command is using the yard, wait until it ends. Then run this again."
    done
    # And no process may run a program of this installation. Ask for each process
    # alone: one that cannot be read must not hide the others.
    real=$(cd "$lib" && pwd -P)
    wait_left=${1:-0}
    for exe in /proc/[0-9]*/exe; do
        running=$(readlink "$exe" 2>/dev/null) || continue
        # A command started at the password question can still be waiting
        # for our store lock. Give it its ten seconds to refuse and exit.
        while [ "$wait_left" -gt 0 ]; do
            case $running in "$real"/*) ;; *) break ;; esac
            sleep 1
            wait_left=$((wait_left - 1))
            running=$(readlink "$exe" 2>/dev/null) || break
        done
        case $running in
        "$real"/*)
            process=${exe#/proc/}
            process=${process%/exe}
            die "Sandyard is running: process $process ('ps -fp $process' shows it). End that command, then run this again."
            ;;
        esac
    done
}

# Every command and route helper that uses the stores of Sandyard shares this lock. It stays taken
# until the script ends, or until the end of the subshell that calls this.
take_lock() {
    [ -z "${store_held-}" ] || return 0
    file=$data/upgrade/lock
    [ -e "$file" ] || [ -L "$file" ] || return 0
    { [ -f "$file" ] && [ ! -L "$file" ]; } || die "The lock file $file is not an ordinary file."
    exec 7<"$file"
    flock -n 7 ||
        die "Sandyard is running. End the open sandyard command, then run this again."
    store_held=1
}

# A version from before that lock shows only by its yards, its services and its processes. Without
# any data nothing is asked: a key that an older command still stores then has the old form, and no
# project can use it before it is granted.
nothing_older_runs() {
    { [ -d "$data" ] && [ "$(cat "$data/upgrade/state" 2>/dev/null)" != 0.3 ]; } || return 0
    units=$(timeout -k 5 5 systemctl --user show --all -p Id,LoadState,ActiveState,Job \
        'sandyard-*.service' 2>/dev/null) ||
        die "Cannot ask systemd whether Sandyard is running. Log in as this user, not with 'su' or 'sudo', and run this there."
    running=$(printf '%s\n' "$units" | awk -v RS= -F '\n' '{
        split("", value)
        for (i = 1; i <= NF; i++) { at = index($i, "="); value[substr($i, 1, at - 1)] = substr($i, at + 1) }
        if (!("Id" in value && "LoadState" in value && "ActiveState" in value && "Job" in value)) {
            print "unknown"
            exit
        }
        # The service of `sandyard check` has nothing in it.
        if (value["LoadState"] != "not-found" && value["Id"] !~ /^sandyard-probe:/ &&
            (value["Job"] != "" || value["ActiveState"] !~ /^(inactive|failed)$/)) {
            print value["Id"]
            exit
        }
    }')
    [ "$running" != unknown ] || die "The answer of systemd about Sandyard services is not complete."
    if [ -n "$running" ]; then
        run=${running#sandyard-}
        run=${run%.service}
        case $run in
        *[!0-9a-fT-]*) ;;
        ????????T??????-???-????????) die "The service $running runs or starts. Use 'sandyard stop --run $run', then run this again." ;;
        esac
        die "The service $running runs or starts. For a run, use 'sandyard stop --run NAME' with the run name from its first message. Then run this again."
    fi
    { [ -r "/proc/$$/comm" ] && [ -r "/proc/$$/cmdline" ]; } ||
        die "Cannot look for Sandyard processes in /proc."
    # By name and by role, because some of them hide which program they are.
    for file in $(
        grep -lE '^sandyard(-wall|[-_.v]*[0-9].*)?$' /proc/[0-9]*/comm 2>/dev/null || :
        grep -lzxE 'internal-(supervisor|cleanup|filter|route|starter|offline|rule-check)' /proc/[0-9]*/cmdline 2>/dev/null || :
    ); do
        process=${file#/proc/}
        process=${process%/*}
        whose=$(awk '$1 == "State:" { state = $2 } $1 == "Uid:" { print state, $2 }' \
            "/proc/$process/status" 2>/dev/null) || continue
        case $whose in
        Z*) ;;
        *" $(id -u)") die "Another Sandyard is open: process $process ('ps -fp $process' shows it). End it, then run this again." ;;
        esac
    done
}

# What `sandyard setup` has put into folders of the administrator, on Ubuntu.
administrator_part() {
    [ -e /usr/lib/sandyard ] || [ -e /usr/lib/.sandyard.setup ] ||
        [ -e /etc/apparmor.d/sandyard ] || [ -e /etc/apparmor.d/.sandyard.setup ]
}

# Copies one file from an https address or a path on this computer into $2.
fetch() {
    max_bytes=${4:-67108864}
    max_mib=$((max_bytes / 1048576))
    case $1 in
    # A server that stops answering does not hold the lock for ever, and a leftover curl after a
    # killed script does not inherit fd 9.
    https://*)
        command -v curl >/dev/null 2>&1 ||
            die "This script needs curl to download. Install curl, then run this again. Nothing was changed."
        curl -q --fail --silent --show-error --location --proto '=https' \
        --proto-redir '=https' --connect-timeout 30 --speed-limit 1000 --speed-time 60 \
        --max-time 600 --max-filesize "$max_bytes" --output "$2" "$1" 9<&- ||
        die "The download failed. Nothing was changed. $3" ;;
    *://*) die "Only an https address is accepted." ;;
    *)
        [ -f "$1" ] || die "Cannot read $1. Nothing was changed."
        [ "$(wc -c <"$1")" -le "$max_bytes" ] || die "$1 is larger than $max_mib MiB. Nothing was changed."
        cp -- "$1" "$2"
        ;;
    esac
}

# Puts the archive and its checksum file into the new folder.
get() {
    for end in '' .sha256; do
        fetch "$1$end" "$new/archive$end" \
            "You can download the archive and its .sha256 file yourself, and give the archive to this script."
    done
}

# Puts a pinned external program ($1: nono or pixi) into $new/$1 and checks its SHA-256 checksum.
get_pinned() {
    tool=$1
    src_override=$2
    max_bytes=$3
    max_mib=$((max_bytes / 1048576))
    read -r tool_version tool_sum tool_extra <"$new/$tool-needed" || :
    case $tool_version in '' | *[!0-9.]*) tool_sum= ;; esac
    case $tool_sum in *[!0-9a-f]*) tool_sum= ;; esac
    { [ ${#tool_sum} = 64 ] && [ -z "${tool_extra-}" ]; } ||
        die "The archive holds an invalid $tool-needed file. Nothing was changed."

    if [ -z "$src_override" ] && [ -f "$lib/current/$tool" ] && [ ! -L "$lib/current/$tool" ]; then
        old_sum=$(checksum "$lib/current/$tool")
        [ "$old_sum" != "$tool_sum" ] || cp -- "$lib/current/$tool" "$new/$tool"
    fi
    if [ ! -f "$new/$tool" ]; then
        case $tool in
        nono)
            archive_name="nono-v$tool_version-$arch-unknown-linux-gnu.tar.gz"
            tool_url="https://github.com/nolabs-ai/nono/releases/download/v$tool_version/$archive_name"
            after_arg="after the Sandyard archive"
            ;;
        pixi)
            archive_name="pixi-$arch-unknown-linux-musl.tar.gz"
            tool_url="https://github.com/prefix-dev/pixi/releases/download/v$tool_version/$archive_name"
            after_arg="after the Sandyard and nono archives"
            ;;
        *) die "Unknown pinned tool $tool." ;;
        esac
        tool_src=${src_override:-$tool_url}
        tool_help="You can download $archive_name yourself and pass it $after_arg."
        case $tool_src in
        *.tar.gz | *.tgz)
            fetch "$tool_src" "$new/$tool.tar.gz" "$tool_help" "$max_bytes"
            tool_list=$(tar -tzf "$new/$tool.tar.gz") ||
                die "The $tool archive could not be read. Nothing was changed."
            tool_member=$(printf '%s\n' "$tool_list" | grep -Ex "(\./)?$tool" || :)
            case $tool_member in
            "$tool" | "./$tool") ;;
            *) die "The $tool archive does not hold one $tool entry. Nothing was changed." ;;
            esac
            tar --no-wildcards -xzOf "$new/$tool.tar.gz" -- "$tool_member" |
                head -c "$((max_bytes + 1))" >"$new/$tool"
            rm -- "$new/$tool.tar.gz"
            [ "$(wc -c <"$new/$tool")" -le "$max_bytes" ] ||
                die "$tool is larger than $max_mib MiB. Nothing was changed."
            ;;
        *)
            fetch "$tool_src" "$new/$tool" "$tool_help" "$max_bytes"
            ;;
        esac
    fi
    command -v sha256sum >/dev/null 2>&1 ||
        die "This script needs sha256sum. Install it, then run this again. Nothing was changed."
    tool_got=$(checksum "$new/$tool") || tool_got=
    [ "$tool_got" = "$tool_sum" ] ||
        die "$tool does not have the checksum $tool_sum. Nothing was changed."
    chmod 755 "$new/$tool"
    case $tool in
    nono) nono_version=$tool_version ;;
    pixi) pixi_version=$tool_version ;;
    esac
}

# At the end of an installation: the folder of this run goes if it did not become the version that
# counts, with the command if this run made it, and on a first installation also the empty folders
# that it made. The exchange moves the link `current` out of the new folder. So as long as the link
# is in there, nothing leads to that folder.
undo_add() {
    if [ -z "$exchange" ] || [ -L "$new/current" ]; then
        if [ -n "$made_link" ] && [ "$(readlink "$link")" = "$target" ]; then rm -f -- "$link"; fi
        [ -z "$made_bin" ] || rmdir -- "${link%/*}" 2>/dev/null || :
        [ -z "$new" ] || drop "$new"
        count=0
        for old in "$lib"/v.*; do ! ours "$old" || count=$((count + 1)); done
        [ "$count" -le 2 ] ||
            say "$lib holds $count versions. The next installation that succeeds deletes the ones that are not needed." >&2
    fi
    [ ! -e "$lib/current" ] && [ ! -L "$lib/current" ] || return 0
    [ -z "$made_lib" ] || rmdir -- "$lib" 2>/dev/null || :
    [ -z "$made_parent" ] || rmdir -- "${lib%/*}" 2>/dev/null || :
    [ -z "$made_local" ] || rmdir -- "${HOME%/}/.local" 2>/dev/null || :
}

positive_getconf() {
    val=$(getconf "$1" 2>/dev/null) || return 1
    case $val in
    '' | 0* | *[!0-9]*) return 1 ;;
    esac
    printf '%s\n' "$val"
}

check_wsl_sign() {
    [ -f "$1" ] && [ -r "$1" ] || return 1
    size=$(wc -c <"$1" 2>/dev/null) || return 2
    size=$(printf '%s' "$size" | tr -d ' \t\r\n')
    case $size in
    '' | *[!0-9]*) return 2 ;;
    esac
    [ "$size" -le 65536 ] || return 1
    rc=0
    LC_ALL=C grep -Eq 'Microsoft|WSL' "$1" 2>/dev/null || rc=$?
    case $rc in
    0) return 0 ;;
    1) return 1 ;;
    *) return 2 ;;
    esac
}

parse_os_release() {
    os_id=
    os_ver=
    os_err=
    if [ ! -f "$os_release" ] || [ ! -r "$os_release" ]; then
        os_err="Cannot read os-release."
        return 1
    fi
    if ! size=$(wc -c <"$os_release" 2>/dev/null); then
        os_err="Cannot read os-release."
        return 1
    fi
    size=$(printf '%s' "$size" | tr -d ' \t\r\n')
    case $size in
    '' | *[!0-9]*)
        os_err="Cannot read os-release."
        return 1
        ;;
    esac
    if [ "$size" -gt 65536 ]; then
        os_err="os-release is too large."
        return 1
    fi
    tab=$(printf '\t')
    parsed=$(LC_ALL=C awk -v sq="'" '
        function has_bad(s) {
            return index(s, "\"") || index(s, sq) || index(s, "\\")
        }
        function unquote(v, q, inner) {
            if (length(v) >= 2) {
                q = substr(v, 1, 1)
                if ((q == "\"" || q == sq) && substr(v, length(v), 1) == q) {
                    inner = substr(v, 2, length(v) - 2)
                    if (has_bad(inner)) return "\001BAD"
                    return inner
                }
            }
            if (has_bad(v) || v ~ /[ \t;&]/) return "\001BAD"
            return v
        }
        function valid_other(v, i, c, n) {
            n = length(v)
            if (n >= 2 && substr(v, 1, 1) == sq && substr(v, n, 1) == sq) {
                return !index(substr(v, 2, n - 2), sq)
            }
            if (n >= 2 && substr(v, 1, 1) == "\"") {
                for (i = 2; i <= n; i++) {
                    c = substr(v, i, 1)
                    if (c == "\\") {
                        i++
                        if (i > n) return 0
                    } else if (c == "\"") {
                        return i == n
                    }
                }
                return 0
            }
            return !(has_bad(v) || v ~ /[ \t;&]/)
        }
        {
            sub(/\r$/, "")
            if ($0 == "" || $0 ~ /^#/) next
            at = index($0, "=")
            if (at < 1) { bad = 1; print "ERR\tUnclear line in os-release: " $0; exit 1 }
            k = substr($0, 1, at - 1)
            if (k !~ /^[A-Za-z0-9_]*$/) { bad = 1; print "ERR\tUnclear line in os-release: " $0; exit 1 }
            val = substr($0, at + 1)
            if (k == "ID" || k == "VERSION_ID") {
                v = unquote(val)
                if (v == "\001BAD") { bad = 1; print "ERR\tUnclear line in os-release: " $0; exit 1 }
                if (k == "ID") {
                    if (seen_id++) { bad = 1; print "ERR\tRepeated ID= in os-release."; exit 1 }
                    id = v
                } else {
                    if (seen_ver++) { bad = 1; print "ERR\tRepeated VERSION_ID= in os-release."; exit 1 }
                    ver = v
                }
            } else if (!valid_other(val)) {
                bad = 1; print "ERR\tUnclear line in os-release: " $0; exit 1
            }
        }
        END {
            if (!bad) {
                if (id ~ /[[:cntrl:]]/) id = "unknown"
                if (ver ~ /[[:cntrl:]]/) ver = "unknown"
                printf "OK\t%s\t%s\t.\n", id, ver
            }
        }
    ' "$os_release") || {
        os_err=${parsed#"ERR$tab"}
        os_err=${os_err:-Cannot read os-release.}
        return 1
    }
    rest=${parsed#"OK$tab"}
    os_id=${rest%%"$tab"*}
    rest=${rest#*"$tab"}
    os_ver=${rest%%"$tab"*}
    return 0
}

check_system() {
    if ! arch=$(uname -m 2>/dev/null) || [ -z "$arch" ]; then
        die "Cannot determine this computer's architecture (uname -m failed). Nothing was changed."
    fi
    case $arch in
    *[!A-Za-z0-9._-]*)
        die "Cannot determine this computer's architecture (unexpected uname -m output). Nothing was changed."
        ;;
    esac
    if [ "$arch" = x86_64 ]; then
        return 0
    fi
    case $arch in
    i[3456]86 | x86)
        if [ "$arm64_supported" = 1 ]; then
            die "Sandyard does not run on 32-bit PCs ($arch). Use a 64-bit PC (x86_64) or 64-bit Arm64 (aarch64)."
        fi
        die "Sandyard runs only on 64-bit PCs (x86_64)."
        ;;
    esac
    bits=$(positive_getconf LONG_BIT) || bits=
    pages=$(positive_getconf PAGESIZE) || pages=
    parse_os_release ||
        die "$os_err Restore /etc/os-release from the package of your system."
    os_name=${os_id:-unknown}
    info=$arch
    if [ "$arch" = aarch64 ]; then
        if [ -z "$bits" ]; then
            info="$info, unknown word size"
        elif [ "$bits" != 64 ]; then
            info="$info, ${bits}-bit"
        fi
    fi
    if [ -z "$pages" ]; then
        info="$info, unknown page size"
    elif [ "$pages" != 4096 ]; then
        if [ $((pages % 1024)) -eq 0 ]; then
            info="$info, $((pages / 1024)) KiB pages"
        else
            info="$info, $pages B pages"
        fi
    fi
    desc="$os_name${os_ver:+ $os_ver} ($info)"
    if [ "$arm64_supported" = 1 ]; then
        hint="Use Ubuntu 24.04 with 4 KiB pages on 64-bit Arm64, or Arch, Omarchy, Debian 13, Ubuntu 24.04 or Ubuntu 26.04 on a 64-bit PC."
    else
        hint="Use Arch, Omarchy, Debian 13, Ubuntu 24.04 or Ubuntu 26.04 on a 64-bit PC."
    fi
    if [ "$arm64_supported" = 1 ] && [ "$arch" = aarch64 ] && [ "$bits" = 64 ] && [ "$pages" = 4096 ]; then
        case "$os_id:$os_ver" in
        ubuntu:24.04)
            wsl_a=0
            check_wsl_sign "$wsl_osrelease" || wsl_a=$?
            wsl_b=0
            check_wsl_sign "$wsl_version" || wsl_b=$?
            if [ "$wsl_a" -eq 2 ] || [ "$wsl_b" -eq 2 ]; then
                die "Cannot tell whether this computer is Linux inside Windows (WSL 2). Nothing was changed."
            fi
            if [ "$wsl_a" -eq 0 ] && [ "$wsl_b" -eq 0 ]; then
                die "Sandyard does not support Linux inside Windows (WSL 2). $hint"
            fi
            return 0
            ;;
        esac
    fi
    if [ "$arm64_supported" != 1 ] && [ "$arch" = aarch64 ]; then
        die "Unsupported system $desc. Arm64 Linux is not supported in this build. $hint"
    fi
    die "Unsupported system $desc. $hint"
}

add() {
    arch=
    os_id=
    check_system
    archive_src=$1
    if [ "$archive_src" = "$release" ] && [ "$arch" = aarch64 ]; then
        archive_src=${release%sandyard-x86_64-linux.tar.gz}sandyard-aarch64-linux.tar.gz
    fi
    command -v sha256sum >/dev/null 2>&1 ||
        die "This script needs sha256sum. Install it, then run this again. Nothing was changed."
    if [ -e "$link" ] || [ -L "$link" ]; then
        [ "$(readlink "$link")" = "$target" ] ||
            die "$link exists and was not made by this script. Move it away first."
    fi
    # The folders that this run makes go again if it ends before a version counts.
    made_local=''
    made_parent=''
    made_lib=''
    made_bin=''
    made_link=''
    [ -e "${HOME%/}/.local" ] || [ -L "${HOME%/}/.local" ] || made_local=1
    [ -e "${lib%/*}" ] || [ -L "${lib%/*}" ] || made_parent=1
    [ -e "$lib" ] || [ -L "$lib" ] || { made_lib=1 && mkdir -p "$lib"; }
    lock
    new=
    exchange=
    trap 'undo_add' EXIT
    trap 'exit 1' HUP INT TERM
    no_yard_runs
    (take_lock)
    nothing_older_runs
    # The version that counts now, through every form of link. `unknown` if it is no folder of ours.
    before=
    if [ -e "$lib/current" ] || [ -L "$lib/current" ]; then
        [ -L "$lib/current" ] || die "$lib/current is not a link. Move it away first. Nothing was changed."
        before=$(readlink -f -- "$lib/current") || before=
        { [ "${before%/*}" = "$(readlink -f -- "$lib")" ] && ours "$before"; } || before=unknown
    fi

    # Everything happens in a new folder. The versions that are there are not touched.
    new=$(mktemp -d "$lib/v.XXXXXXXX")
    : >"$new/.sandyard"
    get "$archive_src"
    # Nothing is unpacked before the checksum of the whole archive is right.
    command -v sha256sum >/dev/null 2>&1 ||
        die "This script needs sha256sum. Install it, then run this again. Nothing was changed."
    read -r expected _ <"$new/archive.sha256" || :
    sum=$(checksum "$new/archive") || sum=
    # No checksum is no match: both must be there, with the 64 characters of a checksum.
    { [ ${#expected} = 64 ] && [ "$expected" = "$sum" ]; } ||
        die "The archive does not have the checksum in $archive_src.sha256. Nothing was changed."
    # Exactly these names, each an ordinary file: no path, no link, nothing foreign.
    names=$(tar -tzf "$new/archive" | LC_ALL=C sort)
    kinds=$(tar -tvzf "$new/archive" | cut -c1 | sort -u)
    [ "$names/$kinds" = "$contents/-" ] ||
        die "The archive holds something else than Sandyard. Nothing was changed."
    tar -xzf "$new/archive" -C "$new" --no-same-owner --no-same-permissions
    rm -- "$new/archive" "$new/archive.sha256"
    chmod 755 "$new" "$new/sandyard" "$new/sandyard-wall"
    chmod 644 "$new/LICENSE" "$new/README.md" "$new/THIRD-PARTY-LICENSES.txt" "$new/nono-needed" "$new/pixi-needed"
    # Programs for the other processor stop here, and not at their first start after the exchange.
    for name in sandyard sandyard-wall; do
        kind=$(od -An -v -tx1 -N 20 "$new/$name" | tr -d ' \n')
        case $arch:$kind in
        x86_64:7f454c46*3e00 | aarch64:7f454c46*b700) ;;
        *:7f454c46*b700)
            die "This archive is for 64-bit Arm64 (aarch64), and this computer is $arch. It needs sandyard-x86_64-linux.tar.gz. Nothing was changed." ;;
        *:7f454c46*3e00)
            die "This archive is for 64-bit PCs (x86_64), and this computer is $arch. It needs sandyard-aarch64-linux.tar.gz. Nothing was changed." ;;
        *:7f454c46*) die "The programs in this archive are for another processor than $arch. Nothing was changed." ;;
        esac
    done
    # The empty folder that becomes the root of every yard. Sandyard refuses one that differs.
    mkdir "$new/root"
    for name in dev etc home proc root run tmp usr var work; do mkdir "$new/root/$name"; done
    for name in bin lib lib64 sbin; do ln -s "usr/$name" "$new/root/$name"; done
    # Download or keep the pinned nono and pixi programs, checked by their SHA-256 checksums.
    get_pinned nono "$2" 67108864
    get_pinned pixi "$3" 134217728
    no_yard_runs
    take_lock
    nothing_older_runs

    # The command comes first, because after the exchange nothing may fail.
    [ -d "${link%/*}" ] || made_bin=1
    { mkdir -p "${link%/*}" && { [ -L "$link" ] || { ln -s "$target" "$link" && made_link=1; }; } &&
        [ "$(readlink "$link")" = "$target" ]; } || die "Cannot make the link $link. Nothing was changed."
    # The exchange is one rename. Before it the old version counts, after it the new one, and
    # the programs always come from the same folder.
    ln -s "${new##*/}" "$new/current"
    sync -f "$new"
    exchange=1
    mv -T -- "$new/current" "$lib/current"
    # The new version stands. The one before stays for a yard that started during the download.
    kept=
    for old in "$lib"/v.*; do
        case ${old##*/} in "${new##*/}" | "${before##*/}") continue ;; esac
        ours "$old" || continue
        if [ "$before" = unknown ]; then kept="$kept ${old##*/}"; continue; fi
        drop "$old" || :
        [ ! -e "$old" ] || say "The new version is installed, but the older one in $old could not be deleted." >&2
    done
    [ -z "$kept" ] ||
        say "It is not certain which version was in use before. So these stay in $lib until the next update:$kept"

    say "Sandyard is installed in $lib."
    say "nono $nono_version is checked and installed beside it."
    say "pixi $pixi_version is checked and installed beside it."
    [ -z "$before" ] || say "Your yards, settings and logs are as before."
    case ":$PATH:" in
    *":${link%/*}:"*) in_path=1 ;;
    *) in_path= ;;
    esac
    found=$(command -v sandyard || :)
    if [ -n "$in_path" ] && [ "$found" = "$link" ]; then
        cmd=sandyard
    else
        cmd=$(shell_word "$link")
    fi
    case ":$PATH:" in
    *":${link%/*}:"*) ;;
    *)
        say "Add ${link%/*} to your PATH. This script changes no file of your shell."
        say "For this terminal: export PATH=\"\$HOME/.local/bin:\$PATH\""
        if [ -n "$cmd" ]; then
            say "For new terminals, put that line in the startup file of your shell (for bash, ~/.bashrc). Until then, start Sandyard as $cmd."
        else
            say "For new terminals, put that line in the startup file of your shell (for bash, ~/.bashrc). Until then, start Sandyard as the install page says, under After the installation."
        fi
        ;;
    esac
    [ -z "$found" ] || [ "$found" = "$link" ] ||
        say "Your shell finds another program first: $found"
    if [ -z "$os_id" ]; then
        parse_os_release || os_id=
    fi
    # The systems that `sandyard check` accepts. An os-release that cannot be read is left to it.
    case $os_id:$os_ver in
    : | arch:* | omarchy:* | debian:13 | ubuntu:24.04 | ubuntu:26.04) ;;
    *)
        say "This system is not supported, so no yard starts here. Sandyard runs on Arch, Omarchy, Debian 13, Ubuntu 24.04 and Ubuntu 26.04."
        return 0
        ;;
    esac
    if [ "$os_id" = ubuntu ]; then
        if [ "$cmd" = sandyard ]; then
            say "Then run 'sandyard setup', also after every update. It asks for your password."
        elif [ -n "$cmd" ]; then
            case $cmd in
            \'*) say "Then run $cmd setup, also after every update. It asks for your password." ;;
            *) say "Then run '$cmd setup', also after every update. It asks for your password." ;;
            esac
        else
            say "Then run setup as the install page says, under After the installation. It asks for your password."
        fi
    fi
    if [ "$cmd" = sandyard ]; then
        say "Then 'sandyard check' says whether this computer is ready."
    elif [ -n "$cmd" ]; then
        case $cmd in
        \'*) say "Then $cmd check says whether this computer is ready." ;;
        *) say "Then '$cmd check' says whether this computer is ready." ;;
        esac
    else
        say "Then check as the install page says, under After the installation."
    fi
}

# The service of a look that is still going. The look has printed the number of its process first,
# which names the service. Version 0.2 names it with `@`.
stop_look() {
    [ -z "$looking" ] || kill "$looking" 2>/dev/null || :
    [ ! -f "$lib/look" ] || {
        pid=$(head -n 1 "$lib/look")
        [ -z "$pid" ] ||
            systemctl --user stop "sandyard-offline-$pid.service" "sandyard-offline@$pid.service" \
                2>/dev/null || :
    }
}

# Shows what `sandyard delete --dry-run` says about the yard $1. That looks for work as `delete`
# does, and deletes nothing. It changes nothing but the name of a first yard whose run ended suddenly. It runs beside the script, so that a signal is seen at once.
look() {
    status=0
    case $1 in
    -*) set -- "--yard=$1" ;;
    *) set -- --yard "$1" ;;
    esac
    # shellcheck disable=SC2016  # The inner shell expands them.
    timeout -k 5 "${SANDYARD_LOOK_SECONDS:-120}" \
        sh -c 'echo "$$"; exec "$0" delete --dry-run "$@"' "$lib/current/sandyard" "$@" \
        </dev/null >"$lib/look" 2>&1 9<&- &
    looking=$!
    wait "$looking" || status=$?
    looking=
    # On a full disk the file cannot be made, or stays empty.
    if [ ! -s "$lib/look" ]; then
        case $status in 124 | 137) ;; *) status=unwritten ;; esac
    fi
    case $status in
    0) ;;
    124 | 137)
        stop_look
        say "  Could not find out what work is in it: the look took too long."
        ;;
    unwritten)
        say "  Could not find out what work is in it: nothing could be written to $lib/look. Is the disk full?"
        ;;
    *)
        grep -qxE 'sandyard: refused: (unlanded-commits|uncommitted-work)' "$lib/look" ||
            say "  Could not find out what work is in it:"
        ;;
    esac
    [ ! -f "$lib/look" ] || sed -n '2,$s/^/  /p' "$lib/look"
    rm -f -- "$lib/look"
}

# Lists the yards with what is in them, and what is left of others. Sets yards_left if there are any.
show_yards() {
    for yard in "$data"/yards/*/ "$data"/yards/.tmp-*/; do
        if [ ! -d "$yard" ]; then
            # Only the pattern itself, when no name has its form. Otherwise a folder has gone or has
            # a new name, and what it holds was not shown.
            case $yard in "$data/yards/*/" | "$data/yards/.tmp-*/") continue ;; esac
            die "The yards changed while this script looked into them. Run this again."
        fi
        [ -n "$yards_left" ] || say "In $data/yards:"
        yards_left=1
        yard=${yard%/}
        name=${yard##*/}
        rest=${name#.tmp-}
        if ! yard_name_ok "$name"; then
            # No name of a yard, so nothing of it goes to the terminal or to the program.
            say "A folder that is no yard of Sandyard."
        elif [ "$rest" = "$name" ]; then
            say "$name:"
            look "$name"
        elif [ -e "$yard/entered" ] || [ -L "$yard/entered" ]; then
            # A first run that ended suddenly: its command may have worked in it. The look gives it
            # its name, as every command of Sandyard does.
            say "$rest:"
            look "$rest"
        else
            say "$rest: a rest of a yard, from a command that did not finish. It can hold a sign-in."
            case $rest in
            -*) say "  'sandyard delete --yard=$rest' deletes it." ;;
            *) say "  'sandyard delete --yard $rest' deletes it." ;;
            esac
        fi
    done
}

# Refuses when a yard has come, gone, run or been replaced since the look began.
same_yards() {
    { now=$(yards_now) && [ "$now" = "$shown" ]; } ||
        die "The yards changed while this script looked into them. Run this again."
}
# The folders of the yards. One whose first run ended suddenly has the name that the look gives it.
yards_now() {
    [ -d "$data/yards" ] || return 0
    names=$(ls -A -- "$data/yards") || return 1
    rows=$(printf '%s\n' "$names" | while IFS= read -r name; do
        yard=$data/yards/$name
        [ -d "$yard" ] || continue
        if [ -e "$yard/entered" ] || [ -L "$yard/entered" ]; then name=${name#.tmp-}; fi
        # Giving a first run its final name keeps the same folder. A later
        # run writes its name into the lock, even if it has ended already.
        folder=$(stat -c '%d:%i' -- "$yard") || exit 1
        stamp=none
        if [ -e "$yard/.lock" ] || [ -L "$yard/.lock" ]; then
            stamp=$(LC_ALL=C stat -c '%d:%i:%y' -- "$yard/.lock") || exit 1
        fi
        printf '%s %s %s\n' "$folder" "$stamp" "$name"
    done) || return 1
    printf '%s\n' "$rows" | LC_ALL=C sort
}

# Once, before anything goes.
ask_to_go_on() {
    say "'sandyard delete' works only while Sandyard is installed. To delete a yard or a rest, stop"
    say "here and run 'sandyard delete --yard NAME' in the folder of its project. Otherwise all of it,"
    say "with the sign-ins, stays in $data/yards, and installing Sandyard again brings it back."
    [ -z "$yes" ] || return 0
    [ -t 0 ] || die "Nothing was removed. Without a terminal, run: sh install.sh --remove --yes${keep:+ --keep-administrator-files}"
    printf 'Remove Sandyard and keep these yards? [y/N] '
    read -r reply || reply=
    case $reply in
    y | Y | yes) ;;
    *) die "Nothing was removed." ;;
    esac
}

remove() {
    removed_setup=
    yards_left=
    looking=
    found=
    if [ -e "$lib" ] || [ -L "$lib" ]; then
        found=1
        lock
        # Read before anything goes, because without it nothing could be put back.
        was=
        if [ -e "$lib/current" ] || [ -L "$lib/current" ]; then
            was=$(readlink "$lib/current") ||
                die "Cannot read the link $lib/current, so nothing was removed. If it is not a link, move it away. Then run this again."
        fi
        trap 'stop_look; exit 1' HUP INT TERM
        no_yard_runs
        (take_lock)
        shown=$(yards_now) || die "Cannot read $data/yards."
        show_yards
        same_yards
        [ -z "$yards_left" ] || ask_to_go_on
    fi
    if administrator_part && [ -n "$keep" ]; then
        say "What 'sandyard setup' installed stays, for other users of this computer, below /usr/lib and /etc/apparmor.d."
        say "To take it away later, install Sandyard again and remove it without --keep-administrator-files."
    elif administrator_part; then
        program=$lib/current/sandyard
        { [ -n "$found" ] && [ -x "$program" ]; } ||
            die "Sandyard setup has files in folders of the administrator. Install Sandyard again, then remove it."
        # The last look before anything is changed. The lock of the stores stays taken from here on,
        # so that no command starts on them.
        no_yard_runs
        take_lock
        same_yards
        say "Sandyard setup has put programs and a rule into folders of the administrator."
        say "Taking them away needs your password. It does so for every user of this computer."
        # The program takes the rule and its programs away together.
        "$program" setup --remove 7<&- 9<&- || :
        ! administrator_part ||
            die "The administrator's files are still there (see above), so nothing of yours was removed. Run this again and give your password.
Without administrator rights, or to leave these files for other users, remove only your own Sandyard: sh install.sh --remove --keep-administrator-files"
        removed_setup=1
    fi
    # Without the folder there was no lock to take. What appears now is an installation that runs
    # beside this, and it stays.
    if [ -z "$found" ]; then
        say "Sandyard is not installed in $lib, so nothing of it was removed."
        [ ! -L "$link" ] || say "The link $link stays."
        return 0
    fi
    if [ -d "$lib" ]; then
        # Without `current` no new command starts. Then look for one that started a moment ago.
        # A yard that is found, or a signal, ends the script here and puts `current` back.
        trap 'trap "" HUP INT TERM
              [ -z "$was" ] || ln -sfn "$was" "$lib/current"
              [ -z "$removed_setup" ] || say "The administrator files have gone. Run sh install.sh --remove again to finish, or run sandyard setup to use Sandyard again." >&2' EXIT
        trap 'exit 1' HUP INT TERM
        rm -f -- "$lib/current"
        wait_for_exit=0
        if [ -n "$removed_setup" ] && [ -n "${store_held-}" ]; then wait_for_exit=11; fi
        (no_yard_runs "$wait_for_exit")
        (take_lock)
        same_yards
        trap - EXIT
    fi
    # Before the version folders, so that a removal that is cut short leaves no link to nothing.
    if [ -L "$link" ] && [ "$(readlink "$link")" = "$target" ]; then
        rm -- "$link"
    fi
    rm -f -- "$lib/next" "$lib/look"
    for old in "$lib"/v.*; do
        ! ours "$old" || drop "$old"
    done
    rmdir -- "$lib" 2>/dev/null || :
    say "Sandyard is removed, with nono and pixi beside it. Your settings and logs stay."
    [ ! -L "$link" ] || say "The link $link stays, because it does not lead into $lib."
    [ -z "$yards_left" ] || say "Your yards stay in $data/yards."
    if [ -d "$lib" ]; then
        say "These stay in $lib, because this script did not make them or could not delete them:"
        # Anything that is not a plain character shows as a question mark.
        LC_ALL=C ls -Aq -- "$lib"
    fi
}

main() {
    [ "$(id -u)" != 0 ] || die "Run this as your own user, without sudo."
    case ${HOME-} in
    /*) ;;
    *) die "HOME is not set to your home folder. Log in as your own user in a normal session, then run this again." ;;
    esac
    lib=${HOME%/}/.local/lib/sandyard
    link=${HOME%/}/.local/bin/sandyard
    # Absolute, because ~/.local/bin can be a link to a folder elsewhere.
    target=$lib/current/sandyard
    # As in Sandyard: a relative or empty XDG_DATA_HOME counts as not set.
    case ${XDG_DATA_HOME-} in
    /*) data=${XDG_DATA_HOME%/}/sandyard ;;
    *) data=${HOME%/}/.local/share/sandyard ;;
    esac
    yes=
    keep=
    usage="Usage: sh install.sh [ARCHIVE [NONO [PIXI]] | --remove [--yes] [--keep-administrator-files]]"
    case ${1-} in
    --remove)
        shift
        for word in "$@"; do
            case $word in
            --yes) [ -z "$yes" ] || die "$usage"; yes=1 ;;
            --keep-administrator-files) [ -z "$keep" ] || die "$usage"; keep=1 ;;
            *) die "$usage" ;;
            esac
        done
        remove
        ;;
    -*) die "$usage" ;;
    *)
        [ $# -le 3 ] || die "$usage"
        [ $# != 0 ] || set -- "$release"
        [ -n "$1" ] || die "The name of the archive is empty. $usage"
        if [ $# -ge 2 ]; then
            case $2 in
            -*) die "$usage" ;;
            '') die "The name of the nono archive is empty. $usage" ;;
            esac
        fi
        if [ $# = 3 ]; then
            case $3 in
            -*) die "$usage" ;;
            '') die "The name of the pixi archive is empty. $usage" ;;
            esac
        fi
        add "$1" "${2-}" "${3-}"
        ;;
    esac
}

main "$@"
