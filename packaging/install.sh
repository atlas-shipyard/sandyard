#!/bin/sh
# Installs, updates and removes Sandyard, nono and pixi for your own user. Read it before you run it.
#
#   sh install.sh                       installs or updates Sandyard, nono and pixi from their release pages
#   sh install.sh ARCHIVE [NONO [PIXI]] the same from files or https addresses, with ARCHIVE.sha256
#   sh install.sh --remove              removes Sandyard and keeps your yards; asks first if you have any
#   sh install.sh --remove --yes        the same without asking
#
# It needs no administrator rights and changes no file of your shell. Installing starts nothing
# that it has downloaded. Removing starts the installed sandyard: to look for work in your yards,
# and to take away what `sandyard setup` has installed. SANDYARD_LOOK_SECONDS says how long the
# look into one yard may take (120). It writes, and later deletes, only these:
#
#   ~/.local/lib/sandyard/v.XXXXXXXX/   one folder for each version (with nono and pixi), marked with .sandyard
#   ~/.local/lib/sandyard/current       a link to the folder that counts
#   ~/.local/lib/sandyard/next          the same link, for the moment of an exchange
#   ~/.local/lib/sandyard/look          while removing: what the look into one yard says
#   ~/.local/bin/sandyard               a link to current/sandyard
set -eu
umask 022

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
    rm -rf -- "$1"/[!.]*
    rm -f -- "$1/.sandyard"
    rmdir -- "$1" 2>/dev/null || :
}

# Only one install or removal at a time, and only in a folder of our own: empty, or with a version
# folder that this script made.
lock() {
    { [ -d "$lib" ] && [ ! -L "$lib" ]; } || die "$lib is not a folder. Move it away first."
    exec 9<"$lib"
    flock -n 9 || die "Another installation or removal is running."
    [ -n "$(ls -A "$lib")" ] || return 0
    for old in "$lib"/v.*; do
        ! ours "$old" || return 0
    done
    die "$lib holds files that this script did not make. Move them away first."
}

# True only for a plain yard folder name (or .tmp-NAME), with nothing that can steer a terminal.
yard_name_ok() {
    case ${1#.tmp-} in
    '' | *[!A-Za-z0-9._-]*) return 1 ;;
    esac
}

no_yard_runs() {
    # A run holds the lock of its yard, and so does a command that works on the yard.
    for file in "$data"/yards/*/.lock "$data"/yards/.tmp-*/.lock; do
        [ -e "$file" ] || [ -L "$file" ] || continue
        yard=${file%/.lock}
        if yard_name_ok "${yard##*/}"; then
            shown_yard=$yard
            shown_lock=$file
        else
            shown_yard="a folder in $data/yards"
            shown_lock="in a folder of $data/yards"
        fi
        { [ -f "$file" ] && [ ! -L "$file" ]; } ||
            die "The lock file $shown_lock is not an ordinary file."
        flock -n 8 8<"$file" ||
            die "A yard is running or in use: $shown_yard. Stop it with 'sandyard stop', then run this again."
    done
    # And no process may run a program of this installation.
    real=$(cd "$lib" && pwd -P)
    if readlink /proc/[0-9]*/exe 2>/dev/null | grep -qF -- "$real/"; then
        die "Sandyard is running ('pgrep -af sandyard' shows it). Stop it, then run this again."
    fi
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
    https://*) curl -q --fail --silent --show-error --location --proto '=https' \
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
            archive_name="nono-v$tool_version-x86_64-unknown-linux-gnu.tar.gz"
            tool_url="https://github.com/nolabs-ai/nono/releases/download/v$tool_version/$archive_name"
            after_arg="after the Sandyard archive"
            ;;
        pixi)
            archive_name="pixi-x86_64-unknown-linux-musl.tar.gz"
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
    tool_got=$(checksum "$new/$tool") || tool_got=
    [ "$tool_got" = "$tool_sum" ] ||
        die "$tool does not have the checksum $tool_sum. Nothing was changed."
    chmod 755 "$new/$tool"
    case $tool in
    nono) nono_version=$tool_version ;;
    pixi) pixi_version=$tool_version ;;
    esac
}

add() {
    [ "$(uname -m)" = x86_64 ] || die "Sandyard runs only on 64-bit PCs (x86_64)."
    if [ -e "$link" ] || [ -L "$link" ]; then
        [ "$(readlink "$link")" = "$target" ] ||
            die "$link exists and was not made by this script. Move it away first."
    fi
    [ -e "$lib" ] || [ -L "$lib" ] || mkdir -p "$lib"
    lock
    no_yard_runs
    # Keep only the version that counts: not older ones, and not what a broken-off run has left.
    previous=$(readlink "$lib/current" || :)
    for old in "$lib"/v.*; do
        if [ "${old##*/}" != "$previous" ] && ours "$old"; then drop "$old"; fi
    done

    # Everything happens in a new folder. The version that counts is not touched.
    new=$(mktemp -d "$lib/v.XXXXXXXX")
    trap '[ "$(readlink "$lib/current")" = "${new##*/}" ] || drop "$new"' EXIT
    trap 'exit 1' HUP INT TERM
    : >"$new/.sandyard"
    get "$1"
    # Nothing is unpacked before the checksum of the whole archive is right.
    read -r expected _ <"$new/archive.sha256" || :
    sum=$(checksum "$new/archive") || sum=
    # No checksum is no match: both must be there, with the 64 characters of a checksum.
    { [ ${#expected} = 64 ] && [ "$expected" = "$sum" ]; } ||
        die "The archive does not have the checksum in $1.sha256. Nothing was changed."
    # Exactly these names, each an ordinary file: no path, no link, nothing foreign.
    names=$(tar -tzf "$new/archive" | LC_ALL=C sort)
    kinds=$(tar -tvzf "$new/archive" | cut -c1 | sort -u)
    [ "$names/$kinds" = "$contents/-" ] ||
        die "The archive holds something else than Sandyard. Nothing was changed."
    tar -xzf "$new/archive" -C "$new" --no-same-owner --no-same-permissions
    rm -- "$new/archive" "$new/archive.sha256"
    chmod 755 "$new" "$new/sandyard" "$new/sandyard-wall"
    chmod 644 "$new/LICENSE" "$new/README.md" "$new/THIRD-PARTY-LICENSES.txt" "$new/nono-needed" "$new/pixi-needed"
    # The empty folder that becomes the root of every yard. Sandyard refuses one that differs.
    mkdir "$new/root"
    for name in dev etc home proc root run tmp usr var work; do mkdir "$new/root/$name"; done
    for name in bin lib lib64 sbin; do ln -s "usr/$name" "$new/root/$name"; done
    # Download or keep the pinned nono and pixi programs, checked by their SHA-256 checksums.
    get_pinned nono "$2" 67108864
    get_pinned pixi "$3" 134217728
    no_yard_runs

    # The exchange is one rename. Before it the old version counts, after it the new one, and
    # the programs always come from the same folder.
    sync -f "$new"
    rm -f -- "$lib/next"
    ln -s "${new##*/}" "$lib/next"
    mv -T -- "$lib/next" "$lib/current"
    mkdir -p "${link%/*}"
    [ -L "$link" ] || ln -s "$target" "$link"
    [ "$(readlink -f -- "$link")" = "$(readlink -f -- "$new")/sandyard" ] ||
        die "$link does not lead to the new program. It is in $target, which you can start."

    say "Sandyard is installed in $lib."
    say "nono $nono_version is checked and installed beside it."
    say "pixi $pixi_version is checked and installed beside it."
    [ -z "$previous" ] || say "Your yards, settings and logs are as before."
    case ":$PATH:" in
    *":${link%/*}:"*) ;;
    *) say "Add ${link%/*} to your PATH. This script changes no file of your shell." ;;
    esac
    found=$(command -v sandyard || :)
    [ -z "$found" ] || [ "$found" = "$link" ] ||
        say "Your shell finds another program first: $found"
    if grep -qx 'ID=ubuntu' /etc/os-release; then
        say "Then run 'sandyard setup', also after every update. It asks for your password."
    fi
    say "Then 'sandyard check' says whether this computer is ready."
}

# The service of a look that is still going. The look has printed the number of its process first,
# which names the service.
stop_look() {
    [ -z "$looking" ] || kill "$looking" 2>/dev/null || :
    [ ! -f "$lib/look" ] ||
        systemctl --user stop "sandyard-offline@$(head -n 1 "$lib/look").service" 2>/dev/null || :
}

# Shows what `sandyard delete --dry-run` says about the yard $1. That looks for work as `delete`
# does, and deletes and changes nothing. It runs beside the script, so that a signal is seen at once.
look() {
    status=0
    # shellcheck disable=SC2016  # The inner shell expands them.
    timeout -k 5 "${SANDYARD_LOOK_SECONDS:-120}" \
        sh -c 'echo "$$"; exec "$0" delete --dry-run --yard "$1"' "$lib/current/sandyard" "$1" \
        </dev/null >"$lib/look" 2>&1 9<&- &
    looking=$!
    wait "$looking" || status=$?
    looking=
    case $status in
    0) ;;
    124 | 137)
        stop_look
        say "  Could not find out what work is in it: the look took too long."
        ;;
    *)
        grep -qxE 'sandyard: refused: (unlanded-commits|uncommitted-work)' "$lib/look" ||
            say "  Could not find out what work is in it:"
        ;;
    esac
    sed -n '2,$s/^/  /p' "$lib/look"
    rm -f -- "$lib/look"
}

# Lists the yards with what is in them, and what is left of others. Sets yards_left if there are any.
show_yards() {
    for yard in "$data"/yards/*/ "$data"/yards/.tmp-*/; do
        [ -d "$yard" ] || continue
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
        else
            say "$rest: a rest of a yard, from a command that did not finish. It can hold a sign-in."
            say "  'sandyard delete --yard $rest' deletes it."
        fi
    done
}

# Once, before anything goes.
ask_to_go_on() {
    say "'sandyard delete' works only while Sandyard is installed. To delete a yard or a rest, stop"
    say "here and run 'sandyard delete --yard NAME' in the folder of its project. Otherwise all of it,"
    say "with the sign-ins, stays in $data/yards, and installing Sandyard again brings it back."
    [ -z "$yes" ] || return 0
    [ -t 0 ] || die "Nothing was removed. Without a terminal, run: sh install.sh --remove --yes"
    printf 'Remove Sandyard and keep these yards? [y/N] '
    read -r reply || reply=
    case $reply in
    y | Y | yes) ;;
    *) die "Nothing was removed." ;;
    esac
}

remove() {
    yards_left=
    looking=
    if [ -e "$lib" ] || [ -L "$lib" ]; then
        lock
        trap 'stop_look; exit 1' HUP INT TERM
        no_yard_runs
        show_yards
        [ -z "$yards_left" ] || ask_to_go_on
    fi
    if administrator_part; then
        program=$lib/current/sandyard
        [ -x "$program" ] ||
            die "Sandyard setup has files in folders of the administrator. Install Sandyard again, then remove it."
        say "Sandyard setup has put programs and a rule into folders of the administrator."
        say "Taking them away needs your password. It does so for every user of this computer."
        # The program takes the rule and its programs away together.
        "$program" setup --remove || :
        ! administrator_part ||
            die "The administrator's files are still there (see above), so nothing of yours was removed. Run this again and give your password.
Without administrator rights, ask an administrator to install Sandyard for their own user and run 'sandyard setup --remove', then run this again."
    fi
    if [ -d "$lib" ]; then
        # Without `current` no new command starts. Then look for one that started a moment ago.
        was=$(readlink "$lib/current" || :)
        # A yard that is found, or a signal, ends the script here and puts `current` back.
        trap 'trap "" HUP INT TERM; [ -z "$was" ] || ln -sfn "$was" "$lib/current"' EXIT
        trap 'exit 1' HUP INT TERM
        rm -f -- "$lib/current"
        (no_yard_runs)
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
    *) die "HOME is not set." ;;
    esac
    lib=${HOME%/}/.local/lib/sandyard
    link=${HOME%/}/.local/bin/sandyard
    # Absolute, because ~/.local/bin can be a link to a folder elsewhere.
    target=$lib/current/sandyard
    data=${XDG_DATA_HOME:-$HOME/.local/share}/sandyard
    yes=
    usage="Usage: sh install.sh [ARCHIVE [NONO [PIXI]] | --remove [--yes]]"
    case ${1-} in
    --remove)
        if [ "${2-}" = --yes ]; then
            yes=1
            shift
        fi
        [ $# = 1 ] || die "$usage"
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
