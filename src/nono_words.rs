//! The words with which Sandyard starts nono in a yard, in one place.
//!
//! `nono::build_nono_args` writes them, and the wall helper accepts no others. The helper is a
//! program of its own and includes this file, so it must hold constants only.
//!
//! The whole command is `PROGRAM`, `BEFORE_PROFILE`, the profile below `/run`, `AFTER_PROFILE`,
//! `TO_THE_FILTER`, `STARTER`, and then the starter's own words.

/// Where nono is in a yard: installed beside the helper, or brought by the plan of mounts.
pub const PROGRAM: [&str; 2] = ["/usr/lib/sandyard/nono", "/run/nono"];

pub const BEFORE_PROFILE: [&str; 3] = ["run", "--silent", "--profile"];

/// Without `--trust-override`, nono reads `trust-policy.json` and `.nono-trust.bundle` in the
/// project, and such a file can stop every later start.
pub const AFTER_PROFILE: [&str; 5] = [
    "--trust-override",
    "--no-rollback",
    "--no-rollback-prompt",
    "--suppress-save-prompt",
    "/",
];

/// The port of the doorway. The network of a yard is new, so it is always free.
pub const DOORWAY_PORT: u16 = 3128;
/// The last word ends nono's own options.
pub const TO_THE_FILTER: [&str; 3] = ["--upstream-proxy", "127.0.0.1:3128", "--"];

/// Sandyard itself, which the plan of mounts brings along, in the role that starts the command.
pub const STARTER: [&str; 2] = ["/run/sandyard/sandyard", "internal-starter"];

/// Stands before every offline command, because no starter runs there. nono leaves its own
/// connection open for the command, and its parent outside the inner wall answers whoever asks over
/// it for more files. So this closes every file above 2, looks again, and becomes the command. When
/// it does not even find the input in the list of open files, or finds one more file, it stops. It
/// uses only what is built into the shell, and `-p` takes no function and no setting from a variable.
pub const CLOSE: [&str; 5] = [
    "/usr/bin/bash",
    "-p",
    "-c",
    r#"for f in /proc/self/fd/*; do n=${f##*/}; [ "$n" -le 2 ] || exec {n}>&-; done
seen=
for f in /proc/self/fd/*; do
    case $f in
        */0) seen=yes ;;
        */[12]) ;;
        *) [ ! -e "$f" ] || seen=more; [ "$seen" != more ] || break ;;
    esac
done
[ "$seen" = yes ] || { echo 'The open files of nono could not be closed.' >&2; exit 125; }
exec -- "$@""#,
    "close",
];

/// Where an offline yard that duplicates a folder sees it, for reading only.
pub const DUPLICATED: &str = "/work/copy";

/// The only command of that yard, after [`CLOSE`]. It follows no link, and it is no Git, so no
/// setting counts. `env` empties the environment, as for Git. It also stands first because nono refuses a command
/// whose first word is `cp`, an old list of names that does not look at what the words do. What this
/// `cp` can reach is fixed by the two mounts.
pub const DUPLICATE: [&str; 9] = [
    "/usr/bin/env",
    "-i",
    "LC_ALL=C",
    "/usr/bin/cp",
    "-a",
    "--reflink=auto",
    "--",
    "/work/copy/.",
    "/work/shop",
];

/// Shows one name that the profile allows, and a folder that everybody can read without nono.
pub const PROBE_COMMAND: [&str; 3] = ["/usr/bin/ls", "/usr/bin/ls", "/"];
