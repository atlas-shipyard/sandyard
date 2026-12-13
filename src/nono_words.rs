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

/// Where an offline yard that duplicates a folder sees it, for reading only.
pub const DUPLICATED: &str = "/work/copy";

/// The only command of that yard. It follows no link, and it is no Git, so no setting counts.
/// `env` empties the environment, as for Git. It also stands first because nono refuses a command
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
