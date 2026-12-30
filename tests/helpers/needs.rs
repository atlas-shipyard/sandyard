//! What a test needs from the computer, and whether this computer has it.
//!
//! A test whose need is not met prints one `SKIPPED` line and does not run. Each test program
//! looks at the computer once. The answers come from the computer alone, from `unshare`, `bwrap`
//! and a comparison of two files, and never from trying Sandyard: a fault in Sandyard must not
//! look like a computer that cannot run the test.
//!
//! In `ci.yml` (`GITHUB_ACTIONS`) nothing is skipped here. Its steps make what the tests need, so
//! there a refusal is a failure. The one exception is [`skip_until_the_rule`].
use std::{
    fs,
    io::{ErrorKind, Write},
    path::Path,
    process::{Command, Stdio},
    sync::OnceLock,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// The test starts bubblewrap itself, or through the test helper of `SANDYARD_TEST_DOOR`.
    Bubblewrap,
    /// The test starts the wall helper that Cargo built, or the one of `SANDYARD_TEST_DOOR`.
    BuiltHelper,
    /// The test runs `sandyard`, which takes the installed wall helper where there is one.
    Product,
    /// A run of `sandyard` is a service of the systemd of the user.
    UserSession,
    /// The test makes a network of its own with `unshare`.
    PrivateNetwork,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Installed {
    No,
    /// The installed wall helper is the file that this build made.
    ThisBuild,
    OtherBuild,
}

/// Whether the programs of a yard can use sockets of their own here: Arch on a PC with its standard
/// kernel of a version that was tried. Everywhere else a yard has no socket files at all. This does
/// not ask Sandyard, so a wrong decision there turns the tests red.
pub fn own_sockets() -> bool {
    let read = |path| fs::read_to_string(path).unwrap_or_default();
    let release = read("/proc/sys/kernel/osrelease");
    std::env::consts::ARCH == "x86_64"
        && read("/etc/os-release")
            .lines()
            .any(|line| line == "ID=arch")
        && ["7.1.", "7.2.", "7.3."]
            .iter()
            .any(|v| release.starts_with(v))
        && release.contains("-arch")
}

/// What this computer has.
#[derive(Clone, Copy, Debug)]
pub struct Computer {
    /// A step of `ci.yml`.
    pub ci: bool,
    /// `SANDYARD_TEST_DOOR` names a helper that somebody installed with its rule.
    pub door: bool,
    pub installed: Installed,
    /// `/usr/bin/bwrap` makes the namespaces of a yard.
    pub bubblewrap: bool,
    /// A program without a rule of AppArmor gets a user namespace with all rights in it.
    pub user_namespaces: bool,
    /// The same with a network, mounts and processes of its own.
    pub private_network: bool,
    pub user_session: bool,
}

const THROWAWAY: &str =
    "run ci.yml in a throwaway Ubuntu machine, see \"Working on Sandyard\" in README.md";
const NO_NAMESPACES: &str = "this computer refuses user namespaces to a program without its own \
                             rule, as Ubuntu's AppArmor does";

/// Why the test cannot run on this computer, and what would make it run.
pub fn lack(computer: &Computer, need: Need) -> Option<(&'static str, &'static str)> {
    if computer.ci {
        return None;
    }
    let no_bubblewrap = (
        "/usr/bin/bwrap cannot make the namespaces of a yard here",
        "install bubblewrap, or run ci.yml in a throwaway Ubuntu machine",
    );
    match need {
        Need::Bubblewrap => (!computer.door && !computer.bubblewrap).then_some(no_bubblewrap),
        Need::BuiltHelper if computer.door => None,
        Need::BuiltHelper if !computer.user_namespaces => Some((NO_NAMESPACES, THROWAWAY)),
        Need::BuiltHelper => (!computer.bubblewrap).then_some(no_bubblewrap),
        Need::Product => match computer.installed {
            Installed::OtherBuild => Some((
                "Sandyard is installed here from another build, and it takes its own wall helper",
                THROWAWAY,
            )),
            Installed::No if !computer.user_namespaces => Some((NO_NAMESPACES, THROWAWAY)),
            // A helper of this build that is installed and refuses is a fault, not a lack.
            Installed::ThisBuild => None,
            Installed::No => (!computer.bubblewrap).then_some(no_bubblewrap),
        },
        Need::UserSession => (!computer.user_session).then_some((
            "there is no session with the systemd of this user",
            "log in as this user, not with su or sudo, so that $XDG_RUNTIME_DIR/bus is there",
        )),
        Need::PrivateNetwork => (!computer.private_network).then_some((
            "`unshare --user --map-root-user` cannot make a private network here",
            THROWAWAY,
        )),
    }
}

fn works(program: &str, words: &str) -> bool {
    Command::new(program)
        .args(words.split_whitespace())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Compares the installed wall helper with the built one. Only a helper that is not there counts
/// as not installed. A file that cannot be read is a fault, not something the computer lacks.
pub fn installed_at(installed: &Path, built: &Path) -> Installed {
    let installed = match fs::read(installed) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => return Installed::No,
        Err(e) => panic!("the installed wall helper {installed:?}: {e}"),
    };
    let built = fs::read(built).unwrap_or_else(|e| panic!("the built wall helper {built:?}: {e}"));
    if built == installed {
        Installed::ThisBuild
    } else {
        Installed::OtherBuild
    }
}

fn look() -> Computer {
    // In ci.yml nothing is asked: the answers would not count.
    let ci = std::env::var_os("GITHUB_ACTIONS").is_some();
    let can = |program, words| ci || works(program, words);
    Computer {
        ci,
        door: std::env::var_os("SANDYARD_TEST_DOOR").is_some(),
        installed: if ci {
            Installed::No
        } else {
            installed_at(
                Path::new("/usr/lib/sandyard/sandyard-wall"),
                Path::new(env!("CARGO_BIN_EXE_sandyard-wall")),
            )
        },
        bubblewrap: can(
            "/usr/bin/bwrap",
            "--unshare-all --die-with-parent --ro-bind / / /usr/bin/true",
        ),
        user_namespaces: can(
            "/usr/bin/unshare",
            "--user --map-root-user --net /usr/bin/true",
        ),
        private_network: can(
            "/usr/bin/unshare",
            "--user --map-root-user --net --mount --pid --fork --kill-child --mount-proc \
             /usr/bin/true",
        ),
        user_session: ci
            || std::env::var_os("XDG_RUNTIME_DIR")
                .is_some_and(|dir| Path::new(&dir).join("bus").exists()),
    }
}

/// `true` after one `SKIPPED` line for the running test: this computer lacks one of the needs.
pub fn skip(needs: &[Need]) -> bool {
    skip_part("", needs)
}

/// The same for one part of a test, whose rest runs. `part` follows the name, as in
/// `, the real wall`.
pub fn skip_part(part: &str, needs: &[Need]) -> bool {
    static COMPUTER: OnceLock<Computer> = OnceLock::new();
    let computer = COMPUTER.get_or_init(look);
    let Some((reason, remedy)) = needs.iter().find_map(|&need| lack(computer, need)) else {
        return false;
    };
    let test = std::thread::current();
    let test = test.name().unwrap_or_default();
    // Past `cargo test`, which hides what a passing test prints. One write, so that lines of
    // tests beside each other do not mix.
    let line = format!("SKIPPED {test}{part}: cannot run here: {reason}. To run it: {remedy}.\n");
    std::io::stdout().write_all(line.as_bytes()).unwrap();
    true
}

/// What a test with the installed walls does in a step of `ci.yml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithTheRule {
    Runs,
    /// The step says that a later one runs it.
    Skips,
    /// Nobody has said anything, so a green run would hide that the test did not run.
    Fails,
}

/// `ready` is `SANDYARD_HANDOVER_TRIAL`: the step has the AppArmor rule. `later` is
/// `SANDYARD_HANDOVER_LATER`: a step that comes later has it, and runs these tests.
pub fn with_the_rule(ci: bool, ready: bool, later: bool) -> WithTheRule {
    match (ci, ready, later) {
        (false, ..) | (_, true, _) => WithTheRule::Runs,
        (true, false, true) => WithTheRule::Skips,
        (true, false, false) => WithTheRule::Fails,
    }
}

/// `true` after one `SKIPPED` line, in a step of `ci.yml` that leaves this test to a later step.
/// A run on such a machine that says neither fails here, so that nobody reads it as green.
#[track_caller]
pub fn skip_until_the_rule() -> bool {
    let set = |name| std::env::var_os(name).is_some();
    let what = with_the_rule(
        set("GITHUB_ACTIONS"),
        set("SANDYARD_HANDOVER_TRIAL"),
        set("SANDYARD_HANDOVER_LATER"),
    );
    match what {
        WithTheRule::Runs => return false,
        WithTheRule::Skips => (),
        WithTheRule::Fails => panic!(
            "This test needs the AppArmor rule of Sandyard and did not run. With the rule loaded, \
             set SANDYARD_HANDOVER_TRIAL=1, as the last steps of ci.yml do. If another step runs \
             it, set SANDYARD_HANDOVER_LATER=1, and it says SKIPPED."
        ),
    }
    let line = "SKIPPED here. A later step of ci.yml installs the AppArmor rule.\n";
    std::io::stdout().write_all(line.as_bytes()).unwrap();
    true
}
