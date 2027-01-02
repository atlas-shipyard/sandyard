//! The rule for tool folders, and the search for the agent's program in them. All homes, keys and
//! programs here are false and lie in a throwaway folder.
//!
//! The complete checks run this file alone.
//! One test here looks at the real home, and another file can have a mount below it for a moment.

mod helpers;

use helpers::needs::{self, Need};
use sandyard::{
    presets::{find_agent_program, get_preset, passed_over},
    rules::parse_rules_toml,
    tools::{Owner, validate_tool_dirs},
    types::*,
};
use std::{
    env,
    ffi::OsStr,
    fs::{self, File, Permissions},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{PermissionsExt, symlink},
            net::UnixListener,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Output},
    slice::from_ref,
};

/// What a child of a test is asked for, see [`again`].
const CHILD: &str = "SANDYARD_TEST_TOOLS";

/// The reason for a folder that touches this hidden place.
fn secret(place: impl AsRef<Path>) -> String {
    let place = place.as_ref();
    format!("is, holds or lies in the real place of {place:?}")
}

/// The reason for the home, and for a hidden folder with a usual place for tools in it.
fn mixed(place: impl AsRef<Path>) -> String {
    let place = place.as_ref();
    format!("is or holds {place:?}, where more than tools can lie")
}

/// The folder of a test. `home` is the one in `HOME`, and `account` the one of the system.
struct Lab {
    _dir: tempfile::TempDir,
    base: PathBuf,
    home: PathBuf,
    account: PathBuf,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let base = dir.path().canonicalize().unwrap();
        let (home, account) = (base.join("home"), base.join("account"));
        fs::create_dir(&home).unwrap();
        fs::create_dir(&account).unwrap();
        Self {
            _dir: dir,
            base,
            home,
            account,
        }
    }

    fn paths(&self) -> SandyardPaths {
        SandyardPaths::with_base(&self.base)
    }

    fn try_owner(&self, vars: &[(&str, &Path)]) -> SandyardResult<Owner> {
        let home = [("HOME", self.home.as_path())];
        let var = |name: &str| {
            let mut all = vars.iter().chain(&home);
            all.find(|(n, _)| *n == name).map(|(_, v)| v.into())
        };
        Owner::new(&self.account, var, &self.paths())
    }

    fn owner(&self) -> Owner {
        self.try_owner(&[]).unwrap()
    }

    /// Makes a folder that only the owner can write to.
    fn dir(&self, path: impl AsRef<Path>) -> PathBuf {
        let path = self.home.join(path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn link(&self, path: impl AsRef<Path>, target: impl AsRef<Path>) -> PathBuf {
        let path = self.home.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        symlink(target, &path).unwrap();
        path
    }

    fn program(&self, path: impl AsRef<Path>, text: &str) -> PathBuf {
        let path = self.home.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn find(&self, admitted: &[PathBuf], search: &[&Path]) -> SandyardResult<PathBuf> {
        self.find_named("fake-agent", admitted, search)
    }

    fn find_named(&self, name: &str, dirs: &[PathBuf], path: &[&Path]) -> SandyardResult<PathBuf> {
        let mut preset = get_preset(PresetKind::Claude).unwrap();
        preset.command = vec![name.to_owned()];
        let owner = self.owner();
        let dirs = validate_tool_dirs(dirs, &owner)?;
        let path = env::join_paths(path).unwrap();
        find_agent_program(&preset, &dirs, &owner, Some(&path))
    }
}

fn admitted(owner: &Owner, dir: &Path) {
    let open = validate_tool_dirs(&[dir.into()], owner).unwrap();
    assert_eq!(open[0].path(), dir);
}

/// The reason without the name of the folder, which must always stand in front of it.
fn reason(owner: &Owner, dir: &Path) -> String {
    let Err(e) = validate_tool_dirs(&[dir.into()], owner) else {
        panic!("{dir:?} was admitted");
    };
    assert_eq!(e.kind, RefusalKind::UnsafeFolder);
    assert!(e.hint.is_some(), "{e:?}");
    let start = format!("The tool folder {dir:?} ");
    e.message.strip_prefix(&start).expect(&e.message).to_owned()
}

/// Starts the test with this name once more as another process, behind the words of `with`.
fn again(test: &str, with: &[&OsStr], vars: &[(&str, &Path)]) {
    let exe = env::current_exe().unwrap();
    let mut words = with.to_vec();
    words.extend([exe.as_os_str(), "--exact".as_ref(), test.as_ref()]);
    words.push("--nocapture".as_ref());
    let mut child = Command::new(words[0]);
    let out = child.args(&words[1..]).envs(vars.iter().copied()).output();
    let out = out.unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    // A skip in there would count as a pass, and nobody would see its line.
    let skipped = text.contains("SKIPPED") || err.contains("SKIPPED");
    assert!(
        out.status.success() && text.contains("1 passed") && !skipped,
        "{out:?}"
    );
}

// ---------------------------------------------------------------------------
// The rule
// ---------------------------------------------------------------------------

/// The short list, written down a second time.
const USUAL: [&str; 21] = [
    ".local/bin",
    ".local/lib",
    ".local/opt",
    ".nvm",
    ".volta",
    ".asdf",
    ".bun",
    ".deno",
    ".npm-global",
    ".pyenv",
    ".proto/tools",
    ".cargo/bin",
    ".rustup/toolchains",
    ".local/share/claude",
    ".local/share/mise",
    ".local/share/fnm",
    ".local/share/nvm",
    ".local/share/pnpm",
    ".local/share/volta",
    ".local/share/uv/tools",
    ".local/share/uv/python",
];

#[test]
fn a_hidden_folder_is_refused_unless_it_is_a_usual_place_for_tools() {
    let lab = Lab::new();
    for home in [&lab.home, &lab.account] {
        for name in USUAL {
            let below = lab.dir(home.join(name).join("a/bin"));
            admitted(&lab.owner(), &home.join(name));
            admitted(&lab.owner(), &below);
            // Only whole names count.
            let other = lab.dir(home.join(format!("{name}-other")));
            assert_eq!(reason(&lab.owner(), &other), secret(&other));
        }
        for name in [
            ".local",
            ".local/share",
            ".local/share/uv",
            ".cargo",
            ".rustup",
            ".proto",
        ] {
            let dir = home.join(name);
            assert_eq!(reason(&lab.owner(), &dir), mixed(&dir));
        }
        for (name, place) in [
            // Places that the first list of forbidden names has missed, and some that it had.
            (".var/app", ".var"),
            (".thunderbird", ".thunderbird"),
            (".gemini", ".gemini"),
            (".m2", ".m2"),
            (".local/share/opencode", ".local/share/opencode"),
            (".local/share/keyrings/a", ".local/share/keyrings"),
            (".local/state/any", ".local/state"),
            (".cargo/registry", ".cargo/registry"),
            (".ssh", ".ssh"),
            (".config/any/bin", ".config"),
            (".claude/local", ".claude"),
            (".cache/any", ".cache"),
            (".a-name-of-tomorrow", ".a-name-of-tomorrow"),
            ("snap/firefox", "snap"),
        ] {
            let dir = lab.dir(home.join(name));
            assert_eq!(reason(&lab.owner(), &dir), secret(home.join(place)));
        }
        for name in ["tools/node", "tools/.hidden", "go/bin"] {
            admitted(&lab.owner(), &lab.dir(home.join(name)));
        }
        assert_eq!(reason(&lab.owner(), home), mixed(home));
    }
    // It holds both of them.
    assert_eq!(reason(&lab.owner(), &lab.base), mixed(&lab.account));
}

/// Some owners keep all of these in one folder, with links in the home.
#[test]
fn the_real_place_of_a_secret_is_refused_wherever_it_lies() {
    for name in [
        ".ssh",
        ".config",
        ".config/gh",
        ".azure",
        ".pki",
        ".mozilla",
        ".gemini",
        ".npmrc",
        ".a-name-of-tomorrow",
        "snap",
        // Beside a usual place for tools, at each depth.
        ".local/state",
        ".local/share/keyrings",
        ".local/share/uv/credentials",
        ".cargo/credentials.toml",
        ".rustup/settings.toml",
        ".proto/any",
    ] {
        let lab = Lab::new();
        for (home, other) in [(&lab.home, "one"), (&lab.account, "two")] {
            let real = lab.dir(format!("{other}/dots/real/inside"));
            let real = real.parent().unwrap();
            let above = real.parent().unwrap();
            let beside = lab.dir(above.join("beside"));
            let dirs = [real, &real.join("inside"), above, above.parent().unwrap()];
            dirs.iter().for_each(|dir| admitted(&lab.owner(), dir));
            let place = lab.link(home.join(name), real);
            let owner = lab.owner();
            for dir in dirs {
                assert_eq!(reason(&owner, dir), secret(&place));
            }
            admitted(&owner, &beside);
        }
    }
    let lab = Lab::new();
    // A single file has a real place too.
    let file = lab.program("dots/netrc", "");
    let netrc = lab.link(".netrc", &file);
    assert_eq!(reason(&lab.owner(), file.parent().unwrap()), secret(netrc));
    // A usual place for tools can be a link, and only then its real place is allowed.
    for name in USUAL {
        let real = lab.dir(format!("real/{name}/bin"));
        let place = lab.link(name, real.parent().unwrap());
        admitted(&lab.owner(), &real);
        fs::remove_file(&place).unwrap();
        let place = lab.link(format!("{name}-other"), real.parent().unwrap());
        assert_eq!(reason(&lab.owner(), &real), secret(place));
    }
}

/// What lies in real homes. Nothing of it is opened, so nothing can block or fail.
#[test]
fn an_ordinary_home_with_many_entries_is_no_hindrance() {
    let lab = Lab::new();
    for n in 0..200 {
        lab.program(format!(".file-{n}"), "");
    }
    // A file, where others have a folder with tools.
    lab.program(".rustup", "");
    for place in [".", ".config", ".local/share", ".cargo"] {
        let name = |name| Path::new(place).join(name);
        lab.link(name(".broken"), "nothing");
        lab.link(name(".behind-a-file"), lab.home.join(".file-1/any"));
        lab.link(name(".circle"), ".circle");
        lab.link(name(".of-root"), "/root");
        // The whole name could be too long for the address of a socket.
        let dir = File::open(lab.home.join(place)).unwrap();
        UnixListener::bind(format!("/proc/self/fd/{}/.socket", dir.as_raw_fd())).unwrap();
        let closed = lab.dir(name(".closed"));
        fs::set_permissions(&closed, Permissions::from_mode(0o000)).unwrap();
    }
    let tools = [".local/bin", ".cargo/bin", "tools"].map(|name| lab.dir(name));
    tools.iter().for_each(|dir| admitted(&lab.owner(), dir));
    // Nobody can say where this one leads.
    let hidden = lab.link(".azure", lab.home.join(".closed/azure"));
    let e = lab.try_owner(&[]).unwrap_err();
    let denied = "Permission denied (os error 13)";
    assert_eq!(
        e.message,
        format!("{hidden:?} cannot be looked at: {denied}")
    );
    // Otherwise the folder of this test could not be deleted.
    for place in [".", ".config", ".local/share", ".cargo"] {
        let closed = lab.home.join(place).join(".closed");
        fs::set_permissions(closed, Permissions::from_mode(0o700)).unwrap();
    }
}

#[test]
fn moved_folders_for_settings_and_data_count_like_the_usual_ones() {
    let lab = Lab::new();
    for name in ["XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"] {
        let moved = lab.dir(format!("moved/{name}"));
        let below = lab.dir(moved.join("gh"));
        admitted(&lab.owner(), &below);
        let owner = lab.try_owner(&[(name, &moved)]).unwrap();
        assert_eq!(reason(&owner, &below), secret(&moved));
        assert_eq!(reason(&owner, &moved), secret(&moved));
    }
    let settings = lab.home.join("moved/XDG_CONFIG_HOME");
    let dots = lab.dir("dots");
    let entry = lab.link(settings.join("entry"), &dots);
    let owner = lab.try_owner(&[("XDG_CONFIG_HOME", &settings)]).unwrap();
    assert_eq!(reason(&owner, &dots), secret(entry));

    // By its variable, also when it is hidden in a home with two names, and by a link in the
    // usual place.
    let name = lab.link(lab.base.join("name"), &lab.home).join(".data");
    let (data, hidden) = (lab.dir("data"), lab.dir(".data"));
    let usual = lab.home.join(".local/share");
    for (data, var) in [(&data, &data), (&hidden, &name), (&data, &usual)] {
        if *var == usual {
            lab.link(&usual, data);
        }
        let dots = lab.dir("dots/wallet");
        let wallet = lab.link(data.join("wallet"), &dots);
        let vars: &[_] = match *var == usual {
            true => &[],
            false => &[("XDG_DATA_HOME", var.as_path())],
        };
        for name in &USUAL[13..] {
            let name = name.strip_prefix(".local/share/").unwrap();
            let dir = lab.dir(data.join(name));
            admitted(&lab.try_owner(vars).unwrap(), &dir);
        }
        let keyrings = lab.dir(data.join("keyrings"));
        let owner = lab.try_owner(vars).unwrap();
        // The home is looked at first, and has its real name there.
        let place = if *data == hidden { data } else { var };
        assert_eq!(reason(&owner, data), mixed(place));
        assert_eq!(reason(&owner, &data.join("uv")), mixed(place.join("uv")));
        assert_eq!(reason(&owner, &keyrings), secret(place.join("keyrings")));
        assert_eq!(reason(&owner, &dots), secret(place.join("wallet")));
        fs::remove_file(wallet).unwrap();
    }
}

#[test]
fn a_home_without_a_full_path_refuses_the_start() {
    let lab = Lab::new();
    let e = lab.try_owner(&[("HOME", Path::new("a/b"))]).unwrap_err();
    assert_eq!(e.message, "HOME is \"a/b\", which is no full path");
    assert!(lab.try_owner(&[("HOME", Path::new(""))]).is_err());
    // A relative XDG path counts as not set, as the XDG rules say.
    for name in [
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
    ] {
        lab.try_owner(&[(name, Path::new("a/b"))]).unwrap();
        lab.try_owner(&[(name, Path::new(""))]).unwrap();
    }
    let ssh = lab.dir(".ssh");
    let owner = lab
        .try_owner(&[("XDG_CONFIG_HOME", Path::new("a/b"))])
        .unwrap();
    assert_eq!(reason(&owner, &ssh), secret(&ssh));
    let missing = lab.home.join("missing");
    let e = lab.try_owner(&[("HOME", &missing)]).unwrap_err();
    assert!(
        e.message
            .starts_with(&format!("{missing:?} cannot be looked at: "))
    );

    // Another name for the home, and settings that nobody can list.
    let name = lab.link(lab.base.join("name"), &lab.home);
    let ssh = lab.dir(".ssh");
    let owner = lab.try_owner(&[("HOME", &name)]).unwrap();
    assert_eq!(reason(&owner, &ssh), secret(&ssh));
    let settings = lab.dir(".config");
    fs::set_permissions(&settings, Permissions::from_mode(0o300)).unwrap();
    let e = lab.try_owner(&[]).unwrap_err();
    assert_eq!(
        e.message,
        format!("{settings:?} cannot be looked at: Permission denied (os error 13)")
    );
    fs::set_permissions(&settings, Permissions::from_mode(0o700)).unwrap();
}

/// The only test with the real home. It looks at names there and opens no file.
#[test]
fn the_home_of_the_account_counts_also_with_another_one_in_home() {
    let lab = Lab::new();
    if let Some(real) = env::var_os(CHILD) {
        let owner = Owner::from_env(&lab.paths()).unwrap();
        assert_eq!(reason(&owner, Path::new(&real)), mixed(&real));
        let here = PathBuf::from(env::var_os("HOME").unwrap());
        assert_eq!(reason(&owner, &here), mixed(&here));
        return;
    }
    let real = env::home_dir().unwrap().canonicalize().unwrap();
    // Not below the real home, which would otherwise be refused as the folder above this one.
    let other = tempfile::tempdir_in("/tmp").unwrap();
    let test = "the_home_of_the_account_counts_also_with_another_one_in_home";
    again(test, &[], &[("HOME", other.path()), (CHILD, &real)]);
}

#[test]
fn the_folder_must_be_real_and_belong_to_the_owner_alone() {
    let lab = Lab::new();
    let owner = lab.owner();
    let tools = lab.dir("tools/bin");
    admitted(&owner, &tools);
    let name = lab.link("name", &tools);
    let above = lab.link("above", tools.parent().unwrap());
    let detour = lab.home.join("tools/../tools/bin");
    for dir in [name, above.join("bin"), detour] {
        let expected = format!("lies behind a link or `..`, and is really {tools:?}");
        assert_eq!(reason(&owner, &dir), expected);
    }
    let write = |dir: &Path, mode| fs::set_permissions(dir, Permissions::from_mode(mode)).unwrap();
    for dir in [tools.parent().unwrap(), &tools] {
        write(dir, 0o777);
        let expected = format!("cannot be used: others can write to the folder {dir:?}");
        assert_eq!(reason(&owner, &tools), expected);
        write(dir, 0o755);
    }
    let file = lab.program("tools/file", "");
    assert_eq!(reason(&owner, &file), "cannot be used: expected directory");
    let missing = reason(&owner, &lab.home.join("missing"));
    assert_eq!(
        missing,
        "cannot be used: No such file or directory (os error 2)"
    );
    // It belongs to root.
    let system = reason(&owner, Path::new("/var/spool"));
    assert_eq!(system, "cannot be used: unexpected owner");
}

/// Both folders outside the home belong to the user of this test, so only the place is wrong.
#[test]
fn places_that_a_yard_lacks_and_folders_of_sandyard_are_refused() {
    let lab = Lab::new();
    for place in ["/tmp", "/dev/shm"] {
        let dir = tempfile::tempdir_in(place).unwrap();
        assert_eq!(reason(&lab.owner(), dir.path()), "cannot appear in a yard");
    }
    let paths = lab.paths();
    let settings = paths.config_file.parent().unwrap();
    for own in [
        &paths.yards_dir.join("a/copy"),
        &paths.yards_dir.join("a/home/bin"),
        &paths.reviews_dir,
        &paths.logs_dir,
        &paths.runtime_dir,
        settings,
    ] {
        let expected = "touches the yard or Sandyard's own folders";
        assert_eq!(reason(&lab.owner(), &lab.dir(own)), expected);
    }
}

/// A mount comes along with the folder around it. A child of this test sees one that is not
/// there for anybody else. The name has the letters that the kernel writes as numbers.
#[test]
fn a_folder_with_a_mount_inside_is_refused() {
    if let Some(tools) = env::var_os(CHILD) {
        let (tools, lab) = (PathBuf::from(tools), Lab::new());
        let shown = format!("{}/in", tools.display());
        let shown = shown.replace('\\', "\\134").replace(' ', "\\040");
        let expected = format!("is a mount, or has one inside: {shown}");
        for dir in [&tools, &tools.join("in")] {
            assert_eq!(reason(&lab.owner(), dir), expected);
        }
        let beside = reason(&lab.owner(), &tools.join("beside"));
        assert!(!beside.contains("mount"), "{beside}");
        return;
    }
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    let lab = Lab::new();
    let tools = lab.dir("my to\\ols");
    let inside = lab.dir(tools.join("in"));
    lab.dir(tools.join("beside"));
    admitted(&lab.owner(), &tools);
    let words = ["/usr/bin/bwrap", "--dev-bind", "/", "/", "--tmpfs"].map(OsStr::new);
    let words = [&words[..], &[inside.as_os_str()]].concat();
    let test = "a_folder_with_a_mount_inside_is_refused";
    again(test, &words, &[(CHILD, &tools)]);
}

/// The same for a release of Codex, which nobody has listed, and for homes that no yard can show. A
/// child of this test sees the false home there.
#[test]
fn a_codex_release_with_a_mount_or_in_an_unfit_home_gets_its_own_next_step() {
    const TEST: &str = "a_codex_release_with_a_mount_or_in_an_unfit_home_gets_its_own_next_step";
    let find = |home: &Path| {
        let paths = SandyardPaths::with_base(Path::new("/var/none"));
        let var = |name: &str| (name == "HOME").then(|| home.into());
        let owner = Owner::new(home, var, &paths).unwrap();
        find_agent_program(&get_preset(PresetKind::Codex).unwrap(), &[], &owner, None)
    };
    if let Some(home) = env::var_os(CHILD) {
        let home = PathBuf::from(home);
        let e = find(&home).unwrap_err();
        let (reason, step) = match home.to_str().unwrap() {
            "/home/yard" => (
                "a folder of its own",
                "A yard has its own home at /home/yard",
            ),
            "/srv/me" => ("cannot appear in a yard", "your home lies elsewhere"),
            _ => (
                "is a mount, or has one inside",
                "Unmount it, and start again.",
            ),
        };
        let hint = e.hint.unwrap();
        assert!(
            e.message.contains(reason) && hint.contains(step),
            "{} {hint}",
            e.message
        );
        assert!(e.message.contains("The Codex release"), "{}", e.message);
        return;
    }
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    let lab = Lab::new();
    let release = lab.dir(".codex/packages/standalone/releases/1");
    lab.program(release.join("bin/codex"), SCRIPT);
    let inside = lab.dir(release.join("codex-path"));
    lab.link(".codex/packages/standalone/current", "releases/1");
    find(&lab.home).unwrap();
    let wall = ["/usr/bin/bwrap", "--dev-bind", "/", "/"].map(OsStr::new);
    let with = |more: &[&OsStr], home: &Path| {
        again(TEST, &[&wall, more].concat(), &[(CHILD, home)]);
    };
    with(&["--tmpfs".as_ref(), inside.as_os_str()], &lab.home);
    let here = OsStr::new(env!("CARGO_MANIFEST_DIR"));
    for (above, home) in [("/home", "/home/yard"), ("/srv", "/srv/me")] {
        // The test program itself can lie below `/home`.
        let words = ["--tmpfs", above, "--bind"].map(OsStr::new);
        let false_home = [lab.home.as_os_str(), OsStr::new(home)];
        let program = [OsStr::new("--bind"), here, here];
        with(
            &[&words[..], &false_home, &program].concat(),
            Path::new(home),
        );
    }
}

/// A child of this test sees the home at a second place too. There, everything but the system
/// belongs to its own user, so it can also admit a folder.
#[test]
fn a_second_name_of_the_home_changes_nothing() {
    let second = Path::new("/var/second");
    if let Some(home) = env::var_os(CHILD) {
        let mut lab = Lab::new();
        lab.home = home.into();
        let owner = lab.owner();
        for home in [&lab.home, &second.join("home")] {
            admitted(&owner, &home.join(".nvm"));
            admitted(&owner, &home.join("tools"));
            let hidden = reason(&owner, &home.join(".mozilla"));
            assert_eq!(hidden, secret(lab.home.join(".mozilla")));
            assert_eq!(reason(&owner, home), mixed(&lab.home));
        }
        return;
    }
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    let lab = Lab::new();
    for name in [".nvm", "tools", ".mozilla"] {
        lab.dir(name);
    }
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).parent().unwrap();
    let mut words: Vec<&OsStr> = "/usr/bin/bwrap --ro-bind /usr /usr --symlink usr/lib /lib \
         --symlink usr/lib64 /lib64 --proc /proc --dev /dev --tmpfs /tmp --bind"
        .split(' ')
        .map(OsStr::new)
        .collect();
    words.extend([target, target].map(Path::as_os_str));
    words.extend(["--bind".as_ref(), lab.base.as_os_str(), second.as_os_str()]);
    again(
        "a_second_name_of_the_home_changes_nothing",
        &words,
        &[(CHILD, &lab.home)],
    );
}

// ---------------------------------------------------------------------------
// The search
// ---------------------------------------------------------------------------

const SCRIPT: &str = "#!/bin/sh\nexit 7\n";

fn line(e: &Refusal) -> Option<&str> {
    let (text, line) = e.hint.as_ref().unwrap().split_once('\n')?;
    assert!(text.contains("config/sandyard/config.toml\""), "{text}");
    Some(line)
}

/// Follows the advice: the folders of its line, as the rules read it.
fn advice(e: &Refusal) -> Vec<PathBuf> {
    // As the owner sees it.
    let shown = e.to_string();
    let shown = shown.lines().last().unwrap();
    assert_eq!(Some(shown), line(e), "{e}");
    parse_rules_toml(shown).expect(shown).tool_dirs
}

/// Starts a program with only the system and these folders. Keep Bubblewrap's error output.
fn start(program: &Path, dirs: &[PathBuf]) -> Output {
    let mut wall = Command::new("/usr/bin/bwrap");
    wall.args([
        "--ro-bind",
        "/usr",
        "/usr",
        "--unshare-all",
        "--die-with-parent",
    ]);
    for link in ["bin", "lib", "lib64", "sbin"] {
        wall.args(["--symlink", &format!("usr/{link}"), &format!("/{link}")]);
    }
    for dir in dirs {
        wall.arg("--ro-bind").args([dir, dir]);
    }
    wall.arg("--").arg(program).output().unwrap()
}

/// Whether [`start`] can build its wall here. The search is checked without it too.
fn real_wall() -> bool {
    !needs::skip_part(", the starts behind a real wall", &[Need::Bubblewrap])
}

/// Installs `text` as the runnable program at `path`, with the mode `0o755`.
fn install_program(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    helpers::write(path, text, 0o755);
}

/// Its name, what makes it, and the folders that it needs.
type Way = (&'static str, fn(&Lab), &'static [&'static str]);

/// Each way to the program needs exactly these folders. The advice names them, the search is
/// content with them, and a real wall agrees each time.
#[test]
fn the_yard_must_show_every_part_of_the_way() {
    let ways: [Way; 8] = [
        (
            "a file",
            |lab| {
                let path = lab.home.join("bin/fake-agent");
                install_program(&path, SCRIPT);
            },
            &["bin"],
        ),
        (
            "a link, as Claude Code's own installer makes it",
            |lab| {
                let real = lab.home.join(".local/share/claude/versions/2.1");
                install_program(&real, SCRIPT);
                lab.link("bin/fake-agent", real);
            },
            &[".local/share/claude/versions", "bin"],
        ),
        (
            "a relative link, as npm makes it",
            |lab| {
                let cli = lab.home.join("lib/node_modules/claude/cli");
                install_program(&cli, SCRIPT);
                lab.link("bin/fake-agent", "../lib/node_modules/claude/cli");
            },
            &["bin", "lib/node_modules/claude"],
        ),
        (
            "a hop through a third folder",
            |lab| {
                let real = lab.home.join("real/agent");
                install_program(&real, SCRIPT);
                let hop = lab.link("hop/agent", real);
                lab.link("bin/fake-agent", hop);
            },
            &["bin", "hop", "real"],
        ),
        (
            "a link to a folder in the middle",
            |lab| {
                let real = lab.home.join("real/agent");
                install_program(&real, SCRIPT);
                let middle = lab.link("shown/versions", lab.home.join("real"));
                lab.link("bin/fake-agent", middle.join("agent"));
            },
            &["bin", "real", "shown"],
        ),
        (
            "`..` after a link, with a false program where the text leads",
            |lab| {
                let real = lab.home.join("real/agent");
                install_program(&real, SCRIPT);
                lab.program("shown/agent", "#!/bin/sh\nexit 8\n");
                let jump = lab.link("shown/jump", lab.dir("real/sub"));
                lab.link("bin/fake-agent", jump.join("../agent"));
            },
            &["bin", "real", "shown"],
        ),
        (
            "`..` out of a folder that is only passed",
            |lab| {
                let real = lab.home.join("real/agent");
                install_program(&real, SCRIPT);
                let pass = lab.dir("pass");
                lab.link("bin/fake-agent", pass.join("../real/agent"));
            },
            &["bin", "pass", "real"],
        ),
        (
            "an interpreter of its own",
            |lab| {
                lab.link("python/python3", "/bin/sh");
                let first = format!("#!{}/python/python3\nexit 7\n", lab.home.display());
                let path = lab.home.join("bin/fake-agent");
                install_program(&path, &first);
            },
            &["bin", "python"],
        ),
    ];
    let wall = real_wall();
    for (what, make, needed) in ways {
        let lab = Lab::new();
        make(&lab);
        let bin = lab.home.join("bin");
        let needed: Vec<_> = needed.iter().map(|dir| lab.home.join(dir)).collect();
        for missing in &needed {
            // The advice also keeps what is admitted already.
            let mut some = needed.clone();
            some.retain(|dir| dir != missing);
            let e = lab.find(&some, &[&bin]).expect_err(what);
            assert_eq!(e.kind, RefusalKind::SetupFailed, "{what}: {e}");
            let program = bin.join("fake-agent");
            let start_of = format!("A yard cannot start Claude Code, because {program:?} ");
            let reason = e.message.strip_prefix(&start_of).expect(&e.message);
            let is_script = what.contains("interpreter") && missing.ends_with("python");
            let interpreter = format!("is a script for \"{}/python3\", which ", missing.display());
            let reason = reason.strip_prefix(&*interpreter).unwrap_or_else(|| {
                assert!(!is_script, "{reason}");
                reason
            });
            let expected = format!("needs folders that the yard does not show: [{missing:?}].");
            assert_eq!(reason, expected, "{what}");
            let mut proposed = some.clone();
            proposed.push(missing.clone());
            assert_eq!(advice(&e), proposed, "{what}");
            if wall {
                let out = start(&program, &some);
                let code = out.status.code();
                assert_ne!(code, Some(7), "{what} without {missing:?}: {out:?}");
            }
        }
        let e = lab.find(&[], &[&bin]).expect_err(what);
        assert_eq!(advice(&e), needed, "{what}");
        let found = lab.find(&needed, &[]).expect(what);
        assert_eq!(found, bin.join("fake-agent"));
        if wall {
            let out = start(&found, &needed);
            assert_eq!(out.status.code(), Some(7), "{what}: {out:?}");
        }
    }
}

#[test]
fn a_new_tool_folder_with_codex_does_not_replace_the_listed_codex() {
    for (listed, chosen) in [
        (&["z", "a"][..], "a"),
        (&["z"][..], "z"),
        (&["a", "z"][..], "z"),
    ] {
        let lab = Lab::new();
        let dirs: Vec<_> = listed.iter().map(|name| lab.dir(name)).collect();
        let codex = lab.program(format!("{chosen}/codex"), SCRIPT);
        let other = lab.program("m/other-agent", SCRIPT);
        lab.program("m/codex", SCRIPT);
        let new = other.parent().unwrap();
        assert_eq!(lab.find_named("codex", &dirs, &[]).unwrap(), codex);
        let missing = lab.find_named("other-agent", &dirs, &[new]).unwrap_err();
        let proposed = advice(&missing);
        assert_eq!(
            lab.find_named("other-agent", &proposed, &[]).unwrap(),
            other
        );
        assert_eq!(
            lab.find_named("codex", &proposed, &[]).unwrap(),
            codex,
            "{listed:?}"
        );
        assert_eq!(proposed, [dirs, vec![new.to_owned()]].concat());
    }
}

#[test]
fn advice_for_another_agent_keeps_the_first_choice() {
    let lab = Lab::new();
    let names = ["z", "a"].map(|dir| lab.program(format!("{dir}/fake-agent"), SCRIPT));
    let dirs = names.each_ref().map(|p| p.parent().unwrap().to_owned());
    assert_eq!(lab.find(&dirs, &[]).unwrap(), names[0]);
    let other = lab.program("m/other-agent", SCRIPT);
    let missing = lab
        .find_named("other-agent", &dirs, &[other.parent().unwrap()])
        .unwrap_err();
    let proposed = advice(&missing);
    assert_eq!(
        lab.find_named("other-agent", &proposed, &[]).unwrap(),
        other
    );
    assert_eq!(lab.find(&proposed, &[]).unwrap(), names[0]);
}

#[test]
fn the_first_tool_folder_in_the_settings_supplies_the_agent() {
    let lab = Lab::new();
    let names = ["b", "a"].map(|dir| lab.program(format!("{dir}/fake-agent"), SCRIPT));
    let dirs = names.each_ref().map(|p| p.parent().unwrap().to_owned());
    let configured = |order: &[PathBuf]| {
        let rules = parse_rules_toml(&format!("tool_dirs = {order:?}")).unwrap();
        lab.find(&rules.tool_dirs, &[]).unwrap()
    };
    assert_eq!(configured(&dirs), names[0]);
    assert_eq!(configured(&[dirs[1].clone(), dirs[0].clone()]), names[1]);
}

#[test]
fn tool_folders_come_before_the_system_and_in_their_order() {
    let lab = Lab::new();
    let names = ["b", "a"].map(|dir| lab.program(format!("{dir}/fake-agent"), SCRIPT));
    let dirs = names.each_ref().map(|p| p.parent().unwrap().to_owned());
    assert_eq!(lab.find(&dirs, &[]).unwrap(), names[0]);
    // Without a tool folder, the one of the system.
    let system = lab.find_named("sh", &dirs, &[]).unwrap();
    assert!(["/usr/bin/sh", "/usr/local/bin/sh"].contains(&system.to_str().unwrap()));
    let own = lab.program("a/sh", SCRIPT);
    assert_eq!(lab.find_named("sh", &dirs, &[]).unwrap(), own);
    // Each tool folder checks itself and then its `bin` before moving to the next listed folder.
    let below = lab.home.join("package/bin/fake-agent");
    install_program(&below, SCRIPT);
    let package = lab.home.join("package");
    let all = [package.clone(), dirs[0].clone()];
    assert_eq!(lab.find(&all, &[]).unwrap(), below);
    assert_eq!(lab.find(&all[..1], &[]).unwrap(), below);
    if real_wall() {
        let out = start(&below, &[package]);
        assert_eq!(out.status.code(), Some(7), "{out:?}");
    }
    let direct = lab.program("package/fake-agent", SCRIPT);
    assert_eq!(lab.find(&all, &[]).unwrap(), direct);
    // A link there shows no more than any other one.
    lab.link("linked/bin", &dirs[0]);
    let e = lab.find(&[lab.home.join("linked")], &[]).unwrap_err();
    assert!(e.message.contains("does not show"), "{e}");
    // A broken one does not hide a good one behind it.
    fs::set_permissions(&names[0], Permissions::from_mode(0o644)).unwrap();
    assert_eq!(lab.find(&dirs, &[]).unwrap(), names[1]);
    // A folder in `PATH` can have another name, but only its real one can be admitted.
    let name = lab.link("name", &dirs[1]);
    assert_eq!(
        advice(&lab.find(&[], &[&name]).unwrap_err()),
        [dirs[1].clone()]
    );
}

#[test]
fn following_tool_dir_advice_keeps_an_agent_in_an_earlier_folders_bin() {
    let lab = Lab::new();
    let z = lab.home.join("z");
    let z_codex = lab.program("z/bin/codex", SCRIPT);
    let m_claude = lab.program("m/claude", SCRIPT);
    let _m_codex = lab.program("m/codex", SCRIPT);
    let m = m_claude.parent().unwrap().to_owned();

    // Before adding `m`, `codex` is found in `z/bin` and `claude` advises appending `m`.
    assert_eq!(
        lab.find_named("codex", std::slice::from_ref(&z), &[])
            .unwrap(),
        z_codex
    );
    let err = lab
        .find_named("claude", std::slice::from_ref(&z), &[m.as_path()])
        .unwrap_err();
    let advised = advice(&err);
    assert_eq!(advised, [z.clone(), m]);

    // Following the advised `tool_dirs = [z, m]` finds `claude` in `m` without switching `codex`
    // from `z/bin/codex` to `m/codex`.
    assert_eq!(lab.find_named("claude", &advised, &[]).unwrap(), m_claude);
    assert_eq!(lab.find_named("codex", &advised, &[]).unwrap(), z_codex);

    // Within `z` itself, `z/codex` still precedes `z/bin/codex`.
    let z_direct = lab.program("z/codex", SCRIPT);
    assert_eq!(lab.find_named("codex", &advised, &[]).unwrap(), z_direct);
}

/// The system has `sh`, and the owner's shell would start another one.
#[test]
fn a_program_that_the_search_has_passed_over_is_named_with_its_advice() {
    let lab = Lab::new();
    let owner = lab.owner();
    let mut preset = get_preset(PresetKind::Claude).unwrap();
    preset.command = vec!["sh".to_owned()];
    let said = |dirs: &[PathBuf], search: &[&Path]| {
        let dirs = validate_tool_dirs(dirs, &owner).unwrap();
        let path = env::join_paths(search).unwrap();
        let chosen = find_agent_program(&preset, &dirs, &owner, Some(&path)).unwrap();
        passed_over(&preset, &dirs, &owner, Some(&path), &chosen)
    };
    let system = Path::new("/usr/bin");
    let own = lab.program("own/sh", "#!/bin/sh\ntouch \"$0.started\"\n");
    let dir = own.parent().unwrap();
    let text = said(&[], &[dir, system]).unwrap();
    let start = format!(
        "The first sh in your PATH is not the one in the yard, because {own:?} needs folders that \
         the yard does not show: [{dir:?}].\nWrite this line at the top of "
    );
    assert!(text.starts_with(&start), "{text}");
    let line = text.lines().last().unwrap();
    assert_eq!(parse_rules_toml(line).unwrap().tool_dirs, [dir]);
    // Whoever follows the advice hears nothing more, and gets that program.
    assert_eq!(lab.find_named("sh", &[dir.to_owned()], &[]).unwrap(), own);
    assert_eq!(said(&[dir.to_owned()], &[dir, system]), None);

    // It claims no more than it knows: a version manager has not said which program is the real
    // one. The owner who has admitted that one hears nothing either.
    let mise = lab.program("system/mise", SCRIPT);
    let link = lab.link("wrappers/sh", &mise);
    let wrappers = link.parent().unwrap();
    assert_eq!(
        said(&[], &[wrappers, dir]).unwrap(),
        format!(
            "The first sh in your PATH is not the one in the yard, because {link:?} only calls \
             the version manager mise.\nRun `mise which sh` outside the yard, and list the folder \
             of the program that it names in tool_dirs."
        )
    );
    assert_eq!(said(&[dir.to_owned()], &[wrappers]), None);

    // The shell takes the one of the system, also under another name.
    let same = lab.link("same/sh", "/usr/bin/sh");
    lab.link("broken/sh", "nowhere");
    let plain = lab.program("plain/sh", SCRIPT);
    fs::set_permissions(&plain, Permissions::from_mode(0o644)).unwrap();
    // A shell goes past what it cannot start, and so does this.
    for no_program in ["broken", "plain", "empty"].map(|name| lab.dir(name)) {
        assert_eq!(said(&[], &[&no_program, dir]).as_ref(), Some(&text));
        assert_eq!(said(&[], &[&no_program, system, dir]), None);
    }
    for search in [&[][..], &[system, dir], &[same.parent().unwrap(), dir]] {
        assert_eq!(said(&[], search), None, "{search:?}");
    }
    assert!(!dir.join("sh.started").exists());
}

/// The reason, the text of the program, and what else makes it.
type Case = (&'static str, &'static str, fn(&Path));

#[test]
fn something_else_in_the_place_of_the_program_is_refused() {
    let lab = Lab::new();
    let bin = lab.dir("bin");
    let claude = bin.join("fake-agent");
    let cases: [Case; 8] = [
        (
            "leads to {home}, which is no program that can be started",
            "",
            |p| symlink("..", p).unwrap(),
        ),
        ("is a circle of links", "", |p| symlink(p, p).unwrap()),
        (
            "leads to {home}/gone, which cannot be opened: No such file or directory (os error 2)",
            "",
            |p| symlink("../gone", p).unwrap(),
        ),
        (
            "leads to {home}/bin/fake-agent, which is no program that can be started",
            "",
            |p| fs::create_dir(p).unwrap(),
        ),
        (
            "leads to {home}/bin/fake-agent, which is no program that can be started",
            "",
            |p| fs::write(p, SCRIPT).unwrap(),
        ),
        (
            "is a script for \"sandyard-no-node\", which the yard does not have",
            "#!/usr/bin/env sandyard-no-node\n",
            |_| (),
        ),
        (
            "is a script for \"sandyard-no-node\", which the yard does not have",
            "#! /usr/bin/env -S A=b sandyard-no-node --option\n",
            |_| (),
        ),
        (
            "is a script for \"/no/such/node\", which the yard does not have",
            "#!/no/such/node",
            |_| (),
        ),
    ];
    for (reason, text, make) in cases {
        if !text.is_empty() {
            lab.program(&claude, text);
        }
        make(&claude);
        let e = lab.find(from_ref(&bin), &[]).unwrap_err();
        let reason = reason.replace("{home}/gone", &format!("{:?}", lab.home.join("gone")));
        let reason = reason.replace("{home}/bin/fake-agent", &format!("{claude:?}"));
        let reason = reason.replace("{home}", &format!("{:?}", lab.home));
        let start = format!("A yard cannot start Claude Code, because {claude:?}");
        assert_eq!(e.message, format!("{start} {reason}."));
        let hint = e.hint.unwrap();
        // A program named without a path is looked for in the system folders alone.
        if text == "#!/usr/bin/env sandyard-no-node\n" {
            assert_eq!(
                hint,
                "Install `sandyard-no-node` so that it is in /usr/bin, /usr/local/bin or /bin, \
                 where a yard looks for the program of a script, or install a build of the agent \
                 that is one program."
            );
        } else {
            assert!(hint.starts_with(
                "Install Claude Code so that `fake-agent` is in /usr/bin, /usr/local/bin or /bin"
            ));
            assert!(
                hint.contains(&format!(
                    "`tool_dirs` in {}",
                    shown_path(&lab.paths().config_file)
                )),
                "{hint}"
            );
        }
        if claude.is_dir() && !claude.is_symlink() {
            fs::remove_dir(&claude).unwrap();
        } else {
            fs::remove_file(&claude).unwrap();
        }
    }
    let e = lab.find(&[bin], &[]).unwrap_err();
    assert_eq!(
        e.message,
        "Claude Code (fake-agent) is not installed where a yard can start it."
    );
    // The usual form of a script that the yard can start.
    for text in [
        "#!/usr/bin/env sh\n",
        "#!/usr/bin/env -S sh -e\n",
        "\x7fELF",
    ] {
        lab.program(&claude, text);
        assert_eq!(lab.find(&[lab.home.join("bin")], &[]).unwrap(), claude);
    }
}

/// As on a real computer: `claude` in `PATH` is a link to the program of mise, and the real
/// one lies below the data of mise.
#[test]
fn a_version_manager_is_never_the_agent() {
    let lab = Lab::new();
    let mise = lab.program("system/mise", SCRIPT);
    let data = lab.home.join(".local/share/mise");
    let wrapper = lab.link(data.join("command-wrappers/bin/fake-agent"), &mise);
    let real = lab.program(data.join("installs/claude/2.1.346/fake-agent"), SCRIPT);
    let (wrappers, installs) = (wrapper.parent().unwrap(), real.parent().unwrap());

    let check = |e: Refusal, program: &Path, manager: &str, command: &str| {
        assert_eq!(
            e.message,
            format!(
                "A yard cannot start Claude Code, because {program:?} only calls the version \
                 manager {manager}."
            )
        );
        let hint = e.hint.unwrap();
        assert!(
            hint.starts_with(&format!("Run `{command}` outside the yard")),
            "{hint}"
        );
    };
    // Also when both folders are admitted.
    let both = [wrappers.to_owned(), mise.parent().unwrap().to_owned()];
    for (dirs, search) in [(&[][..], &[wrappers][..]), (&both, &[])] {
        let e = lab.find(dirs, search).unwrap_err();
        check(e, &wrapper, "mise", "mise which fake-agent");
    }
    // The folder that `mise which fake-agent` names.
    assert_eq!(lab.find(&[installs.to_owned()], &[wrappers]).unwrap(), real);

    for (file, folder, manager, command) in [
        ("mise", "mise", "mise", "mise which fake-agent"),
        ("asdf", ".asdf", "asdf", "asdf which fake-agent"),
        ("volta", "volta", "volta", "volta which fake-agent"),
        ("volta-shim", "", "volta-shim", "volta which fake-agent"),
        (
            "fnm",
            "fnm",
            "fnm",
            "fnm exec --using=default which fake-agent",
        ),
        ("proto", ".proto", "proto", "proto bin fake-agent"),
        ("proto-shim", "", "proto-shim", "proto bin fake-agent"),
        ("pyenv", ".pyenv", "pyenv", "pyenv which fake-agent"),
    ] {
        let lab = Lab::new();
        // Arch and others give the file itself a longer name.
        lab.program(format!("opt/{file}-2026.1"), SCRIPT);
        lab.link(format!("opt/{file}"), format!("{file}-2026.1"));
        let link = lab.link("bin/fake-agent", format!("../opt/{file}"));
        let e = lab.find(&[], &[link.parent().unwrap()]).unwrap_err();
        check(e, &link, manager, command);
        // A script, as asdf makes it.
        if !folder.is_empty() {
            let text = format!("#!/bin/sh\nexec {file} exec fake-agent \"$@\"\n");
            let shim = lab.program(format!("{folder}/shims/fake-agent"), &text);
            let e = lab.find(&[], &[shim.parent().unwrap()]).unwrap_err();
            check(e, &shim, manager, command);
        }
    }
    let shim = lab.program("any/shims/fake-agent", SCRIPT);
    let e = lab.find(&[], &[shim.parent().unwrap()]).unwrap_err();
    let reason = "is in a folder of shims, which only call a version manager.";
    assert!(e.message.ends_with(reason), "{}", e.message);
}

#[test]
fn the_advice_is_always_a_valid_line_and_names_only_allowed_folders() {
    let lab = Lab::new();
    let long = format!("{0}/{0}", "long".repeat(50));
    for name in [
        "a b",
        "a\"b'c\\d",
        "a\u{a0}b",
        "👩\u{200d}💻",
        "Grüße",
        &long,
    ] {
        let program = lab.program(format!("{name}/fake-agent"), SCRIPT);
        let dir = program.parent().unwrap().to_owned();
        let e = lab.find(&[], &[&dir]).unwrap_err();
        assert_eq!(advice(&e), from_ref(&dir));
        assert_eq!(lab.find(&[dir], &[]).unwrap(), program);
    }
    // A folder that no yard may show gets the repair of that folder, and never the advice to put
    // it in `tool_dirs`. Only a name that cannot be shown gets the advice to install elsewhere.
    let refused = |dir: &Path, reason: &str, step: Option<&str>| {
        lab.program(dir.join("fake-agent"), SCRIPT);
        let e = lab.find(&[], &[dir]).unwrap_err();
        assert_eq!(line(&e), None, "{e}");
        let hint = e.hint.unwrap();
        let install =
            "Install Claude Code so that `fake-agent` is in /usr/bin, /usr/local/bin or /bin";
        let tool_dirs = format!("`tool_dirs` in {}", shown_path(&lab.paths().config_file));
        assert!(hint.contains(reason), "{hint}");
        match step {
            Some(step) => {
                assert!(hint.contains(step), "{hint}");
                assert!(
                    !hint.contains(install) && !hint.contains(&tool_dirs),
                    "{hint}"
                );
            }
            None => assert!(
                hint.contains(install) && hint.contains(&tool_dirs),
                "{hint}"
            ),
        }
        assert!(!format!("{}{hint}", e.message).contains(['\x1b', '\n', '\u{202e}']));
    };
    for name in ["a\x1b[31m\nb", "a\u{202e}b", "a\u{9b}b"] {
        refused(
            &lab.home.join(name),
            "has letters that cannot be shown",
            None,
        );
    }
    let none = |dir: &Path, reason: &str| refused(dir, reason, Some(". "));
    for (name, place) in [
        (".config/any", ".config"),
        (".azure/bin", ".azure"),
        (".claude/local", ".claude"),
        (".local/state", ".local/state"),
    ] {
        none(&lab.home.join(name), &secret(lab.home.join(place)));
    }
    for dir in [&lab.dir(".cargo"), &lab.home] {
        none(dir, &mixed(dir));
    }
    let own = lab.paths().yards_dir.join("one/home/bin");
    none(&own, "touches the yard or Sandyard's own folders");
    let elsewhere = tempfile::tempdir_in("/tmp").unwrap();
    none(elsewhere.path(), "cannot appear in a yard");
}

/// Only projects with a yard (and the start's own project) trigger the warning. Imitated folders
/// of nvm, npm, Homebrew and `~/.local/bin`, a home that is a Git repository, a folder that only
/// holds projects, and another Git project without yards stay silent. When the yards folder or a
/// yard's identity cannot be read, a program in a Git project warns, while one outside every
/// project does not touch the yards folder.
#[test]
fn non_yard_git_projects_and_usual_install_places_do_not_warn_unless_yards_are_unreadable() {
    let lab = Lab::new();
    let git_init = |dir: &Path| {
        fs::create_dir_all(dir).unwrap();
        let id = [
            "-c",
            "user.name=Owner",
            "-c",
            "user.email=owner@example.invalid",
        ];
        for args in [
            &["init", "-q", "-b", "main"][..],
            &["commit", "-q", "--allow-empty", "-m", "first"],
        ] {
            let mut cmd = helpers::git::git_command(dir);
            assert!(cmd.args(id).args(args).status().unwrap().success());
        }
    };

    let shop = lab.home.join("shop");
    git_init(&shop);
    // Home itself has a `.git` repository (for dotfiles).
    git_init(&lab.home);

    // Another Git project without any yard.
    let quiet = lab.home.join("quiet");
    git_init(&quiet);
    let quiet_bin = quiet.join("bin");
    let in_quiet = lab.program(quiet_bin.join("claude"), SCRIPT);

    // Imitated nvm (`.nvm/.git`, no yard), npm, Homebrew (with `.git`, no yard), `~/.local/bin`
    // with a Claude-style version link, and a holding folder that contains a project with a yard.
    let nvm = lab.home.join(".nvm");
    git_init(&nvm);
    let nvm_bin = nvm.join("versions/node/v22.1.0/bin");
    lab.program(nvm_bin.join("claude"), SCRIPT);

    let npm_bin = lab.dir(".npm-global/bin");
    lab.program(npm_bin.join("claude"), SCRIPT);

    let brew = lab.home.join("homebrew");
    git_init(&brew);
    let brew_bin = brew.join("bin");
    lab.program(brew_bin.join("claude"), SCRIPT);

    let local_bin = lab.dir(".local/bin");
    let version = lab.program(".local/share/claude/versions/2.1.0", SCRIPT);
    lab.link(local_bin.join("claude"), &version);

    let holder = lab.dir("holder");
    let held = holder.join("held");
    git_init(&held);
    let paths = SandyardPaths {
        config_file: lab.home.join(".config/sandyard/config.toml"),
        yards_dir: lab.home.join(".local/share/sandyard/yards"),
        reviews_dir: lab.home.join(".local/share/sandyard/reviews"),
        logs_dir: lab.home.join(".local/state/sandyard/logs"),
        runtime_dir: lab.base.join("runtime/sandyard"),
    };
    fs::create_dir_all(&paths.runtime_dir).unwrap();
    fs::set_permissions(&paths.runtime_dir, Permissions::from_mode(0o700)).unwrap();
    {
        let id = sandyard::yards::identify_project(&held).unwrap();
        let yard_id = YardId::new("held-yard").unwrap();
        let (yard, lock) =
            sandyard::yards::acquire_yard(&paths, &id, Some(PresetKind::Claude), Some(&yard_id))
                .unwrap();
        sandyard::yards::finalize_staging_yard(&yard).unwrap();
        drop(lock);
    }
    // A plain program directly inside `holder` (does not lead into `held`).
    lab.program(holder.join("claude"), SCRIPT);

    let set_tools = |dirs: &[&Path]| {
        fs::create_dir_all(paths.config_file.parent().unwrap()).unwrap();
        helpers::write(&paths.config_file, format!("tool_dirs = {dirs:?}\n"), 0o600);
    };
    let check_json = || -> serde_json::Value {
        let out = Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &lab.home)
            .env("XDG_RUNTIME_DIR", lab.base.join("runtime"))
            .current_dir(&shop)
            .args(["check", "--agent", "claude", "--json"])
            .output()
            .unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("invalid JSON: {e}: {stdout}{stderr}"))
    };

    for (what, dirs) in [
        ("another project without yards", vec![quiet_bin.as_path()]),
        ("nvm with .git and no yards", vec![nvm_bin.as_path()]),
        ("npm global bin", vec![npm_bin.as_path()]),
        ("homebrew with .git and no yards", vec![brew_bin.as_path()]),
        (
            "~/.local/bin with home .git",
            vec![local_bin.as_path(), version.parent().unwrap()],
        ),
        (
            "holding folder whose program stays outside held project",
            vec![holder.as_path()],
        ),
    ] {
        set_tools(&dirs);
        let parsed = check_json();
        let agent = &parsed["data"]["agent"];
        assert_eq!(agent["passed"], true, "{what}: {parsed}");
        assert!(agent["note"].is_null(), "{what}: {parsed}");
    }

    // When `yards_dir` cannot be read, a program in a Git project warns, while one outside every
    // project stays silent without needing to read `yards_dir`.
    fs::set_permissions(&paths.yards_dir, Permissions::from_mode(0o000)).unwrap();

    set_tools(&[quiet_bin.as_path()]);
    let parsed = check_json();
    let expected = format!(
        "sandyard: warning: Claude Code starts from {in_quiet:?}, which leads into the Git \
         project {quiet:?}. Sandyard cannot read all yards, so agents may work there, and what you \
         land there could change this program for your yards.\nTo avoid that, install Claude Code \
         outside your projects. If {quiet_bin:?} is in tool_dirs, take it out."
    );
    assert_eq!(parsed["data"]["agent"]["passed"], true, "{parsed}");
    assert_eq!(parsed["data"]["agent"]["note"], expected, "{parsed}");

    set_tools(&[local_bin.as_path(), version.parent().unwrap()]);
    let parsed = check_json();
    assert_eq!(parsed["data"]["agent"]["passed"], true, "{parsed}");
    assert!(
        parsed["data"]["agent"]["note"].is_null(),
        "outside every project must not read yards_dir: {parsed}"
    );

    fs::set_permissions(&paths.yards_dir, Permissions::from_mode(0o700)).unwrap();

    // When a single yard's identity cannot be read, a program in a Git project also warns.
    let broken = paths.yards_dir.join("broken-yard");
    fs::create_dir_all(&broken).unwrap();
    let bad_identity = broken.join("identity");
    helpers::write(&bad_identity, "{not-json", 0o600);
    set_tools(&[quiet_bin.as_path()]);
    let parsed = check_json();
    assert_eq!(parsed["data"]["agent"]["passed"], true, "{parsed}");
    assert_eq!(parsed["data"]["agent"]["note"], expected, "{parsed}");
}
