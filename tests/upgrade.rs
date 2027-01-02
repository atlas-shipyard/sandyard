//! The upgrade of the stores, and the lock that everything else shares (`src/upgrade.rs`).
//!
//! Most tests play on a small computer of their own: `bwrap` gives them a home, processes that
//! nobody else sees, and a stand-in for `systemctl`. So no other test disturbs them, and what they
//! leave open ends with them. The rest of what the installer asks is in `tests/install.rs`.

#[path = "helpers/install.rs"]
mod install;
#[path = "helpers/locks.rs"]
mod locks;
#[path = "helpers/needs.rs"]
#[allow(dead_code)]
mod needs;

use std::fs::{self, File, TryLockError};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use locks::wait_until_lock_free;
use sandyard::push::pr::PullRequestRoute;
use sandyard::routes::{PULLS_ROUTE, Route, RouteKind, RouteSpec, route_link, spawn_route_process};
use sandyard::types::{KeyBinding, RefusalKind, RunId, SandyardPaths, YardId};
use sandyard::upgrade::{Operation, before, inspect, require};

const PROGRAM: &str = env!("CARGO_BIN_EXE_sandyard");
const INSTALLER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/packaging/install.sh");

/// Answers what the test has put into `units`, and notes that it was asked.
const SYSTEMCTL: &str = "#!/bin/sh
echo asked >>/home/u/asked
[ ! -e /home/u/no-session ] || { echo 'Failed to connect to bus' >&2; exit 1; }
[ ! -e /home/u/units ] || cat /home/u/units
";

/// The words of the scripts below.
const WORDS: &str = r#"
store=~/.local/share/sandyard; up=$store/upgrade
# A new key belongs to at least one project.
git init -q ~/mine; for_mine="--host api.example.test --header X --path /v1 --project $HOME/mine"
fail() { echo "line ${BASH_LINENO[*]}: $*"; exit 1; }
key() { echo a-made-up-key | sandyard key add "$1" $for_mine >/dev/null || fail "$1"; }
# Runs a command that must work, or that must be refused with each of these texts.
works() { old_alive; out=$("$@" 2>&1) || fail "$* -> $out"; }
refused() {
    old_alive
    local out code; out=$("${@:2}" 2>&1); code=$?
    [ "$code" = 1 ] || fail "${*:2} -> $code $out"
    while read -r text; do [[ $out == *"$text"* ]] || fail "no '$text' in $out"; done <<<"$1"
}
soon() { for _ in {1..200}; do ! eval "$1" || return 0; sleep .05; done; fail "never: $1"; }
state_is() { [ "$(cat $up/state 2>&1)" = "$1" ] || fail "the state is $(cat $up/state 2>&1)"; }
# Leaves the store as an older version has it.
older() { rm -rf $up ~/asked ~/units; }
# Unlike a copy of tail, bash is a regular binary on both Ubuntu and Arch and runs under another
# name. Its script has the name of the first argument so the command line is exactly the one
# under test.
old_program() {
    mkfifo wait-old || fail "no pipe for the older program"
    echo 'echo "$$" >old-ready; read line <>wait-old' >"$2"
    (exec -a "$1" "${exe:-/usr/bin/bash}" "${@:2}") & old=$!
    old_word=$2
    soon '[ -s old-ready ] && [ "$(cat old-ready)" = "$old" ]'
    old_alive
    if [ -n "${exe:-}" ]; then
        ! readlink /proc/$old/exe || fail "its program is not hidden"
    fi
}
old_alive() {
    [ -n "${old:-}" ] || return 0
    grep -Fqxz -- "$old_word" /proc/$old/cmdline || fail "older program $old ($old_word) is gone"
}
end_old() {
    old_alive
    kill -KILL "$old"; wait "$old" 2>/dev/null
    rm wait-old old-ready "$old_word"
    unset old
}
# What systemd says of one service.
unit() { printf 'Id=sandyard-%s.service\nLoadState=loaded\nActiveState=%s\n%s\n\n' "$@"; }
"#;

fn small_computer(words: &str, script: &str) {
    if needs::skip(&[needs::Need::Bubblewrap]) {
        return;
    }
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let systemctl = dir.path().join("systemctl");
    install::write(&systemctl, SYSTEMCTL, 0o755);
    let spec = dir.path().join("spec");
    let mut paths = SandyardPaths::with_base(Path::new("/home/u"));
    paths.yards_dir = "/home/u/.local/share/sandyard/yards".into();
    fs::write(&spec, serde_json::to_vec(&routes(&paths)).unwrap()).unwrap();

    let mut bwrap = Command::new("/usr/bin/timeout");
    bwrap
        .env_clear()
        .args(["-s", "KILL", "60", "/usr/bin/bwrap"])
        .args("--die-with-parent --unshare-user --unshare-pid --unshare-net --clearenv".split(' '))
        .args(
            "--tmpfs / --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib"
                .split(' '),
        )
        .args("--symlink usr/lib64 /lib64 --proc /proc --dev /dev --dir /tmp".split(' '))
        // On Ubuntu `awk` is a link that leads through this folder.
        .args("--ro-bind-try /etc/alternatives /etc/alternatives".split(' '))
        // Every computer has this file. On Arm64 Sandyard reads it before anything else.
        .args("--ro-bind /etc/os-release /etc/os-release".split(' '))
        .args("--perms 0700 --dir /home/u --chdir /home/u --setenv HOME /home/u".split(' '))
        .args("--setenv PATH /opt:/usr/bin --setenv XDG_RUNTIME_DIR /home/u/runtime".split(' '))
        .args(words.split_whitespace());
    let files = [
        (Path::new(PROGRAM), "/opt/sandyard"),
        (&systemctl, "/usr/bin/systemctl"),
        (&spec, "/opt/spec"),
        (Path::new(INSTALLER), "/opt/install.sh"),
    ];
    for (from, to) in files {
        bwrap.arg("--ro-bind").arg(from).arg(to);
    }
    let script = format!("{WORDS}\n{script}\necho the end");
    let out = bwrap
        .args(["/usr/bin/bash", "-c", &script])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(said.ends_with("the end\n"), "{out:?}");
}

fn routes(paths: &SandyardPaths) -> RouteSpec {
    RouteSpec {
        run_id: RunId::new("run-1").unwrap(),
        routes: vec![Route {
            name: PULLS_ROUTE.to_owned(),
            kind: RouteKind::Pulls(PullRequestRoute {
                generation: None,
                repository: "owner/repo".to_owned(),
                project_id: "0".repeat(64),
                grant_id: "0".repeat(64),
                yard_id: YardId::new("yard-1").unwrap(),
                paths: paths.clone(),
                app_id: None,
            }),
        }],
    }
}

fn store() -> (tempfile::TempDir, SandyardPaths, PathBuf) {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let lock = base.join("share/sandyard/upgrade/lock");
    (dir, SandyardPaths::with_base(&base), lock)
}

fn inspect_unchanged(
    root: &Path,
    paths: &SandyardPaths,
) -> sandyard::types::SandyardResult<Option<sandyard::upgrade::Guard>> {
    let tree = || {
        let mut pending = vec![root.to_owned()];
        let mut entries = std::collections::BTreeMap::new();
        while let Some(path) = pending.pop() {
            let m = path.symlink_metadata().unwrap();
            if m.is_dir() {
                for entry in fs::read_dir(&path).unwrap() {
                    pending.push(entry.unwrap().path());
                }
            }
            let data = m.is_file().then(|| fs::read(&path).unwrap());
            let times = (m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec());
            entries.insert(path, (m.ino(), m.mode(), m.len(), times, data));
        }
        entries
    };
    let before = tree();
    let result = inspect(paths);
    assert_eq!(before, tree());
    result
}

#[test]
fn preview_only_shares_an_existing_upgrade_lock() {
    let (dir, paths, lock) = store();
    let check = || inspect_unchanged(dir.path(), &paths);
    assert!(check().unwrap().is_none());
    drop(require(&paths).unwrap());
    let file = File::open(&lock).unwrap();
    let guard = check().unwrap().unwrap();
    assert!(matches!(file.try_lock(), Err(TryLockError::WouldBlock)));
    file.try_lock_shared().unwrap();
    file.unlock().unwrap();
    drop(guard);
    file.try_lock().unwrap();
    let busy = check().unwrap_err();
    assert_eq!(busy.kind, RefusalKind::UpgradeBlocked);
    assert!(busy.message.contains("being upgraded"));
    file.unlock().unwrap();
    let state = lock.with_file_name("state");
    fs::write(&state, "migrating\n").unwrap();
    fs::write(lock.with_file_name(".state"), "pending").unwrap();
    let interrupted = check().unwrap_err();
    assert_eq!(interrupted.kind, RefusalKind::UpgradeBlocked);
    assert!(interrupted.message.contains("interrupted"));
    file.try_lock().unwrap();
    file.unlock().unwrap();
    fs::write(&state, "unknown\n").unwrap();
    assert_eq!(check().unwrap_err().kind, RefusalKind::UpgradeBlocked);
    fs::write(&state, "0.3\n").unwrap();
    fs::remove_file(&lock).unwrap();
    assert_eq!(check().unwrap_err().kind, RefusalKind::UpgradeBlocked);
    fs::write(&state, "migrating\n").unwrap();
    let stopped = check().unwrap_err();
    assert_eq!(stopped.kind, RefusalKind::UpgradeBlocked);
    assert_eq!(stopped.message, interrupted.message);
    fs::write(&state, "newer\n").unwrap();
    let newer = check().unwrap_err();
    assert_eq!(newer.kind, RefusalKind::UpgradeBlocked);
    assert_eq!(
        newer.hint.as_deref(),
        Some("A newer Sandyard was here. Use that one.")
    );
    fs::set_permissions(&state, fs::Permissions::from_mode(0o644)).unwrap();
    let unsafe_state = check().unwrap_err();
    assert_eq!(unsafe_state.kind, RefusalKind::UnsafeFolder);
    assert!(unsafe_state.hint.unwrap().contains(&format!("{state:?}")));
}

#[test]
fn preview_requires_a_private_upgrade_directory() {
    let (dir, paths, lock) = store();
    drop(require(&paths).unwrap());
    let place = lock.parent().unwrap();
    for mode in [0o755, 0o500] {
        fs::set_permissions(place, fs::Permissions::from_mode(mode)).unwrap();
        let error = inspect_unchanged(dir.path(), &paths).unwrap_err();
        assert_eq!(error.kind, RefusalKind::UnsafeFolder);
        assert_eq!(error.message, "expected private directory (0700)");
        assert!(error.hint.unwrap().contains(&format!("{place:?}")));
    }
    fs::set_permissions(place, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(inspect_unchanged(dir.path(), &paths).unwrap().is_some());
}

#[test]
fn preview_reports_an_old_store_without_beginning_an_upgrade() {
    let (dir, paths, lock) = store();
    let keys = paths.yards_dir.with_file_name("keys");
    sandyard::folders::ensure_private_dir(&keys).unwrap();
    let marker = keys.join("old");
    fs::write(&marker, "example").unwrap();
    let required = inspect_unchanged(dir.path(), &paths).unwrap_err();
    assert_eq!(required.kind, RefusalKind::UpgradeBlocked);
    assert!(required.message.contains("do not have the form"));
    assert!(!lock.parent().unwrap().exists());
    assert_eq!(fs::read(marker).unwrap(), b"example");
    sandyard::folders::ensure_private_dir(lock.parent().unwrap()).unwrap();
    install::write(&lock, "", 0o600);
    let stale = inspect_unchanged(dir.path(), &paths).unwrap_err();
    assert_eq!(stale.kind, RefusalKind::UpgradeBlocked);
    assert_eq!(stale.message, required.message);
}

/// With a linked settings folder, folders on mounts of their own, and no session of systemd.
#[test]
fn an_upgraded_store_needs_only_its_lock() {
    let mounts = "--perms 0700 --tmpfs /home/u/.local/state/sandyard/logs \
                  --perms 0700 --tmpfs /home/u/.local/share/sandyard/yards";
    small_computer(
        mounts,
        r#"
        mkdir -p dotfiles .config project; ln -s ~/dotfiles .config/sandyard
        key model; state_is 0.3
        # None of this counts any more.
        unset XDG_RUNTIME_DIR; touch no-session; old_program /proc/self/exe internal-filter
        mkdir -m 700 $store/yards/claude-1; exec 5>$store/yards/claude-1/.lock; flock 5
        works sandyard key ls; [[ $out == *model* ]] || fail "$out"
        refused 'not-a-git-repository' sandyard run --project ~/project -- true
        [ ! -e asked ] || fail "it has asked systemd"

        # A command that waits for typing stands in nobody's way.
        mkfifo keys; exec 6<>keys
        sandyard key add second $for_mine <keys 6>&- >/dev/null &
        soon "grep -q 'FLOCK.*READ' /proc/locks"
        works timeout 5 sandyard key ls
        git init -q project
        works timeout 5 sandyard push off --project ~/project
        "#,
    );
}

#[test]
fn a_new_computer_gets_no_notice_and_a_guard_before_the_first_prompt() {
    small_computer(
        "",
        r#"
        works sandyard key ls; [ ! -e .local ] || fail "reading has made $(find .local)"
        # Another Sandyard, of any version, does not matter here.
        old_program sandyard key add
        mkfifo keys; exec 6<>keys
        sandyard key add model $for_mine <keys >out 2>&1 6>&- &
        soon "grep -qs 0.3 $up/state"; soon "grep -q 'FLOCK.*READ' /proc/locks"
        echo a-made-up-key >&6; exec 6>&-; wait $! || fail "$(cat out)"
        works sandyard key ls
        [[ $(cat out)$out != *upgraded* ]] || fail "$(cat out) $out"
        [ ! -e asked ] || fail "it has asked systemd"
        "#,
    );
}

#[test]
fn two_first_commands_at_once_both_work_and_one_tells() {
    small_computer(
        "",
        r#"
        key model
        for round in {1..20}; do
            older
            sandyard key ls >one 2>&1 & works sandyard key ls; wait $! || fail "$(cat one)"
            told=$(grep -c 'stored key now works' <<<"$out$(cat one)")
            [ "$told" = 1 ] || fail "round $round told $told times: $out $(cat one)"
        done
        # Storing a key and listing the keys.
        for round in {1..10}; do
            older
            sandyard key ls >one 2>&1 & works key new-$round; wait $! || fail "$(cat one)"
            told=$(grep -c 'stored key now works' <<<"$out$(cat one)")
            [ "$told" = 1 ] || fail "round $round told $told times: $out $(cat one)"
            works sandyard key ls; [[ $out == *new-$round* && $out == *model* ]] || fail "$out"
        done
        # The first one waits for typing only after the upgrade.
        older; mkfifo keys; exec 6<>keys
        sandyard key add second $for_mine <keys 6>&- 2>/dev/null &
        soon "grep -qs 0.3 $up/state"
        works timeout 5 sandyard key ls
        # Also for one that had already seen the old store, and waits to be alone.
        for rest in 'sleep 60' true; do
            older; rm -f go; mkdir -m 700 $up; (umask 077; : >$up/lock; echo 0.3 >$up/.new)
            flock -s $up/lock bash -c "until [ -e go ]; do sleep .01; done; mv $up/.new $up/state; $rest" &
            soon "grep -q 'FLOCK.*READ' /proc/locks"
            timeout 5 sandyard key ls >one 2>&1 & waits=$!
            sleep .5; kill -0 $waits || fail "it has not waited: $(cat one)"
            touch go; wait $waits || fail "$(cat one)"
            [[ $(cat one) != *upgraded* ]] || fail "it has upgraded once more: $(cat one)"
        done
        "#,
    );
}

#[test]
fn deny_never_waits_for_the_stores() {
    small_computer(
        "",
        r#"
        key model
        # While another program upgrades them.
        older; mkdir -m 700 $up; (umask 077; : >$up/lock; echo migrating >$up/state)
        flock -x $up/lock sleep 60 & soon "grep -q 'FLOCK.*WRITE' /proc/locks"
        refused 'in use by' timeout 20 sandyard key ls
        works timeout 3 sandyard deny --global api.example.test
        [[ $out == *'stored key model is bound to api.example.test'* ]] || fail "$out"
        state_is migrating
        # When they cannot be read.
        echo nonsense >$store/keys/model.json
        works timeout 3 sandyard deny --global api.example.test
        [[ $out == *'could not be checked'* ]] || fail "$out"
        "#,
    );
}

#[test]
fn the_notice_names_only_what_is_there() {
    small_computer(
        "",
        r#"
        for rest in yards/claude-1/ push/projects/ secrets/old; do
            (umask 077; mkdir -p $store/${rest%/*}; [ -e $store/$rest ] || : >$store/$rest)
            works sandyard key ls; [[ $out != *upgraded* ]] || fail "$out"
            [ -e asked ] || fail "$rest alone must be looked at"
            older; rm -r $store/*
        done
        mkdir -m 700 $store/push; echo '{"app_id":1}' >$store/push/app.json
        works sandyard key ls
        [[ $out == *'sandyard push grant --app-id'* && $out != *'key grant'* ]] || fail "$out"
        older; rm -r $store/push; key model; older
        works sandyard key ls
        [[ $out == *'sandyard key grant'* && $out != *'push grant'* ]] || fail "$out"
        "#,
    );
}

#[test]
fn nothing_older_may_still_work() {
    small_computer(
        "",
        r#"
        key model; older
        yard=$store/yards/claude-1; mkdir -p -m 700 $store/yards $yard
        echo a file is no yard >$store/yards/notes.txt; ln -s /nowhere $store/yards/link

        exec 5>$yard/.lock; flock 5
        refused $'upgrade-blocked\nThe yard "claude-1" is in use.\nsandyard stop' sandyard key ls
        exec 5>&-; rm $yard/.lock; ln -s /etc/passwd $yard/.lock
        refused $'unsafe-folder\nyards/claude-1' sandyard key ls
        rm $yard/.lock; chmod 000 $yard
        refused $'Permission denied\nyards/claude-1' sandyard key ls
        chmod 700 $yard

        for now in 'active Job=' 'activating Job=7' 'inactive Job=7' 'deactivating Job='; do
            { unit old failed Job=; unit new $now; } >units
            refused $'The service "sandyard-new.service" of a yard runs or starts.\nsandyard stop' \
                sandyard key ls
        done
        unit new inactive >units; refused $'answer is not complete\nLog in' sandyard key ls
        touch no-session
        refused $'Could not ask systemd\nnot with `su` or `sudo`' sandyard key ls
        rm no-session; { unit old failed Job=; unit new inactive Job=; unit probe:1-2 active Job=7; } >units

        # By its name, also when it hides which program it is and what it has open.
        old_program sandyard key add
        refused "Another Sandyard is open: \`sandyard key add\`, process $old."$'\n'"kill $old" \
            sandyard key ls
        refused "Another Sandyard is open: \`sandyard key add\`, process $old." sandyard key rm model
        end_old
        cp /usr/bin/bash sandyard-0.2; chmod 111 sandyard-0.2; exe=./sandyard-0.2 old_program x y
        refused "Another Sandyard is open: \`sandyard y\`, process $old." sandyard key ls
        end_old
        for role in supervisor cleanup filter route starter offline rule-check; do
            old_program /proc/self/exe internal-$role
            refused "Another Sandyard is open: \`sandyard internal-$role\`, process $old." \
                sandyard run --project ~ -- true
            end_old
        done

        [ ! -e $up/state ] || fail "a refused upgrade has written $(cat $up/state)"
        works sandyard key ls; state_is 0.3
        "#,
    );
}

/// A command that comes through the library takes the guard before it makes its own files
/// unreadable. Otherwise the command that upgrades the store takes it for an older program. The
/// command line has its guard earlier still, so the helper is this test itself.
#[test]
fn a_command_through_the_library_takes_the_guard_before_it_hides_its_files() {
    const NAME: &str = "a_command_through_the_library_takes_the_guard_before_it_hides_its_files";
    if std::env::var_os("SANDYARD_TEST_LIBRARY_ADD").is_some() {
        let paths = SandyardPaths::from_env().unwrap();
        fs::write("/home/u/asking", "").unwrap();
        let binding = KeyBinding {
            name: "helper".to_owned(),
            host: "api.example.test".to_owned(),
            port: 443,
            header: "X".to_owned(),
            methods: vec!["POST".to_owned()],
            paths: vec!["/v1/".to_owned()],
        };
        let mine = PathBuf::from("/home/u/mine");
        let stored =
            sandyard::keys::run_key_add_scoped(&paths, &binding, std::slice::from_ref(&mine));
        let code = match stored {
            Ok(()) => 0,
            Err(refusal) => {
                eprintln!("{} {}", refusal.message, refusal.hint.unwrap_or_default());
                1
            }
        };
        std::process::exit(code);
    }
    let helper = install::test_build();
    small_computer(
        &format!(
            "--setenv SANDYARD_TEST_LIBRARY_ADD 1 --ro-bind {} /opt/keys-helper",
            helper.display()
        ),
        r#"
        key model; older
        mkfifo keys; exec 6<>keys
        # `key ls` upgrades the store and asks who is open. The older program keeps it there.
        old_program sandyard key add
        sandyard key ls >one 2>&1 & lister=$!
        soon "grep -q 'FLOCK.*WRITE' /proc/locks"
        (exec -a sandyard /opt/keys-helper --exact NAME --nocapture <keys 6>&- >helper.out 2>&1) &
        helper=$!
        soon "[ -e asking ]"; sleep .3
        end_old
        wait $lister || fail "`key ls` refused the helper: $(cat one)"
        echo a-made-up-key >&6; exec 6>&-; wait $helper || fail "$(cat helper.out)"
        works sandyard key ls; [[ $out == *helper* ]] || fail "$out"
        state_is 0.3
        "#
        .replace("NAME", NAME)
        .as_str(),
    );
}

/// The same question, asked by the script that puts a new version in place.
#[test]
fn the_installer_finds_the_processes_of_an_older_version() {
    small_computer(
        "",
        r#"
        # The functions of the script, without its last line, which starts it.
        [ "$(tail -n 1 /opt/install.sh)" = 'main "$@"' ] || fail "another last line"
        { sed '$d' /opt/install.sh; echo "data=$store; nothing_older_runs"; } >functions
        cp /usr/bin/bash sandyard; chmod 111 sandyard
        exe=./sandyard old_program x key add; works sh functions; end_old
        [ ! -e asked ] || fail "it has asked systemd without any data"
        unit probe:1-2 active Job=7 >units; mkdir -p $store; works sh functions
        [ -e asked ] || fail "it has not asked systemd"

        # First by its role, then by its name. Both can hide which program they are.
        old_program /proc/self/exe internal-filter
        refused "Another Sandyard is open: process $old " sh functions; end_old
        exe=./sandyard old_program x y
        refused "Another Sandyard is open: process $old " sh functions
        mkdir $up; echo 0.3 >$up/state; works sh functions
        rm -r $up; end_old; works sh functions
        "#,
    );
}

#[test]
fn a_new_command_that_has_just_started_is_no_old_one() {
    small_computer(
        "",
        r#"
        key model; older; mkdir -m 700 $up; (umask 077; : >$up/lock)
        # Each has two seconds of its own.
        (exec -a sandyard bash -c 'sleep 1.5; exec 5<"$0"; sleep 60; :' $up/lock) &
        (sleep 1.2; exec -a sandyard bash -c 'sleep 1.5; exec 5<"$0"; sleep 60; :' $up/lock) &
        works sandyard key ls
        pkill -KILL -f '^sandyard -c'; older; works sandyard key ls
        # But there is an end, also when more and more of them come.
        older; while sleep .4; do (exec -a sandyard sleep 1) & done & more=$!
        sleep .6; refused 'Another Sandyard is open' timeout 20 sandyard key ls
        kill -KILL $more; sleep 1.2; works sandyard key ls
        # Having another file open does not help.
        older
        (exec -a sandyard bash -c 'exec 5<"$0"; sleep 60; :' /opt/spec) &
        refused 'Another Sandyard is open' sandyard key ls
        "#,
    );
}

#[test]
fn a_stopped_upgrade_is_finished_by_the_next_command() {
    small_computer(
        "",
        r#"
        route() { sandyard internal-route --spec /opt/spec --handoff-fd 3 --event-fd 4 3</dev/null 4</dev/null 2>&1; }
        key model; mkdir -p .config/sandyard
        [[ $(route) != *upgrade-blocked* ]] || fail "$(route)"
        for end in KILL KILL; do
            older; [[ $(route) == *upgrade-blocked* ]] || fail "no state: $(route)"
            [ ! -e $up ] || fail "a route helper has made $(find $up)"
            touch .config/sandyard/test-move
            sandyard key ls >/dev/null 2>told & first=$!
            soon "grep -qs migrating $up/state"; [ -s told ] || fail "it must tell before it moves"
            # Nobody gets in meanwhile.
            flock -n -s $up/lock true && fail "the upgrade does not hold the lock alone"
            kill -$end $first; wait $first 2>/dev/null
            [[ $(route) == *upgrade-blocked* ]] || fail "half moved: $(route)"
            state_is migrating
            # What is left to do is done again, with all its questions.
            old_program sandyard key add
            rm .config/sandyard/test-move
            refused 'Another Sandyard is open' sandyard key ls; end_old; state_is migrating
            refused not-a-git-repository sandyard run --project ~ -- true; state_is 0.3
            [[ $(route) != *upgrade-blocked* ]] || fail "$(route)"
        done
        "#,
    );
}

#[test]
fn each_cause_has_its_own_next_step() {
    small_computer(
        "--size 65536 --perms 0700 --tmpfs /home/u/.local/share",
        r#"
        key model
        says() { printf "$1" >$up/state; }
        says ''; refused $'is empty\nDelete this file' sandyard key ls
        says '0.4\n'; refused $'"0.4"\nA newer Sandyard was here.' sandyard key ls
        refused 'A newer Sandyard was here.' sandyard run --project ~ -- true
        says '\033[31m\n'; refused '\u{1b}[31m' sandyard key ls
        says '0.3\n'; works sandyard key ls

        for file in state lock; do
            chmod 644 $up/$file; refused $'unsafe-folder\nupgrade/'$file sandyard key ls
            mv $up/$file kept; ln -s ~/kept $up/$file
            refused $'unsafe-folder\nupgrade/'$file sandyard key ls
            rm $up/$file; mkfifo -m 600 $up/$file
            refused $'unsafe-folder\nupgrade/'$file timeout 5 sandyard key ls
            rm $up/$file; mv kept $up/$file; chmod 600 $up/$file
        done
        works sandyard key ls

        older; mkdir -m 700 $up; (umask 077; : >$up/lock)
        cat /dev/zero >$store/fill 2>/dev/null
        refused $'No space left on device\nMake some room on this disk' sandyard key ls
        rm $store/fill; works sandyard key ls; state_is 0.3

        # It waits for a while, and then says for whom.
        flock $up/lock sleep 2 & soon "grep -q 'FLOCK.*WRITE' /proc/locks"; works sandyard key ls
        flock -F $up/lock sleep 60 & soon "grep -q 'FLOCK.*WRITE' /proc/locks"
        refused "in use by \"sleep\", process $!." sandyard key ls
        "#,
    );
}

#[test]
fn a_command_with_a_guard_can_ask_for_another() {
    let (_dir, paths, lock) = store();
    let (done, end) = mpsc::channel();
    thread::spawn(move || {
        let outer = before(&paths, Operation::Launch).unwrap();
        drop(require(&paths).unwrap());
        // The inner one has not taken the lock of the outer one with it.
        let other = File::open(lock).unwrap();
        assert!(matches!(other.try_lock(), Err(TryLockError::WouldBlock)));
        drop(outer);
        other.try_lock().unwrap();
        done.send(()).unwrap();
    });
    // More than the lock waits, so that its refusal shows first, and enough for a busy disk.
    end.recv_timeout(Duration::from_secs(30)).unwrap();
}

#[test]
fn a_route_helper_keeps_the_lock_for_as_long_as_it_serves() {
    let (_dir, paths, lock) = store();
    drop(require(&paths).unwrap());
    wait_until_lock_free(&lock);
    let (filter, link) = route_link().unwrap();
    let (_events, writer) = std::io::pipe().unwrap();
    let program = Path::new(PROGRAM);
    let mut route = spawn_route_process(program, &routes(&paths), link, writer.into()).unwrap();
    let other = File::open(lock).unwrap();
    // Longer than it needs to begin serving.
    for _ in 0..20 {
        assert!(matches!(other.try_lock(), Err(TryLockError::WouldBlock)));
        thread::sleep(Duration::from_millis(10));
    }
    drop(filter);
    let end = Instant::now() + Duration::from_secs(5);
    while !route.has_ended() {
        assert!(Instant::now() < end);
        thread::sleep(Duration::from_millis(10));
    }
    other.try_lock().unwrap();
}
