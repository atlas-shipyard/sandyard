//! Integration and protection tests for `sandyard checkpoint` and `sandyard undo` (F95, F96).

mod helpers;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Permissions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use helpers::failpoints::{git, may_flood, names, roles, until};
use helpers::hang_git::hang_git_asking;
use helpers::owner::{Owner, end, property, unit, wait as output_of, words};
use sandyard::reserve::check_disk_above_reserve;
use sandyard::types::{REFUSAL_EXIT_CODE, SandyardPaths, YardId};
use sandyard::yards::{read_copy_metadata, write_copy_metadata};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        roles();
    }
    role
};

/// Non-disk tests hold a shared read guard so they run in parallel under `--test-threads=2`,
/// while tests that calibrate `disk_reserve` against live free disk blocks hold an exclusive
/// write guard so no sibling test allocates or frees blocks during the measurement window.
static DISK_RESERVE_TURN: RwLock<()> = RwLock::new(());

fn shared_disk() -> RwLockReadGuard<'static, ()> {
    DISK_RESERVE_TURN.read().unwrap_or_else(|e| e.into_inner())
}

fn exclusive_disk() -> RwLockWriteGuard<'static, ()> {
    DISK_RESERVE_TURN.write().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryState {
    Dir { mode: u32 },
    File { mode: u32, bytes: Vec<u8> },
    Symlink { target: Vec<u8> },
    Special { mode: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TreeSnapshot {
    entries: BTreeMap<PathBuf, EntryState>,
    /// Groups of relative paths within the tree that share the same hard-linked inode.
    hardlink_groups: BTreeSet<Vec<PathBuf>>,
}

/// Captures every directory, file, mode, symlink target, and internal hard-link relationship below
/// `root` without following any symlink.
fn snapshot(root: &Path) -> TreeSnapshot {
    let mut entries = BTreeMap::new();
    let mut by_inode: BTreeMap<(u64, u64), Vec<PathBuf>> = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(path) = stack.pop() {
        let meta = fs::symlink_metadata(&path)
            .unwrap_or_else(|e| panic!("symlink_metadata({path:?}): {e}"));
        let rel = path.strip_prefix(root).unwrap().to_path_buf();
        let ft = meta.file_type();
        let mode = meta.mode() & 0o7777;
        let state = if ft.is_dir() {
            for item in fs::read_dir(&path).unwrap_or_else(|e| panic!("read_dir({path:?}): {e}")) {
                stack.push(item.unwrap().path());
            }
            EntryState::Dir { mode }
        } else if ft.is_symlink() {
            let target = fs::read_link(&path).unwrap().into_os_string();
            EntryState::Symlink {
                target: target.as_os_str().as_bytes().to_vec(),
            }
        } else if ft.is_file() {
            by_inode
                .entry((meta.dev(), meta.ino()))
                .or_default()
                .push(rel.clone());
            let bytes = fs::read(&path).unwrap_or_else(|e| panic!("read({path:?}): {e}"));
            EntryState::File { mode, bytes }
        } else {
            EntryState::Special { mode }
        };
        entries.insert(rel, state);
    }

    let hardlink_groups = by_inode
        .into_values()
        .filter_map(|mut group| {
            if group.len() > 1 {
                group.sort();
                Some(group)
            } else {
                None
            }
        })
        .collect();

    TreeSnapshot {
        entries,
        hardlink_groups,
    }
}

/// Searches every non-symlink file and path name below `root` (without following symlinks) for
/// `needle`.
fn find_marker_no_follow(root: &Path, needle: &str) -> Vec<PathBuf> {
    if fs::symlink_metadata(root).is_err() {
        return Vec::new();
    }
    let needle_bytes = needle.as_bytes();
    let contains = |hay: &[u8]| hay.windows(needle_bytes.len()).any(|w| w == needle_bytes);
    let mut hits = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if contains(path.as_os_str().as_bytes()) {
            hits.push(path.clone());
        }
        let ft = meta.file_type();
        if ft.is_dir() {
            if let Ok(rd) = fs::read_dir(&path) {
                for item in rd.flatten() {
                    stack.push(item.path());
                }
            }
        } else if ft.is_symlink() {
            if let Ok(target) = fs::read_link(&path)
                && contains(target.as_os_str().as_bytes())
            {
                hits.push(path);
            }
        } else if ft.is_file()
            && let Ok(bytes) = fs::read(&path)
            && contains(&bytes)
        {
            hits.push(path);
        }
    }
    hits
}

fn sole_copy_dir(paths: &SandyardPaths, yard: &str) -> PathBuf {
    let yard_dir = paths.yards_dir.join(yard);
    let mut copies: Vec<String> = names(&yard_dir)
        .into_iter()
        .filter(|n| n.starts_with("copy-") && !n.contains('.'))
        .collect();
    assert_eq!(
        copies.len(),
        1,
        "expected 1 copy in {yard_dir:?}: {copies:?}"
    );
    yard_dir.join(copies.pop().unwrap())
}

/// `undo` has kept the copy that it took away, under this number. The rest of the test is not about it, so
/// it goes.
#[track_caller]
fn remove_kept(checkpoints: &Path, id: &str) {
    let note = checkpoints.join(format!("{id}.json"));
    let text = fs::read_to_string(&note).unwrap();
    assert!(text.contains(r#""aside":true"#), "{text}");
    fs::remove_file(note).unwrap();
    // Some folders in it cannot be written.
    fn open(folder: &Path) {
        fs::set_permissions(folder, Permissions::from_mode(0o700)).unwrap();
        for entry in fs::read_dir(folder).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                open(&entry.path());
            }
        }
    }
    let folder = checkpoints.join(id);
    open(&folder);
    fs::remove_dir_all(folder).unwrap();
}

fn yard_shell_script(script: &str) -> String {
    helpers::git::with_no_auto_maintenance_sh(&format!("set -eu\n{script}"))
}

fn run_in_yard(owner: &Owner, script: &str) -> (String, String) {
    let full = yard_shell_script(script);
    let mut cmd = owner.sandyard();
    cmd.args([
        "run",
        "--memory",
        "256M",
        "--max-processes",
        "96",
        "--cpus",
        "1",
        "--time-limit",
        "60s",
        "--",
        "/bin/sh",
        "-c",
        &full,
    ])
    .stdin(Stdio::null());
    let (code, out, err) = end(&mut cmd);
    assert_eq!(code, Some(0), "yard run failed:\nout:\n{out}\nerr:\n{err}");
    owner.nothing_is_left();
    (out, err)
}

fn available_bytes(path: &Path) -> u64 {
    let file = File::open(path).unwrap();
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: `file` is open and `stat` has space for one `statvfs` record.
    assert_eq!(
        unsafe { libc::fstatvfs(file.as_raw_fd(), stat.as_mut_ptr()) },
        0
    );
    // SAFETY: `fstatvfs` succeeded and initialized `stat`.
    let stat = unsafe { stat.assume_init() };
    stat.f_bavail * stat.f_frsize
}

fn write_incompressible(path: &Path, len: usize) {
    // Deterministic xorshift64 stream so filesystems with transparent compression still allocate
    // real data blocks without reading `/dev/urandom` slowly.
    let mut buf = vec![0u8; len];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for chunk in buf.as_chunks_mut::<8>().0 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *chunk = state.to_le_bytes();
    }
    let mut f = File::create_new(path).unwrap();
    f.write_all(&buf).unwrap();
    f.sync_all().unwrap();
}

#[test]
fn a_checkpoint_note_must_fit_the_reader_before_it_is_published() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    run_in_yard(&owner, "true");
    let copy = sole_copy_dir(&owner.paths(), "yard-1");
    let file = copy.with_extension("json");
    let store = copy.parent().unwrap().join("checkpoints");
    let save = || end(owner.sandyard().arg("checkpoint"));
    let (code, out, err) = save();
    assert_eq!(code, Some(0), "{out}{err}");
    let size = |id| {
        fs::metadata(store.join(format!("{id}.json")))
            .unwrap()
            .len()
    };
    let mut meta = read_copy_metadata(&file).unwrap();
    assert!(meta.secret_warnings.is_empty());
    // One string in the empty list adds its bytes and two quotes. Both numbers have one digit.
    let limit = 256 << 10;
    let padding = (limit - size("000001") - 2) as usize;
    meta.secret_warnings.push("x".repeat(padding));
    write_copy_metadata(&file, &meta).unwrap();
    let (code, out, err) = save();
    assert_eq!(code, Some(0), "{out}{err}");
    assert_eq!(size("000002"), limit);

    meta.secret_warnings[0].push('x');
    write_copy_metadata(&file, &meta).unwrap();
    let (code, out, err) = save();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    assert!(err.contains("Checkpoint metadata is too large."), "{err}");
    assert_eq!(
        names(&store),
        ["000001", "000001.json", "000002", "000002.json"]
    );
    let (code, out, err) = end(owner.sandyard().args(["undo", "--checkpoint", "000001"]));
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(
        read_copy_metadata(&file)
            .unwrap()
            .secret_warnings
            .is_empty()
    );
    owner.nothing_is_left();
}

#[test]
fn successive_restores_recognize_only_the_saved_admission() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    run_in_yard(&owner, "true");
    let sample = owner.base.join("project/sample.txt");
    let copy = sole_copy_dir(&owner.paths(), "yard-1").join("sample.txt");
    let admit = || end(owner.sandyard().args(["admit", "sample.txt"]));
    for text in ["A", "B", "C"] {
        fs::write(&sample, text).unwrap();
        let (code, out, err) = admit();
        assert_eq!(code, Some(0), "{out}{err}");
        if text != "C" {
            let (code, out, err) = end(owner.sandyard().arg("checkpoint"));
            assert_eq!(code, Some(0), "{out}{err}");
        }
    }
    for (id, text, replace) in [
        ("000002", "B", false),
        ("000001", "A", true),
        ("000002", "B", true),
    ] {
        let (code, out, err) = end(owner.sandyard().args(["undo", "--checkpoint", id]));
        assert_eq!(code, Some(0), "{out}{err}");
        assert_eq!(fs::read_to_string(&copy).unwrap(), text);
        let (code, out, err) = end(owner.sandyard().args(["result", "--json"]));
        assert_eq!(code, Some(0), "{out}{err}");
        let result: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(result["data"]["not_committed"]["files"], 0, "{out}");
        if replace {
            let (code, out, err) = admit();
            assert_eq!(code, Some(0), "{out}{err}");
            assert_eq!(fs::read_to_string(&copy).unwrap(), "C");
        }
    }
    // Restore once more, then let the agent write an earlier version over the owner's file.
    let (code, out, err) = end(owner.sandyard().args(["undo", "--checkpoint", "000001"]));
    assert_eq!(code, Some(0), "{out}{err}");
    run_in_yard(&owner, "printf C > sample.txt");
    fs::write(&sample, "D").unwrap();
    let (code, _, err) = admit();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("that the agent has changed"), "{err}");
    assert_eq!(fs::read_to_string(&copy).unwrap(), "C");
    owner.nothing_is_left();
}

#[test]
fn checkpoint_and_undo_restore_exact_copy_clear_diff_and_exclude_sign_in() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let owner_project_before = snapshot(&project);

    // First start creates `yard-1` and its copy.
    run_in_yard(&owner, "true");

    let yard_dir = owner.paths().yards_dir.join("yard-1");
    let yard_home = owner.home("yard-1");
    let copy_dir = sole_copy_dir(&owner.paths(), "yard-1");
    let meta_path = copy_dir.with_extension("json");

    // Plant false sign-in markers in the yard's home.
    let sign_in_marker = "FAKE_SIGN_IN_TOKEN_F95_NEVER_CHECKPOINTED";
    let claude_creds = yard_home.join(".claude/.credentials.json");
    fs::create_dir_all(claude_creds.parent().unwrap()).unwrap();
    fs::write(
        &claude_creds,
        format!("{{\"accessToken\":\"{sign_in_marker}\"}}\n"),
    )
    .unwrap();
    let codex_auth = yard_home.join(".codex/auth.json");
    fs::create_dir_all(codex_auth.parent().unwrap()).unwrap();
    fs::write(&codex_auth, format!("{{\"token\":\"{sign_in_marker}\"}}\n")).unwrap();

    // Build rich state inside the yard's copy: committed work, staged changes, unstaged edits,
    // untracked files, permissions (0755, 0444, 0555 dir), empty dir, symlinks, and hardlinks.
    let copy_marker = "COPY_STATE_AT_CHECKPOINT_ONE";
    run_in_yard(
        &owner,
        &format!(
            r#"
            printf 'committed-v1\n' > file
            printf '#!/bin/sh\necho {copy_marker}\n' > tool.sh
            chmod 0755 tool.sh
            git add file tool.sh
            git commit -qm "commit before checkpoint"

            printf 'staged-uncommitted\n' > staged.txt
            git add staged.txt

            printf 'committed-v1-plus-dirty-edit\n' > file
            printf 'readonly-note\n' > readonly.txt
            chmod 0444 readonly.txt

            mkdir empty_dir
            mkdir -p locked_dir
            printf 'inside-locked\n' > locked_dir/item.txt
            chmod 0555 locked_dir

            ln -s tool.sh rel_link
            ln -s /nowhere/missing_target broken_link

            printf 'shared-hardlink-body\n' > hard_a
            ln hard_a hard_b
            "#
        ),
    );

    let at_checkpoint_1 = snapshot(&copy_dir);
    let (code, out, err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(code, Some(0), "checkpoint 1 failed: {out}{err}");
    assert!(
        out.contains("Saved checkpoint 000001 of yard yard-1."),
        "unexpected output: {out}"
    );

    let checkpoints_dir = yard_dir.join("checkpoints");
    // Positive controls for the marker scan: sign-in marker is found in `yard_home`, and copy
    // marker is found in `checkpoints/`.
    assert!(
        !find_marker_no_follow(&yard_home, sign_in_marker).is_empty(),
        "positive control failed: sign-in marker missing from yard_home"
    );
    assert!(
        !find_marker_no_follow(&checkpoints_dir, copy_marker).is_empty(),
        "positive control failed: copy marker missing from checkpoints store"
    );
    // Protection check: sign-in marker appears nowhere in `checkpoints/`.
    let leaked_sign_in = find_marker_no_follow(&checkpoints_dir, sign_in_marker);
    assert!(
        leaked_sign_in.is_empty(),
        "sign-in marker leaked into checkpoints: {leaked_sign_in:?}"
    );

    // Mutate everything in the copy (and write a post-checkpoint file in `yard_home` to confirm
    // `undo` leaves `yard_home` alone), then run `sandyard diff`.
    run_in_yard(
        &owner,
        r#"
        printf 'home-after-checkpoint\n' > "$HOME/kept_in_home.txt"
        chmod 0755 locked_dir
        rm -rf locked_dir empty_dir rel_link broken_link hard_b
        chmod 0644 tool.sh readonly.txt
        printf 'corrupted-tool\n' > tool.sh
        printf 'corrupted-readonly\n' > readonly.txt
        rm -f tool.sh
        mkdir -p added_after/sub added_ro_dir
        printf 'unwanted-new-file\n' > added_after/sub/extra.txt
        printf 'unwanted-ro\n' > added_ro_dir/f.txt
        chmod 0500 added_ro_dir
        git add -A
        git commit -qm "unwanted commit after checkpoint"
        git branch unwanted-branch
        git tag unwanted-tag
        printf 'untracked-after-commit\n' > stray.txt
        "#,
    );
    assert_ne!(snapshot(&copy_dir), at_checkpoint_1);

    // Run `sandyard diff` so `reviewed_commit` and the receiving repo are populated.
    let (diff_code, diff_out, diff_err) = end(owner.sandyard().arg("diff"));
    assert_eq!(diff_code, Some(0), "diff failed: {diff_out}{diff_err}");
    assert!(
        diff_out.contains("unwanted commit after checkpoint"),
        "{diff_out}"
    );
    let meta_after_diff = read_copy_metadata(&meta_path).unwrap();
    assert!(
        meta_after_diff.reviewed_commit.is_some(),
        "positive control: diff must record reviewed_commit"
    );
    assert!(
        owner
            .paths()
            .review_repo_dir(&YardId::new("yard-1").unwrap())
            .exists(),
        "positive control: diff must populate review_repo_dir"
    );

    // Undo back to checkpoint 000001.
    let before_undo = snapshot(&copy_dir);
    let (undo_code, undo_out, undo_err) = end(owner.sandyard().arg("undo"));
    assert_eq!(undo_code, Some(0), "undo failed: {undo_out}{undo_err}");
    assert!(
        undo_out.contains("Restored checkpoint 000001 of yard yard-1."),
        "{undo_out}"
    );

    // Entire worktree and `.git` match checkpoint 000001 byte-for-byte, mode-for-mode, link-for-link.
    // Unlock `locked_dir` temporarily only after snapshotting? `snapshot` reads `0555` dirs directly!
    assert_eq!(snapshot(&copy_dir), at_checkpoint_1);
    assert!(!copy_dir.join("added_after").exists());
    assert!(!copy_dir.join("added_ro_dir").exists());
    assert!(!copy_dir.join("stray.txt").exists());

    // `yard_home` still has its sign-in and post-checkpoint file; `checkpoints/` still has zero
    // sign-in bytes.
    assert_eq!(
        fs::read_to_string(yard_home.join("kept_in_home.txt")).unwrap(),
        "home-after-checkpoint\n"
    );
    assert!(!find_marker_no_follow(&yard_home, sign_in_marker).is_empty());
    assert!(find_marker_no_follow(&checkpoints_dir, sign_in_marker).is_empty());

    // The copy that was there is kept, with the commits and the file that nobody else has.
    let kept = "The copy that was there is kept, because it holds 2 commits since the saved base and 1 file new and \
                not committed. To get it back, run `sandyard undo --checkpoint 000002`.\n";
    assert!(undo_out.ends_with(kept), "{undo_out}");
    assert_eq!(snapshot(&checkpoints_dir.join("000002")), before_undo);
    remove_kept(&checkpoints_dir, "000002");

    // Review state is cleared: `CopyMetadata` has no reviewed commit, `reviews/yard-1` is gone,
    // and `sandyard land` refuses with `unreviewed-commit`.
    let meta_after_undo = read_copy_metadata(&meta_path).unwrap();
    assert_eq!(meta_after_undo.reviewed_commit, None);
    assert_eq!(meta_after_undo.reviewed_base, None);
    assert_eq!(meta_after_undo.reviewed_branch, None);
    assert!(
        !owner
            .paths()
            .review_repo_dir(&YardId::new("yard-1").unwrap())
            .exists()
    );

    let (land_code, land_out, land_err) = end(owner.sandyard().arg("land"));
    assert_eq!(
        (land_code, land_out.as_str()),
        (Some(REFUSAL_EXIT_CODE), ""),
        "{land_err}"
    );
    assert!(
        land_err.starts_with("sandyard: refused: unreviewed-commit\n"),
        "expected unreviewed-commit:\n{land_err}"
    );
    // Owner's project folder was never touched by `checkpoint`, `undo`, or the refused `land`.
    assert_eq!(snapshot(&project), owner_project_before);

    // Save a second checkpoint (000003, because no number comes again) with clean committed work, mutate again, and verify `undo`
    // restores the newest checkpoint (000003) and that a fresh `diff` + `land` now succeeds.
    run_in_yard(
        &owner,
        r#"
        chmod 0755 locked_dir
        rm -rf locked_dir empty_dir rel_link broken_link hard_a hard_b readonly.txt staged.txt
        git checkout -- file
        printf 'checkpoint-two-good\n' > good.txt
        git add good.txt
        git commit -qm "second checkpoint commit"
        "#,
    );
    let at_checkpoint_2 = snapshot(&copy_dir);
    let (cp2_code, cp2_out, cp2_err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(cp2_code, Some(0), "{cp2_out}{cp2_err}");
    assert!(cp2_out.contains("Saved checkpoint 000003"), "{cp2_out}");

    run_in_yard(&owner, "printf 'bad-try-2\n' > good.txt");
    let (u2_code, u2_out, u2_err) = end(owner.sandyard().arg("undo"));
    assert_eq!(u2_code, Some(0), "{u2_out}{u2_err}");
    assert!(u2_out.contains("Restored checkpoint 000003"), "{u2_out}");
    assert_eq!(snapshot(&copy_dir), at_checkpoint_2);
    remove_kept(&checkpoints_dir, "000004");

    let (d2_code, _, d2_err) = end(owner.sandyard().arg("diff"));
    assert_eq!(d2_code, Some(0), "{d2_err}");
    let (l2_code, l2_out, l2_err) = end(owner.sandyard().arg("land"));
    assert_eq!(l2_code, Some(0), "{l2_out}{l2_err}");
    assert_eq!(
        fs::read_to_string(project.join("good.txt")).unwrap(),
        "checkpoint-two-good\n"
    );

    // `delete` removes the yard together with `000001` (even with `0555` `locked_dir` inside it)
    // and `000003`, leaving no read-only directories behind in the test scratch folder.
    let (del_code, del_out, del_err) = end(owner.sandyard().args(["delete", "--force"]));
    assert_eq!(del_code, Some(0), "{del_out}{del_err}");
    assert!(del_out.contains("2 checkpoints"), "{del_out}");
    assert!(!yard_dir.exists());

    owner.nothing_is_left();
}

/// nono could keep copies of what the agent changes too. No old content may stay that way.
#[test]
fn only_an_explicit_checkpoint_keeps_what_the_agent_changes() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    // The two halves keep the word out of the command, which the log has.
    let word = "OLD-CONTENT-OF-THE-AGENT";
    let old = "printf 'OLD-%s' CONTENT-OF-THE-AGENT > note.txt";
    let kept = || {
        let mut found = Vec::new();
        for root in ["share", "state", "runtime"] {
            found.extend(find_marker_no_follow(&owner.base.join(root), word));
        }
        found
    };
    run_in_yard(&owner, old);
    let note = sole_copy_dir(&owner.paths(), "yard-1").join("note.txt");
    assert_eq!(kept(), std::slice::from_ref(&note), "the control");

    // The agent writes over it, and removes it, while its nono is looked at from outside.
    let script = yard_shell_script(
        "printf new > note.txt; rm note.txt; printf new > note.txt
        echo > ~/changed; while [ ! -e ~/done ]; do sleep 0.05; done",
    );
    let mut changing = owner.script(&script);
    changing.stdout(Stdio::null()).stderr(Stdio::null());
    let mut changing = helpers::terminal::Guard(changing.spawn().unwrap());
    until("the agent has changed it", Duration::from_secs(60), || {
        owner.home("yard-1").join("changed").exists()
    });
    let run = owner.runs().pop().unwrap();
    let group = property(&unit(&run), "ControlGroup");
    assert!(group.contains(&run), "{group}");
    let mut started_nono = 0;
    for process in names(Path::new("/proc")) {
        let place = Path::new("/proc").join(process);
        let belongs = fs::read_to_string(place.join("cgroup")).unwrap_or_default();
        let line = fs::read(place.join("cmdline")).unwrap_or_default();
        let words: Vec<_> = line.split(|byte| *byte == 0).collect();
        let has = |word: &str| words.contains(&word.as_bytes());
        if belongs.contains(&group) && words[0].ends_with(b"nono") && has("--profile") {
            assert!(has("--no-rollback"), "{}", line.escape_ascii());
            started_nono += 1;
        }
    }
    assert!(started_nono > 0, "nobody has found nono");
    assert!(kept().is_empty(), "while the yard runs: {:?}", kept());
    fs::write(owner.home("yard-1").join("done"), "").unwrap();
    assert_eq!(changing.end().code(), Some(0));
    owner.nothing_is_left();
    assert!(kept().is_empty(), "after the run: {:?}", kept());
    let (code, out, err) = end(owner.sandyard().arg("undo"));
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(
        err.contains("has no checkpoint for this worktree."),
        "{err}"
    );

    // With a checkpoint, the old content is there once more, and in no other place.
    run_in_yard(&owner, old);
    let (code, out, err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(code, Some(0), "{out}{err}");
    let store = owner.paths().yards_dir.join("yard-1/checkpoints");
    let saved = names(&store);
    run_in_yard(&owner, "printf newer > note.txt");
    let copies = kept();
    assert_eq!(copies.len(), 1, "{copies:?}");
    assert!(copies[0].starts_with(&store), "{copies:?}");
    assert_eq!(names(&store), saved, "a run has saved something");
    let (code, out, err) = end(owner.sandyard().arg("undo"));
    assert_eq!(code, Some(0), "{out}{err}");
    assert_eq!(fs::read_to_string(&note).unwrap(), word);
    owner.nothing_is_left();
}

#[test]
fn checkpoint_store_is_unreachable_from_inside_a_yard() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };

    let checkpoint_canary = "CHECKPOINT_STORE_ONLY_CANARY_F96_TRAP";
    let inyard_control = "INYARD_VISIBLE_CONTROL_CANARY_F96";

    // Create a file holding `checkpoint_canary`, save checkpoint 000001, then remove that file
    // from the live copy so the canary exists ONLY inside `yards/yard-1/checkpoints/000001/`.
    run_in_yard(
        &owner,
        &format!("printf '{checkpoint_canary}\\n' > only_in_checkpoint.txt"),
    );
    let (cp_code, cp_out, cp_err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(cp_code, Some(0), "{cp_out}{cp_err}");

    let yard_dir = owner.paths().yards_dir.join("yard-1");
    let yard_home = owner.home("yard-1");
    let copy_dir = sole_copy_dir(&owner.paths(), "yard-1");

    fs::remove_file(copy_dir.join("only_in_checkpoint.txt")).unwrap();
    assert!(
        find_marker_no_follow(&copy_dir, checkpoint_canary).is_empty(),
        "canary must be removed from live copy before probe"
    );

    // Locate the saved checkpoint file dynamically so that if a broken build ever stored
    // checkpoints inside `yard_home` or another mounted folder, the in-yard probe below runs and
    // catches the leak from inside the yard first.
    let saved_hits = find_marker_no_follow(&yard_dir, checkpoint_canary);
    assert_eq!(
        saved_hits.len(),
        1,
        "expected checkpoint canary in 1 file: {saved_hits:?}"
    );
    let checkpoint_file = saved_hits.into_iter().next().unwrap();
    let checkpoints_dir = checkpoint_file
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();

    // Plant symlinks in BOTH `copy_dir` (`/work/shop`) and `yard_home` (`/home/yard`) pointing at
    // the checkpoint store by absolute host path and by `../checkpoints` relative path.
    symlink(&checkpoint_file, copy_dir.join("link_abs_cp")).unwrap();
    symlink(
        "../checkpoints/000001/only_in_checkpoint.txt",
        copy_dir.join("link_rel_cp"),
    )
    .unwrap();
    symlink(&checkpoint_file, yard_home.join("home_link_abs_cp")).unwrap();
    symlink(
        "../checkpoints/000001/only_in_checkpoint.txt",
        yard_home.join("home_link_rel_cp"),
    )
    .unwrap();

    // Plant in-yard positive controls in `/home/yard` and `/work/shop`.
    fs::write(yard_home.join("control.txt"), format!("{inyard_control}\n")).unwrap();
    fs::write(copy_dir.join("control.txt"), format!("{inyard_control}\n")).unwrap();

    // Positive controls OUTSIDE the yard: direct path and the absolute symlinks (and relative
    // symlinks when `checkpoints/` sits next to `home/` and `copy-*`) resolve on the host!
    let mut host_probes = vec![
        checkpoint_file.clone(),
        copy_dir.join("link_abs_cp"),
        yard_home.join("home_link_abs_cp"),
    ];
    if checkpoints_dir == yard_dir.join("checkpoints") {
        host_probes.push(copy_dir.join("link_rel_cp"));
        host_probes.push(yard_home.join("home_link_rel_cp"));
    }
    for host_probe in host_probes {
        let read_outside = fs::read_to_string(&host_probe)
            .unwrap_or_else(|e| panic!("outside positive control failed for {host_probe:?}: {e}"));
        assert_eq!(read_outside.trim(), checkpoint_canary);
    }

    let checkpoints_before = snapshot(&checkpoints_dir);

    // Run an in-yard probe checking exact errnos (`ENOENT` = os error 2), mount table, write
    // refusal, and full filesystem scan.
    let probe_py = format!(
        r#"python3 - <<'PY'
import errno, os, sys

cp_canary = {checkpoint_canary:?}.encode()
ctl_canary = {inyard_control:?}.encode()
host_cp_dir = {cp_dir:?}
host_cp_file = {cp_file:?}

# Positive controls inside the yard.
for ctl in ("/home/yard/control.txt", "/work/shop/control.txt"):
    with open(ctl, "rb") as f:
        assert ctl_canary in f.read(), f"missing control in {{ctl}}"

# Every direct, relative, and symlinked path to the checkpoint store must fail with ENOENT.
targets = [
    host_cp_dir,
    host_cp_file,
    "/work/shop/link_abs_cp",
    "/work/shop/link_rel_cp",
    "/home/yard/home_link_abs_cp",
    "/home/yard/home_link_rel_cp",
    "/work/checkpoints",
    "/home/checkpoints",
    "/home/yard/checkpoints",
]
for target in targets:
    try:
        with open(target, "rb") as f:
            data = f.read()
        raise AssertionError(f"unexpectedly opened {{target}}: {{data!r}}")
    except OSError as exc:
        assert exc.errno == errno.ENOENT, f"{{target}}: expected ENOENT ({{errno.ENOENT}}), got errno={{exc.errno}} ({{exc}})"

# Attempting to overwrite or create through the checkpoint links or host path must also fail.
for target in (host_cp_file, "/work/shop/link_rel_cp", "/home/yard/home_link_rel_cp"):
    try:
        with open(target, "wb") as f:
            f.write(b"tampered")
        raise AssertionError(f"unexpectedly wrote {{target}}")
    except OSError as exc:
        assert exc.errno in (errno.ENOENT, errno.EACCES, errno.EROFS), f"{{target}}: unexpected write errno={{exc.errno}}"

# Mount table must never mention `checkpoints`.
with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace") as f:
    mounts = f.read()
assert "checkpoints" not in mounts, f"checkpoints appeared in mountinfo:\n{{mounts}}"

# Parent directories `/home` and `/work` above `/home/yard` and `/work/shop` are blocked by
# Landlock (`EACCES`) or hold no `checkpoints` entry.
for parent in ("/home", "/work"):
    try:
        entries = os.listdir(parent)
        assert "checkpoints" not in entries, f"checkpoints visible in {{parent}}: {{entries}}"
    except OSError as exc:
        assert exc.errno == errno.EACCES, f"{{parent}}: expected EACCES, got {{exc.errno}}"

# Walk all readable yard trees (including `/home/yard` and `/work/shop` directly, since Landlock
# blocks listing `/home` and `/work`) to confirm both control markers are found and the checkpoint
# canary appears 0 times.
ctl_hits = 0
cp_hits = 0
seen_files = set()
for root in ("/work/shop", "/home/yard", "/work", "/home", "/run", "/tmp", "/var"):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        assert "checkpoints" not in dirnames, f"found checkpoints dir under {{dirpath}}"
        for name in filenames:
            full = os.path.join(dirpath, name)
            if full in seen_files or os.path.islink(full):
                continue
            seen_files.add(full)
            try:
                with open(full, "rb") as f:
                    body = f.read(1 << 20)
            except OSError:
                continue
            if ctl_canary in body:
                ctl_hits += 1
            if cp_canary in body:
                cp_hits += 1

assert ctl_hits == 2, f"expected 2 control hits inside yard, got {{ctl_hits}}"
assert cp_hits == 0, f"checkpoint canary leaked inside yard ({{cp_hits}} hits)"
print("PROBE_OK")
PY"#,
        cp_dir = checkpoints_dir.to_str().unwrap(),
        cp_file = checkpoint_file.to_str().unwrap(),
    );

    let (out, _) = run_in_yard(&owner, &probe_py);
    assert!(out.contains("PROBE_OK"), "{out}");
    assert_eq!(checkpoints_dir, yard_dir.join("checkpoints"));
    assert_eq!(snapshot(&checkpoints_dir), checkpoints_before);
    owner.nothing_is_left();
}

#[test]
fn active_run_refuses_checkpoint_and_undo_with_yard_busy() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    run_in_yard(&owner, "printf 'initial\n' > state.txt");

    // Positive control while stopped: `checkpoint` succeeds.
    let (cp_code, cp_out, cp_err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(cp_code, Some(0), "{cp_out}{cp_err}");

    let yard_dir = owner.paths().yards_dir.join("yard-1");
    let checkpoints_dir = yard_dir.join("checkpoints");
    let checkpoints_before = snapshot(&checkpoints_dir);
    let ready_flag = owner.home("yard-1").join("running_ready");

    // Start an active run in `yard-1`.
    let mut running = owner.sandyard();
    running
        .args([
            "run",
            "--memory",
            "256M",
            "--max-processes",
            "96",
            "--cpus",
            "1",
            "--time-limit",
            "60s",
            "--",
            "/bin/sh",
            "-c",
            "printf 'while-running\n' > state.txt; printf '1' > \"$HOME/running_ready\"; sleep 45",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = running.spawn().unwrap();

    until("yard run is active", Duration::from_secs(30), || {
        ready_flag.exists()
    });

    for subcmd in ["checkpoint", "undo"] {
        let (code, out, err) = end(owner.sandyard().arg(subcmd));
        assert_eq!(
            (code, out.as_str()),
            (Some(REFUSAL_EXIT_CODE), ""),
            "{subcmd} during active run must refuse: {err}"
        );
        assert!(
            err.starts_with("sandyard: refused: yard-busy\n"),
            "{subcmd}: expected yard-busy, got:\n{err}"
        );
        assert!(
            err.contains("The yard yard-1 is running."),
            "{subcmd}: expected running message, got:\n{err}"
        );
    }
    assert_eq!(snapshot(&checkpoints_dir), checkpoints_before);

    // Stop the active run cleanly.
    let (stop_code, stop_out, stop_err) = end(owner.sandyard().arg("stop"));
    assert_eq!(stop_code, Some(0), "{stop_out}{stop_err}");
    let _ = child.wait().unwrap();
    owner.nothing_is_left_soon();

    // Positive control once stopped: `undo` now succeeds and restores `state.txt`.
    let (undo_code, undo_out, undo_err) = end(owner.sandyard().arg("undo"));
    assert_eq!(undo_code, Some(0), "{undo_out}{undo_err}");
    let copy_dir = sole_copy_dir(&owner.paths(), "yard-1");
    assert_eq!(
        fs::read_to_string(copy_dir.join("state.txt")).unwrap(),
        "initial\n"
    );
    owner.nothing_is_left();
}

#[test]
fn symlinks_outside_copy_are_never_followed_and_delete_removes_all_checkpoints() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");

    // Plant a readable & writable folder, file, and peerless FIFO outside the copy, plus a fake
    // `~/.ssh` folder inside the throwaway test `HOME` (`owner.base`).
    let outside_dir = owner.base.join("outside_readable");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::set_permissions(&outside_dir, Permissions::from_mode(0o700)).unwrap();
    let outside_marker = "OUTSIDE_READABLE_TARGET_F96_DO_NOT_READ_OR_WRITE";
    let outside_file = outside_dir.join("readable.txt");
    fs::write(&outside_file, format!("{outside_marker}\n")).unwrap();
    fs::set_permissions(&outside_file, Permissions::from_mode(0o600)).unwrap();
    let outside_fifo = outside_dir.join("unopened.fifo");
    assert!(
        Command::new("mkfifo")
            .args(["-m", "0600"])
            .arg(&outside_fifo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        fs::symlink_metadata(&outside_fifo)
            .unwrap()
            .file_type()
            .is_fifo()
    );
    let outside_file_ino = fs::symlink_metadata(&outside_file).unwrap().ino();
    let outside_file_mtime = fs::symlink_metadata(&outside_file)
        .unwrap()
        .modified()
        .unwrap();

    let fake_ssh = owner.base.join(".ssh");
    fs::create_dir_all(&fake_ssh).unwrap();
    fs::set_permissions(&fake_ssh, Permissions::from_mode(0o700)).unwrap();
    let ssh_marker = "FAKE_HOST_SSH_SECRET_F96_DO_NOT_FOLLOW";
    let fake_key = fake_ssh.join("id_ed25519_fake");
    fs::write(&fake_key, format!("{ssh_marker}\n")).unwrap();
    fs::set_permissions(&fake_key, Permissions::from_mode(0o600)).unwrap();

    let outside_before = snapshot(&outside_dir);
    let ssh_before = snapshot(&fake_ssh);
    let project_before = snapshot(&project);

    run_in_yard(&owner, "true");
    let yard_dir = owner.paths().yards_dir.join("yard-1");
    let copy_dir = sole_copy_dir(&owner.paths(), "yard-1");

    // Phase 1: Targets outside the copy that ARE visible and readable both by the test and inside
    // the offline duplicate yard (`/usr/bin/env` and `/usr/bin/true`). Keep NO unreachable links in
    // `copy_dir` yet, so switching `--no-dereference` off (`cp -aL`) succeeds in following the
    // link into a regular file instead of failing with `cannot stat`, and fails the `is_symlink()`
    // check directly.
    let visible_env = Path::new("/usr/bin/env");
    let visible_true = Path::new("/usr/bin/true");
    symlink(visible_env, copy_dir.join("visible_env_link")).unwrap();
    symlink(visible_true, copy_dir.join("visible_true_link")).unwrap();

    // Positive control: following the links outside the copy succeeds and reads the target bytes.
    let env_expected = fs::read(visible_env).unwrap();
    assert!(!env_expected.is_empty());
    assert_eq!(
        fs::read(copy_dir.join("visible_env_link")).unwrap(),
        env_expected
    );
    assert_eq!(
        fs::read(copy_dir.join("visible_true_link")).unwrap(),
        fs::read(visible_true).unwrap()
    );

    // The control: an ordinary copy made without Sandyard follows them, and holds the other file.
    let ordinary = owner.base.join("ordinary-copy");
    let mut cp = Command::new("cp");
    assert!(
        cp.arg("-rL")
            .args([&copy_dir, &ordinary])
            .status()
            .unwrap()
            .success()
    );
    let followed = ordinary.join("visible_env_link");
    assert!(fs::symlink_metadata(&followed).unwrap().is_file());
    assert_eq!(fs::read(followed).unwrap(), env_expected);

    let (cp1_code, cp1_out, cp1_err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(cp1_code, Some(0), "{cp1_out}{cp1_err}");

    let checkpoints_dir = yard_dir.join("checkpoints");
    for (name, target) in [
        ("visible_env_link", visible_env),
        ("visible_true_link", visible_true),
    ] {
        let saved = checkpoints_dir.join("000001").join(name);
        let saved_meta = fs::symlink_metadata(&saved).unwrap();
        assert!(
            saved_meta.file_type().is_symlink(),
            "{name} must remain a symlink in the checkpoint, not a followed copy: {:?}",
            saved_meta.file_type()
        );
        assert_eq!(fs::read_link(&saved).unwrap(), target);
    }

    // Overwrite `visible_env_link` in `copy_dir` with a regular file and verify `undo` restores it
    // as a symlink without dereferencing `/usr/bin/env`.
    fs::remove_file(copy_dir.join("visible_env_link")).unwrap();
    fs::write(copy_dir.join("visible_env_link"), b"replaced-by-file\n").unwrap();
    let (u1_code, u1_out, u1_err) = end(owner.sandyard().arg("undo"));
    assert_eq!(u1_code, Some(0), "{u1_out}{u1_err}");
    assert!(
        fs::symlink_metadata(copy_dir.join("visible_env_link"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read_link(copy_dir.join("visible_env_link")).unwrap(),
        visible_env
    );
    remove_kept(&checkpoints_dir, "000002");

    // Phase 2: Readable & writable host targets (`outside_dir`, `outside_file`, peerless
    // `outside_fifo`, fake `~/.ssh`, and `project`). Any read or write through `outside_fifo_link`
    // would block with no peer, and any write or deletion through `outside_*` links would change
    // `outside_dir`.
    symlink(&outside_dir, copy_dir.join("outside_dir_link")).unwrap();
    symlink(&outside_file, copy_dir.join("outside_file_link")).unwrap();
    symlink(&outside_fifo, copy_dir.join("outside_fifo_link")).unwrap();
    symlink(&fake_ssh, copy_dir.join("ssh_dir_link")).unwrap();
    symlink(&fake_key, copy_dir.join("ssh_key_link")).unwrap();
    symlink(&project, copy_dir.join("owner_project_link")).unwrap();

    // Positive control in the test: following `outside_file_link` and `ssh_dir_link` reads both
    // outside targets cleanly.
    assert_eq!(
        fs::read_to_string(copy_dir.join("outside_file_link"))
            .unwrap()
            .trim(),
        outside_marker
    );
    assert_eq!(
        fs::read_to_string(copy_dir.join("ssh_dir_link/id_ed25519_fake"))
            .unwrap()
            .trim(),
        ssh_marker
    );

    let delete_canary = "CHECKPOINT_GONE_ON_DELETE_F96";
    fs::write(
        copy_dir.join("for_second_cp.txt"),
        format!("{delete_canary}\n"),
    )
    .unwrap();

    let (cp2_code, cp2_out, cp2_err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(cp2_code, Some(0), "{cp2_out}{cp2_err}");

    for (name, target) in [
        ("visible_env_link", visible_env),
        ("outside_dir_link", outside_dir.as_path()),
        ("outside_file_link", outside_file.as_path()),
        ("outside_fifo_link", outside_fifo.as_path()),
        ("ssh_dir_link", fake_ssh.as_path()),
        ("ssh_key_link", fake_key.as_path()),
        ("owner_project_link", project.as_path()),
    ] {
        let saved = checkpoints_dir.join("000003").join(name);
        assert!(
            fs::symlink_metadata(&saved)
                .unwrap()
                .file_type()
                .is_symlink(),
            "{name} must stay a symlink in checkpoint 000003"
        );
        assert_eq!(fs::read_link(&saved).unwrap(), target);
    }
    // No outside file contents were read into `checkpoints/`.
    assert!(find_marker_no_follow(&checkpoints_dir, outside_marker).is_empty());
    assert!(find_marker_no_follow(&checkpoints_dir, ssh_marker).is_empty());
    assert_eq!(snapshot(&outside_dir), outside_before);
    assert_eq!(
        fs::symlink_metadata(&outside_file).unwrap().ino(),
        outside_file_ino
    );
    assert_eq!(
        fs::symlink_metadata(&outside_file)
            .unwrap()
            .modified()
            .unwrap(),
        outside_file_mtime
    );
    assert_eq!(snapshot(&fake_ssh), ssh_before);
    assert_eq!(snapshot(&project), project_before);

    // Plant extra symlinks to `outside_dir`, `outside_file`, `outside_fifo`, `~/.ssh`, and
    // `project` AFTER `checkpoint`, then run `undo`: `undo` must unlink those symlinks without
    // reading, writing, or deleting anything outside the copy.
    symlink(&outside_dir, copy_dir.join("added_after_outside_dir")).unwrap();
    symlink(&outside_file, copy_dir.join("added_after_outside_file")).unwrap();
    symlink(&outside_fifo, copy_dir.join("added_after_outside_fifo")).unwrap();
    symlink(&fake_ssh, copy_dir.join("added_after_ssh")).unwrap();
    symlink(&project, copy_dir.join("added_after_project")).unwrap();

    let (undo_code, undo_out, undo_err) = end(owner.sandyard().arg("undo"));
    assert_eq!(undo_code, Some(0), "{undo_out}{undo_err}");
    for removed in [
        "added_after_outside_dir",
        "added_after_outside_file",
        "added_after_outside_fifo",
        "added_after_ssh",
        "added_after_project",
    ] {
        assert!(
            fs::symlink_metadata(copy_dir.join(removed)).is_err(),
            "{removed} must be unlinked by undo"
        );
    }
    for kept in [
        "visible_env_link",
        "visible_true_link",
        "outside_dir_link",
        "outside_file_link",
        "outside_fifo_link",
        "ssh_dir_link",
    ] {
        assert!(
            fs::symlink_metadata(copy_dir.join(kept))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
    assert_eq!(snapshot(&outside_dir), outside_before);
    assert_eq!(
        fs::symlink_metadata(&outside_file).unwrap().ino(),
        outside_file_ino
    );
    assert_eq!(
        fs::symlink_metadata(&outside_file)
            .unwrap()
            .modified()
            .unwrap(),
        outside_file_mtime
    );
    assert_eq!(snapshot(&fake_ssh), ssh_before);
    assert_eq!(snapshot(&project), project_before);

    // The links are kept as links, and nothing behind them has come along.
    let kept = checkpoints_dir.join("000004/added_after_project");
    assert_eq!(fs::read_link(kept).unwrap(), project);
    remove_kept(&checkpoints_dir, "000004");

    // Leave the saved checkpoints as the only remaining work.
    for untracked in [
        "for_second_cp.txt",
        "visible_env_link",
        "visible_true_link",
        "outside_dir_link",
        "outside_file_link",
        "outside_fifo_link",
        "ssh_dir_link",
        "ssh_key_link",
        "owner_project_link",
    ] {
        fs::remove_file(copy_dir.join(untracked)).unwrap();
    }

    // Positive control: `delete_canary` and the outside symlinks still exist in `checkpoints/`.
    assert!(!find_marker_no_follow(&checkpoints_dir, delete_canary).is_empty());
    assert!(
        fs::symlink_metadata(checkpoints_dir.join("000003/outside_dir_link"))
            .unwrap()
            .file_type()
            .is_symlink()
    );

    for args in [&["delete", "--dry-run"][..], &["delete"]] {
        let (code, out, err) = end(owner.sandyard().args(args));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
        for expected in [
            "refused: uncommitted-work",
            "2 checkpoints",
            "sandyard undo",
            "replaces this worktree's copy",
            "The checkpoint stays saved.",
            "sandyard delete --force --project ",
            "--yard yard-1 --instance ",
        ] {
            assert!(err.contains(expected), "{out}{err}");
        }
        assert!(!copy_dir.join("for_second_cp.txt").exists());
        assert!(!find_marker_no_follow(&checkpoints_dir, delete_canary).is_empty());
    }
    let (code, out, err) = end(owner.sandyard().arg("undo"));
    assert_eq!(code, Some(0), "{out}{err}");
    assert_eq!(
        fs::read_to_string(copy_dir.join("for_second_cp.txt"))
            .unwrap()
            .trim(),
        delete_canary
    );
    let sibling = owner.paths().yards_dir.join("yard-2");
    fs::create_dir(&sibling).unwrap();
    let (del_code, del_out, del_err) = end(owner
        .sandyard()
        .args(["delete", "--force", "--yard", "yard-1"]));
    assert!(sibling.is_dir());
    assert_eq!(del_code, Some(0), "{del_out}{del_err}");
    assert!(
        del_out.contains("2 checkpoints"),
        "delete must report checkpoints: {del_out}"
    );
    assert!(!yard_dir.exists());
    assert!(!checkpoints_dir.exists());
    assert!(find_marker_no_follow(&owner.base.join("share"), delete_canary).is_empty());
    assert_eq!(snapshot(&outside_dir), outside_before);
    assert_eq!(
        fs::symlink_metadata(&outside_file).unwrap().ino(),
        outside_file_ino
    );
    assert_eq!(
        fs::symlink_metadata(&outside_file)
            .unwrap()
            .modified()
            .unwrap(),
        outside_file_mtime
    );
    assert_eq!(snapshot(&fake_ssh), ssh_before);
    assert_eq!(snapshot(&project), project_before);
    owner.nothing_is_left();
}

/// Every setting of Git that starts a program lies in the copy. The place of a yard is locked for its
/// agent, so the test plants them from outside.
#[test]
fn checkpoint_and_undo_run_nothing_from_the_copy() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    run_in_yard(&owner, "echo '* filter=evil diff=evil' > .gitattributes");
    let copy = sole_copy_dir(&owner.paths(), "yard-1");
    let mark = owner.base.join("sprung");
    // The second name is seen also when a trap runs in a yard, where the first place does not exist.
    let touch = format!("touch {} sprung-here", mark.display());
    let hooks = copy.join("planted-hooks");
    fs::create_dir(&hooks).unwrap();
    for hook in [
        "post-checkout",
        "post-index-change",
        "reference-transaction",
    ] {
        helpers::write(&hooks.join(hook), format!("#!/bin/sh\n{touch}\n"), 0o755);
    }
    let config = copy.join(".git/config");
    let honest = fs::read_to_string(&config).unwrap();
    let evil = format!(
        "[core]\n\tfsmonitor = \"{touch}; false\"\n\tpager = \"{touch}\"\n\thooksPath = {}\n\
         [filter \"evil\"]\n\tclean = \"{touch}; cat\"\n\tsmudge = \"{touch}; cat\"\n\
         [diff \"evil\"]\n\ttextconv = \"{touch}; cat\"\n",
        hooks.display()
    );
    fs::write(&config, honest + &evil).unwrap();
    // The control: the owner's own Git in this folder runs them.
    let ordinary_git_springs_it = || {
        let _ = helpers::git::git_command(&copy).arg("status").output();
        let here = copy.join("sprung-here");
        let sprung = (mark.exists(), here.exists());
        let _ = (fs::remove_file(&mark), fs::remove_file(&here));
        sprung == (true, true)
    };
    let nothing_ran = |what: &str| {
        let yard = owner.paths().yards_dir.join("yard-1");
        assert!(!mark.exists(), "{what}");
        let mut open = vec![yard];
        while let Some(dir) = open.pop() {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                assert_ne!(entry.file_name(), "sprung-here", "{what}");
                if entry.file_type().unwrap().is_dir() {
                    open.push(entry.path());
                }
            }
        }
    };
    assert!(ordinary_git_springs_it());

    fs::write(copy.join("file"), "saved\n").unwrap();
    let (code, out, err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(code, Some(0), "{out}{err}");
    nothing_ran("checkpoint");
    fs::write(copy.join("file"), "changed\n").unwrap();
    let (code, out, err) = end(owner.sandyard().arg("undo"));
    assert_eq!(code, Some(0), "{out}{err}");
    nothing_ran("undo");
    // Both have done their work, and the traps are still armed.
    assert_eq!(fs::read_to_string(copy.join("file")).unwrap(), "saved\n");
    assert!(ordinary_git_springs_it());
}

#[test]
fn disk_reserve_refuses_checkpoint_and_undo_before_crossing_reserve() {
    let _disk = exclusive_disk();
    let Some(owner) = Owner::new() else { return };
    run_in_yard(&owner, "true");

    let yard_dir = owner.paths().yards_dir.join("yard-1");
    let copy_dir = sole_copy_dir(&owner.paths(), "yard-1");
    let payload_path = copy_dir.join("payload.bin");
    // 8 MiB incompressible file so allocated blocks are >= 8 MiB on every filesystem.
    write_incompressible(&payload_path, 8 << 20);
    let payload_allocated = fs::symlink_metadata(&payload_path).unwrap().blocks() * 512;
    assert!(
        payload_allocated >= 8 << 20,
        "expected >= 8 MiB allocated, got {payload_allocated}"
    );

    // Choose a reserve 3 MiB below current free space: the disk IS currently above `reserve`,
    // while duplicating the >= 8 MiB copy would cross `reserve`.
    let free_now = available_bytes(&yard_dir);
    assert!(free_now > 16 << 20, "host disk too full for test");
    let tight_reserve = free_now - (3 << 20);
    // Positive control: current disk space IS above `tight_reserve`.
    check_disk_above_reserve(&yard_dir, tight_reserve).unwrap();

    owner.rules(&format!("[limits]\ndisk_reserve = \"{tight_reserve}B\"\n"));

    let (cp_code, cp_out, cp_err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(
        (cp_code, cp_out.as_str()),
        (Some(REFUSAL_EXIT_CODE), ""),
        "checkpoint must refuse when it would cross reserve: {cp_err}"
    );
    assert!(
        cp_err.starts_with("sandyard: refused: disk-reserve-low\n"),
        "expected disk-reserve-low, got:\n{cp_err}"
    );
    assert!(
        cp_err.contains("Saving a checkpoint needs up to")
            && cp_err.contains("cross the disk reserve"),
        "expected clear disk-reserve reason:\n{cp_err}"
    );
    assert!(
        !yard_dir.join("checkpoints").exists(),
        "refused checkpoint must leave no checkpoints folder"
    );

    // Positive control: with a 1 MiB reserve, `checkpoint` succeeds.
    owner.rules("[limits]\ndisk_reserve = \"1MiB\"\n");
    let (ok_code, ok_out, ok_err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(ok_code, Some(0), "{ok_out}{ok_err}");

    // Modify the copy, tighten `disk_reserve` again so `undo`'s fresh staging copy would cross it,
    // and verify `undo` refuses cleanly without touching the copy or leaving `.swap` behind.
    fs::write(copy_dir.join("after_cp.txt"), "keep-on-refused-undo\n").unwrap();
    let copy_before_refused_undo = snapshot(&copy_dir);
    let free_before_undo = available_bytes(&yard_dir);
    let tight_undo_reserve = free_before_undo - (3 << 20);
    check_disk_above_reserve(&yard_dir, tight_undo_reserve).unwrap();
    owner.rules(&format!(
        "[limits]\ndisk_reserve = \"{tight_undo_reserve}B\"\n"
    ));

    let (u_code, u_out, u_err) = end(owner.sandyard().arg("undo"));
    assert_eq!(
        (u_code, u_out.as_str()),
        (Some(REFUSAL_EXIT_CODE), ""),
        "undo must refuse when staging would cross reserve: {u_err}"
    );
    assert!(
        u_err.starts_with("sandyard: refused: disk-reserve-low\n"),
        "expected disk-reserve-low, got:\n{u_err}"
    );
    assert!(
        u_err.contains("Restoring the checkpoint needs room for a fresh copy")
            && u_err.contains("cross the disk reserve"),
        "expected clear undo disk-reserve reason:\n{u_err}"
    );
    assert_eq!(snapshot(&copy_dir), copy_before_refused_undo);
    assert!(
        !names(&yard_dir)
            .iter()
            .any(|n| n.contains(".new") || n.contains(".swap")),
        "no leftover staging files may remain: {:?}",
        names(&yard_dir)
    );

    // Positive control: lowering `disk_reserve` lets `undo` succeed.
    owner.rules("[limits]\ndisk_reserve = \"1MiB\"\n");
    let (u2_code, u2_out, u2_err) = end(owner.sandyard().arg("undo"));
    assert_eq!(u2_code, Some(0), "{u2_out}{u2_err}");
    assert!(!copy_dir.join("after_cp.txt").exists());
    owner.nothing_is_left();
}

#[test]
fn interrupted_undo_leaves_whole_copy_and_worktrees_keep_separate_checkpoints() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    run_in_yard(&owner, "true");

    // 1. `undo` before any checkpoint refuses cleanly.
    let (no_cp_code, no_cp_out, no_cp_err) = end(owner.sandyard().arg("undo"));
    assert_eq!(
        (no_cp_code, no_cp_out.as_str()),
        (Some(REFUSAL_EXIT_CODE), ""),
        "{no_cp_err}"
    );
    assert!(
        no_cp_err.starts_with("sandyard: refused: unsafe-folder\n")
            && no_cp_err.contains("has no checkpoint for this worktree"),
        "{no_cp_err}"
    );

    // 2. Two worktrees sharing `yard-1` keep independent checkpoints.
    let wt_b = owner.base.join("project-wt-b");
    git(
        &project,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "wt-b",
            wt_b.to_str().unwrap(),
        ],
    );

    let run_in_wt_b = |script: &str| {
        let full = yard_shell_script(script);
        let mut cmd = owner.sandyard();
        cmd.current_dir(&wt_b)
            .args([
                "run",
                "--memory",
                "256M",
                "--max-processes",
                "96",
                "--cpus",
                "1",
                "--time-limit",
                "60s",
                "--",
                "/bin/sh",
                "-c",
                &full,
            ])
            .stdin(Stdio::null());
        let (c, o, e) = end(&mut cmd);
        assert_eq!(c, Some(0), "{o}{e}");
        owner.nothing_is_left();
    };
    run_in_wt_b("printf 'wt-b-initial\n' > file");

    // Save checkpoint in main worktree A; worktree B still has no checkpoint of its own.
    run_in_yard(&owner, "printf 'wt-a-checkpointed\n' > file");
    let (cpa_code, _, cpa_err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(cpa_code, Some(0), "{cpa_err}");

    let (ub_ref_code, _, ub_ref_err) = end(owner.sandyard().current_dir(&wt_b).arg("undo"));
    assert_eq!(ub_ref_code, Some(REFUSAL_EXIT_CODE), "{ub_ref_err}");
    assert!(
        ub_ref_err.contains("has no checkpoint for this worktree"),
        "{ub_ref_err}"
    );

    // Save checkpoint in worktree B, mutate both worktrees' copies, and undo each independently.
    let (cpb_code, _, cpb_err) = end(owner.sandyard().current_dir(&wt_b).arg("checkpoint"));
    assert_eq!(cpb_code, Some(0), "{cpb_err}");

    run_in_yard(&owner, "printf 'wt-a-dirty\n' > file");
    run_in_wt_b("printf 'wt-b-dirty\n' > file");

    let (ua_code, _, ua_err) = end(owner.sandyard().arg("undo"));
    assert_eq!(ua_code, Some(0), "{ua_err}");
    let (ub_code, _, ub_err) = end(owner.sandyard().current_dir(&wt_b).arg("undo"));
    assert_eq!(ub_code, Some(0), "{ub_err}");

    // Verify each copy restored its own worktree's content without cross-contamination.
    let yard_dir = owner.paths().yards_dir.join("yard-1");
    let copy_names: Vec<String> = names(&yard_dir)
        .into_iter()
        .filter(|n| n.starts_with("copy-") && !n.contains('.'))
        .collect();
    assert_eq!(copy_names.len(), 2, "{copy_names:?}");
    let mut contents: Vec<String> = copy_names
        .iter()
        .map(|n| fs::read_to_string(yard_dir.join(n).join("file")).unwrap())
        .collect();
    contents.sort();
    assert_eq!(
        contents,
        vec![
            "wt-a-checkpointed\n".to_owned(),
            "wt-b-initial\n".to_owned()
        ]
    );

    // 3. Simulate crash halfway through `undo` (both right BEFORE and right AFTER
    // `RENAME_EXCHANGE`) on worktree A's copy, proving there is never a mixed copy and that review
    // invalidation completes even if killed right after the folder exchange.
    let copy_a_name = copy_names
        .into_iter()
        .find(|n| {
            read_copy_metadata(&yard_dir.join(format!("{n}.json")))
                .unwrap()
                .place
                .worktree
                == project
        })
        .unwrap();
    let copy_a_dir = yard_dir.join(&copy_a_name);
    let copy_a_meta_path = yard_dir.join(format!("{copy_a_name}.json"));
    let restored_expected = snapshot(&copy_a_dir);

    // Mutate worktree A's copy and run `diff` so `copy_a.json` has an active `reviewed_commit`.
    run_in_yard(
        &owner,
        "printf 'post-cp-mutated\n' > file; printf 'extra\n' > extra.txt; git add -A; git commit -qm 'mutated'",
    );
    let mutated_expected = snapshot(&copy_a_dir);
    let (d_code, _, d_err) = end(owner.sandyard().arg("diff"));
    assert_eq!(d_code, Some(0), "{d_err}");
    assert!(
        read_copy_metadata(&copy_a_meta_path)
            .unwrap()
            .reviewed_commit
            .is_some()
    );

    // Case A: Crash right BEFORE `RENAME_EXCHANGE`: `.new` staging dir and `.new-<ino>.merged`
    // exist, while `copy_a_dir` was not exchanged yet.
    let stage_path = yard_dir.join(format!("{copy_a_name}.new"));
    let cp_000001 = yard_dir.join("checkpoints/000001");
    assert!(
        Command::new("/usr/bin/cp")
            .args(["-a", "--"])
            .args([&cp_000001, &stage_path])
            .status()
            .unwrap()
            .success()
    );
    fs::set_permissions(&stage_path, Permissions::from_mode(0o700)).unwrap();
    let stage_ino = fs::symlink_metadata(&stage_path).unwrap().ino();
    let mut cleared_meta = read_copy_metadata(&copy_a_meta_path).unwrap();
    cleared_meta.invalidate_review();
    let waiting_meta = yard_dir.join(format!("{copy_a_name}.new-{stage_ino}.merged"));
    write_copy_metadata(&waiting_meta, &cleared_meta).unwrap();

    // Before exchange: `copy_a_dir` is still 100% `mutated_expected` (zero mixed files), and
    // `copy_a_meta_path` still matches `mutated_expected`!
    assert_eq!(snapshot(&copy_a_dir), mutated_expected);

    // Case B: Crash right AFTER `RENAME_EXCHANGE` (before `finish_exchange` renamed `waiting_meta`
    // onto `copy_a_meta_path` and before `stage_path` was removed).
    // Perform the atomic `RENAME_EXCHANGE` directly to freeze right after the kernel swap.
    {
        use std::ffi::CString;
        let dir_fd = File::open(&yard_dir).unwrap();
        let from_c = CString::new(format!("{copy_a_name}.new")).unwrap();
        let to_c = CString::new(copy_a_name.as_str()).unwrap();
        // SAFETY: `dir_fd` is open and both names are NUL-terminated single-component names.
        let rc = unsafe {
            libc::renameat2(
                dir_fd.as_raw_fd(),
                from_c.as_ptr(),
                dir_fd.as_raw_fd(),
                to_c.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        };
        assert_eq!(rc, 0);
    }

    // At this frozen post-crash instant: `copy_a_dir` is already 100% `restored_expected` (never a
    // mix!), even though `copy_a_meta_path` still holds the old pre-crash `reviewed_commit` on
    // disk. Running `sandyard land` now must recover `waiting_meta` via `finish_exchange` and
    // refuse with `unreviewed-commit`!
    assert_eq!(snapshot(&copy_a_dir), restored_expected);
    let (land_code, land_out, land_err) = end(owner.sandyard().arg("land"));
    assert_eq!(
        (land_code, land_out.as_str()),
        (Some(REFUSAL_EXIT_CODE), ""),
        "{land_err}"
    );
    assert!(
        land_err.starts_with("sandyard: refused: unreviewed-commit\n"),
        "expected unreviewed-commit after post-exchange crash recovery:\n{land_err}"
    );
    assert_eq!(
        read_copy_metadata(&copy_a_meta_path)
            .unwrap()
            .reviewed_commit,
        None
    );

    // Running `sandyard checkpoint` or `sandyard undo` cleans up the leftover `.new` directory too.
    let (u_clean_code, _, u_clean_err) = end(owner.sandyard().arg("undo"));
    assert_eq!(u_clean_code, Some(0), "{u_clean_err}");
    assert!(!stage_path.exists());
    assert_eq!(snapshot(&copy_a_dir), restored_expected);
    owner.nothing_is_left();
}

/// A disk image that is mounted here until the end of the test.
struct Mounted(PathBuf);

impl Mounted {
    fn new(image: &Path, place: PathBuf) -> Self {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        let mut mount = Command::new("sudo");
        mount.args(["-n", "mount", "-o", "loop,nosuid,nodev"]);
        assert!(mount.arg(image).arg(&place).status().unwrap().success());
        Self(place)
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let mut end = Command::new("sudo");
        let end = end.args(["-n", "umount"]).arg(&self.0).status();
        if !end.is_ok_and(|s| s.success()) && !std::thread::panicking() {
            panic!("the image is still mounted");
        }
    }
}

/// Runs one command on a disk of its own, takes what that disk has at the moment when the command has
/// ended, and mounts it as after a loss of power. What only the memory had is missing there.
fn after_a_power_loss(word: &str, look: impl Fn(&Path) -> PathBuf) {
    if !may_flood() {
        return;
    }
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    let share = owner.base.join("share");
    let (image, crashed) = (owner.base.join("disk.img"), owner.base.join("crashed.img"));
    File::create_new(&image).unwrap().set_len(1 << 30).unwrap();
    let info = fs::metadata(&share).unwrap();
    let root = format!("root_owner={}:{}", info.uid(), info.gid());
    let mut make = Command::new("mkfs.ext4");
    make.args(["-q", "-m", "0", "-E", &root]).arg(&image);
    assert!(make.status().unwrap().success());
    let _mount = Mounted::new(&image, share.clone());
    owner.rules("[limits]\ndisk_reserve = \"64MiB\"\n");
    run_in_yard(
        &owner,
        "for n in $(seq 40); do head -c 50000 /dev/urandom > saved-$n; done",
    );
    let yard = owner.paths().yards_dir.join("yard-1");
    let expected = snapshot(&sole_copy_dir(&owner.paths(), "yard-1"));
    if word == "undo" {
        let (code, _, err) = end(owner.sandyard().arg("checkpoint"));
        assert_eq!(code, Some(0), "{err}");
        run_in_yard(&owner, "rm saved-*");
    }
    // Everything before the command is on the disk, so only the command itself counts.
    let mut sync = Command::new("/usr/bin/sync");
    assert!(sync.arg("-f").arg(&share).status().unwrap().success());
    let mut command = owner.sandyard();
    let command = command.env_remove("SANDYARD_TEST_DISK").arg(word);
    let (code, _, err) = end(command);
    let mut take = Command::new("/usr/bin/cp");
    take.args(["--sparse=always", "--"])
        .args([&image, &crashed]);
    assert!(take.status().unwrap().success());
    assert_eq!(code, Some(0), "{err}");

    // The control: the command itself has done its work.
    assert!(snapshot(&look(&yard)) == expected, "{word} is not exact");
    let place = owner.base.join("crashed");
    fs::create_dir(&place).unwrap();
    let after = Mounted::new(&crashed, place);
    let found = snapshot(&look(&after.0.join(yard.strip_prefix(&share).unwrap())));
    let files = |tree: &TreeSnapshot| tree.entries.keys().cloned().collect::<Vec<_>>();
    assert_eq!(files(&found), files(&expected), "names are missing");
    let short = |(name, state): (&PathBuf, &EntryState)| {
        let differs = found.entries.get(name) != Some(state);
        differs.then(|| name.clone())
    };
    let short: Vec<_> = expected.entries.iter().filter_map(short).collect();
    assert_eq!(short, [""; 0].map(PathBuf::from), "not whole after {word}");
}

/// A start on another branch with a full disk, on a disk of its own. The old copy, one that is kept
/// already and the owner's checkpoint stay as they are, and the message says what the owner can remove.
#[test]
fn a_full_disk_loses_no_old_copy_and_names_those_that_are_kept() {
    if !may_flood() {
        return;
    }
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    let share = owner.base.join("share");
    let image = owner.base.join("disk.img");
    File::create_new(&image).unwrap().set_len(1 << 30).unwrap();
    let info = fs::metadata(&share).unwrap();
    let root = format!("root_owner={}:{}", info.uid(), info.gid());
    let mut make = Command::new("mkfs.ext4");
    make.args(["-q", "-m", "0", "-E", &root]).arg(&image);
    assert!(make.status().unwrap().success());
    let _mount = Mounted::new(&image, share.clone());
    let project = owner.base.join("project");
    fs::write(project.join(".gitignore"), "build\n").unwrap();
    write_incompressible(&project.join("big"), 16 << 20);
    git(&project, &["add", "."]);
    git(&project, &["commit", "-qm", "Big"]);
    let reserve = |size: &str| owner.rules(&format!("[limits]\ndisk_reserve = \"{size}\"\n"));
    reserve("64MiB");
    run_in_yard(&owner, "true");
    let (code, _, err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(code, Some(0), "{err}");
    let yard = owner.paths().yards_dir.join("yard-1");
    let store = yard.join("checkpoints");
    let copy = sole_copy_dir(&owner.paths(), "yard-1");
    fs::write(copy.join("build"), "first\n").unwrap();
    git(&project, &["switch", "-qc", "one"]);
    run_in_yard(&owner, "true");
    fs::write(copy.join("build"), "second\n").unwrap();
    git(&project, &["switch", "-qc", "two"]);

    let state = || (snapshot(&copy), snapshot(&store));
    let before = state();
    let filled = share.join("filled");
    let leave = |free: u64| {
        let _ = fs::remove_file(&filled);
        let size = available_bytes(&share) - free;
        let mut fill = Command::new("/usr/bin/fallocate");
        let fill = fill.args(["-l", &size.to_string()]).arg(&filled).status();
        assert!(fill.unwrap().success());
    };
    let refused = || {
        let (code, out, err) = end(&mut owner.script("echo started"));
        println!("{err}\n");
        assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
        assert!(state() == before, "{err}");
        err
    };
    // Below the reserve, as before: the check before the start refuses. Only the names of the old copies
    // are new.
    leave(32 << 20);
    let err = refused();
    let missing =
        "refused: missing-protection\nThese checks of this computer failed: disk-reserve. ";
    assert!(err.contains(missing), "{err}");
    let kept = store.join("000002");
    let way = format!("chmod -R u+rwX {0} && rm -rf {0} {0}.json", kept.display());
    assert!(
        err.contains("MiB, from the branch \"main\", with 1 entry"),
        "{err}"
    );
    assert!(err.contains(&format!("\n    {way}\n")), "{err}");
    assert!(!err.contains("000001"), "{err}");
    // The reserve is nearly nothing, so the disk is full in the middle of the new copy.
    reserve("1MiB");
    leave(6 << 20);
    refused();
    assert_eq!(
        names(&store),
        ["000001", "000001.json", "000002", "000002.json"]
    );

    // With room again, the same start goes on, and both old copies are there.
    fs::remove_file(&filled).unwrap();
    let (_, err) = run_in_yard(&owner, "test ! -e build");
    assert!(
        err.contains("The old copy is kept, because it holds 1 entry"),
        "{err}"
    );
    let kept = |id: &str| fs::read_to_string(store.join(id).join("build")).unwrap();
    assert_eq!(
        (kept("000002"), kept("000003")),
        ("first\n".into(), "second\n".into())
    );
    // The command of the message takes exactly one away.
    let done = Command::new("/bin/sh").args(["-c", &way]).status();
    assert!(done.unwrap().success());
    assert_eq!(
        names(&store),
        ["000001", "000001.json", "000003", "000003.json"]
    );
    run_in_yard(&owner, "true");
}

/// An agent can have made any number of names, and a folder that nobody may read. The refusal comes soon
/// all the same, and after its commands the next start leaves the yard tidy.
#[test]
fn a_full_disk_does_not_wait_for_a_large_old_copy() {
    if !may_flood() {
        return;
    }
    let _disk = exclusive_disk();
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    fs::write(project.join(".gitignore"), "build\n").unwrap();
    git(&project, &["add", "."]);
    git(&project, &["commit", "-qm", "Ignore"]);
    run_in_yard(&owner, "true");
    let yard = owner.paths().yards_dir.join("yard-1");
    let store = yard.join("checkpoints");
    let copy = sole_copy_dir(&owner.paths(), "yard-1");
    // 120,000 names of three files.
    let build = copy.join("build");
    fs::create_dir(&build).unwrap();
    for file in 0..3 {
        let first = build.join(format!("{file}"));
        fs::write(&first, "x").unwrap();
        for name in 0..40_000 {
            fs::hard_link(&first, build.join(format!("{file}-{name}"))).unwrap();
        }
    }
    git(&project, &["switch", "-qc", "one"]);
    run_in_yard(&owner, "true");
    fs::create_dir_all(copy.join("build/closed")).unwrap();
    fs::write(copy.join("build/closed/file"), "x").unwrap();
    git(&project, &["switch", "-qc", "two"]);
    run_in_yard(&owner, "true");
    let closed = store.join("000002/build/closed");
    fs::set_permissions(&closed, Permissions::from_mode(0o000)).unwrap();

    owner.rules(&format!(
        "[limits]\ndisk_reserve = \"{}B\"\n",
        available_bytes(&yard) + (1 << 30)
    ));
    let begin = std::time::Instant::now();
    let (code, out, err) = end(&mut owner.script("echo started"));
    let time = begin.elapsed();
    println!("{time:?}\n{err}");
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(time < Duration::from_secs(20), "{time:?}");
    assert!(err.contains("\n  at least "), "{err}");
    assert!(
        err.contains("\n  of unknown size, from the branch \"one\""),
        "{err}"
    );
    let commands = err.lines().filter(|line| line.starts_with("    chmod "));
    let commands: Vec<_> = commands.collect();
    assert_eq!(commands.len(), 2, "{err}");
    // `checkpoint` names them too.
    let (code, _, said) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{said}");
    assert!(said.contains("refused: disk-reserve-low\n"), "{said}");
    assert!(
        commands.iter().all(|command| said.contains(command)),
        "{said}"
    );
    for command in commands {
        let done = Command::new("/bin/sh").args(["-c", command]).status();
        assert!(done.unwrap().success(), "{command}");
    }
    owner.rules("[limits]\ndisk_reserve = \"1MiB\"\n");
    run_in_yard(&owner, "true");
    assert!(!store.exists(), "{:?}", names(&store));
}

#[test]
fn a_checkpoint_is_whole_after_a_power_loss() {
    after_a_power_loss("checkpoint", |yard| yard.join("checkpoints/000001"));
}

#[test]
fn a_restored_copy_is_whole_after_a_power_loss() {
    after_a_power_loss("undo", |yard| {
        let is_copy = |name: &String| name.starts_with("copy-") && !name.contains('.');
        yard.join(names(yard).into_iter().find(is_copy).unwrap())
    });
}

fn land_file(owner: &Owner, name: &str) -> String {
    run_in_yard(
        owner,
        &format!("echo agent > {name}; git add {name}; git commit -qm {name}"),
    );
    for word in ["diff", "land"] {
        let (code, out, err) = end(owner.sandyard().arg(word));
        assert_eq!(code, Some(0), "{word}: {out}{err}");
    }
    git(&owner.base.join("project"), &["rev-parse", "HEAD"])
        .trim()
        .into()
}

#[test]
fn delete_counts_a_restored_commit_only_while_the_landing_is_missing() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    run_in_yard(&owner, "echo agent > f; git add f; git commit -qm one");
    for word in ["checkpoint", "diff", "land", "undo"] {
        let (code, out, err) = end(owner.sandyard().arg(word));
        assert_eq!(code, Some(0), "{word}: {out}{err}");
    }
    let tip = git(&project, &["rev-parse", "HEAD"]);
    let preview = || end(owner.sandyard().args(["delete", "--dry-run"]));
    let (code, out, err) = preview();
    assert!(
        !format!("{out}{err}").contains("1 commit not landed"),
        "{out}{err}"
    );
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    assert!(
        err.contains("refused: uncommitted-work") && err.contains("1 checkpoint"),
        "{out}{err}"
    );
    git(&project, &["reset", "-q", "--hard", "HEAD^"]);
    let (code, out, err) = preview();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    assert!(
        err.contains("refused: unlanded-commits") && err.contains(tip.trim()),
        "{out}{err}"
    );
    owner.nothing_is_left();
}

#[test]
fn undo_after_an_owner_commit_retains_the_new_landing() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let base = git(&project, &["rev-parse", "HEAD"]);
    let first = land_file(&owner, "one");
    let (code, out, err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(code, Some(0), "{out}{err}");
    fs::write(project.join("mine"), "owner\n").unwrap();
    git(&project, &["add", "mine"]);
    git(&project, &["commit", "-qm", "Owner"]);
    let last = land_file(&owner, "two");
    let (code, out, err) = end(owner.sandyard().arg("undo"));
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains("Restored checkpoint 000001"), "{out}");
    let copy = sole_copy_dir(&owner.paths(), "yard-1");
    let note = read_copy_metadata(&copy.with_extension("json")).unwrap();
    assert_eq!(note.base_commit, first);
    assert_eq!(note.landed.unwrap().to, last);
    assert_eq!(fs::read(copy.join("one")).unwrap(), b"agent\n");
    assert!(!copy.join("two").exists());
    assert_eq!(git(&project, &["rev-parse", "HEAD"]).trim(), last);
    git(&project, &["reset", "-q", "--hard", base.trim()]);
    let (code, out, err) = end(owner.sandyard().args(["delete", "--dry-run"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    let command = format!("git branch taken-back-{} {last}", &last[..12]);
    assert!(
        err.contains("refused: unlanded-commits") && err.contains(&command),
        "{err}"
    );
    git(
        &project,
        &command.split_whitespace().skip(1).collect::<Vec<_>>(),
    );
    let (code, out, err) = end(owner.sandyard().args(["delete", "--dry-run"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    assert!(
        err.contains("refused: uncommitted-work") && !err.contains("taken-back-"),
        "{err}"
    );
    owner.nothing_is_left();
}

#[test]
fn an_old_copy_after_a_reword_or_squash_allows_delete() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    fs::write(project.join(".gitignore"), "build/\n").unwrap();
    git(&project, &["add", ".gitignore"]);
    git(&project, &["commit", "-qm", "Ignore builds"]);
    for name in ["reword", "squash"] {
        if name == "squash" {
            run_in_yard(
                &owner,
                "echo first > first; git add first; git commit -qm First",
            );
        }
        let tip = land_file(&owner, name);
        run_in_yard(&owner, "mkdir build; echo result > build/file");
        if name == "squash" {
            git(&project, &["reset", "--soft", "HEAD~2"]);
            git(&project, &["commit", "-qm", "Together"]);
        } else {
            git(&project, &["commit", "--amend", "-qm", "New message"]);
        }
        // The live copy still cares about the original commits.
        let (code, out, err) = end(owner.sandyard().args(["delete", "--dry-run"]));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
        assert!(
            err.contains("refused: unlanded-commits") && err.contains(&tip),
            "{err}"
        );
        let (_, news) = run_in_yard(&owner, "true");
        assert!(
            news.contains("sandyard undo --checkpoint") && !news.contains("taken-back-"),
            "{news}"
        );
        let (code, out, err) = end(owner.sandyard().args(["delete", "--dry-run"]));
        assert_eq!(code, Some(0), "{out}{err}");
        assert!(!out.contains("taken-back-"), "{out}");
        let (code, out, err) = end(owner.sandyard().arg("prune"));
        assert_eq!(code, Some(0), "{out}{err}");
        assert!(
            out.contains("build/") && !out.contains("taken-back-"),
            "{out}"
        );
    }
    let (code, out, err) = end(owner.sandyard().arg("delete"));
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(!owner.paths().yards_dir.join("yard-1").exists());
    owner.nothing_is_left();
}

#[test]
fn delete_by_name_after_moving_the_project_still_checks_the_work_in_the_yard() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    fs::write(project.join(".gitignore"), "build/\n").unwrap();
    git(&project, &["add", ".gitignore"]);
    git(&project, &["commit", "-qm", "Ignore builds"]);
    let tip = land_file(&owner, "one");
    run_in_yard(&owner, "mkdir build; echo result > build/file");
    fs::write(project.join("one"), "changed\n").unwrap();
    git(&project, &["commit", "-qam", "Changed", "--amend"]);
    let (_, news) = run_in_yard(&owner, "true");
    assert!(
        news.contains(&tip) && news.contains("taken-back-"),
        "{news}"
    );
    let (code, out, err) = end(owner.sandyard().arg("delete"));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    assert!(
        err.contains("refused: uncommitted-work") && err.contains(&tip),
        "{err}"
    );
    fs::rename(&project, owner.base.join("moved")).unwrap();
    let (code, out, err) = end(owner
        .sandyard()
        .current_dir(&owner.base)
        .args(["delete", "--yard", "yard-1"]));
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(!owner.paths().yards_dir.join("yard-1").exists());
    owner.nothing_is_left();
}

#[test]
fn delete_and_prune_find_a_landing_in_an_old_copy_after_a_reset() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    fs::write(project.join(".gitignore"), "build/\n").unwrap();
    git(&project, &["add", ".gitignore"]);
    git(&project, &["commit", "-qm", "Ignore builds"]);
    git(&project, &["branch", "side"]);
    let first = land_file(&owner, "one");
    run_in_yard(&owner, "mkdir build; echo result > build/file");
    git(&project, &["switch", "-q", "side"]);
    let second = land_file(&owner, "two");
    git(&project, &["switch", "-q", "main"]);
    let allowed = || {
        let (code, out, err) = end(owner.sandyard().args(["delete", "--dry-run"]));
        assert_eq!(code, Some(0), "{out}{err}");
        assert!(
            out.contains("1 checkpoint") && !out.contains("taken-back-"),
            "{out}"
        );
    };
    allowed();
    git(&project, &["reset", "-q", "--hard", "HEAD^"]);
    let old = owner.paths().yards_dir.join("yard-1/checkpoints/000001");
    let recover = |tip: &str| format!("git branch taken-back-{} {tip}", &tip[..12]);
    let preview = || {
        let (code, out, err) = end(owner.sandyard().args(["delete", "--dry-run", "--json"]));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["data"]["would_delete"], false);
        assert!(
            err.contains(&recover(&first)) && err.contains("000001"),
            "{err}"
        );
        (value, err)
    };
    let (value, err) = preview();
    assert_eq!(value["error"]["code"], "uncommitted-work");
    assert!(!err.contains(&recover(&second)), "{err}");
    let (code, out, err) = end(owner.sandyard().args(["prune", "--json"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let list: serde_json::Value = serde_json::from_str(&out).unwrap();
    let yard = &list["data"]["yards"][0];
    assert_eq!(yard["removable"], false);
    assert_eq!(yard["keep"][0]["kind"], "checkpoint");
    assert!(
        yard["keep"][0]["detail"]
            .as_str()
            .unwrap()
            .contains(&recover(&first)),
        "{out}"
    );
    let (code, out, err) = end(owner.sandyard().arg("delete"));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    assert!(
        err.contains("refused: uncommitted-work") && err.contains(&recover(&first)),
        "{err}"
    );
    assert_eq!(fs::read(old.join("one")).unwrap(), b"agent\n");

    // A warning for the live copy must not hide the old one.
    git(&project, &["branch", "-f", "side", "main"]);
    let (value, err) = preview();
    assert_eq!(value["error"]["code"], "unlanded-commits");
    assert!(err.contains(&recover(&second)), "{err}");
    let (code, out, err) = end(owner.sandyard().arg("prune"));
    assert_eq!(code, Some(0), "{out}{err}");
    for tip in [&first, &second] {
        assert!(out.contains(&recover(tip)), "{out}");
        git(
            &project,
            &recover(tip).split_whitespace().skip(1).collect::<Vec<_>>(),
        );
    }
    allowed();
    owner.nothing_is_left();
}

/// `land` ended after the merge and before its note. `undo` clears the review, by which every other
/// command sees that. So it writes that note first, and no later `land` speaks of an interruption.
#[test]
fn undo_finishes_an_interrupted_landing_first() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let sandyard = |word: &str| {
        let (code, out, err) = end(owner.sandyard().arg(word));
        assert_eq!(code, Some(0), "{word}: {out}{err}");
        out
    };
    run_in_yard(&owner, "true");
    let note = sole_copy_dir(&owner.paths(), "yard-1").with_extension("json");
    let interrupted = |name: &str| {
        run_in_yard(
            &owner,
            &format!("echo agent > {name}; git add {name}; git commit -qm {name}"),
        );
        sandyard("diff");
        let mut before = read_copy_metadata(&note).unwrap();
        sandyard("land");
        before.landing_started = before.reviewed_commit.clone();
        write_copy_metadata(&note, &before).unwrap();
    };
    let there = "Your branch \"main\" already contains the reviewed commit.";
    let no_mark = || assert_eq!(read_copy_metadata(&note).unwrap().landing_started, None);

    sandyard("checkpoint");
    interrupted("one");
    let said = sandyard("undo");
    assert!(said.starts_with(there), "{said}");
    assert!(said.contains("Restored checkpoint 000001"), "{said}");
    no_mark();

    // The checkpoint can have the mark too, when it was saved before anybody finished the landing.
    interrupted("two");
    sandyard("checkpoint");
    assert!(sandyard("land").starts_with(there));
    no_mark();
    let said = sandyard("undo");
    assert!(said.starts_with("Restored checkpoint 000002"), "{said}");
    no_mark();

    // An edit of the owner that no commit touches stops no landing.
    run_in_yard(
        &owner,
        "echo agent > three; git add three; git commit -qm three",
    );
    sandyard("diff");
    fs::write(project.join("file"), "owner\n").unwrap();
    assert!(sandyard("land").starts_with("Landed 1 commit"));
    assert_eq!(fs::read(project.join("file")).unwrap(), b"owner\n");
}

/// `undo` puts an older copy in the place of one whose commits have landed. While nobody can wait for
/// the disk of the project, the present copy stays.
#[test]
fn undo_keeps_a_copy_with_landed_commits_until_the_disk_has_them() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    let sandyard = |word: &str| {
        let (code, out, err) = end(owner.sandyard().arg(word));
        assert_eq!(code, Some(0), "{word}: {out}{err}");
    };
    run_in_yard(&owner, "true");
    sandyard("checkpoint");
    run_in_yard(&owner, "echo 1 > one; git add one; git commit -qm one");
    sandyard("diff");
    sandyard("land");
    // The `land` of an older Sandyard has not waited.
    let note = sole_copy_dir(&owner.paths(), "yard-1").with_extension("json");
    let mut old = read_copy_metadata(&note).unwrap();
    old.landed.as_mut().unwrap().on_disk = false;
    write_copy_metadata(&note, &old).unwrap();
    let packs = owner.base.join("project/.git/objects/pack");
    assert_eq!(names(&packs), [""; 0], "Git needs what is in it");
    // Git goes on without its packs, and nobody can open the folder to wait for its disk.
    fs::set_permissions(&packs, fs::Permissions::from_mode(0o000)).unwrap();
    let (code, out, err) = end(owner.sandyard().arg("undo"));
    fs::set_permissions(&packs, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(err.contains("/objects/pack\": Permission denied"), "{err}");
    assert!(err.contains("The agent's copy is as it was."), "{err}");
    let copy = sole_copy_dir(&owner.paths(), "yard-1");
    assert!(copy.join("one").exists());
    sandyard("undo");
    assert!(!copy.join("one").exists());
}

/// Between the lock of the command and the lock of its service, a `land` can end before its note.
#[test]
fn undo_finishes_a_landing_that_was_interrupted_after_its_first_look() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    let sandyard = |word: &str| {
        let (code, out, err) = end(owner.sandyard().arg(word));
        assert_eq!(code, Some(0), "{word}: {out}{err}");
    };
    run_in_yard(&owner, "true");
    sandyard("checkpoint");
    run_in_yard(&owner, "echo agent > one; git add one; git commit -qm one");
    let note = sole_copy_dir(&owner.paths(), "yard-1").with_extension("json");
    sandyard("diff");
    let mut before = read_copy_metadata(&note).unwrap();
    sandyard("land");
    let landed = read_copy_metadata(&note).unwrap().landed;
    assert!(landed.is_some());
    before.landing_started = before.reviewed_commit.clone();

    let mut undo = owner.sandyard();
    undo.arg("undo")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let service = vec!["/usr/bin/systemd-run".into()];
    let (undo, tracer) = hang_git_asking(&mut undo, service);
    if tracer.found().is_none() {
        let saw = tracer.end();
        let (_, out, err) = words(output_of(undo));
        panic!("no service: {saw}: {out}{err}");
    }
    write_copy_metadata(&note, &before).unwrap();
    tracer.go();
    tracer.join();
    let (code, out, err) = words(output_of(undo));
    assert_eq!(code, Some(0), "{out}{err}");
    let there = "Your branch \"main\" already contains the reviewed commit.";
    assert!(out.starts_with(there), "{out}");
    assert!(out.contains("Restored checkpoint 000001"), "{out}");
    let after = read_copy_metadata(&note).unwrap();
    assert_eq!(after.landing_started, None);
    // `undo` keeps what it knows about a landing that the restored copy does not have.
    assert_eq!(after.landed, landed);
}

#[test]
fn depth_limit_and_hardlink_dedupe_in_checkpoint_and_undo() {
    let _disk = exclusive_disk();
    let Some(owner) = Owner::new() else { return };
    run_in_yard(&owner, "true");

    let yard_dir = owner.paths().yards_dir.join("yard-1");
    let copy_dir = sole_copy_dir(&owner.paths(), "yard-1");

    // 1. Hard-link deduplication against `disk_reserve`: one 8 MiB file with 9 extra hard links
    // occupies ~8 MiB of blocks (not 80 MiB). With 32 MiB of headroom above `disk_reserve`,
    // `checkpoint` and `undo` must succeed and preserve the shared inode; disabling hard-link
    // deduplication inflates the pre-check to ~80 MiB and fails with `disk-reserve-low`.
    let hard_base = copy_dir.join("hard_0.bin");
    write_incompressible(&hard_base, 8 << 20);
    for i in 1..10 {
        fs::hard_link(&hard_base, copy_dir.join(format!("hard_{i}.bin"))).unwrap();
    }
    let free_now = available_bytes(&yard_dir);
    assert!(free_now > 64 << 20, "host disk too full for test");
    let reserve_with_32m_room = free_now - (32 << 20);
    check_disk_above_reserve(&yard_dir, reserve_with_32m_room).unwrap();
    owner.rules(&format!(
        "[limits]\ndisk_reserve = \"{reserve_with_32m_room}B\"\n"
    ));

    let (cp_hl_code, cp_hl_out, cp_hl_err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(
        cp_hl_code,
        Some(0),
        "hard-linked files must be counted once in disk-reserve pre-check: {cp_hl_out}{cp_hl_err}"
    );
    let saved_ino_0 = fs::symlink_metadata(yard_dir.join("checkpoints/000001/hard_0.bin"))
        .unwrap()
        .ino();
    for i in 1..10 {
        assert_eq!(
            fs::symlink_metadata(yard_dir.join(format!("checkpoints/000001/hard_{i}.bin")))
                .unwrap()
                .ino(),
            saved_ino_0,
            "checkpoint must keep hard_{i}.bin linked to hard_0.bin"
        );
    }

    // Also run `undo` under a fresh 32 MiB headroom reserve so `undo`'s `walk_usage` on the saved
    // checkpoint deduplicates the 10 hard-linked entries too and restores their shared inode.
    fs::remove_file(copy_dir.join("hard_9.bin")).unwrap();
    let free_before_undo = available_bytes(&yard_dir);
    assert!(free_before_undo > 64 << 20, "host disk too full for test");
    let undo_reserve_with_32m_room = free_before_undo - (32 << 20);
    check_disk_above_reserve(&yard_dir, undo_reserve_with_32m_room).unwrap();
    owner.rules(&format!(
        "[limits]\ndisk_reserve = \"{undo_reserve_with_32m_room}B\"\n"
    ));

    let (undo_hl_code, undo_hl_out, undo_hl_err) = end(owner.sandyard().arg("undo"));
    assert_eq!(
        undo_hl_code,
        Some(0),
        "undo must also count hard-linked files once in disk-reserve pre-check: {undo_hl_out}{undo_hl_err}"
    );
    let restored_ino_0 = fs::symlink_metadata(copy_dir.join("hard_0.bin"))
        .unwrap()
        .ino();
    for i in 1..10 {
        assert_eq!(
            fs::symlink_metadata(copy_dir.join(format!("hard_{i}.bin")))
                .unwrap()
                .ino(),
            restored_ino_0,
            "undo must restore hard_{i}.bin linked to hard_0.bin"
        );
    }

    // Remove the hard-linked files so the rest of the test uses minimal disk.
    owner.rules("[limits]\ndisk_reserve = \"1MiB\"\n");
    for i in 0..10 {
        fs::remove_file(copy_dir.join(format!("hard_{i}.bin"))).unwrap();
    }

    // 2. Directory depth limit (`MAX_WALK_DEPTH = 512`): 511 nested subdirectories inside
    // `copy_dir` (512 directory levels including `copy_dir`) succeed, whereas adding the 512th
    // nested subdirectory (513 directory levels) refuses with `unsafe-folder`.
    let depth_511 = copy_dir.join("d/".repeat(511));
    fs::create_dir_all(&depth_511).unwrap();
    fs::write(depth_511.join("leaf.txt"), b"ok-at-512-levels\n").unwrap();

    let (cp_512_code, cp_512_out, cp_512_err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(
        cp_512_code,
        Some(0),
        "512 directory levels (root + 511 subdirs) must succeed: {cp_512_out}{cp_512_err}"
    );

    let depth_512 = depth_511.join("d");
    fs::create_dir(&depth_512).unwrap();
    let (cp_513_code, cp_513_out, cp_513_err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(
        (cp_513_code, cp_513_out.as_str()),
        (Some(REFUSAL_EXIT_CODE), ""),
        "513 directory levels must refuse: {cp_513_err}"
    );
    assert!(
        cp_513_err.starts_with("sandyard: refused: unsafe-folder\n"),
        "expected unsafe-folder, got:\n{cp_513_err}"
    );
    assert!(
        cp_513_err.contains("nested deeper than 512 levels"),
        "expected depth limit reason, got:\n{cp_513_err}"
    );

    // Even when the live copy has >512 levels, `sandyard undo` inspects the clean saved checkpoint
    // (000003) and replaces the 513-level live copy cleanly. Nobody can look through that one, so it is
    // kept.
    let (undo_deep_code, undo_deep_out, undo_deep_err) = end(owner.sandyard().arg("undo"));
    assert_eq!(undo_deep_code, Some(0), "{undo_deep_out}{undo_deep_err}");
    let unclear = "is kept, because it holds something that Sandyard could not read. ";
    assert!(undo_deep_out.contains(unclear), "{undo_deep_out}");
    let restored_copy = sole_copy_dir(&owner.paths(), "yard-1");
    assert!(!restored_copy.join("d/".repeat(512)).exists());
    assert_eq!(
        fs::read_to_string(restored_copy.join("d/".repeat(511)).join("leaf.txt")).unwrap(),
        "ok-at-512-levels\n"
    );

    // `delete --force` removes the yard and its 512-level checkpoint cleanly.
    let (del_code, del_out, del_err) = end(owner.sandyard().args(["delete", "--force"]));
    assert_eq!(del_code, Some(0), "{del_out}{del_err}");
    assert!(!yard_dir.exists());
    owner.nothing_is_left();
}

#[test]
fn test_git_calls_disable_auto_maintenance_and_auto_gc() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();

    let plain_git_with_global = |repo: &Path, global: &Path, args: &[&str]| {
        let out = Command::new("/usr/bin/git")
            .env_clear()
            .envs([helpers::git::CEILING])
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/nonexistent")
            .env("GIT_CONFIG_GLOBAL", global)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "plain git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    let plain_git =
        |repo: &Path, args: &[&str]| plain_git_with_global(repo, Path::new("/dev/null"), args);

    let env_git = |repo: &Path, args: &[&str]| {
        let out = Command::new("/bin/sh")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/nonexistent")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .envs(helpers::git::NO_AUTO_MAINTENANCE_ENV)
            .current_dir(repo)
            .args(["-c", &format!("/usr/bin/git {}", args.join(" "))])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "env git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    let yard_shell = |repo: &Path, script: &str| {
        let full = yard_shell_script(script);
        let out = Command::new("/bin/sh")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/nonexistent")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(repo)
            .args(["-c", &full])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "yard shell {script:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    let global_gitconfig = dir.path().join("shared-test.gitconfig");
    fs::write(
        &global_gitconfig,
        helpers::git::NO_AUTO_MAINTENANCE_GITCONFIG,
    )
    .unwrap();

    // 1. `maintenance.auto=false`: prepare a repository fixture where commit-graph maintenance is
    // armed in `.git/config` (`maintenance.autoDetach = false`, `maintenance.commit-graph.auto =
    // -1`) so the plain-Git positive control runs `git maintenance run --auto` synchronously on a
    // single commit, while the shared test switches (`NO_AUTO_MAINTENANCE_ARGS`,
    // `NO_AUTO_MAINTENANCE_ENV`, `NO_AUTO_MAINTENANCE_SH`, and `NO_AUTO_MAINTENANCE_GITCONFIG`)
    // must override or disable automatic maintenance and write no commit-graph or lock file.
    let prepare_maintenance_repo = |name: &str, pin_local_auto: bool| -> PathBuf {
        let repo = dir.path().join(name);
        fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-q", "--template=", "-b", "main"]);
        git(&repo, &["config", "user.name", "Owner"]);
        git(&repo, &["config", "user.email", "owner@example.invalid"]);
        if pin_local_auto {
            git(&repo, &["config", "maintenance.auto", "true"]);
        }
        git(&repo, &["config", "maintenance.autoDetach", "false"]);
        git(
            &repo,
            &["config", "maintenance.commit-graph.enabled", "true"],
        );
        git(&repo, &["config", "maintenance.commit-graph.auto", "-1"]);
        fs::write(repo.join("file"), "one\n").unwrap();
        git(&repo, &["add", "file"]);
        repo
    };

    let assert_no_maintenance_ran = |repo: &Path| {
        assert!(!repo.join(".git/objects/info/commit-graphs").exists());
        assert!(!repo.join(".git/objects/info/commit-graph").exists());
        assert!(!repo.join(".git/objects/maintenance.lock").exists());
    };

    // Positive control: plain `git commit` without the shared test switches runs
    // `git maintenance run --auto` and writes `.git/objects/info/commit-graphs`.
    let maint_control = prepare_maintenance_repo("maint-control", false);
    plain_git(&maint_control, &["commit", "-q", "-m", "first"]);
    assert!(
        maint_control
            .join(".git/objects/info/commit-graphs")
            .is_dir()
            || maint_control
                .join(".git/objects/info/commit-graph")
                .is_file(),
        "positive control failed: plain git commit did not run auto maintenance"
    );

    // Shared `git_command` / `failpoints::git` (`NO_AUTO_MAINTENANCE_ARGS`):
    let maint_helper = prepare_maintenance_repo("maint-helper", true);
    git(&maint_helper, &["commit", "-q", "-m", "first"]);
    assert_no_maintenance_ran(&maint_helper);

    // Shared `NO_AUTO_MAINTENANCE_ENV`:
    let maint_env = prepare_maintenance_repo("maint-env", true);
    env_git(&maint_env, &["commit", "-q", "-m", "first"]);
    assert_no_maintenance_ran(&maint_env);

    // Shared `NO_AUTO_MAINTENANCE_SH` (`with_no_auto_maintenance_sh` used by in-yard scripts):
    let maint_shell = prepare_maintenance_repo("maint-shell", true);
    yard_shell(&maint_shell, "/usr/bin/git commit -q -m first");
    assert_no_maintenance_ran(&maint_shell);

    // Shared `NO_AUTO_MAINTENANCE_GITCONFIG` (used by `TrapProject::plain`):
    let maint_global = prepare_maintenance_repo("maint-global", false);
    plain_git_with_global(
        &maint_global,
        &global_gitconfig,
        &["commit", "-q", "-m", "first"],
    );
    assert_no_maintenance_ran(&maint_global);

    // 2. `gc.auto=0`: build a repository fixture with two single-commit packfiles,
    // `gc.autoPackLimit = 1`, and `gc.autoDetach = false` so the plain-Git positive control
    // deterministically consolidates them into one pack, while the shared test switches leave both
    // packs untouched.
    let pack_count = |repo: &Path| -> usize {
        names(&repo.join(".git/objects/pack"))
            .into_iter()
            .filter(|name| {
                Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("pack"))
            })
            .count()
    };

    let prepare_two_pack_repo = |name: &str| -> PathBuf {
        let repo = dir.path().join(name);
        fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-q", "--template=", "-b", "main"]);
        git(&repo, &["config", "user.name", "Owner"]);
        git(&repo, &["config", "user.email", "owner@example.invalid"]);
        git(&repo, &["config", "gc.autoDetach", "false"]);
        git(&repo, &["config", "gc.autoPackLimit", "1"]);
        fs::write(repo.join("file"), "one\n").unwrap();
        git(&repo, &["add", "file"]);
        git(&repo, &["commit", "-q", "-m", "first"]);
        git(&repo, &["repack", "-q", "-d"]);
        fs::write(repo.join("file"), "two\n").unwrap();
        git(&repo, &["add", "file"]);
        git(&repo, &["commit", "-q", "-m", "second"]);
        git(&repo, &["repack", "-q"]);
        assert_eq!(pack_count(&repo), 2);
        repo
    };

    // Positive control: plain `git gc --auto` consolidates the two packs into one.
    let gc_control = prepare_two_pack_repo("gc-control");
    plain_git(&gc_control, &["gc", "--auto", "-q"]);
    assert_eq!(
        pack_count(&gc_control),
        1,
        "positive control failed: plain git gc --auto did not consolidate packs"
    );

    // Shared `git_command` / `failpoints::git` (`NO_AUTO_MAINTENANCE_ARGS`):
    let gc_helper = prepare_two_pack_repo("gc-helper");
    git(&gc_helper, &["gc", "--auto", "-q"]);
    assert_eq!(pack_count(&gc_helper), 2);
    assert!(!gc_helper.join(".git/gc.pid").exists());
    assert!(!gc_helper.join(".git/objects/maintenance.lock").exists());

    // Shared `NO_AUTO_MAINTENANCE_ENV`:
    let gc_env = prepare_two_pack_repo("gc-env");
    env_git(&gc_env, &["gc", "--auto", "-q"]);
    assert_eq!(pack_count(&gc_env), 2);

    // Shared `NO_AUTO_MAINTENANCE_SH` (`with_no_auto_maintenance_sh`):
    let gc_shell = prepare_two_pack_repo("gc-shell");
    yard_shell(&gc_shell, "/usr/bin/git gc --auto -q");
    assert_eq!(pack_count(&gc_shell), 2);

    // Shared `NO_AUTO_MAINTENANCE_GITCONFIG`:
    let gc_global = prepare_two_pack_repo("gc-global");
    plain_git_with_global(&gc_global, &global_gitconfig, &["gc", "--auto", "-q"]);
    assert_eq!(pack_count(&gc_global), 2);

    dir.close().unwrap();
}

/// Ensures every Rust test under `tests/` and every Python script under `tests/` or `packaging/`
/// starts Git with automatic background maintenance and garbage collection switched off.
///
/// Note on `TrapProject::plain` and `in_terminal` (`tests/helpers_git/mod.rs`): `TrapProject::must`
/// and `limited_git` pass command-scope `-c maintenance.auto=false -c gc.auto=0`, whereas
/// `TrapProject::plain` (and `in_terminal` when wrapping it) relies on
/// `NO_AUTO_MAINTENANCE_GITCONFIG` in `GIT_CONFIG_GLOBAL` by design so a trap fixture's local
/// `.git/config` can still arm `maintenance.auto` / `gc.auto` for the `"cleaning"` trap while
/// `autoDetach = false` keeps any armed maintenance strictly synchronous.
fn starts_unprotected_test_git(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with("//")
        || trimmed.contains("r#\"")
        || trimmed.contains("disable_auto_maintenance(")
    {
        return false;
    }
    if [r#"spawnSync("git""#, r#"spawnSync("/usr/bin/git""#]
        .iter()
        .any(|needle| trimmed.contains(needle))
    {
        return !(trimmed.contains("maintenance.auto=false") && trimmed.contains("gc.auto=0"));
    }
    [
        r#"Command::new("git")"#,
        r#"Command::new("/usr/bin/git")"#,
        r#".command("git")"#,
        r#".command("/usr/bin/git")"#,
    ]
    .iter()
    .any(|needle| trimmed.contains(needle))
}

/// True when the line assigns one of the four Git program strings to a variable, for example
/// `GIT = "git"` or `git_path = '/usr/bin/git'`, so a later call held in that variable escapes
/// the argv scan below.
fn assigns_git_to_python_variable(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'=' {
        return false;
    }
    i += 1;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    let rest = &line[i..];
    [
        r#""git""#,
        r#"'git'"#,
        r#""/usr/bin/git""#,
        r#"'/usr/bin/git'"#,
    ]
    .iter()
    .any(|literal| rest.starts_with(literal))
}

fn starts_unprotected_python_git(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        return false;
    }
    let starts_git_argv = [
        r#"["git""#,
        r#"['git'"#,
        r#"["/usr/bin/git""#,
        r#"['/usr/bin/git'"#,
        r#"("git","#,
        r#"('git',"#,
        r#"("/usr/bin/git","#,
        r#"('/usr/bin/git',"#,
    ]
    .iter()
    .any(|needle| trimmed.contains(needle))
        || [
            r#""git","#,
            r#"'git',"#,
            r#""/usr/bin/git","#,
            r#"'"/usr/bin/git"',"#,
            r#"'/usr/bin/git',"#,
        ]
        .iter()
        .any(|prefix| trimmed.starts_with(prefix));
    (starts_git_argv || assigns_git_to_python_variable(trimmed))
        && !(trimmed.contains("maintenance.auto=false") && trimmed.contains("gc.auto=0"))
}

/// True when a line of a shell script runs plain Git: `git` or `/usr/bin/git` appears
/// anywhere on the line as a whole word (not part of `github`, `.git`, `foo-git` or
/// `gitignore`, and never preceded by `.` or by a `-` that does not follow a `:`),
/// followed by a space, a tab, a `"` or `'` quote, or the end of the line, and the line
/// lacks both `maintenance.auto=false` and `gc.auto=0`. `#` comment lines are never runs.
fn starts_unprotected_sh_git(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        return false;
    }
    if trimmed.contains("maintenance.auto=false") && trimmed.contains("gc.auto=0") {
        return false;
    }
    let bytes = trimmed.as_bytes();
    for (i, word) in bytes.windows(3).enumerate() {
        if word == b"git" {
            let before_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'.'
                    || (bytes[i - 1] == b'-' && !(i >= 2 && bytes[i - 2] == b':')));
            let after = i + 3;
            let after_ok =
                after == bytes.len() || matches!(bytes[after], b' ' | b'\t' | b'"' | b'\'');
            if before_ok && after_ok {
                return true;
            }
        }
    }
    false
}

#[test]
fn every_test_starts_git_through_the_shared_helper() {
    for bad in [
        r#"Command::new("git")"#,
        r#"let out = Command::new("/usr/bin/git")"#,
        r#"home.command("/usr/bin/git")"#,
        r#"spawnSync("/usr/bin/git", ["config", "core.hooksPath", ".githooks"])"#,
    ] {
        assert!(starts_unprotected_test_git(bad), "{bad}");
    }
    for good in [
        r#"// Command::new("/usr/bin/git")"#,
        r#"test_git::git_command(dir)"#,
        r#"test_git::disable_auto_maintenance(home.command("/usr/bin/git").current_dir(&shop))"#,
        r#"spawnSync("/usr/bin/git", ["-c", "maintenance.auto=false", "-c", "gc.auto=0", "config"])"#,
    ] {
        assert!(!starts_unprotected_test_git(good), "{good}");
    }
    for bad_py in [
        r#"subprocess.run(["git", "commit", "-m", "x"])"#,
        r#"subprocess.Popen(['/usr/bin/git', 'status'])"#,
        r#"["git", "-c", "maintenance.auto=false", "commit"]"#,
        r#"GIT = "git""#,
        r#"git_path = '/usr/bin/git'"#,
        r#"git_bin="/usr/bin/git""#,
    ] {
        assert!(starts_unprotected_python_git(bad_py), "{bad_py}");
    }
    for good_py in [
        r#"# subprocess.run(["git", "commit"])"#,
        r#"subprocess.run(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "commit"])"#,
        r#"["/usr/bin/git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", *words]"#,
        r#"# GIT = "git""#,
        r#"# git_path = '/usr/bin/git'"#,
    ] {
        assert!(!starts_unprotected_python_git(good_py), "{good_py}");
    }
    for bad_sh in [
        "git status",
        "/usr/bin/git commit -m x",
        "git -c maintenance.auto=false status",
        "FOO=1 git gc",
        "env /usr/bin/git status",
        // A line that archive.sh had, with its `-c` flags taken away: Git hides inside `$( )`.
        r#"time=${SOURCE_DATE_EPOCH:-$(git -C "$source" log -1 --format=%ct)}"#,
        "cd x && git status",
        "out=$(git rev-parse HEAD)",
        "out=`git rev-parse HEAD`",
        "(git fetch)",
        "time=1 git log",
        "env A=1 git status",
        // A quote right after the word still ends the command.
        r#"GIT="git""#,
        r#""git" status"#,
        r#""/usr/bin/git" status"#,
        "${CMD:-git status}",
        "GIT='git'",
    ] {
        assert!(starts_unprotected_sh_git(bad_sh), "{bad_sh}");
    }
    for good_sh in [
        "# git status",
        "git -c maintenance.auto=false -c gc.auto=0 status",
        "echo started",
        "FOO=bar ./build.sh",
        "time=${SOURCE_DATE_EPOCH:-$(git -c maintenance.auto=false -c gc.auto=0 -C . log -1)}",
        // The same line as archive.sh had it, with both flags, so the Git inside `$( )` is protected.
        r#"time=${SOURCE_DATE_EPOCH:-$(git -c maintenance.auto=false -c gc.auto=0 -C "$source" log -1 --format=%ct)}"#,
        "echo \"see github.com\"",
        "rm -rf .git/hooks",
        // `.` or `-` right before the word is not a command boundary.
        "rm -rf .git",
        "[ -d .git ]",
        "foo-git",
        "foo-git status",
    ] {
        assert!(!starts_unprotected_sh_git(good_sh), "{good_sh}");
    }

    // Each intentional plain-Git call is located by exact path + neighboring line and consumed at
    // most once, so adding a second copy anywhere in the same file fails immediately.
    let mut allowed = [
        // Positive control for `test_git_calls_disable_auto_maintenance_and_auto_gc`.
        (
            Path::new("tests/checkpoint.rs"),
            r#"let out = Command::new("/usr/bin/git")"#,
            r#".env_clear()"#,
            0usize,
        ),
        // `git version` sanity check in `only_the_safe_command_starts_git`.
        (
            Path::new("tests/safe_git.rs"),
            r#"Command::new("/usr/bin/git")"#,
            r#".arg("version")"#,
            0usize,
        ),
    ];

    let (mut folders, mut rs_files, mut py_files, mut sh_files) = (
        vec![PathBuf::from("tests"), PathBuf::from("packaging")],
        0usize,
        0usize,
        0usize,
    );
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
                continue;
            }
            match path.extension().and_then(|e| e.to_str()) {
                Some("rs") if path.starts_with("tests") => {
                    rs_files += 1;
                    if path == Path::new("tests/helpers/git.rs") {
                        continue;
                    }
                    let text = fs::read_to_string(&path).unwrap();
                    let lines: Vec<&str> = text.lines().collect();
                    for (number, line) in lines.iter().enumerate() {
                        if !starts_unprotected_test_git(line) {
                            continue;
                        }
                        let next = lines.get(number + 1).map(|s| s.trim()).unwrap_or("");
                        if let Some((_, _, _, count)) =
                            allowed
                                .iter_mut()
                                .find(|(file, expected, next_expected, count)| {
                                    path == *file
                                        && line.trim() == *expected
                                        && next == *next_expected
                                        && *count == 0
                                })
                        {
                            *count += 1;
                            continue;
                        }
                        panic!(
                            "{}:{}: Test Git calls must use tests/helpers/git.rs (`git_command` or \
                             `disable_auto_maintenance`) so automatic maintenance and gc stay off.\n{line}",
                            path.display(),
                            number + 1
                        );
                    }
                }
                Some("py") => {
                    py_files += 1;
                    for (number, line) in fs::read_to_string(&path).unwrap().lines().enumerate() {
                        assert!(
                            !starts_unprotected_python_git(line),
                            "{}:{}: Python Git calls must pass `-c maintenance.auto=false -c gc.auto=0`.\n{line}",
                            path.display(),
                            number + 1
                        );
                    }
                }
                Some("sh") => {
                    sh_files += 1;
                    for (number, line) in fs::read_to_string(&path).unwrap().lines().enumerate() {
                        assert!(
                            !starts_unprotected_sh_git(line),
                            "{}:{}: Shell Git calls must pass `-c maintenance.auto=false -c gc.auto=0`.\n{line}",
                            path.display(),
                            number + 1
                        );
                    }
                }
                _ => {}
            }
        }
    }
    for (file, text, _, count) in &allowed {
        assert_eq!(
            *count,
            1,
            "expected allowed plain-Git line `{text}` in {} exactly once, found {count}",
            file.display()
        );
    }
    assert!(
        rs_files >= 30,
        "expected >= 30 Rust test files, found {rs_files}"
    );
    assert!(
        py_files >= 15,
        "expected >= 15 Python files across tests/ and packaging/, found {py_files}"
    );
    assert!(
        sh_files >= 3,
        "expected >= 3 shell files across tests/ and packaging/, found {sh_files}"
    );
}

/// A damaged list of denied servers stops each start, and nothing that needs no server: the owner
/// can still look at this computer and save the work.
#[test]
fn a_damaged_exclusion_stops_a_start_and_no_check_and_no_checkpoint() {
    let Some(owner) = Owner::new() else { return };
    let _disk = shared_disk();
    run_in_yard(&owner, "echo work > work");
    let (code, _, err) = end(owner.sandyard().args(["deny", "--global", "one.example"]));
    assert_eq!(code, Some(0), "{err}");
    let store = owner.base.join("share/sandyard/denials/global.json");
    let good = fs::read(&store).unwrap();
    fs::write(&store, "{broken").unwrap();
    let (code, _, err) = end(&mut owner.script("true"));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "the control: {err}");
    assert!(err.contains("global.json"), "{err}");
    let (code, out, err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(code, Some(0), "{out}\n{err}");
    let (_, out, err) = end(owner.sandyard().arg("check"));
    assert!(out.contains("\ndisk-reserve: "), "{out}\n{err}");
    fs::write(&store, good).unwrap();
    run_in_yard(&owner, "cat work");
}

#[test]
fn unreadable_checkpoint_store_blocks_delete() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    run_in_yard(&owner, "true");
    let (code, out, err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(code, Some(0), "{out}{err}");
    let store = owner.paths().yards_dir.join("yard-1/checkpoints");
    assert!(store.join("000001").is_dir());
    fs::set_permissions(&store, fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(
        fs::read_dir(&store).unwrap_err().raw_os_error(),
        Some(libc::EACCES)
    );
    let result = end(owner.sandyard().arg("delete"));
    if store.exists() {
        fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert_eq!(result.0, Some(REFUSAL_EXIT_CODE), "{result:?}");
    assert!(
        result.2.contains("refused: work-unknown") && result.2.contains("checkpoints"),
        "{result:?}"
    );
    assert!(result.2.contains(store.to_str().unwrap()), "{result:?}");
    assert!(!result.2.contains("sandyard undo"), "{result:?}");
    assert!(store.join("000001").is_dir());
    owner.nothing_is_left();
}

#[test]
fn unlanded_commit_takes_priority_over_checkpoint_on_delete() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    run_in_yard(&owner, "true");
    let (code, out, err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(code, Some(0), "{out}{err}");
    run_in_yard(
        &owner,
        "git checkout -qb after-save; echo later > file; git commit -qam 'work after checkpoint'",
    );

    for args in [&["delete", "--dry-run"][..], &["delete"]] {
        let (code, out, err) = end(owner.sandyard().args(args));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
        for expected in [
            "refused: unlanded-commits",
            "1 commit since the saved base",
            "after-save",
            "1 checkpoint",
            "sandyard diff",
            "sandyard land",
        ] {
            assert!(err.contains(expected), "missing {expected}: {out}{err}");
        }
        if args.contains(&"--dry-run") {
            assert!(
                err.find("1 checkpoint").unwrap() < err.find("Nothing was changed.").unwrap(),
                "{err}"
            );
        }
        assert!(
            !format!("{out}{err}").contains("sandyard undo"),
            "{out}{err}"
        );
    }
    let copy = sole_copy_dir(&owner.paths(), "yard-1");
    assert_eq!(fs::read_to_string(copy.join("file")).unwrap(), "later\n");
    assert!(
        owner
            .paths()
            .yards_dir
            .join("yard-1/checkpoints/000001")
            .is_dir()
    );
    owner.nothing_is_left();
}

#[test]
fn missing_checkpoint_note_blocks_delete() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    run_in_yard(&owner, "true");
    let (code, out, err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(code, Some(0), "{out}{err}");
    let store = owner.paths().yards_dir.join("yard-1/checkpoints");
    let saved = store.join("000001");
    let before = snapshot(&saved);
    fs::remove_file(store.join("000001.json")).unwrap();

    let (code, out, err) = end(owner.sandyard().arg("delete"));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    for expected in [
        "refused: work-unknown",
        "Checkpoint metadata file is missing",
        saved.to_str().unwrap(),
        "sandyard delete --force --project ",
        "--yard yard-1 --instance ",
    ] {
        assert!(err.contains(expected), "missing {expected}: {out}{err}");
    }
    assert!(!err.contains("sandyard undo"), "{err}");
    assert_eq!(snapshot(&saved), before);
    owner.nothing_is_left();
}

/// The note of a checkpoint is gone, for example because somebody has begun to move a damaged one away.
/// `undo` and `checkpoint` refuse and name the folder, and they delete nothing in it. With the note back
/// the checkpoint comes back.
#[test]
fn undo_and_checkpoint_keep_a_checkpoint_without_its_note() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    run_in_yard(&owner, "echo 'only here' > draft");
    let (code, out, err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(code, Some(0), "{out}{err}");
    let store = owner.paths().yards_dir.join("yard-1/checkpoints");
    let (saved, note) = (store.join("000001"), store.join("000001.json"));
    let draft = sole_copy_dir(&owner.paths(), "yard-1").join("draft");
    fs::remove_file(&draft).unwrap();
    let aside = owner.base.join("aside.json");
    fs::rename(&note, &aside).unwrap();
    let before = snapshot(&saved);

    for args in [
        &["undo", "--checkpoint", "1"][..],
        &["undo"],
        &["checkpoint"],
    ] {
        let (code, out, err) = end(owner.sandyard().args(args));
        assert!(saved.is_dir(), "{args:?} has deleted the checkpoint: {err}");
        assert_eq!(snapshot(&saved), before, "{args:?}");
        assert_eq!(
            (code, &*out),
            (Some(REFUSAL_EXIT_CODE), ""),
            "{args:?}: {err}"
        );
        for expected in [
            "sandyard: refused: unsafe-folder\n",
            "Checkpoint metadata file is missing.",
            saved.to_str().unwrap(),
            "Put its note 000001.json back beside it",
        ] {
            assert!(err.contains(expected), "{args:?}: no {expected}: {err}");
        }
        assert!(!draft.exists(), "{args:?}");
    }

    fs::rename(&aside, &note).unwrap();
    let (code, out, err) = end(owner.sandyard().args(["undo", "--checkpoint", "1"]));
    assert_eq!(code, Some(0), "{out}{err}");
    assert_eq!(fs::read_to_string(&draft).unwrap(), "only here\n");
    owner.nothing_is_left();
}

#[test]
fn delete_names_the_worktree_that_saved_the_newest_checkpoint() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let other = owner.base.join("other");
    git(
        &project,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "other",
            other.to_str().unwrap(),
        ],
    );
    run_in_yard(&owner, "true");
    let (code, out, err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(code, Some(0), "{out}{err}");
    let (code, out, err) =
        end(owner
            .sandyard()
            .args(["delete", "--project", other.to_str().unwrap()]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    assert!(err.contains("refused: uncommitted-work"), "{err}");
    assert!(err.contains(project.to_str().unwrap()), "{err}");
    assert!(
        err.contains("`sandyard undo --checkpoint 000001 --yard yard-1`"),
        "{err}"
    );
    let (code, out, err) = end(owner
        .sandyard()
        .current_dir(&project)
        .args(["undo", "--yard", "yard-1"]));
    assert_eq!(code, Some(0), "{out}{err}");
    owner.nothing_is_left();
}

/// The checkpoint that stops a deletion is older than an old copy that holds nothing but an empty
/// folder. Plain `undo` would take that old copy, so the advice names the checkpoint by its number,
/// and following it brings the draft back.
#[test]
fn delete_names_the_checkpoint_that_stops_it() {
    let _disk = shared_disk();
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    run_in_yard(&owner, "true");
    let copy = sole_copy_dir(&owner.paths(), "yard-1");
    fs::write(copy.join("draft"), "only draft\n").unwrap();
    let (code, out, err) = end(owner.sandyard().arg("checkpoint"));
    assert_eq!(code, Some(0), "{out}{err}");
    fs::remove_file(copy.join("draft")).unwrap();
    fs::create_dir(copy.join("empty")).unwrap();
    // A start on another branch keeps the copy of main, with only its empty folder.
    git(&project, &["switch", "-qc", "other"]);
    run_in_yard(&owner, "true");
    git(&project, &["switch", "-q", "main"]);
    let store = owner.paths().yards_dir.join("yard-1/checkpoints");
    let kept = fs::read_to_string(store.join("000002.json")).unwrap();
    assert!(kept.contains(r#""branch":"main""#), "{kept}");
    assert!(store.join("000002/empty").is_dir());

    let (code, out, err) = end(owner
        .sandyard()
        .current_dir(&project)
        .args(["delete", "--dry-run"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    assert!(err.contains("1 checkpoint that may contain"), "{err}");
    let advice = "`sandyard undo --checkpoint 000001 --yard yard-1`";
    assert!(err.contains(advice), "{err}");
    let (code, out, err) = end(owner.sandyard().current_dir(&project).args([
        "undo",
        "--checkpoint",
        "000001",
        "--yard",
        "yard-1",
    ]));
    assert_eq!(code, Some(0), "{out}{err}");
    let copy = sole_copy_dir(&owner.paths(), "yard-1");
    assert_eq!(
        fs::read_to_string(copy.join("draft")).unwrap(),
        "only draft\n"
    );
    assert!(!copy.join("empty").exists());
    owner.nothing_is_left();
}
