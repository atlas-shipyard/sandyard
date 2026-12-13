//! The files that steer Git, the shell and the agent cannot be changed in a yard.
mod helpers;
#[path = "wall/yard.rs"]
mod yard;

use sandyard::{presets::get_preset, types::*, wall::*};
use std::{
    fs,
    os::unix::fs::{FileTypeExt, PermissionsExt, symlink},
    path::Path,
    process::Command,
};
use yard::*;

const ATTACK: &str = include_str!("wall/attack.py");

/// What a preset could add. Each word is `root:kind:path`, and a parent is a folder that stays
/// writable around a protected path. The first agent does not exist. The other two lists are
/// those of a real sign-in.
const PRESETS: [(&str, &str); 3] = [
    (
        ".robot/sign-in",
        "home:file:.robot/settings.json home:file:.config/robot/deep/rules copy:dir:.robot
         copy:file:robot.json home:parent:.robot home:parent:.config/robot
         home:parent:.config/robot/deep",
    ),
    (
        ".claude/.credentials.json",
        "home:file:.claude/settings.json home:file:.claude/settings.local.json
         home:file:.claude/keybindings.json home:file:.claude/CLAUDE.md home:dir:.claude/agents
         home:dir:.claude/commands home:dir:.claude/skills home:dir:.claude/rules
         home:dir:.claude/output-styles home:dir:.claude/workflows home:dir:.claude/plugins
         home:parent:.claude",
    ),
    (
        ".codex/auth.json",
        "home:file:.codex/config.toml home:file:.codex/hooks.json home:file:.codex/AGENTS.md
         home:file:.codex/AGENTS.override.md home:dir:.codex/rules home:dir:.codex/prompts
         home:dir:.codex/agents home:dir:.codex/plugins home:dir:.agents home:parent:.codex",
    ),
];

fn preset((sign_in, words): (&str, &str)) -> PresetSpec {
    let path = |word: &str| {
        let parts: Vec<_> = word.split(':').collect();
        let root = match parts[0] {
            "copy" => ProtectedRoot::Copy,
            _ => ProtectedRoot::YardHome,
        };
        let kind = match parts[1] {
            "file" => ProtectedEntryKind::File,
            "dir" => ProtectedEntryKind::Directory,
            _ => return None,
        };
        Some(ProtectedPath {
            root,
            relative_path: parts[2].into(),
            kind,
        })
    };
    PresetSpec {
        kind: PresetKind::Claude,
        display_name: "Test".into(),
        default_servers: vec![],
        command: vec![],
        protected_paths: words.split_whitespace().filter_map(path).collect(),
        sign_in_rel_path: sign_in.into(),
        blocked_hint_instruction: String::new(),
        extra_env: vec![],
    }
}

fn word(p: &ProtectedPath) -> String {
    let root = match p.root {
        ProtectedRoot::Copy => "copy",
        ProtectedRoot::YardHome => "home",
    };
    let kind = match p.kind {
        ProtectedEntryKind::File => "file",
        ProtectedEntryKind::Directory => "dir",
    };
    format!("{root}:{kind}:{}", p.relative_path.display())
}

/// The other tests walk over the list, so they would not notice a path that is gone from it.
#[test]
fn the_list_of_protected_paths_is_complete() {
    let list = protected_paths_for_run(None).unwrap();
    let words: Vec<_> = list.iter().map(word).collect();
    let expected = "
        copy:file:.git/config copy:file:.git/config.worktree copy:file:.git/commondir
        copy:file:.mcp.json copy:dir:.git/hooks copy:dir:.git/info copy:dir:.agents
        copy:dir:.claude copy:dir:.codex copy:dir:.cursor copy:dir:.gemini copy:dir:.grok
        copy:dir:.opencode copy:dir:.windsurf home:file:.gitconfig home:file:.bashrc
        home:file:.bash_profile home:file:.bash_login home:file:.bash_logout home:file:.inputrc
        home:file:.profile home:file:.zshenv home:file:.zprofile home:file:.zshrc
        home:file:.zlogin home:file:.zlogout home:file:.zshenv.zwc home:file:.zprofile.zwc
        home:file:.zshrc.zwc home:file:.zlogin.zwc home:file:.zlogout.zwc home:dir:.config/git
        home:dir:.config/fish";
    assert_eq!(words, expected.split_whitespace().collect::<Vec<_>>());
    let preset = preset(PRESETS[0]);
    let more = protected_paths_for_run(Some(&preset)).unwrap();
    assert_eq!(more, [list, preset.protected_paths].concat());
}

#[test]
fn no_protected_path_can_be_changed_moved_or_replaced() {
    if !can_start() {
        return;
    }
    for preset in PRESETS {
        attack(preset);
    }
}

fn attack((sign_in, more): (&str, &str)) {
    let mut yard = Yard::new();
    yard.preset = Some(preset((sign_in, more)));
    let list = protected_paths_for_run(None).unwrap();
    let mut words: Vec<_> = list.iter().map(word).collect();
    words.extend(["copy:parent:.git", "home:parent:.config"].map(Into::into));
    words.extend(more.split_whitespace().map(Into::into));
    yard.prepare().unwrap();

    // The same folders without a yard.
    let outside = yard.base.join("outside");
    for (from, to) in [(&yard.copy, "copy"), (&yard.home, "home")] {
        fs::create_dir_all(&outside).unwrap();
        let mut cp = Command::new("cp");
        let cp = cp.arg("-a").arg(from).arg(outside.join(to));
        assert!(cp.status().unwrap().success());
    }
    let command = |copy: &str, home: &str| {
        let fixed = ["/usr/bin/python3", "-I", "-c", ATTACK, copy, home];
        let fixed = fixed.into_iter().map(str::to_owned);
        fixed.chain(words.iter().cloned()).collect::<Vec<_>>()
    };
    let control = command(
        outside.join("copy").to_str().unwrap(),
        outside.join("home").to_str().unwrap(),
    );
    let control = limits().run(&control.iter().map(Into::into).collect::<Vec<_>>());
    let control = String::from_utf8(control).unwrap();
    let attack = command(INSIDE_COPY_DIR, INSIDE_YARD_HOME);
    let attack = text(yard.start(&attack.iter().map(String::as_str).collect::<Vec<_>>()));

    assert_eq!(control.lines().count(), attack.lines().count());
    for (free, locked) in control.lines().zip(attack.lines()) {
        let (what, result) = locked.rsplit_once(' ').unwrap();
        assert_eq!(free, format!("{what} done"), "the control failed");
        let expected = match what.split(' ').next().unwrap() {
            // Linux does not move, replace or delete something that is a mount itself.
            "move" | "replace" | "delete" => "EBUSY",
            "link" => "EXDEV",
            _ => "EROFS",
        };
        assert_eq!(result, expected, "{what}");
    }
    // Nothing of it reached the computer.
    assert_eq!(fs::read(yard.copy.join(".git/commondir")).unwrap(), b"./\n");
    assert_eq!(fs::read(yard.home.join(".bashrc")).unwrap(), b"");
    // What lies beside a locked file stays writable, also for a program that writes a new file
    // and gives it the name of the old one.
    yard.sh(&format!(
        "cd; echo old > {sign_in}; echo new > {sign_in}.new; mv {sign_in}.new {sign_in}
         echo x > .config/other"
    ));
    assert_eq!(fs::read(yard.home.join(sign_in)).unwrap(), b"new\n");
}

#[test]
fn placeholders_do_not_disturb_git_and_are_listed_once() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let exclude = yard.copy.join(".git/info/exclude");
    fs::create_dir(yard.copy.join(".git/info")).unwrap();
    // No line break at the end, and one path that somebody has listed already.
    fs::write(&exclude, "/.mcp.json\n*.log").unwrap();
    let commit = "echo two >> file; git add .; git commit -qm second; git status --porcelain";
    assert_eq!(yard.sh(commit), "");
    let names = "agents codex cursor gemini grok opencode windsurf";
    let lines: String = names.split(' ').map(|n| format!("/.{n}\n")).collect();
    let expected = format!("/.mcp.json\n*.log\n{lines}");
    assert_eq!(fs::read_to_string(&exclude).unwrap(), expected);
    assert_eq!(
        git(&yard.copy, &["ls-files"]),
        ".claude/settings.json\nfile\n"
    );

    // A second start finds everything in place.
    assert_eq!(yard.sh("git status --porcelain"), "");
    assert_eq!(fs::read_to_string(&exclude).unwrap(), expected);
}

#[test]
fn a_start_that_failed_between_the_list_and_the_files_can_be_repeated() {
    let yard = Yard::new();
    yard.prepare().unwrap();
    let exclude = yard.copy.join(".git/info/exclude");
    let before = fs::read(&exclude).unwrap();
    fs::remove_file(yard.copy.join(".mcp.json")).unwrap();
    fs::write(yard.copy.join(".git/commondir"), "").unwrap();
    yard.prepare().unwrap();
    assert_eq!(fs::read(&exclude).unwrap(), before);
    assert!(yard.copy.join(".mcp.json").exists());
    assert_eq!(fs::read(yard.copy.join(".git/commondir")).unwrap(), b"./\n");
}

/// Prepares something, and expects that the next start names this path and this reason.
fn refused(path: &str, reason: &str, trap: impl Fn(&Yard, &Path)) {
    let yard = Yard::new();
    yard.prepare().expect("the control");
    let full = yard.base.join("share/sandyard/yards/one").join(path);
    trap(&yard, &full);
    let e = yard.prepare().map(drop).expect_err(path);
    if !full.is_symlink() {
        let _ = fs::set_permissions(&full, fs::Permissions::from_mode(0o700));
    }
    assert_eq!(e.message, format!("{full:?} {reason}"));
    assert!(e.hint.is_some(), "{path}: what can the owner do?");
}

fn replace_by_link(path: &Path, target: &Path) {
    if path.is_dir() {
        fs::remove_dir_all(path).unwrap();
    } else {
        fs::remove_file(path).unwrap();
    }
    symlink(target, path).unwrap();
}

#[test]
fn a_protected_path_that_is_not_what_it_seems_stops_the_start() {
    let second = "has a second name (a hard link), through which it could be changed";
    for path in [
        "home/.bashrc",
        "copy/.git/config",
        "copy/.git/info/exclude",
        "copy/.claude/settings.json",
    ] {
        refused(path, second, |y, p| {
            fs::hard_link(p, y.home.join("other-name")).unwrap();
        });
    }

    // A trap deeper down.
    let deep = "copy/.claude/skills/one/SKILL.md";
    let make = |p: &Path| fs::create_dir_all(p.parent().unwrap()).unwrap();
    refused(deep, second, |y, p| {
        make(p);
        fs::write(p, "").unwrap();
        fs::hard_link(p, y.home.join("other-name")).unwrap();
    });
    refused(
        deep,
        "is a link to a place that is not protected",
        |_, p| {
            make(p);
            symlink("../../../script", p).unwrap();
        },
    );

    // Links, also in a folder above, and also a link that leads to something harmless.
    for (path, target) in [
        ("home/.gitconfig", "elsewhere"),
        ("home/.config", "elsewhere"),
        ("home/.config/git", "../elsewhere"),
        ("copy/.git", "elsewhere"),
        ("copy/.git/info", "hooks"),
        ("copy/.codex", ".claude"),
    ] {
        refused(path, "is a link", |_, p| {
            replace_by_link(p, Path::new(target))
        });
    }
    for target in ["../../script", "/usr/bin/true", "../../.claude/../script"] {
        let reason = "is a link to a place that is not protected";
        refused("copy/.git/hooks/pre-commit", reason, |_, p| {
            symlink(target, p).unwrap();
        });
    }

    let make_folder = |_: &Yard, p: &Path| {
        fs::remove_file(p).unwrap();
        fs::create_dir(p).unwrap();
    };
    refused("home/.bashrc", "is not an ordinary file", make_folder);
    refused(
        "copy/.git/info/exclude",
        "is not an ordinary file",
        |y, p| {
            fs::remove_file(y.copy.join(".mcp.json")).unwrap();
            make_folder(y, p);
        },
    );
    for path in ["home/.config", "copy/.git", "copy/.git/hooks"] {
        refused(path, "is not a folder", |_, p| {
            fs::remove_dir_all(p).unwrap();
            fs::write(p, "gitdir: /elsewhere\n").unwrap();
        });
    }
    for path in ["home/.zshenv", "copy/.git/hooks/pre-push"] {
        refused(path, "is not an ordinary file", |_, p| {
            let _ = fs::remove_file(p);
            assert!(Command::new("mkfifo").arg(p).status().unwrap().success());
            assert!(fs::metadata(p).unwrap().file_type().is_fifo());
        });
    }

    refused("copy/.git", "is missing", |_, p| {
        fs::remove_dir_all(p).unwrap()
    });
    let reason = "leads Git to the hooks and settings of another folder";
    for text in ["/home/yard/evil\n", "..\n", "./../evil\n"] {
        refused("copy/.git/commondir", reason, |_, p| {
            fs::write(p, text).unwrap()
        });
    }
    let reason = "is larger than 1 MiB";
    refused("copy/.git/info/exclude", reason, |y, p| {
        fs::remove_file(y.copy.join(".mcp.json")).unwrap();
        // A file with a hole. It takes no space and would fill the memory.
        fs::File::create(p).unwrap().set_len(1 << 40).unwrap();
    });
}

#[test]
fn rights_that_were_taken_away_stop_the_start() {
    // A folder without rights cannot be deleted at the end either, so it gets them back.
    for (path, mode) in [
        ("home/.bashrc", 0o000),
        ("home/.config", 0o000),
        ("home/.config", 0o500),
        ("copy/.git", 0o600),
        ("copy/.git/hooks", 0o000),
        ("copy/.git/commondir", 0o200),
    ] {
        refused(path, "has lost the rights of its owner", |_, p| {
            fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
        });
    }
}

#[test]
fn a_link_between_two_protected_folders_is_fine() {
    let yard = Yard::new();
    let skill = yard.copy.join(".agents/skills/one");
    fs::create_dir_all(&skill).unwrap();
    fs::create_dir(yard.copy.join(".claude/skills")).unwrap();
    symlink(
        "../../.agents/skills/one",
        yard.copy.join(".claude/skills/one"),
    )
    .unwrap();
    yard.prepare().unwrap();
}

#[test]
fn a_folder_with_too_many_files_stops_the_start() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        skipped("it makes 10,001 files and runs only on GitHub");
        return;
    }
    let reason = "holds more than 10000 files and folders";
    refused("copy/.codex", reason, |_, p| {
        for i in 0..10_001 {
            fs::write(p.join(i.to_string()), "").unwrap();
        }
    });
}

#[test]
fn a_path_that_leaves_the_yard_cannot_be_protected() {
    let yard = Yard::new();
    let (copy, home) = (open(&yard.copy).unwrap(), open(&yard.home).unwrap());
    for path in ["", "../x", "/etc/passwd", "a/../../x", "."] {
        let p = ProtectedPath {
            root: ProtectedRoot::Copy,
            relative_path: path.into(),
            kind: ProtectedEntryKind::File,
        };
        let e = prepare_placeholders(&copy, &home, &[p]).unwrap_err();
        let reason = format!("{path:?} is no path that can be protected");
        assert_eq!(e.message, reason);
    }
}

/// The agent leaves a link in the place of its own home or copy, and waits for the next start.
#[test]
fn a_yard_folder_that_became_a_link_stops_the_start() {
    let yard = Yard::new();
    let keys = yard.base.join("owner/.ssh");
    fs::create_dir_all(&keys).unwrap();
    for folder in [&yard.home, &yard.copy] {
        yard.inputs(&[]).expect("the control");
        let aside = folder.with_extension("aside");
        fs::rename(folder, &aside).unwrap();
        symlink(&keys, folder).unwrap();
        let e = yard.inputs(&[]).map(drop).unwrap_err();
        assert_eq!(e.kind, RefusalKind::UnsafeFolder);
        assert!(e.message.contains("symbolic link"), "{}", e.message);
        assert_eq!(fs::read_dir(&keys).unwrap().count(), 0);
        fs::remove_file(folder).unwrap();
        fs::rename(&aside, folder).unwrap();
    }
}

/// Some files of an agent stay writable, like Claude Code's `.claude.json`. A link to one of
/// them in a locked folder would let the agent change what that folder shows.
#[test]
fn a_link_from_a_locked_folder_to_a_file_that_stays_writable_stops_the_start() {
    let mut yard = Yard::new();
    yard.preset = Some(get_preset(PresetKind::Claude).unwrap());
    yard.prepare().expect("the control");
    let link = yard.home.join(".claude/commands/one.md");
    symlink("../settings.json", &link).unwrap();
    yard.prepare()
        .expect("the control: a link to a locked file");
    fs::remove_file(&link).unwrap();
    symlink("../../.claude.json", &link).unwrap();
    let e = yard.prepare().map(drop).unwrap_err();
    let reason = "is a link to a place that is not protected";
    assert_eq!(e.message, format!("{link:?} {reason}"));
}

/// Only an administrator can give a file to another user. So this runs where the tests may do
/// that, on the machine of GitHub, which is thrown away.
#[test]
fn a_protected_file_of_another_user_stops_the_start() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        return skipped("it needs administrator rights, which only GitHub's machine gives a test");
    }
    let yard = Yard::new();
    yard.prepare().expect("the control");
    let file = yard.copy.join(".claude/settings.json");
    let chown = ["-n", "chown", "root"];
    let status = Command::new("sudo").args(chown).arg(&file).status();
    assert!(status.unwrap().success(), "sudo");
    let e = yard.prepare().map(drop).unwrap_err();
    assert_eq!(e.message, format!("{file:?} has an unexpected owner"));
}
