//! The package folders that a test gets, in real yards.

mod helpers;

use helpers::{
    clean_copy::{self, agent, folder, leave, made, places, refused},
    failpoints::names,
    kept::kept,
    owner::Owner,
};
use sandyard::test::packages::{FOLDERS, Why};
use std::{
    collections::BTreeMap,
    fs::{self, Permissions},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        clean_copy::roles();
    }
    role
};

/// Kind, rights and content of each file, without what is no file, folder or link.
fn content(root: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
    let mut all = BTreeMap::new();
    let mut todo = vec![root.to_owned()];
    while let Some(path) = todo.pop() {
        let info = path.symlink_metadata().unwrap();
        let kind = info.file_type();
        let content = if kind.is_dir() {
            todo.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            vec![]
        } else if kind.is_symlink() {
            fs::read_link(&path)
                .unwrap()
                .into_os_string()
                .into_encoded_bytes()
        } else if kind.is_file() {
            fs::read(&path).unwrap()
        } else {
            continue;
        };
        let name = path.strip_prefix(root).unwrap().to_owned();
        all.insert(name, (info.mode(), content));
    }
    all
}

#[track_caller]
fn holds(root: &Path, marker: &str) -> bool {
    let mut grep = Command::new("/usr/bin/grep");
    let code = grep.args(["-rqF", marker]).arg(root).status().unwrap();
    assert!(code.code() < Some(2), "{root:?}");
    code.success()
}

/// One test, because each of them measures or fills the disk or needs the same yard.
#[test]
fn only_the_five_package_folders_come_along_as_copies() {
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    // The agent's downloads, and beside them what must never be in a test.
    let script = "\
        for name in .cargo/registry go/pkg/mod .cache/uv .local/share/pnpm .m2/repository; do
            mkdir -p ~/$name/pkg; echo \"$name\" > ~/$name/pkg/file
        done
        mkdir -p ~/.cargo/bin ~/.config
        for name in .cargo/credentials.toml .cargo/bin/tool .m2/settings.xml .npmrc go/env .config/x \
            .m2/repository/pkg/note.lastUpdated; do
            echo marker-beside > ~/$name
        done
        ln -s ../../credentials.toml ~/.cargo/registry/pkg/link
        ln ~/.npmrc ~/.cache/uv/pkg/second-name; ln ~/.cache/uv/pkg/file ~/.cache/uv/pkg/twin
        mkfifo ~/.m2/repository/pkg/pipe
        head -c 8M /dev/urandom > ~/.local/share/pnpm/large
        chmod 444 ~/go/pkg/mod/pkg/file; chmod 555 ~/go/pkg/mod/pkg";
    agent(&owner, "work", script);
    let (_, home) = places(&owner, "work");
    fs::remove_file(home.join(".cache/uv/pkg/second-name")).unwrap();
    let before = kept(&home);
    let place = folder(&owner);
    let test = made(&owner, "work", &place);
    let new = place.join("home");
    // Control: the marker is in the agent's home, and the search finds it there.
    assert!(holds(&home, "marker-beside"));
    assert!(!holds(&new, "marker-beside") && !holds(&place.join("copy"), "marker-beside"));
    let folders: Vec<_> = test.packages.iter().map(|p| &*p.folder).collect();
    assert_eq!(folders, FOLDERS);
    assert!(test.skipped.is_empty(), "{:?}", test.skipped);
    for name in FOLDERS {
        let mut agent = content(&home.join(name));
        // Only the note of Maven about its servers is not there.
        let note = agent.remove(Path::new("pkg/note.lastUpdated"));
        assert_eq!(note.is_some(), name == ".m2/repository");
        assert_eq!(content(&new.join(name)), agent, "{name}");
        let file = |root: &Path| {
            fs::metadata(root.join(name).join("pkg/file"))
                .unwrap()
                .ino()
        };
        assert_ne!(file(&new), file(&home), "{name}");
    }
    assert_eq!(test.packages[4].special, 1);
    assert!(!new.join(".m2/repository/pkg/pipe").exists());
    assert_eq!(names(&new), [".cache", ".cargo", ".local", ".m2", "go"]);
    assert_eq!(names(&new.join(".cargo")), ["registry"]);
    // What a test does to its copies does not reach the agent's.
    fs::write(new.join(".cargo/registry/pkg/file"), "of the test").unwrap();
    fs::write(new.join(".cache/uv/pkg/twin"), "of the test").unwrap();
    assert_eq!(kept(&home), before);

    let let_go = |root: &Path| {
        let go = root.join("go/pkg/mod/pkg");
        fs::set_permissions(go, Permissions::from_mode(0o755)).unwrap();
    };
    let_go(&new);
    fs::remove_dir_all(&place).unwrap();

    // Room for the duplicate, and not for the packages. Nothing has been written then.
    let place = folder(&owner);
    leave(&owner, 6 << 20);
    let said = refused(&owner, "work", &place);
    assert!(said.starts_with("disk-reserve-low\n"), "{said}");
    #[cfg(debug_assertions)]
    assert_eq!(clean_copy::steps(&owner), [""; 0]);
    // Control: the same disk without them.
    let away = home.join("away");
    fs::rename(home.join(".local/share/pnpm"), &away).unwrap();
    leave(&owner, 6 << 20);
    assert_eq!(made(&owner, "work", &place).packages.len(), 4);
    let_go(&place.join("home"));
    fs::remove_dir_all(&place).unwrap();
    owner.rules("[limits]\ndisk_reserve = \"1MiB\"\n");

    // A link in the place of each folder and above it, a file, an empty folder and a missing one.
    let script = "\
        chmod 755 ~/go/pkg/mod/pkg; mkdir ~/all; mv ~/.cargo ~/.m2 ~/all; ln -s all/.cargo ~/.cargo
        ln -s all/.m2 ~/.m2; mv ~/.cache/uv ~/all; ln -s ../all/uv ~/.cache/uv
        rm -r ~/go; echo x > ~/go; mkdir ~/.local/share/pnpm; cat ~/.cargo/registry/pkg/file";
    // Control: the links lead somewhere.
    assert_eq!(agent(&owner, "work", script), ".cargo/registry\n");
    let place = folder(&owner);
    let test = made(&owner, "work", &place);
    let skipped: Vec<_> = test.skipped.iter().map(|s| (&*s.folder, s.why)).collect();
    let expected = [
        (FOLDERS[0], Why::Link),
        (FOLDERS[1], Why::NoFolder),
        (FOLDERS[2], Why::Link),
        (FOLDERS[4], Why::Link),
    ];
    assert_eq!(skipped, expected);
    assert_eq!(test.packages.len(), 1);
    let new = content(&place.join("home"));
    let new: Vec<_> = new.keys().map(|path| path.to_str().unwrap()).collect();
    assert_eq!(new, ["", ".local", ".local/share", ".local/share/pnpm"]);
    fs::remove_dir_all(&place).unwrap();
    agent(&owner, "work", "rm ~/.cache/uv");
    let test = made(&owner, "work", &folder(&owner));
    assert_eq!(test.skipped.len(), 3, "{:?}", test.skipped);
    owner.nothing_is_left();
}
