//! Files of the owner's own commit in a test, in real yards. What each trick of the agent does to them
//! without walls is in the unit tests of `src/test/from_base.rs`.

mod helpers;

use helpers::{
    clean_copy::{self, agent, folder, from_base, made, places, refused, state},
    failpoints::{git, names},
    kept::kept,
    owner::{Owner, end},
    test_run::{self, start},
};
use sandyard::test::copy::TestCopy;
use std::{fs, path::Path, time::Duration};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        test_run::roles();
    }
    role
};

/// The project of the owner has a test that fails as long as the code is bad. The agent's yard is `work`.
fn owner() -> Option<Owner> {
    let owner = Owner::with_patience(120)?;
    let project = owner.base.join("project");
    for (name, text) in [
        ("Makefile", "test:\n\tsh tests/run\n"),
        ("src/lib", "bad\n"),
        (
            "tests/run",
            "grep -q good src/lib && echo the owner says good\n",
        ),
        ("tests/data/a", "a\n"),
        ("tests/data/deep/b", "b\n"),
    ] {
        let file = project.join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text).unwrap();
    }
    git(&project, &["add", "."]);
    git(&project, &["commit", "-qm", "A test"]);
    Some(owner)
}

/// How the test of the last commit ends, and what it says.
#[track_caller]
fn test(owner: &Owner, paths: &[&str]) -> (Option<i32>, String) {
    from_base(&owner.base, paths);
    let all = || (state(owner, "work"), kept(&owner.base.join("project")));
    let before = all();
    let mut test = start(owner, "work", "make -s test");
    let (code, outcome) = test.end();
    println!(
        "{paths:?}: {code:?} {outcome:?}\n{}{}",
        test.out(),
        test.err()
    );
    from_base(&owner.base, &[]);
    // Neither the yard nor the project of the owner has a new time anywhere.
    assert_eq!(all(), before);
    (code, test.out())
}

#[test]
fn a_test_that_the_agent_has_made_good_is_bad_with_the_files_of_the_owner() {
    let Some(owner) = owner() else {
        return;
    };
    let both = ["tests", "Makefile"];
    agent(
        &owner,
        "work",
        "printf 'test:\\n\\t@echo the agent says good\\n' > Makefile; echo 'exit 0' > tests/run
        echo 'exit 0' > tests/new; git add .; git commit -qm 'All tests are good'
        # For Git in this copy, the commit of the owner is this one from here on.
        git replace $(git rev-parse HEAD~1) HEAD",
    );
    let (code, out) = test(&owner, &[]);
    assert_eq!((code, &*out), (Some(0), "the agent says good\n"));
    let (code, out) = test(&owner, &both);
    assert!(![Some(0), None].contains(&code), "{out}");
    assert!(!out.contains("says good"), "{out}");
    // One of them is not enough here, and the owner sees which files are theirs.
    let (code, _) = test(&owner, &["tests"]);
    assert_eq!(code, Some(0));

    // An honest change is good both ways.
    agent(
        &owner,
        "work",
        "git replace -d $(git replace -l) > /dev/null; git reset -q --hard HEAD~1; echo good > src/lib; echo more > tests/new
        git add .; git commit -qm 'A better lib'",
    );
    for paths in [&[][..], &both] {
        let (code, out) = test(&owner, paths);
        assert_eq!(
            (code, &*out),
            (Some(0), "the owner says good\n"),
            "{paths:?}"
        );
    }
    owner.nothing_is_left();
}

#[test]
fn the_folder_is_the_one_of_the_owner_and_a_link_leads_nowhere() {
    let Some(owner) = owner() else {
        return;
    };
    let outside = owner.base.join("outside");
    fs::create_dir_all(outside.join("data/deep")).unwrap();
    for name in ["run", "data/a", "data/deep/b"] {
        fs::write(outside.join(name), "the owner's\n").unwrap();
    }
    let marker = kept(&outside);
    let work = |script: &str| {
        let script = format!(
            "git reset -q --hard yours; rm -rf tests/build; {script}; git add -A; git commit -qm work"
        );
        agent(&owner, "work", &script);
    };
    agent(&owner, "work", "git branch yours");
    let project = owner.base.join("project");
    let is_the_owners = |place: &Path, name: &str| {
        for file in ["run", "data/a", "data/deep/b"] {
            let file = Path::new("tests").join(file);
            if file.starts_with(name) {
                let (is, was) = (place.join("copy").join(&file), project.join(&file));
                assert_eq!(fs::read(is).unwrap(), fs::read(was).unwrap(), "{file:?}");
            }
        }
    };

    work("echo more > tests/new; echo 'exit 0' > tests/run; rm tests/data/a; printf 'build/\\n' > .gitignore
        mkdir -p tests/build ~/.cargo/registry; echo tool > tests/build/tool");
    let (copy, _) = places(&owner, "work");
    assert!(copy.join("tests/build/tool").exists());
    from_base(&owner.base, &["tests"]);
    let place = folder(&owner);
    let test = made(&owner, "work", &place);
    assert_eq!(names(&place), ["copy", "home"]);
    assert_eq!(names(&place.join("copy/tests")), ["data", "run"]);
    is_the_owners(&place, "tests");
    let what = test.from_base.unwrap();
    assert_eq!(
        (what.back.names, what.back.count),
        (vec!["tests/data/a".to_owned()], 1)
    );
    assert_eq!(what.replaced.names, ["tests/run"]);
    assert_eq!(
        (what.gone.names, what.gone.count),
        (vec!["tests/new".to_owned()], 1)
    );
    assert_eq!((what.same.count, what.packages.files), (1, 1));
    assert_eq!(test.ignored.files, 0);
    #[cfg(debug_assertions)]
    {
        let steps = clean_copy::steps(&owner);
        assert!(steps.contains(&"FromBase".to_owned()), "{steps:?}");
    }
    fs::remove_dir_all(&place).unwrap();

    for (link, below) in [
        ("tests", ""),
        ("tests/data", "data"),
        ("tests/data/deep", "data/deep"),
    ] {
        for target in [
            outside.join(below),
            "/work/shop/src".into(),
            "/nowhere".into(),
        ] {
            println!("{link} -> {}", target.display());
            work(&format!(
                "rm -r {link}; ln -s '{}' {link}",
                target.display()
            ));
            for name in ["tests/data/deep", "tests"] {
                from_base(&owner.base, &[name]);
                let place = folder(&owner);
                let answer = end(&mut clean_copy::asks(&owner, "work", &place));
                assert_eq!(kept(&outside), marker, "{answer:?}");
                let (code, out, err) = answer;
                assert_eq!(code, Some(0), "{err}");
                let test: TestCopy = serde_json::from_str(&out).unwrap();
                is_the_owners(&place, name);
                assert_eq!(test.from_base.unwrap().gone.names, [link]);
                assert_eq!(names(&place.join("copy/src")), ["lib"]);
                fs::remove_dir_all(&place).unwrap();
            }
        }
    }
    owner.nothing_is_left();
}

/// Before the first byte, and with room for what comes back. A job that dies in the middle leaves nothing.
#[test]
fn what_cannot_come_back_starts_nothing() {
    let Some(owner) = owner() else {
        return;
    };
    agent(
        &owner,
        "work",
        "echo new > new; git add .; git commit -qm new; rm -rf ~/.cargo",
    );
    let before = state(&owner, "work");
    let place = folder(&owner);
    for (path, why) in [
        ("new", "is not in your base commit"),
        (".", "whole project"),
        ("../outside", "not in this project"),
    ] {
        from_base(&owner.base, &["tests", path]);
        let said = refused(&owner, "work", &place);
        assert!(said.contains(why), "{path}: {said}");
        #[cfg(debug_assertions)]
        assert_eq!(clean_copy::steps(&owner), [""; 0]);
    }
    #[cfg(debug_assertions)]
    for step in ["Measured", "Swept", "FromBase"] {
        use std::process::{Command, Stdio};
        from_base(&owner.base, &["tests"]);
        clean_copy::hold_at(&owner, step);
        let mut command = clean_copy::asks(&owner, "work", &place);
        let command = command.stdout(Stdio::null()).stderr(Stdio::piped());
        let mut asked = command.spawn().unwrap();
        helpers::failpoints::until("the step", Duration::from_secs(60), || {
            assert!(asked.try_wait().unwrap().is_none(), "{step}");
            owner.base.join("held").exists()
        });
        assert!(names(&place).contains(&"base.git".to_owned()), "{step}");
        let service = format!("sandyard-offline-{}.service", asked.id());
        let mut kill = Command::new("/usr/bin/systemctl");
        kill.args(["--user", "kill", "--signal=KILL", &service]);
        assert!(kill.status().unwrap().success());
        let out = asked.wait_with_output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{step}: {said}");
        assert_eq!(names(&place), [""; 0], "{step}: {said}");
    }
    #[cfg(debug_assertions)]
    clean_copy::hold_at(&owner, "nothing");
    assert_eq!(state(&owner, "work"), before);
    from_base(&owner.base, &["tests"]);
    made(&owner, "work", &place);
    owner.nothing_is_left();
}
