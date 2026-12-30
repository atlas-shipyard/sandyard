//! When a test may skip for what the computer lacks, see `tests/helpers/needs.rs`.

#[path = "helpers/needs.rs"]
#[allow(dead_code)]
mod needs;

use needs::{Computer, Installed, Need, WithTheRule, installed_at, lack, with_the_rule};

const ALL: [Need; 5] = [
    Need::Bubblewrap,
    Need::BuiltHelper,
    Need::Product,
    Need::UserSession,
    Need::PrivateNetwork,
];

/// Outside `ci.yml`, a computer that has everything.
const FULL: Computer = Computer {
    ci: false,
    door: false,
    installed: Installed::No,
    bubblewrap: true,
    user_namespaces: true,
    private_network: true,
    user_session: true,
};

/// Ubuntu without a rule for any helper that lies here.
const UBUNTU: Computer = Computer {
    bubblewrap: false,
    user_namespaces: false,
    private_network: false,
    ..FULL
};

fn lacking(computer: Computer) -> Vec<Need> {
    let needs = ALL.into_iter();
    needs
        .filter(|&need| lack(&computer, need).is_some())
        .collect()
}

#[test]
fn a_computer_that_has_everything_skips_nothing() {
    assert_eq!(lacking(FULL), []);
}

#[test]
fn ci_yml_skips_nothing_here_whatever_the_computer_lacks() {
    let nothing = Computer {
        installed: Installed::OtherBuild,
        user_session: false,
        ..UBUNTU
    };
    assert_eq!(lacking(nothing), ALL);
    assert_eq!(
        lacking(Computer {
            ci: true,
            ..nothing
        }),
        []
    );
}

/// A run on a machine like that of `ci.yml` that has no rule, and does not say that a later step
/// has it, is not green.
#[test]
fn a_test_with_the_rule_skips_only_where_a_later_step_runs_it() {
    for (ci, ready, later, wanted) in [
        (true, false, false, WithTheRule::Fails),
        (true, false, true, WithTheRule::Skips),
        (true, true, false, WithTheRule::Runs),
        (true, true, true, WithTheRule::Runs),
        // On another computer, `skip` looks at what it has.
        (false, false, false, WithTheRule::Runs),
        (false, false, true, WithTheRule::Runs),
    ] {
        assert_eq!(
            with_the_rule(ci, ready, later),
            wanted,
            "{ci} {ready} {later}"
        );
    }
}

#[test]
fn ubuntu_without_a_rule_cannot_start_sandboxes() {
    let wanted = [
        Need::Bubblewrap,
        Need::BuiltHelper,
        Need::Product,
        Need::PrivateNetwork,
    ];
    assert_eq!(lacking(UBUNTU), wanted);
}

#[test]
fn only_the_installed_helper_of_another_build_keeps_the_product_from_running() {
    let installed = |installed| Computer { installed, ..FULL };
    assert_eq!(lacking(installed(Installed::OtherBuild)), [Need::Product]);
    assert_eq!(lacking(installed(Installed::ThisBuild)), []);
}

#[test]
fn an_installed_helper_of_this_build_that_refuses_is_a_fault() {
    let computer = Computer {
        installed: Installed::ThisBuild,
        ..UBUNTU
    };
    assert!(!lacking(computer).contains(&Need::Product));
}

#[test]
fn the_helper_that_ci_yml_installs_counts_for_the_tests_that_start_it() {
    let computer = Computer {
        door: true,
        ..UBUNTU
    };
    assert_eq!(lacking(computer), [Need::Product, Need::PrivateNetwork]);
}

#[test]
fn each_reason_is_named_with_what_would_make_the_test_run() {
    let reason = |computer, need| lack(&computer, need).unwrap();
    let other = Computer {
        installed: Installed::OtherBuild,
        ..FULL
    };
    let (why, how) = reason(other, Need::Product);
    assert!(why.contains("another build"), "{why}");
    assert!(how.contains("ci.yml"), "{how}");
    assert!(reason(UBUNTU, Need::Product).0.contains("user namespaces"));
    assert!(reason(UBUNTU, Need::Bubblewrap).0.contains("bwrap"));
    assert!(reason(UBUNTU, Need::PrivateNetwork).0.contains("unshare"));
    let alone = Computer {
        user_session: false,
        ..FULL
    };
    assert!(
        reason(alone, Need::UserSession)
            .1
            .contains("XDG_RUNTIME_DIR")
    );
}

#[test]
fn a_wall_helper_that_cannot_be_read_is_a_fault() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let [installed, built, other] =
        ["installed", "built", "other"].map(|name| dir.path().join(name));
    assert_eq!(installed_at(&installed, &built), Installed::No);
    for (path, bytes) in [(&installed, "a"), (&built, "a"), (&other, "b")] {
        std::fs::write(path, bytes).unwrap();
    }
    assert_eq!(installed_at(&installed, &built), Installed::ThisBuild);
    assert_eq!(installed_at(&installed, &other), Installed::OtherBuild);
    // A folder in the place of a file cannot be read, also by the administrator.
    for (installed, built) in [
        (dir.path(), built.as_path()),
        (&installed, dir.path()),
        (&installed, &dir.path().join("gone")),
    ] {
        let read = std::panic::catch_unwind(|| installed_at(installed, built));
        assert!(read.is_err(), "{installed:?} {built:?}: {read:?}");
    }
}
