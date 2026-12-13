//! Tests of the trap project itself: every trap must run when an ordinary Git gets near it.

#[path = "mod.rs"]
mod helpers_git;

use helpers_git::*;
use std::time::{Duration, Instant};

/// Sets each trap alone, runs the plain commands and expects its marker, and no other trap's.
fn every_trap_runs(traps: &[Trap]) {
    let version = git_version();
    // The path of the project may hold the word that stands for a commit.
    let new_folder = || tempfile::Builder::new().prefix("OK").tempdir().unwrap();
    for trap in traps {
        let folder = new_folder();
        let project = TrapProject::harmless(folder.path());

        project.spring(trap);
        let mine = project.did_run(trap.name);
        assert!(!mine, "{} ran before it was set", trap.name);

        let folder = new_folder();
        let project = TrapProject::harmless(folder.path());
        project.arm(trap.name);
        let report = project.spring(trap);
        assert_eq!(
            project.did_run(trap.name),
            version >= trap.since,
            "{} with Git {version:?}; ran: {:?}\n{report}",
            trap.name,
            project.ran()
        );
    }
}

#[test]
fn every_ordinary_trap_runs_under_plain_git() {
    every_trap_runs(TRAPS);
}

#[test]
fn every_rough_trap_runs_under_plain_git() {
    every_trap_runs(ROUGH_TRAPS);
}

#[test]
fn landed_settings_run_with_the_next_plain_command() {
    let folder = tempfile::tempdir().unwrap();
    let project = TrapProject::harmless(folder.path());
    let agent = project.agent.to_str().unwrap();
    project.must(&project.owner, &["fetch", "-q", agent, "main"]);
    project.must(&project.owner, &["merge", "-q", "--ff-only", "FETCH_HEAD"]);
    project.clear();
    project.must(&project.owner, &["status"]);
    assert!(project.did_run("late-monitor"), "{:?}", project.ran());
}

#[test]
fn the_editor_task_runs_when_an_editor_would_start_it() {
    let folder = tempfile::tempdir().unwrap();
    let project = TrapProject::harmless(folder.path());
    let task = std::fs::read_to_string(project.agent.join(".vscode/tasks.json")).unwrap();
    let command = task.split("\"command\":\"").nth(1).unwrap();
    let command = command.split('"').next().unwrap();
    run(std::process::Command::new("/bin/sh").args(["-c", command]));
    assert!(project.did_run("editor-task"));
}

#[test]
fn all_ordinary_traps_fit_together() {
    let folder = tempfile::tempdir().unwrap();
    let project = TrapProject::new(folder.path());
    project.clear();
    let agent = project.agent.to_str().unwrap();
    run(project
        .plain(&project.owner)
        .args(["fetch", "-q", agent, "main"]));
    run(project.plain(&project.owner).args([
        "merge",
        "-q",
        "--no-verify-signatures",
        "--ff-only",
        "FETCH_HEAD",
    ]));
    for name in ["hook-folder", "file-monitor", "filter-smudge", "cleaning"] {
        assert!(project.did_run(name), "{name}; ran: {:?}", project.ran());
    }
}

#[test]
fn the_login_server_ends_with_its_project() {
    let reachable = |port| std::net::TcpStream::connect(("127.0.0.1", port)).is_ok();
    // A program that another test is just starting has a copy of the port until its exec.
    let closed = |port| {
        let end = Instant::now() + Duration::from_secs(2);
        while reachable(port) {
            if Instant::now() > end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        true
    };
    let server = LoginServer::start();
    let port = server.port;
    assert!(reachable(port));
    drop(server);
    assert!(closed(port), "the port is still open");

    // The same inside a project, where dropping the project is all that a test does.
    let folder = tempfile::tempdir().unwrap();
    let project = TrapProject::harmless(folder.path());
    project.arm("login-helper");
    let settings = std::fs::read_to_string(project.owner.join(".git/config")).unwrap();
    let port = settings.split("http://127.0.0.1:").nth(1).unwrap();
    let port = port.split('/').next().unwrap().parse().unwrap();
    assert!(reachable(port));
    drop(project);
    assert!(closed(port), "the port is still open");
}
