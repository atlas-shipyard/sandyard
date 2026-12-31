//! Starts a test beside an agent's yard, as a later command does. The test program plays the launcher. It
//! dies where a test wants it, and can say what a wrong or a replaced launcher would say.

use super::{
    clean_copy,
    failpoints::{self, Lab, Run, property, settle, until},
};
use sandyard::{
    service::*,
    supervisor::closed::{Stated, start_message},
    terminal::{StopLine, connect_launcher_channel, handoff_yard_lock},
    types::*,
    yards,
};
use std::{collections::BTreeMap, fs, path::PathBuf, process::Stdio};

/// The word for this program in the place of a later command.
const START: &str = "start-a-test";
/// A file of the owner: after this step the launcher kills itself.
const DIE_AT: &str = "die-at";
/// A file of the owner: what the start messages say from here on, each by its place in the message.
const SAY: &str = "say";
/// A file of the owner: which locks the launchers hand over from here on, see [`Locks`].
const LOCKS: &str = "locks";

/// The steps of the launcher.
pub const STEPS: [&str; 5] = ["Made", "Copied", "Written", "Started", "Connected"];

pub fn roles() {
    let word = std::env::args().nth(1).unwrap_or_default();
    if word == START && std::env::var_os("SANDYARD_TEST_OWNER").is_some() {
        // A panic must not leave a function that C has called: that would end in a crash.
        std::process::exit(std::panic::catch_unwind(launcher).unwrap_or(101));
    }
    clean_copy::roles();
}

fn launcher() -> i32 {
    let words: Vec<_> = std::env::args().skip(2).collect();
    let base = std::env::home_dir().unwrap();
    let step = |step: &str| {
        if fs::read_to_string(base.join(DIE_AT)).is_ok_and(|at| at == step) {
            failpoints::kill(std::process::id().cast_signed());
        }
    };
    let outcome = launch(&words[0], RunId::new(&words[1]).unwrap(), &words[2], &step);
    let file = base.join(&words[1]).with_extension("outcome");
    fs::write(file, serde_json::to_vec(&outcome).unwrap()).unwrap();
    match outcome {
        Ok(outcome) => sandyard::cli::outcome_exit_code(outcome, &mut std::io::stderr()),
        Err(refusal) => sandyard::cli::write_refusal(&refusal, &mut std::io::stderr()),
    }
}

fn launch(yard: &str, run: RunId, script: &str, step: &dyn Fn(&str)) -> SandyardResult<RunOutcome> {
    let paths = SandyardPaths::from_env()?;
    let place = std::env::current_dir().unwrap();
    let (project, yard) = (yards::identify_project(&place)?, YardId::new(yard)?);
    let (folder, lock) = yards::make_test_folder(&paths, &run)?;
    step("Made");
    clean_copy::copy(&paths, &yard, &place, &folder)?;
    step("Copied");
    // Nobody changes the yard of the agent while its commit is tested.
    let (_, agents) = yards::lock_existing_yard(&paths, &project, None, Some(&yard))?;
    let limits = YardLimits {
        memory_bytes: 512 << 20,
        max_processes: 128,
        cpu_quota_percent: 150,
        runtime_limit_secs: 120,
        tmpfs_size_bytes: 32 << 20,
        ..YardLimits::default()
    };
    let mut start = start_message(Stated {
        run_id: run.clone(),
        paths,
        project: project.clone(),
        yard_id: yard,
        command: ["/bin/sh", "-c", script].map(Into::into).into(),
        limits: limits.clone(),
        place: Default::default(),
    })?;
    let base = std::env::home_dir().unwrap();
    if let Ok(say) = fs::read(base.join(SAY)) {
        let mut message = serde_json::to_value(&start).unwrap();
        let say: BTreeMap<String, serde_json::Value> = serde_json::from_slice(&say).unwrap();
        for (place, value) in say {
            // A field that is empty can be missing.
            let (above, name) = place.rsplit_once('/').unwrap();
            message.pointer_mut(above).expect(&place)[name] = value;
        }
        start = serde_json::from_value(message).unwrap();
    }
    let service = ServiceSpec {
        slice_name: "sandyard.slice".to_owned(),
        limits,
        supervisor_spec_path: start.paths.run_spec_path(&run),
        socket_path: start.socket_path.clone(),
        run_id: run,
    };
    sandyard::folders::ensure_private_dir(&start.paths.runtime_dir)?;
    write_start_spec(&start, &service.supervisor_spec_path)?;
    step("Written");
    let started = start_yard_service(&service);
    step("Started");
    let locks = fs::read_to_string(base.join(LOCKS)).unwrap_or_default();
    let mut line = StopLine::open()?;
    let outcome = started
        .and_then(|_| match &*locks {
            // It keeps the other one itself.
            "own" => handoff_yard_lock(&service.socket_path, lock),
            "other" => {
                drop(agents);
                let other = YardId::new("other")?;
                let paths = SandyardPaths::from_env()?;
                let (_, other) = yards::lock_existing_yard(&paths, &project, None, Some(&other))?;
                line.hand_over_test(&service.socket_path, lock, other)
            }
            _ => line.hand_over_test(&service.socket_path, lock, agents),
        })
        .and_then(|channel| connect_launcher_channel(channel, || step("Connected")));
    settle(&service.run_id, outcome)
}

/// The next launchers die after this step. With another word none does.
pub fn die_at(lab: &Lab, step: &str) {
    fs::write(lab.base.join(DIE_AT), step).unwrap();
}

/// The next start messages say this, by the place in the message. With `{}` they are as they should be.
pub fn say(lab: &Lab, what: &serde_json::Value) {
    fs::write(lab.base.join(SAY), what.to_string()).unwrap();
}

/// The next launchers hand over only the lock of the test (`own`), or with it the one of the yard `other`
/// (`other`). With another word they do as they should.
pub fn hand_over(lab: &Lab, locks: &str) {
    fs::write(lab.base.join(LOCKS), locks).unwrap();
}

/// Starts the test of the last commit in this yard.
pub fn start(lab: &Lab, yard: &str, script: &str) -> Run {
    let plan = lab.plan("");
    let file = |kind: &str| fs::File::create(lab.base.join(&plan.run).with_extension(kind));
    let mut command = lab.sandyard();
    command.args([START, yard, &plan.run, script]);
    command.stdin(Stdio::null());
    command.stdout(file("out").unwrap());
    command.stderr(file("err").unwrap());
    lab.watch(&plan, command.spawn().unwrap())
}

/// The folder of this test.
pub fn place(lab: &Lab, run: &Run) -> PathBuf {
    lab.paths().test_dir(&RunId::new(&run.name).unwrap())
}

/// The folders of all tests.
pub fn places(lab: &Lab) -> Vec<String> {
    failpoints::names(&lab.paths().tests_dir())
}

/// The service of this run has ended, whatever is left of it.
pub fn has_ended(run: &Run) {
    until("the service has ended", failpoints::GONE, || {
        ["inactive", "failed"].contains(&&*property(&run.unit, "ActiveState"))
    });
}
