//! Single-object JSON reports.
use crate::types::{
    CheckReport, LogEvent, Refusal, RefusalKind, RunId, SandyardPaths, SandyardResult, YardId,
};
use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;

/// The code and the words for a check that failed.
const FAILED_CHECK: (&str, &str) = ("failed-check", "One or more checks failed.");
/// The words for a `prove` that did not hold everything it tried.
pub(crate) const NOT_PROVEN: &str = "Not every promise that this command can try was held.";

fn emit(data: Value, result: SandyardResult<i32>) -> SandyardResult<i32> {
    emit_or(&mut std::io::stdout().lock(), data, result, FAILED_CHECK)
}

fn emit_to(out: &mut impl Write, data: Value, result: SandyardResult<i32>) -> SandyardResult<i32> {
    emit_or(out, data, result, FAILED_CHECK)
}

// Return the original refusal so the CLI still writes its diagnostic and chooses the exit code.
fn emit_or(
    out: &mut impl Write,
    data: Value,
    result: SandyardResult<i32>,
    (code, message): (&str, &str),
) -> SandyardResult<i32> {
    let error = match &result {
        Err(e) => json!({"code":e.code,"message":e.message,"hint":e.hint}),
        Ok(0) => Value::Null,
        Ok(_) => json!({"code":code,"message":message,"hint":null}),
    };
    let written = crate::json::write_line(out, &json!({"error":error,"data":data}));
    let status = result?;
    written.map(|()| status)
}

pub(crate) fn refused_to(out: &mut impl Write, refusal: Refusal) -> SandyardResult<i32> {
    emit_to(out, Value::Null, Err(refusal))
}

pub(crate) fn refused(e: Refusal) -> SandyardResult<i32> {
    refused_to(&mut std::io::stdout().lock(), e)
}

pub fn check(
    paths: &SandyardPaths,
    agent: Option<crate::types::PresetKind>,
) -> SandyardResult<i32> {
    let (report, sockets) = match crate::check::collect_with_sockets(paths) {
        Ok(r) => r,
        Err(e) => return refused(e),
    };
    let agent = agent.map(|kind| crate::check::find_agent(paths, kind));
    let logs = crate::check::log_folder(paths);
    emit(
        check_data(&report, sockets, agent.as_ref()),
        logs.map(|()| crate::check::status(&report, agent.as_ref())),
    )
}

/// `ten` is there with `--ten`, and says whether the owner has given the yes already. Nobody is asked
/// here, because the answer of this command is for a program.
pub fn prove(
    paths: &SandyardPaths,
    version: &str,
    server: Option<&str>,
    ten: Option<bool>,
) -> SandyardResult<i32> {
    let report = match ten {
        None => crate::prove::collect(paths, version, server),
        Some(true) => crate::prove::collect_with_ten(paths, version, server, true),
        Some(false) => Err(Refusal::new(
            RefusalKind::InvalidCommand,
            "`prove --ten --json` asks nobody. Nothing was started.",
        )
        .with_hint("Add `--yes`. Without `--json` you read before what will happen.")),
    };
    let report = match report {
        Ok(report) => report,
        Err(e) => return refused(e),
    };
    let (data, status) = (crate::prove::data(&report), report.status());
    let out = &mut std::io::stdout().lock();
    emit_or(out, data, Ok(status), ("failed-proof", NOT_PROVEN))
}

/// `agent` is in the answer only when somebody has asked for one.
pub(crate) fn check_data(
    report: &CheckReport,
    sockets: crate::socket_wall::SocketWall,
    agent: Option<&crate::check::AgentReport>,
) -> Value {
    let mut checks = Vec::new();
    for probe in &report.probes {
        let (detail, advice) = crate::check::explanation(probe);
        checks.push(json!({
            "name": probe.kind.to_string(), "passed": probe.is_passed(),
            "detail": detail, "advice": advice
        }));
    }
    let (summary, reason, help) = crate::socket_wall::describe_for_check(sockets);
    let mut data = json!({
        "checks": checks,
        "socket_files": {
            "allowed": sockets.is_own_only(),
            "summary": summary,
            "reason": reason,
            "help": help,
        }
    });
    if let Some(agent) = agent {
        let (detail, more) = agent.explanation();
        let program = agent.found.as_ref().ok().map(|found| &found.path);
        let (advice, note) = match program {
            Some(_) => (None, more),
            None => (more, None),
        };
        data["agent"] = json!({
            "name": agent.kind.as_str(), "passed": program.is_some(), "program": program,
            "detail": detail, "advice": advice, "note": note
        });
    }
    data
}

pub fn keys(paths: &SandyardPaths) -> SandyardResult<i32> {
    match key_data(paths) {
        Ok(data) => emit(data, Ok(0)),
        Err(e) => refused(e),
    }
}

pub(crate) fn key_data(paths: &SandyardPaths) -> SandyardResult<Value> {
    let listing = crate::keys::listing(paths)?;
    let keys = listing.rows;
    Ok(json!({
        "keys": keys,
        "secret_values_checked": false,
        "unretired_legacy": listing.unretired_legacy,
    }))
}

pub fn models(paths: &SandyardPaths) -> SandyardResult<i32> {
    match model_data(paths) {
        Ok(data) => emit(data, Ok(0)),
        Err(e) => refused(e),
    }
}

pub(crate) fn model_data(paths: &SandyardPaths) -> SandyardResult<Value> {
    let listing = crate::model::listing(paths)?;
    Ok(json!({"servers": listing.servers}))
}

pub fn summary(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    run: Option<&RunId>,
) -> SandyardResult<i32> {
    let (log, unbelieved_files) = match crate::log::summary(paths, project, yard, run) {
        Ok(s) => s,
        Err(e) => return refused(e),
    };
    let mut data = json!({
        "run_id":null,"yard":null,"preset":null,"start":null,"end":null,
        "reason":null,"exit_code":null,"problems":log.problems,"unbelieved_files":unbelieved_files
    });
    let mut events = Vec::new();
    for event in &log.events {
        let mut value = json!(event);
        value[crate::json::VERSION_FIELD] = json!(crate::json::SCHEMA_VERSION);
        match event {
            LogEvent::Start { .. } => {
                data["start"] = value["time"].clone();
                for field in ["run_id", "yard", "preset"] {
                    data[field] = value[field].clone();
                }
            }
            LogEvent::End { .. } => {
                data["end"] = value["time"].clone();
                for field in ["reason", "exit_code"] {
                    data[field] = value[field].clone();
                }
                if let Some(cause) = value.get("memory_cause")
                    && !cause.is_null()
                {
                    data["memory_cause"] = cause.clone();
                }
            }
            _ => {}
        }
        events.push(value);
    }
    data["events"] = Value::Array(events);
    emit(data, Ok(0))
}

pub fn result(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<i32> {
    match crate::result::collect_for_json(paths, project, yard) {
        Ok(facts) => emit(json!(facts), Ok(0)),
        Err(e) => refused(e),
    }
}

pub fn prune(paths: &SandyardPaths) -> SandyardResult<i32> {
    let output = match crate::prune::collect(paths) {
        Ok(output) => output,
        Err(e) => return refused(e),
    };
    emit(
        json!({"yards": output.yards, "warning": output.warning}),
        Ok(0),
    )
}

/// `sandyard prune --yes TOKEN... --json`: what became of each chosen yard. An error names every
/// yard that this command has not removed.
pub fn prune_removal(
    paths: &SandyardPaths,
    tokens: &[crate::delete::retention::ReviewToken],
) -> SandyardResult<i32> {
    let chosen = match crate::prune::remove_chosen(paths, tokens, &mut |_| ()) {
        Ok(chosen) => chosen,
        Err(e) => return refused(e),
    };
    let done = crate::prune::all_removed(&chosen);
    let error = match done {
        true => Value::Null,
        false => json!({
            "code": "not-all-removed",
            "message": "Not every chosen yard was removed by this command.",
            "hint": "Each entry of `chosen` says what became of its yard. For a yard removed only in part, `left` says what remains and `next` says how to finish removing it.",
        }),
    };
    crate::json::write_line(
        &mut std::io::stdout().lock(),
        &json!({"error": error, "data": {"chosen": chosen}}),
    )?;
    Ok(if done {
        0
    } else {
        crate::types::REFUSAL_EXIT_CODE
    })
}

pub fn preview(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    instance: Option<&str>,
) -> SandyardResult<i32> {
    let _json = crate::printed::for_json();
    let (facts, result) = crate::delete::preview(paths, project, yard, instance);
    emit(json!(facts), result.map(|()| 0))
}
