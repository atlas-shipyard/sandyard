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
// If writing the JSON line failed with a real I/O error (not a closed pipe), append that error
// to the refusal message so it is reported once without changing the refusal's exit code.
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
    match (result, written) {
        (Ok(status), Ok(())) => Ok(status),
        (Ok(_), Err(io_err)) => Err(io_err),
        (Err(refusal), Ok(())) => Err(refusal),
        (Err(mut refusal), Err(io_err)) => {
            if !refusal.message.is_empty() {
                refusal.message.push('\n');
            }
            refusal.message.push_str(&io_err.message);
            Err(refusal)
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    struct PartialFullWriter {
        limit: usize,
        buf: Vec<u8>,
    }

    impl PartialFullWriter {
        fn new(limit: usize) -> Self {
            Self {
                limit,
                buf: Vec::new(),
            }
        }
    }

    impl Write for PartialFullWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let room = self.limit.saturating_sub(self.buf.len());
            if room == 0 {
                return Err(io::Error::from(io::ErrorKind::StorageFull));
            }
            let n = room.min(data.len());
            self.buf.extend_from_slice(&data[..n]);
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::StorageFull))
        }
    }

    struct ClosedPipeWriter;

    impl Write for ClosedPipeWriter {
        fn write(&mut self, _data: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
    }

    #[test]
    fn emit_to_does_not_drop_storage_full_on_refusal() {
        // Positive control 1: on Ok(1) (failed check), StorageFull returns OutputFailed.
        let mut ok_writer = PartialFullWriter::new(16);
        let ok_err = emit_to(&mut ok_writer, json!({"checks": []}), Ok(1)).unwrap_err();
        assert_eq!(ok_err.kind, RefusalKind::OutputFailed, "{ok_err:?}");

        // Positive control 2: a closed pipe on a refusal stays quiet and unchanged.
        let original = Refusal::new(RefusalKind::UnlandedCommits, "The yard has unlanded work.")
            .with_hint("Run diff first.");
        let pipe_err = emit_to(
            &mut ClosedPipeWriter,
            json!({"would_delete": false, "copies": []}),
            Err(original.clone()),
        )
        .unwrap_err();
        assert_eq!(pipe_err, original);

        // On Err(refusal) + StorageFull after partial JSON: keep the original refusal kind/code
        // and hint, and append the write failure once so it is never silently discarded.
        let mut refusal_writer = PartialFullWriter::new(16);
        let err = emit_to(
            &mut refusal_writer,
            json!({"would_delete": false, "copies": []}),
            Err(original.clone()),
        )
        .unwrap_err();
        assert_eq!(refusal_writer.buf.len(), 16);
        assert!(
            serde_json::from_slice::<Value>(&refusal_writer.buf).is_err(),
            "output must be a truncated JSON prefix"
        );
        assert_eq!(err.kind, original.kind);
        assert_eq!(err.code, original.code);
        assert_eq!(err.hint, original.hint);
        assert_eq!(
            err.message.matches("Could not write the data:").count(),
            1,
            "StorageFull after half-written JSON was not reported once: {err:?}"
        );
    }
}
