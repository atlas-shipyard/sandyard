//! What `prove` says, for a person and for a program. The first line alone must already be honest:
//! it counts every promise, also those that nobody has tried, and it names the groups without an
//! answer.

use std::fmt::Write as _;
use std::io::{self, Write as _};

use serde_json::{Value, json};

use super::attempts::{Attempt, Outcome, RefusedStarts, Word};
use super::list::{Promise, groups, is_no_fault, why_not};
use super::ten::{PRETEND, Ten};
use crate::types::{REFUSAL_EXIT_CODE, Timestamp};

const TODAY: &str = "This is true for this computer today.";

struct Line {
    promise: Promise,
    word: Word,
    reason: String,
    /// Where the control was, for a promise that was tried.
    control: Option<&'static str>,
    milliseconds: Option<u64>,
}

pub(crate) struct Report {
    version: String,
    system: String,
    time: Timestamp,
    /// The SHA-256 of the program that has made the attempts.
    digest: String,
    /// The server that the user has named.
    server: Option<String>,
    lines: Vec<Line>,
    not_claimed: Vec<Promise>,
    /// The yards that Sandyard did not start. Only the text for a person names them here.
    pub(super) refused: RefusedStarts,
    /// What ten yards at once have shown, only with `--ten`.
    pub(super) ten: Option<Ten>,
}

impl Report {
    /// Every promise of the list gets a line, whether there is an attempt for it or not.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        version: &str,
        system: String,
        time: Timestamp,
        digest: String,
        server: Option<String>,
        list: &[Promise],
        attempts: &[&Attempt],
        result: impl Fn(&Attempt) -> Outcome,
    ) -> Self {
        let (claimed, not_claimed): (Vec<_>, Vec<_>) = list.iter().partition(|p| p.is_claimed);
        let line = |promise: Promise| {
            let attempt = attempts.iter().find(|a| a.name == promise.name);
            let outcome = attempt.map(|attempt| result(attempt));
            let Outcome {
                word,
                reason,
                milliseconds,
            } = outcome.unwrap_or_else(|| Outcome {
                word: Word::NotTested,
                reason: why_not(promise.name).into(),
                milliseconds: None,
            });
            let was_tried = word != Word::NotTested;
            Line {
                promise,
                word,
                reason,
                control: attempt.filter(|_| was_tried).map(|a| a.control),
                milliseconds,
            }
        };
        Self {
            version: version.into(),
            system,
            time,
            digest,
            server,
            lines: claimed.into_iter().map(line).collect(),
            not_claimed,
            refused: RefusedStarts::default(),
            ten: None,
        }
    }

    fn count(&self, word: Word) -> usize {
        self.lines.iter().filter(|line| line.word == word).count()
    }

    fn groups(&self) -> Vec<&'static str> {
        let promises: Vec<_> = self.lines.iter().map(|line| line.promise).collect();
        groups(&promises)
    }

    /// The groups in which no attempt says anything, neither good nor bad.
    fn groups_without_answer(&self) -> Vec<&'static str> {
        let says = |line: &&Line| matches!(line.word, Word::Held | Word::NotHeld);
        let tried: Vec<_> = self
            .lines
            .iter()
            .filter(says)
            .map(|l| l.promise.group)
            .collect();
        let mut groups = self.groups();
        groups.retain(|group| !tried.contains(group));
        groups
    }

    /// 0 only if there was an attempt, and each one says "held". The ten count too.
    pub(crate) fn status(&self) -> i32 {
        let is_bad = |line: &Line| match line.word {
            Word::Held => false,
            // A start that was refused proves nothing.
            Word::NotTested => !is_no_fault(line.promise.name, &line.reason),
            Word::NotHeld | Word::Invalid => true,
        };
        let ten = self.ten.iter().flat_map(|ten| &ten.lines);
        let ten_held = ten.map(|line| line.outcome.word).all(|w| w == Word::Held);
        match self.count(Word::Held) > 0 && !self.lines.iter().any(is_bad) && ten_held {
            true => 0,
            false => REFUSAL_EXIT_CODE,
        }
    }

    fn first_line(&self) -> String {
        let counts = [Word::Held, Word::NotHeld, Word::NotTested, Word::Invalid]
            .map(|word| format!("{} {}", self.count(word), word.as_str()))
            .join(", ");
        let time = self.time.to_rfc3339();
        let (day, clock) = (&time[..10], &time[11..16]);
        let mut line = format!(
            "{counts}, of {} promises. Sandyard {} on {}, {day} {clock} UTC, program SHA-256 {}.",
            self.lines.len(),
            self.version,
            self.system,
            self.digest
        );
        if let Some(server) = &self.server {
            let _ = write!(line, " With the server {server}.");
        }
        let groups = self.groups_without_answer();
        if !groups.is_empty() {
            let _ = write!(line, " No answer for these groups: {}.", groups.join(", "));
        }
        if let Some(ten) = &self.ten {
            let held = ten.lines.iter().filter(|l| l.outcome.word == Word::Held);
            let (held, all) = (held.count(), ten.lines.len());
            let _ = write!(line, " {}: {held} of {all} held.", Ten::TITLE);
        }
        line + " " + TODAY
    }

    /// The short summary of the ten.
    fn ten_text(ten: &Ten) -> String {
        let mut text = format!("\n{}\n", Ten::TITLE);
        for line in &ten.lines {
            let Outcome { word, reason, .. } = &line.outcome;
            let _ = writeln!(text, "  {:<10}  {reason} [{}]", word.as_str(), line.name);
        }
        text + PRETEND + "\n"
    }

    fn text(&self) -> String {
        let mut text = self.first_line() + "\n";
        // Here, so that nobody has to search the lines of the promises for the cause.
        if !self.refused.0.is_empty() {
            text += "\n";
        }
        for (role, why) in &self.refused.0 {
            let _ = writeln!(text, "Sandyard refused to start {role}. {why}");
        }
        for group in self.groups() {
            let _ = writeln!(text, "\n{group}");
            for line in self.lines.iter().filter(|l| l.promise.group == group) {
                let (word, promise) = (line.word.as_str(), &line.promise);
                let _ = writeln!(
                    text,
                    "  {word:<10}  {} [{}]",
                    promise.sentence, promise.name
                );
                let _ = write!(text, "  {:<10}  {}", "", line.reason);
                if line.control == Some("inside") {
                    text += " The control was only inside a yard.";
                }
                text += "\n";
            }
        }
        text += "\nNot claimed. Sandyard does not promise these, so nothing was tried:\n";
        for limit in &self.not_claimed {
            let _ = writeln!(text, "  {} [{}]", limit.sentence, limit.name);
        }
        // At the end, so that it can be copied.
        text + &self.ten.as_ref().map(Self::ten_text).unwrap_or_default()
    }
}

/// Prints the result for a person.
pub(crate) fn say(report: &Report) {
    // The exit code also says it when nobody can read this any more.
    let _ = io::stdout().write_all(report.text().as_bytes());
}

/// The result for a program.
pub(crate) fn data(report: &Report) -> Value {
    let line = |line: &Line| {
        json!({
            "name": line.promise.name,
            "group": line.promise.group,
            "promise": line.promise.sentence,
            "result": line.word,
            "reason": line.reason,
            "control": line.control,
            "milliseconds": line.milliseconds,
        })
    };
    let limit = |limit: &Promise| json!({"name": limit.name, "group": limit.group, "limit": limit.sentence});
    let mut data = json!({
        "statement": TODAY,
        "version": report.version,
        "system": report.system,
        "time": report.time.to_rfc3339(),
        "program_sha256": report.digest,
        "server": report.server,
        "counts": {
            "held": report.count(Word::Held),
            "not_held": report.count(Word::NotHeld),
            "not_tested": report.count(Word::NotTested),
            "invalid": report.count(Word::Invalid),
        },
        "groups_without_answer": report.groups_without_answer(),
        "promises": report.lines.iter().map(line).collect::<Vec<_>>(),
        "not_claimed": report.not_claimed.iter().map(limit).collect::<Vec<_>>(),
    });
    // Without `--ten`, nothing of it is there.
    if let Some(ten) = &report.ten {
        data["ten"] = ten_data(ten);
    }
    data
}

fn ten_data(ten: &Ten) -> Value {
    let results = ten.lines.iter().map(|line| {
        let Outcome { word, reason, .. } = &line.outcome;
        json!({"name": line.name, "result": word, "reason": reason})
    });
    json!({"statement": PRETEND, "results": results.collect::<Vec<_>>()})
}

#[cfg(test)]
mod tests {
    use super::super::attempts::{Yard, all};
    use super::super::list;
    use super::*;

    fn report(list: &[Promise], attempts: &[&Attempt], results: &[(Word, &str)]) -> Report {
        Report::new(
            "0.5.0",
            "ubuntu 26.04 (x86_64)".into(),
            Timestamp::from_unix_ms(1_798_000_000_000),
            "ab".repeat(32),
            None,
            list,
            attempts,
            |attempt| {
                let at = attempts
                    .iter()
                    .position(|a| a.name == attempt.name)
                    .unwrap();
                // What is not named was held.
                let (word, reason) = results.get(at).copied().unwrap_or(HELD);
                Outcome {
                    word,
                    reason: reason.into(),
                    milliseconds: (word != Word::NotTested).then_some(7),
                }
            },
        )
    }

    fn named(name: &str) -> &'static Attempt {
        all().into_iter().find(|a| a.name == name).unwrap()
    }

    const HELD: (Word, &str) = (Word::Held, "Both answers were right.");

    #[test]
    fn the_first_line_is_the_whole_truth_in_short() {
        let list = list::all();
        let report = report(&list, &all(), &[]);
        let promises = list.iter().filter(|p| p.is_claimed).count();
        let held = all().len();
        assert!(held >= 29);
        let text = report.text();
        let first = text.lines().next().unwrap();
        assert_eq!(
            first,
            format!(
                "{held} held, 0 not held, {} not tested, 0 invalid, of {promises} promises. Sandyard \
                 0.5.0 on ubuntu 26.04 (x86_64), 2026-12-23 04:26 UTC, program SHA-256 {}. This \
                 is true for this computer today.",
                promises - held,
                "ab".repeat(32)
            )
        );
        assert_eq!(report.status(), 0);
        for promise in &list {
            let mark = format!("[{}]", promise.name);
            assert_eq!(text.matches(&mark).count(), 1, "{mark}");
        }
        // What we do not claim stands apart, and is in no count.
        let (above, below) = text.split_once("\nNot claimed.").unwrap();
        for promise in &list {
            let part = if promise.is_claimed { above } else { below };
            assert!(part.contains(promise.sentence), "{promise:?}");
        }
    }

    #[test]
    fn without_an_attempt_the_list_keeps_its_length_and_says_not_tested() {
        let list = list::all();
        let whole = data(&report(&list, &all(), &[]));
        let mut others = all();
        others.retain(|attempt| attempt.name != "home-folder");
        let less = data(&report(&list, &others, &[]));
        let count = |data: &Value| data["promises"].as_array().unwrap().len();
        assert_eq!(count(&whole), count(&less));
        assert_eq!(less["counts"]["held"], all().len() - 1);
        let home = |data: &Value| {
            let promises = data["promises"].as_array().unwrap();
            promises
                .iter()
                .find(|p| p["name"] == "home-folder")
                .unwrap()
                .clone()
        };
        assert_eq!(home(&whole)["result"], "held");
        assert_eq!(home(&less)["result"], "not tested");
        assert!(
            home(&less)["reason"]
                .as_str()
                .unwrap()
                .contains("no attempt")
        );
        assert!(home(&less)["control"].is_null());
        assert!(home(&less)["milliseconds"].is_null());
        // Without the only attempt of a group the first line names the group.
        let mut others = all();
        others.retain(|attempt| attempt.name != "other-yards");
        let less = data(&report(&list, &others, &[]));
        let not_tried = |data: &Value| {
            data["groups_without_answer"]
                .to_string()
                .contains("Siblings")
        };
        assert!(not_tried(&less) && !not_tried(&whole));
    }

    #[test]
    fn only_a_try_in_which_all_was_held_ends_with_0() {
        let list = list::all();
        for word in [Word::NotHeld, Word::Invalid, Word::NotTested] {
            let bad = report(&list, &all(), &[HELD, (word, "It was so.")]);
            assert_eq!(bad.status(), REFUSAL_EXIT_CODE, "{word:?}");
        }
        let refused = (Word::NotTested, "Sandyard refused.");
        let none = report(&list, &all(), &vec![refused; all().len()]);
        assert_eq!(none.status(), REFUSAL_EXIT_CODE);
        assert_eq!(none.groups_without_answer(), none.groups());
        assert_eq!(report(&list, &[], &[]).status(), REFUSAL_EXIT_CODE);
        // An invalid attempt says nothing about its group either.
        let two = [named("home-folder"), named("processes")];
        let invalid = report(&list, &two, &[(Word::Invalid, "Fog."), HELD]);
        assert!(invalid.first_line().contains("these groups: Files, "));
    }

    #[test]
    fn refused_starts_are_named_once_near_the_top() {
        let list = list::all();
        let two = [named("home-folder"), named("processes")];
        let why = [
            "shared-limit-exceeded: No room.",
            "missing-protection: No wall.",
        ];
        let results = why.map(|why| (Word::NotTested, why));
        let mut refused = report(&list, &two, &results);
        let without = (refused.text(), data(&refused), refused.status());
        assert!(!without.0.contains("refused to start"), "{}", without.0);

        let start = |why: &str| Yard::Refused(why.into());
        refused.refused.note("the second yard", &start(why[0]));
        refused.refused.note("the main yard", &start(why[1]));
        refused.refused.note("the main yard", &start(why[1]));
        // Only a refusal counts.
        let broken = Yard::Broken("it ended early".into());
        refused.refused.note("the yard that leaves work", &broken);

        let (first, rest) = without.0.split_once('\n').unwrap();
        let lines = format!(
            "\nSandyard refused to start the second yard. {}\nSandyard refused to start the main \
             yard. {}\n",
            why[0], why[1]
        );
        assert_eq!(refused.text(), format!("{first}\n{lines}{rest}"));
        let promises = list.iter().filter(|p| p.is_claimed).count();
        let counts = format!("0 held, 0 not held, {promises} not tested, 0 invalid, ");
        assert!(first.starts_with(&counts), "{first}");
        assert_eq!(refused.status(), REFUSAL_EXIT_CODE);
        assert_eq!((data(&refused), refused.status()), (without.1, without.2));

        // The same refusal of another yard is another line.
        refused.refused.note("the main yard", &start(why[0]));
        assert_eq!(refused.text().matches("refused to start").count(), 3);
    }

    #[test]
    fn a_control_that_was_only_in_a_yard_is_named() {
        let list = list::all();
        let home = Attempt {
            control: "inside",
            ..*named("home-folder")
        };
        let text = report(&list, &[&home], &[]).text();
        assert_eq!(
            text.matches("The control was only inside a yard.").count(),
            1
        );
        let text = report(&list, &all(), &[]).text();
        let inside = all().iter().filter(|a| a.control == "inside").count();
        assert_eq!(text.matches("only inside a yard").count(), inside);
    }

    #[test]
    fn the_golden_line_matches_the_schema() {
        let small = [
            (
                "home-folder",
                "Files",
                "A yard cannot read your home folder.",
                true,
            ),
            ("processes", "Limits", "A yard has a limit.", true),
            ("api-keys", "Secrets", "A key never enters a yard.", true),
            (
                "kernel-mistakes",
                "Processes",
                "A mistake in the kernel is not covered.",
                false,
            ),
        ];
        let small = small.map(|(name, group, sentence, is_claimed)| Promise {
            name,
            group,
            sentence,
            is_claimed,
        });
        let two = [named("home-folder"), named("processes")];
        let results = [HELD, (Word::Invalid, "The control outside gave no answer.")];
        let data = data(&report(&small, &two, &results));
        let error = json!({"code": "failed-proof", "message": crate::json_commands::NOT_PROVEN, "hint": null});
        let line = crate::json::to_line(&json!({"data": data, "error": error})).unwrap();
        let schema: Value =
            serde_json::from_str(include_str!("../../docs/schema/prove.json")).unwrap();
        let schema = jsonschema::validator_for(&schema).unwrap();
        let mut value: Value = serde_json::from_str(&line).unwrap();
        assert!(schema.is_valid(&value), "{line}");
        assert_eq!(
            line,
            include_str!("../../docs/schema/prove.golden.json"),
            "{line}"
        );
        // A refusal has no data.
        assert!(schema.is_valid(&json!({"schema_version": 1, "data": null, "error": error})));
        value["data"]["promises"][0]["result"] = json!("fine");
        assert!(!schema.is_valid(&value));
    }

    /// Two things: a plain try has no word of the ten, and with the ten each of their answers counts.
    #[test]
    fn the_ten_are_in_the_summary_only_when_they_were_tried() {
        use super::super::ten_judge::not_tested;
        let list = list::all();
        let plain = report(&list, &all(), &[]);
        assert!(!plain.text().contains("Ten yards") && data(&plain).get("ten").is_none());
        let mut ten = report(&list, &all(), &[]);
        let mut lines = not_tested("There was no room.");
        ten.ten = Some(Ten { lines });
        assert_eq!(ten.status(), REFUSAL_EXIT_CODE);
        let text = ten.text();
        assert!(text.contains(". Ten yards at once: 0 of 4 held. This is true"));
        let end = "\nTen yards at once\n  not tested  There was no room. [ten-at-once]\n";
        let (above, summary) = text.split_once(end).unwrap();
        // All before it is as without the ten, but for the first line.
        let rest = |text: &str| text.split_once('\n').unwrap().1.to_owned();
        assert_eq!(rest(above), rest(&plain.text()));
        assert_eq!(summary.lines().count(), 4);
        assert!(summary.ends_with("\nThese were pretend agents, not real ones.\n"));
        lines = not_tested("");
        for line in &mut lines {
            line.outcome.word = Word::Held;
        }
        ten.ten = Some(Ten { lines });
        assert_eq!(ten.status(), 0);
        assert!(
            ten.first_line()
                .contains(" Ten yards at once: 4 of 4 held.")
        );

        let schema = include_str!("../../docs/schema/prove.json");
        let schema = serde_json::from_str(schema).unwrap();
        let schema = jsonschema::validator_for(&schema).unwrap();
        let mut value = json!({"schema_version": 1, "data": data(&ten), "error": null});
        assert!(schema.is_valid(&value), "{value}");
        value["data"]["ten"]["results"][0]["name"] = json!("eleven");
        assert!(!schema.is_valid(&value));
    }
}
