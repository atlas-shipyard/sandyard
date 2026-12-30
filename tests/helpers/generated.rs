//! Small repeatable inputs for the text readers and writers. Each test starts its own sequence.

use crate::types::{Refusal, RefusalKind, Timestamp};
use serde_json::Value;
use std::fmt::Debug;

const SEED: u64 = 0x9e37_79b9_7f4a_7c15;

pub(crate) struct Inputs {
    state: u64,
    step: usize,
    input: String,
}

// This covers panics in the reader itself as well as assertions and unwraps in the test.
impl Drop for Inputs {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("seed={SEED:#018x} step={} input={}", self.step, self.input);
        }
    }
}

impl Inputs {
    pub(crate) fn new() -> Self {
        Self {
            state: SEED,
            step: 0,
            input: "setup".into(),
        }
    }

    /// Record only the case about to be checked. Use a repeat count for long runs.
    pub(crate) fn case(&mut self, input: impl Debug) {
        self.step += 1;
        self.input = format!("{input:?}");
    }

    /// For sequences, delete chunks down to single pieces while the mismatch persists.
    /// A piece can be a byte, a whole letter, or a complete terminal sequence.
    #[track_caller]
    pub(crate) fn compare<T: Clone + Debug, R: PartialEq + Debug>(
        &mut self,
        context: impl Debug,
        pieces: &[T],
        results: impl Fn(&[T]) -> (R, R),
    ) {
        self.case((&context, pieces));
        let agrees = |parts: &[T]| {
            let (actual, expected) = results(parts);
            actual == expected
        };
        if agrees(pieces) {
            return;
        }
        let mut small = pieces.to_vec();
        let mut size = small.len();
        while size != 0 {
            let mut at = 0;
            while at + size <= small.len() {
                let mut candidate = small.clone();
                candidate.drain(at..at + size);
                if agrees(&candidate) {
                    at += 1;
                } else {
                    small = candidate;
                    at = 0;
                }
            }
            size /= 2;
        }
        self.input = format!("({context:?}, {small:?})");
        let (actual, expected) = results(&small);
        panic!("mismatch after reducing input: actual={actual:?}, expected={expected:?}");
    }

    pub(crate) fn number(&mut self) -> u64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state
    }

    pub(crate) fn oid(&mut self) -> String {
        format!(
            "{:016x}{:016x}{:08x}",
            self.number(),
            self.number(),
            self.number() as u32
        )
    }

    pub(crate) fn below(&mut self, end: usize) -> usize {
        self.number() as usize % end
    }

    pub(crate) fn pick<T: Copy>(&mut self, choices: &[T]) -> T {
        choices[self.below(choices.len())]
    }

    pub(crate) fn bytes(&mut self) -> Vec<u8> {
        (0..self.below(96)).map(|_| self.number() as u8).collect()
    }

    pub(crate) fn text(&mut self) -> String {
        let mut text = String::new();
        for _ in 0..self.below(32) {
            text.push_str(self.pick(&[
                "a",
                ".",
                "-",
                "0",
                "  ",
                "'",
                "$",
                "`",
                ";",
                "|",
                "&",
                "*",
                "#",
                "[",
                "]",
                "=",
                "\u{a0}",
                "\u{ad}",
                "\u{200b}",
                "\u{200c}",
                "\u{200d}",
                "\u{3000}",
                "\u{fe00}",
                "\"",
                "\\",
                "é",
                "界",
                "🌍",
                "\u{301}",
                "\0",
                "\r",
                "\t",
                "\n",
                "\x1b",
                "\x7f",
                "\u{9b}",
                "\u{2028}",
                "\u{202e}",
                "\u{2066}",
                "\u{feff}",
                "\u{e0100}",
            ]));
        }
        text
    }

    pub(crate) fn time(&mut self) -> Timestamp {
        // The log uses exactly four digits for the year, from 1970 through 9999.
        Timestamp::from_unix_ms(self.number() % 253_402_300_800_000)
    }
}

/// A line of text for the owner or a program. Check the raw characters independently of the writer.
#[track_caller]
pub(crate) fn plain(text: &str) {
    for c in text.chars() {
        assert!(!c.is_control(), "{text:?}");
        assert!(
            !matches!(c as u32, 0x61c | 0x200b | 0x200e..=0x200f | 0x2028..=0x202e
                | 0x2060..=0x206f | 0xfeff | 0xe0000..=0xe0fff),
            "{text:?}"
        );
    }
}

#[track_caller]
pub(crate) fn refused(err: Refusal, kind: RefusalKind, reason: &str) {
    assert_eq!(err.kind, kind, "{err:?}");
    assert!(!err.code.is_empty());
    assert!(err.message.contains(reason), "{err:?}");
    assert!(err.message.split_whitespace().count() >= 2, "{err:?}");
    for line in err.to_string().split('\n') {
        plain(line);
    }
}

#[track_caller]
pub(crate) fn checked_json(validator: &jsonschema::Validator, wire: &str) -> Value {
    let line = wire
        .strip_suffix('\n')
        .unwrap_or_else(|| panic!("{wire:?}"));
    plain(line);
    assert!(line.starts_with("{\"schema_version\":1,"), "{wire:?}");
    let mut data: Value = serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {wire:?}"));
    validator
        .validate(&data)
        .unwrap_or_else(|e| panic!("{e}: {wire:?}"));
    let version = data
        .as_object_mut()
        .unwrap()
        .remove("schema_version")
        .unwrap();
    assert!(!validator.is_valid(&data), "{wire:?}");
    data["schema_version"] = version;
    data
}
