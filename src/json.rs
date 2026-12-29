//! The one writer of the data that Sandyard gives to other programs, such as `ls --json`.
//!
//! Every line that leaves through here is one JSON object on one line, that begins with
//! `schema_version`. The version goes up whenever a field is taken away, renamed or gets another
//! kind of value, so that a program that reads the data can rely on it. A new field does not need
//! a new version.
//!
//! The texts in it often come from a yard. JSON already escapes the control codes below 0x20, but
//! it lets everything else through. So this writer also escapes, as `\uXXXX`, what
//! [`escape_control_chars`] would escape on a screen: the other control codes, and the characters
//! that nobody sees or that move other text. The reader gets the same text back, and nothing in the
//! line can steer a terminal that shows it.

use std::io::{ErrorKind, Write};

use serde::Serialize;
use serde_json::Value;

use crate::types::{Refusal, RefusalKind, SandyardResult, escape_control_chars};

/// The version of the data of every `--json` output. It is the same for all of them, and there is
/// a committed schema for each.
pub const SCHEMA_VERSION: u32 = 1;

/// The name of the field that carries [`SCHEMA_VERSION`].
pub const VERSION_FIELD: &str = "schema_version";

fn internal(reason: &str) -> Refusal {
    Refusal::new(RefusalKind::InternalError, reason)
}

/// One line of data, with its end of line. `value` must become a JSON object that has no field
/// of the name [`VERSION_FIELD`]. The other fields stand in the order of their names, so that the
/// same data always gives the same line.
///
/// JSON holds only text that is valid UTF-8. A value that cannot be written as JSON, such as a
/// `PathBuf` with bytes that are no UTF-8, is refused and says so, and is told apart from a value
/// that is no object. What comes from a yard should go in as a text that `escape_untrusted` has
/// made, and not as a raw path.
pub fn to_line<T: Serialize + ?Sized>(value: &T) -> SandyardResult<String> {
    let value = serde_json::to_value(value).map_err(|e| {
        let why = escape_control_chars(&e.to_string(), false);
        internal(&format!("The data cannot be written as JSON: {why}."))
    })?;
    let Value::Object(fields) = value else {
        return Err(internal("Data for a program must be one JSON object."));
    };
    if fields.contains_key(VERSION_FIELD) {
        return Err(internal("The version is the field of this writer alone."));
    }
    let Ok(text) = serde_json::to_string(&fields) else {
        return Err(internal("The data cannot be written as JSON."));
    };
    // `text` begins with `{`, and holds no new line: the new lines of a text are escaped.
    let rest = &text[1..];
    let comma = if rest == "}" { "" } else { "," };
    let line = format!("{{\"{VERSION_FIELD}\":{SCHEMA_VERSION}{comma}{rest}");
    Ok(escape_unseen(&line) + "\n")
}

/// Writes one line with [`to_line`]. A reader that has gone, such as `head`, is no error.
pub fn write_line<T: Serialize + ?Sized>(out: &mut impl Write, value: &T) -> SandyardResult<()> {
    let line = to_line(value)?;
    match out.write_all(line.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        written => written.map_err(|e| {
            Refusal::new(
                RefusalKind::OutputFailed,
                format!("Could not write the data: {e}."),
            )
        }),
    }
}

/// Only a character inside a text can be among these, because everything else of JSON is ASCII.
fn escape_unseen(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for ch in json.chars() {
        let code = ch as u32;
        let unseen = code == 0x7f
            || (0x80..=0x9f).contains(&code)
            || matches!(
                code,
                0x061c | 0x200b | 0x200e..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f | 0xfeff | 0xe0000..=0xe0fff
            );
        if !unseen {
            out.push(ch);
        } else if code <= 0xffff {
            out += &format!("\\u{code:04x}");
        } else {
            // JSON has no escape for more than 16 bits, so it takes two.
            let rest = code - 0x1_0000;
            out += &format!(
                "\\u{:04x}\\u{:04x}",
                0xd800 + (rest >> 10),
                0xdc00 + (rest & 0x3ff)
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::escape_control_chars;
    use serde_json::json;

    #[test]
    fn the_version_comes_first_and_the_line_is_one_line() {
        let line = to_line(&json!({"yards": [], "count": 0})).unwrap();
        assert_eq!(line, "{\"schema_version\":1,\"count\":0,\"yards\":[]}\n");
        assert_eq!(to_line(&json!({})).unwrap(), "{\"schema_version\":1}\n");
        let line = to_line(&json!({"text": "a\nb\r\nc\td"})).unwrap();
        assert_eq!(line.matches('\n').count(), 1, "{line:?}");
        assert!(line.ends_with("}\n"));
    }

    /// The schema crate works on what this writer gives, which is what the schemas of the
    /// commands will check. A line without the version, or with a wrong one, does not pass.
    #[test]
    fn a_schema_can_demand_the_version() {
        let schema = json!({
            "type": "object",
            "required": ["schema_version"],
            "properties": {"schema_version": {"const": SCHEMA_VERSION}},
        });
        let validator = jsonschema::validator_for(&schema).unwrap();
        let line = to_line(&json!({"yards": []})).unwrap();
        let data: Value = serde_json::from_str(&line).unwrap();
        assert!(validator.is_valid(&data));
        for bad in [
            json!({"yards": []}),
            json!({"schema_version": 2}),
            json!({"schema_version": "1"}),
        ] {
            assert!(!validator.is_valid(&bad), "{bad}");
        }
    }

    /// A text that is no UTF-8 cannot be JSON. That is an error of its own, and no "not an object".
    #[test]
    fn data_that_cannot_be_written_is_told_apart_from_data_that_is_no_object() {
        use std::os::unix::ffi::OsStrExt;
        #[derive(Serialize)]
        struct Data {
            folder: std::path::PathBuf,
        }
        let folder = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(b"/a/\xff/b"));
        let refused = to_line(&Data { folder }).unwrap_err();
        assert_eq!(refused.kind, RefusalKind::InternalError);
        assert!(
            refused
                .message
                .starts_with("The data cannot be written as JSON: "),
            "{}",
            refused.message
        );
        assert!(!refused.message.contains("one JSON object"));
        let refused = to_line(&json!(3)).unwrap_err();
        assert!(
            refused.message.contains("one JSON object"),
            "{}",
            refused.message
        );
        // The same path, as a text that was escaped, is data.
        let shown = crate::escape::escape_untrusted(b"/a/\xff/b", 100);
        assert!(to_line(&json!({ "folder": shown })).is_ok());
    }

    #[test]
    fn the_same_data_gives_the_same_line() {
        #[derive(Serialize)]
        struct Data {
            zebra: u8,
            apple: u8,
        }
        let line = to_line(&Data { zebra: 1, apple: 2 }).unwrap();
        assert_eq!(line, "{\"schema_version\":1,\"apple\":2,\"zebra\":1}\n");
    }

    #[test]
    fn what_is_no_object_or_has_its_own_version_is_refused() {
        for bad in [json!([1]), json!("text"), json!(3), json!(null)] {
            assert_eq!(
                to_line(&bad).unwrap_err().message,
                "Data for a program must be one JSON object.",
                "{bad}"
            );
        }
        assert!(to_line(&json!({"schema_version": 7})).is_err());
        assert_eq!(
            to_line(&json!([1])).unwrap_err().kind,
            RefusalKind::InternalError
        );
    }

    /// The reader gets the same text, and no line holds a character that moves a screen.
    #[test]
    fn unseen_characters_are_escaped_and_come_back_unchanged() {
        let texts = [
            "plain and ünïcode, 日本語",
            "\u{1b}[2J\u{1b}]52;c;AAAA\u{7}",
            "\u{7f}\u{80}\u{9b}\u{9f}",
            "\u{202e}gnp.exe\u{2066}\u{200b}\u{feff}\u{61c}",
            "\u{e0041}\u{e0fff}",
            "a\u{2028}b\u{2029}c",
            "quote \" and backslash \\",
        ];
        for text in texts {
            let line = to_line(&json!({ "text": text, "other": [text] })).unwrap();
            let shown = line.trim_end_matches('\n');
            assert_eq!(
                escape_control_chars(shown, false),
                shown,
                "a character is left in {shown:?}"
            );
            let back: Value = serde_json::from_str(shown).unwrap();
            assert_eq!(back["text"], text);
            assert_eq!(back["other"][0], text);
            assert_eq!(back[VERSION_FIELD], SCHEMA_VERSION);
        }
    }

    #[test]
    fn a_reader_that_has_gone_is_no_error_but_a_full_disk_is() {
        struct Broken(ErrorKind);
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(self.0.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let value = json!({"a": 1});
        assert!(write_line(&mut Broken(ErrorKind::BrokenPipe), &value).is_ok());
        let refused = write_line(&mut Broken(ErrorKind::StorageFull), &value).unwrap_err();
        assert_eq!(refused.kind, RefusalKind::OutputFailed);
        let mut out = Vec::new();
        write_line(&mut out, &value).unwrap();
        assert_eq!(out, to_line(&value).unwrap().into_bytes());
    }
}
