//! Single escaping function for every untrusted string coming out of a yard.

/// Makes a name or a message safe to show in a terminal, in a log and between double quotes.
///
/// The input is bytes, because the name of a file can be anything but a zero byte. Ordinary
/// letters of every language stay as they are. Visible as an escape become: control codes and
/// line breaks (`\n`, `\x1b`), bytes that are not UTF-8 (`\xff`), and characters that are
/// invisible, change the direction of the text or look like a space (`\u{202e}`).
///
/// A backslash becomes `\\` and a double quote `\"`. So two different inputs never give the same
/// text, unless both were shortened. After `max_chars` characters the text ends with a mark like
/// `\…(12 more bytes)`, which no input can produce. The mark itself is not counted.
pub fn escape_untrusted(input: &[u8], max_chars: usize) -> String {
    escape_bytes(input, max_chars, true)
}

/// Use [`escape_untrusted`] for a name as it is on disk. Use this when that function already
/// wrote the text: a backslash and a double quote stay as they are.
pub fn escape_already_escaped(input: &str, max_chars: usize) -> String {
    escape_bytes(input.as_bytes(), max_chars, false)
}

fn escape_bytes(input: &[u8], max_chars: usize, escape_quotes: bool) -> String {
    let mut out = String::new();
    let (mut used, mut done) = (0, 0);
    for chunk in input.utf8_chunks() {
        let letters = chunk
            .valid()
            .chars()
            .map(|c| (c.len_utf8(), escape_char(c, escape_quotes)));
        let broken = chunk.invalid().iter().map(|b| (1, format!("\\x{b:02x}")));
        for (bytes, shown) in letters.chain(broken) {
            used += shown.chars().count();
            if used > max_chars {
                return format!("{out}\\…({} more bytes)", input.len() - done);
            }
            out += &shown;
            done += bytes;
        }
    }
    out
}

/// A word for the owner's shell. Names of branches and folders can hold signs that mean something to
/// it. A word that would steer the terminal, or that holds something unseen, has the quotes of Bash
/// and Zsh for that, so the owner sees it and the shell still gets it as it is.
///
/// Never give it a text that is already escaped or shortened: the shell would get that text.
pub fn shell_word(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./=:@".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        word.into()
    } else if word.chars().any(|c| c != ' ' && is_unseen(c)) {
        dollar_quoted(word.as_bytes())
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// The same for a name that can hold anything. One that is no text has the quotes of Bash and Zsh.
pub fn shell_name(name: &[u8]) -> String {
    match std::str::from_utf8(name) {
        Ok(word) => shell_word(word),
        _ => dollar_quoted(name),
    }
}

/// Whether a screen shows every letter of this name, so that it is the name that a reader takes it for.
/// A space in it is no hindrance.
pub(crate) fn is_plain_name(name: &[u8]) -> bool {
    std::str::from_utf8(name).is_ok_and(|name| !name.chars().any(|c| c != ' ' && is_unseen(c)))
}

/// Dash does not know these quotes, and `\'` would end them there. With `\x27` it gets another word,
/// but one word, and nothing in it becomes a command.
fn dollar_quoted(name: &[u8]) -> String {
    let inside = name.escape_ascii().to_string().replace("\\'", "\\x27");
    format!("$'{inside}'")
}

fn escape_char(c: char, escape_quotes: bool) -> String {
    match c {
        '\\' if escape_quotes => "\\\\".into(),
        '"' if escape_quotes => "\\\"".into(),
        '\n' => "\\n".into(),
        '\r' => "\\r".into(),
        '\t' => "\\t".into(),
        _ if c.is_ascii_control() => format!("\\x{:02x}", c as u32),
        _ if c != ' ' && is_unseen(c) => format!("\\u{{{:x}}}", c as u32),
        _ => c.into(),
    }
}

/// Characters that a reader cannot see, or that move other text: Unicode's lists
/// "Default_Ignorable_Code_Point" and "White_Space", and a few more that show nothing.
fn is_unseen(c: char) -> bool {
    c.is_control()
        || c.is_whitespace()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{70f}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{fffe}'..='\u{ffff}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn shown(input: impl AsRef<[u8]>) -> String {
        escape_untrusted(input.as_ref(), 1000)
    }

    #[test]
    fn a_shell_gets_every_name_as_it_is() {
        for name in [
            &b"a-b/c.d"[..],
            b"it's; $(x) `y` \\",
            b"two\nlines\x1b[2J\x07",
            b"broken\xff'\\x41",
            "turned\u{202e}".as_bytes(),
            b"",
        ] {
            let word = shell_name(name);
            assert!(!word.chars().any(char::is_control), "{word}");
            assert!(!word.contains('\u{202e}'), "{word}");
            let echo = ["-c", &format!("printf %s {word}")];
            let said = std::process::Command::new("bash").args(echo).output();
            assert_eq!(said.unwrap().stdout, name, "{word}");
        }
    }

    #[test]
    fn a_name_is_plain_only_if_everything_in_it_is_seen() {
        for name in ["/home/you/.local/bin", "/a b/it's \"q\" \\", "/Grüße 漢字"] {
            assert!(is_plain_name(name.as_bytes()), "{name}");
        }
        for name in [
            "/a\nb",
            "/a\tb",
            "/\x1b[2J",
            "/a\u{202e}b",
            "/a\u{200b}b",
            "/a\u{a0}b",
        ] {
            assert!(!is_plain_name(name.as_bytes()), "{name:?}");
        }
        assert!(!is_plain_name(b"/a\xffb"));
    }

    #[test]
    fn a_word_for_the_shell_neither_steers_the_terminal_nor_hides_anything() {
        let _guard = crate::yards::FORK_GUARD.read().unwrap();
        for (word, expected) in [
            ("a-b/c.d", "a-b/c.d"),
            ("", "''"),
            ("it's; $(x) `y` \\ \"z\"", r#"'it'\''s; $(x) `y` \ "z"'"#),
            ("Grüße 漢字", "'Grüße 漢字'"),
            ("two\nlines\r\t", r"$'two\nlines\r\t'"),
            ("\x1b]52;c;QQ==\x07'", r"$'\x1b]52;c;QQ==\x07\x27'"),
            // A letter that could belong to the escape before it.
            ("\x1bcafe", r"$'\x1bcafe'"),
            ("\u{9b}6n", r"$'\xc2\x9b6n'"),
            ("turned\u{202e}", r"$'turned\xe2\x80\xae'"),
            ("no\u{200b}width", r"$'no\xe2\x80\x8bwidth'"),
        ] {
            let shown = shell_word(word);
            assert_eq!(shown, expected);
            let echo = ["-c", &format!("printf %s {shown}")];
            let said = std::process::Command::new("bash").args(echo).output();
            assert_eq!(said.unwrap().stdout, word.as_bytes(), "{shown}");
        }
        // Dash does not get the same word, but one word and no command.
        let shown = shell_word("\x1b'; echo ran; #'");
        let count = ["-c", &format!("set -- {shown}; echo $#")];
        let said = std::process::Command::new("dash").args(count).output();
        assert_eq!(said.unwrap().stdout, b"1\n", "{shown}");
        // Plain quotes, which every shell knows, are enough for these.
        assert_eq!(shell_name(b"a \\ \"b\""), r#"'a \ "b"'"#);
    }

    #[test]
    fn letters_of_every_language_stay() {
        for text in [
            "src/main.rs",
            "a b 'c' $(d) `e` *",
            "Grüße",
            "cafe\u{301}",
            "Привет",
            "漢字かな",
            "한글",
            "العربية",
            "עברית",
            "हिन्दी",
            "ไทย",
            "😀",
        ] {
            assert_eq!(shown(text), text);
        }
    }

    #[test]
    fn what_cannot_be_seen_becomes_visible() {
        for (input, expected) in [
            (&b"a\nb\tc\rd"[..], r"a\nb\tc\rd"),
            (b"\x1b[2J\x07\x7f\0", r"\x1b[2J\x07\x7f\x00"),
            (b"\xff\xc3(\xe2\x82", r"\xff\xc3(\xe2\x82"),
            (b"say \"hi\"", r#"say \"hi\""#),
        ] {
            assert_eq!(shown(input), expected);
        }
        for c in [
            '\u{85}',    // a line break above ASCII
            '\u{9b}',    // a control code that terminals can take for ESC [
            '\u{202e}',  // writes the rest from right to left
            '\u{2066}',  // the same for a part
            '\u{200b}',  // a space without width
            '\u{200d}',  // joins
            '\u{feff}',  // byte order mark
            '\u{ad}',    // a hyphen that is not shown
            '\u{a0}',    // looks like a space
            '\u{2028}',  // line
            '\u{3164}',  // a Korean letter that shows nothing
            '\u{2800}',  // Braille without dots
            '\u{fe0f}',  // changes the letter before it
            '\u{e0041}', // a hidden copy of the letter A
            '\u{e0100}', // can carry hidden bytes
        ] {
            assert_eq!(
                shown(format!("a{c}b")),
                format!("a\\u{{{:x}}}b", c as u32),
                "{:x}",
                c as u32
            );
        }
    }

    #[test]
    fn different_names_never_look_the_same() {
        // Every name of up to five of these parts. Each one could be taken for another's escape.
        let parts: [&[u8]; 9] = [
            b"\\",
            b"n",
            b"\n",
            b"x",
            b"ff",
            b"\xff",
            "\u{202e}".as_bytes(),
            b"u{202e}",
            b"\"",
        ];
        let mut seen = HashMap::new();
        let mut names: Vec<Vec<u8>> = vec![vec![]];
        for _ in 0..5 {
            names = names
                .iter()
                .flat_map(|name| parts.map(|part| [name, part].concat()))
                .collect();
            for name in &names {
                if let Some(other) = seen.insert(shown(name), name.clone()) {
                    assert_eq!(&other, name, "both are shown as {}", shown(name));
                }
            }
        }
    }

    #[test]
    fn long_values_end_with_a_mark() {
        assert_eq!(escape_untrusted(b"abcd", 4), "abcd");
        assert_eq!(escape_untrusted(b"abcde", 4), r"abcd\…(1 more bytes)");
        // An escape is never cut in two, and the mark counts bytes of the input.
        assert_eq!(escape_untrusted(b"abc\x1b!", 5), r"abc\…(2 more bytes)");
        assert_eq!(
            escape_untrusted("ab漢".as_bytes(), 2),
            r"ab\…(3 more bytes)"
        );
        // A name that contains the mark looks different.
        assert_eq!(shown(r"a\…(1 more bytes)"), r"a\\…(1 more bytes)");
        let huge = vec![b'\n'; 10 << 20];
        assert!(escape_untrusted(&huge, 100).len() < 150);
    }

    #[test]
    fn already_escaped_text_keeps_its_backslash_and_quote() {
        assert_eq!(escape_already_escaped(r"\xff", 100), r"\xff");
        assert_eq!(escape_untrusted(br"\xff", 100), r"\\xff");
        assert_eq!(escape_already_escaped(r#"say "hi""#, 100), r#"say "hi""#);
        assert_eq!(escape_untrusted(br#"say "hi""#, 100), r#"say \"hi\""#);
        for c in [
            '\u{200d}', '\u{2800}', '\u{a0}', '\u{ad}', '\u{3164}', '\u{fe0f}', '\n', '\u{1b}',
            '\u{202e}',
        ] {
            let raw = format!("a{c}b");
            assert_eq!(
                escape_already_escaped(&raw, 100),
                escape_untrusted(raw.as_bytes(), 100),
                "{:x}",
                c as u32
            );
        }
        let raw = "\u{1b}".repeat(120);
        let shown = escape_already_escaped(&raw, 200);
        let body = shown.split("\\…(").next().unwrap();
        assert!(body.chars().count() <= 200, "{shown}");
        assert!(shown.contains("\\…("), "{shown}");
        assert_eq!(shown, escape_untrusted(raw.as_bytes(), 200));
    }
}
