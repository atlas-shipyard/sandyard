use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::process::Command;

/// Append the program and its arguments after the options of `timeout`.
/// Ubuntu 26.04's `timeout` refuses non-UTF-8 arguments. In that case `env -S`
/// expands each variable as one word, unsets it and execs the program in place.
/// Only generated names go into the split string. The values are never parsed.
///
/// The first word is the program. It must be non-empty, must not start with `-`,
/// and must not hold `=`. `env` would otherwise read it as an option or as a
/// variable, even after `--`. No caller does that today, so a `debug_assert!`
/// is enough, and a release build never panics here.
///
/// Every argument before the last odd one goes into a single string of at most
/// 128 KiB, so only a short list may stand there.
pub(crate) fn program(command: &mut Command, words: &[&OsStr]) {
    let Some(last) = words.iter().rposition(|word| word.to_str().is_none()) else {
        command.args(words);
        return;
    };
    let first = words
        .first()
        .map(|word| word.as_bytes())
        .unwrap_or_default();
    debug_assert!(
        !first.is_empty() && first[0] != b'-' && !first.contains(&b'='),
        "the program must be a plain name, not an option or a variable of env"
    );
    // Leave the tail alone. A list of paths after an odd repository name can be huge.
    let (prefix, tail) = words.split_at(last + 1);
    let mut unset = String::new();
    let mut expand = String::new();
    for (i, word) in prefix.iter().enumerate() {
        // Linux allows 128 KiB per argument or variable, including the variable name.
        expand.push('"');
        for (j, bytes) in word.as_bytes().chunks(64 << 10).enumerate() {
            let name = format!("SANDYARD_ARG_{i}_{j}");
            command.env(&name, OsStr::from_bytes(bytes));
            unset.push_str(&format!("-u {name} "));
            expand.push_str(&format!("${{{name}}}"));
        }
        expand.push_str("\" ");
    }
    command
        .args(["/usr/bin/env", "-S"])
        .arg(unset + "-- " + &expand)
        .args(tail);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `env -S` must see `--` before the program, so a first word cannot become an option.
    #[test]
    fn env_is_told_where_the_program_begins() {
        let mut command = Command::new("/usr/bin/timeout");
        let odd = OsStr::from_bytes(b"\xff");
        program(&mut command, &[OsStr::new("/usr/bin/true"), odd]);
        let split = command
            .get_args()
            .find_map(|arg| arg.to_str().filter(|text| text.contains("SANDYARD_ARG")))
            .unwrap();
        assert!(split.contains(" -- "), "{split}");
        assert!(
            split.find(" -- ").unwrap() < split.find("${SANDYARD_ARG_0_0}").unwrap(),
            "{split}"
        );
    }
}
