//! Talks with `second_reader.py`: it sends requests, gets what our check makes of them, and judges.
//!
//! To us: a byte for the pair (its place in `PAIRS`), four for the length, and the request. Back: a
//! byte (1 is passed), four for the length, and the new text or the refusal.

use std::io::{BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use sandyard::model::tables::PAIRS;

use crate::made::check_all;

/// Runs the second reader with these words, and returns its count. Panics if it found a fault.
pub fn judge(words: &[&str]) -> String {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/model_request/second_reader.py");
    let mut child = Command::new("/usr/bin/python3")
        .arg("-I")
        .arg(script)
        .args(words)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut answers = child.stdin.take().unwrap();
    let mut requests = BufReader::new(child.stdout.take().unwrap());
    let mut start = [0; 5];
    while requests.read_exact(&mut start).is_ok() {
        let size = u32::from_be_bytes(start[1..].try_into().unwrap());
        let mut request = vec![0; size as usize];
        requests.read_exact(&mut request).unwrap();
        let pair = &PAIRS[usize::from(start[0])];
        let (passed, text) = match check_all(&request, pair) {
            Ok(text) => (1, text.into_bytes()),
            Err(refused) => {
                let (code, place) = (refused.code.as_str(), refused.place);
                let pictures = if refused.pictures { " pictures" } else { "" };
                let place = format!("{code} | {} | {}{pictures}", place.shape, place.field);
                (0, place.into_bytes())
            }
        };
        let size = u32::try_from(text.len()).unwrap().to_be_bytes();
        // If it has ended, its exit code says why.
        if answers
            .write_all(&[&[passed], &size[..], &text].concat())
            .is_err()
        {
            break;
        }
    }
    drop(answers);
    let end = child.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&end.stderr).into_owned();
    assert!(end.status.success(), "{} {said}", end.status);
    said
}
