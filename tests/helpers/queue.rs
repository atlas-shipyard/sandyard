//! The queue of the offline commands of all yards, in which a neighbour can make a command wait.

/// Only this constant has the words for the tests. tests/offline_queue.rs and tests/prove.rs see that
/// the program says exactly this.
pub const WAIT_MESSAGE: &str =
    "Sandyard is waiting for another offline command to finish; Ctrl-C ends this wait.";

/// What a command has said on the error output, without the line about its wait for a place. Another
/// test that runs at the same time decides whether it comes. A command says it at most once, so a
/// second one stays, and so does a line that only contains these words.
pub fn without_wait(err: impl AsRef<[u8]>) -> String {
    let err = std::str::from_utf8(err.as_ref()).unwrap();
    let line = format!("{WAIT_MESSAGE}\n");
    let mut lines: Vec<&str> = err.split_inclusive('\n').collect();
    if let Some(at) = lines.iter().position(|one| *one == line) {
        lines.remove(at);
    }
    lines.concat()
}
