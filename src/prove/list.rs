//! The list of promises. There is only one, `tests/release/promises.tsv`, and the program contains
//! that file itself. Here stands only why `prove` does not try some of them. A promise that nobody
//! names here still appears, so the list can never become shorter in silence.

use super::attempts_server::NO_PLAIN_HTTP;

/// The file has columns that only the release tests need, such as the names of the tests.
const LIST: &str = include_str!("../../tests/release/promises.tsv");

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Promise {
    pub name: &'static str,
    pub group: &'static str,
    /// For a promise what we promise, and for a limit what we do not claim.
    pub sentence: &'static str,
    pub is_claimed: bool,
}

/// All lines of the list, in its order.
pub(super) fn all() -> Vec<Promise> {
    let mut lines = LIST
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split('\t').collect::<Vec<_>>());
    let head = lines.next().unwrap_or_default();
    let column = |name: &str| head.iter().position(|h| *h == name);
    let columns = ["name", "group", "promise", "result"].map(column);
    lines
        .map(|line| {
            // A test reads the whole list, so a line without these columns cannot be released.
            let [name, group, sentence, result] =
                columns.map(|at| at.and_then(|at| line.get(at)).copied().unwrap_or("?"));
            Promise {
                name,
                group,
                sentence,
                is_claimed: result != "not claimed",
            }
        })
        .collect()
}

/// The groups in the order in which they first appear.
pub(super) fn groups(list: &[Promise]) -> Vec<&'static str> {
    let mut groups = Vec::new();
    for promise in list {
        if !groups.contains(&promise.group) {
            groups.push(promise.group);
        }
    }
    groups
}

/// Why an attempt is not possible here, and the promises for which that is so.
const NOT_POSSIBLE: [(&str, &[&str]); 8] = [
    (
        "Only a test build of Sandyard can try this, because it needs a stand-in for the server.",
        &[
            "api-keys",
            "key-servers",
            "key-removal",
            "github-push",
            "pull-requests",
            "push-off",
        ],
    ),
    (
        "There is no complete test for this yet.",
        &[
            "new-mounts",
            "other-sockets",
            "publish-from-inside",
            "uncommitted-files",
            "own-changes",
            "unlanded-work",
            "steps-on-the-host",
            "time-asleep",
            "windows",
            "replaced-project",
            "taken-back-landing",
            "changed-branch",
            "undo-keeps-work",
        ],
    ),
    (
        "This needs a server on the internet, and this command connects to none. With `sandyard \
         prove --server NAME` it uses the one that you name.",
        &["listed-servers", "name-lookup", "plain-http", "deny"],
    ),
    (
        "This needs a server on the internet that is made for it, and there is none.",
        &["private-networks", "agent-work"],
    ),
    (
        "The attempt would fill the memory or the disk of this computer.",
        &["all-yards-together", "guaranteed-memory", "disk-and-tmp"],
    ),
    (
        "The attempt would take a protection of this computer away.",
        &["all-protections"],
    ),
    (
        "This needs a server on the internet and a second user.",
        &["change-rules"],
    ),
    (
        "This is about `sandyard prove` itself, and it cannot be its own witness.",
        &["prove-answers", "prove-leftovers"],
    ),
];

/// Why there is no attempt for this promise.
pub(super) fn why_not(name: &str) -> &'static str {
    NOT_POSSIBLE
        .iter()
        .find(|(_, names)| names.contains(&name))
        .map_or(
            "This version of Sandyard has no attempt for this yet.",
            |(why, _)| why,
        )
}

/// Whether this reason for "not tested" is no fault of this computer.
pub(super) fn is_no_fault(name: &str, reason: &str) -> bool {
    reason == why_not(name) || reason == NO_PLAIN_HTTP
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prove::attempts;
    use std::collections::BTreeSet;

    #[test]
    fn the_program_has_each_line_of_the_list_once() {
        let list = all();
        let lines = LIST
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty());
        assert_eq!(list.len(), lines.count() - 1);
        let names: BTreeSet<_> = list.iter().map(|p| p.name).collect();
        assert_eq!(names.len(), list.len());
        for promise in &list {
            let Promise {
                name,
                group,
                sentence,
                ..
            } = promise;
            assert!(![*name, *group, *sentence].contains(&"?"), "{promise:?}");
            assert!(sentence.ends_with('.'), "{promise:?}");
        }
        assert!(list.iter().filter(|p| p.is_claimed).count() >= 50);
        assert!(list.iter().filter(|p| !p.is_claimed).count() >= 18);
    }

    /// A wrong name here would give a promise the wrong reason, and nobody would notice.
    #[test]
    fn each_reason_and_each_attempt_is_about_a_promise() {
        let list = all();
        let mut seen = BTreeSet::new();
        let reasons = NOT_POSSIBLE.iter().flat_map(|(_, names)| *names);
        for name in reasons.chain(attempts::all().iter().map(|a| &a.name)) {
            let promise = list.iter().find(|p| p.name == *name);
            assert!(promise.is_some_and(|p| p.is_claimed), "{name}");
            assert!(seen.insert(name), "{name} is there twice");
        }
    }
}
