//! The commands that Sandyard's messages name. The owner copies them, so each one must mean the yard
//! that the message is about.

use std::cell::RefCell;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::escape::shell_name;
use crate::types::{PresetKind, YardId};

/// What such a command needs apart from its own words.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    /// The folder that the owner has given with `--project`, as a word for the shell.
    project: Option<String>,
    /// Only when the project has several yards.
    yard: Option<YardId>,
    /// The agent that the yard was made for. Another one would get a yard of its own.
    #[serde(default)]
    agent: Option<PresetKind>,
}

thread_local! {
    static PLACE: RefCell<Place> = RefCell::default();
}

/// For another process or thread, which takes it with [`set`].
pub(crate) fn place() -> Place {
    PLACE.with_borrow(Place::clone)
}

pub(crate) fn set(place: Place) {
    PLACE.set(place);
}

/// The whole path, because the owner may copy the command in another folder.
pub(crate) fn set_project(project: Option<&Path>) {
    let whole = |path: &Path| std::path::absolute(path).unwrap_or(path.to_owned());
    let word = project.map(|path| shell_name(whole(path).as_os_str().as_encoded_bytes()));
    PLACE.with_borrow_mut(|place| place.project = word);
}

pub(crate) fn set_yard(yard: Option<YardId>) {
    PLACE.with_borrow_mut(|place| place.yard = yard);
}

pub(crate) fn set_agent(agent: Option<PresetKind>) {
    PLACE.with_borrow_mut(|place| place.agent = agent);
}

/// This command for the yard of the message.
pub(crate) fn here(command: &str) -> String {
    with(command, &place())
}

/// The same, always with the name of the yard. For what ends or deletes something: the project can
/// have another yard by the time the owner copies it.
pub(crate) fn here_for(command: &str, yard: &YardId) -> String {
    let yard = Some(yard.clone());
    with(command, &Place { yard, ..place() })
}

/// The same for a command that chooses the yard itself.
pub(crate) fn in_project(command: &str) -> String {
    with(
        command,
        &Place {
            yard: None,
            ..place()
        },
    )
}

/// The same for the folder of another worktree, to which the message sends the owner.
pub(crate) fn in_that_folder(command: &str) -> String {
    with(
        command,
        &Place {
            project: None,
            ..place()
        },
    )
}

/// The next step when a yard does not run. `sandyard run` alone starts nothing, and only the owner
/// knows the whole command. A yard without an agent of its own has no example: any other command
/// would make a second yard.
pub(crate) fn start_again() -> String {
    let again = "Start the yard again with the same `sandyard run` command as before";
    match place().agent {
        Some(agent) => {
            let run = here(&format!("sandyard run {}", agent.as_str()));
            format!("{again}, for example `{run}`.")
        }
        None => format!("{again}."),
    }
}

/// No yard has been started in this folder yet, so there is no earlier command to repeat.
pub(crate) fn start_first() -> String {
    format!(
        "Start a yard in this folder first, for example with `{}` or `{} -- COMMAND`. That makes the copy.",
        here("sandyard run claude"),
        here("sandyard run")
    )
}

/// Runs `text`, whose commands are about this place, and puts the place of the thread back.
pub(crate) fn in_place<T>(other: Place, text: impl FnOnce() -> T) -> T {
    struct Back(Place);
    impl Drop for Back {
        fn drop(&mut self) {
            set(std::mem::take(&mut self.0));
        }
    }
    let _back = Back(PLACE.replace(other));
    text()
}

fn with(command: &str, place: &Place) -> String {
    let mut text = command.to_owned();
    if let Some(project) = &place.project {
        text += &format!(" --project {project}");
    }
    if let Some(yard) = &place.yard {
        text += &format!(" {}", yard_option(yard));
    }
    text
}

/// `--yard` with the name, as a command takes it. A name that begins with a dash would be taken for
/// an option, unless it follows `=`.
pub(crate) fn yard_option(yard: &YardId) -> String {
    let between = match yard.as_str().starts_with('-') {
        true => '=',
        false => ' ',
    };
    format!("--yard{between}{yard}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_names_only_what_it_needs() {
        assert_eq!(here("sandyard diff"), "sandyard diff");
        set_project(Some(Path::new("/my shop/it's")));
        assert_eq!(
            here("sandyard diff"),
            r"sandyard diff --project '/my shop/it'\''s'"
        );
        set_project(Some(Path::new("shop")));
        let here_is = std::env::current_dir().unwrap().join("shop");
        let yard = YardId::new("yard-2").unwrap();
        set_yard(Some(yard.clone()));
        let project = shell_name(here_is.as_os_str().as_encoded_bytes());
        assert_eq!(
            here("sandyard land"),
            format!("sandyard land --project {project} --yard yard-2")
        );
        assert_eq!(
            in_project("sandyard run"),
            format!("sandyard run --project {project}")
        );
        assert_eq!(
            in_that_folder("sandyard diff"),
            "sandyard diff --yard yard-2"
        );
        assert!(start_again().ends_with(" as before."), "{}", start_again());
        set_agent(Some(PresetKind::Codex));
        let again = format!("`sandyard run codex --project {project} --yard yard-2`.");
        assert!(start_again().ends_with(&again), "{}", start_again());
        assert!(
            start_first().ends_with(&format!(
                "`sandyard run claude --project {project} --yard yard-2` or `sandyard run --project {project} --yard yard-2 -- COMMAND`. That makes the copy."
            )),
            "{}",
            start_first()
        );
        let inner = in_place(Place::default(), || here("sandyard diff"));
        assert_eq!(inner, "sandyard diff");
        assert!(
            start_again().ends_with(&again),
            "the place did not come back"
        );
        set(Place::default());
        assert_eq!(
            here_for("sandyard stop", &yard),
            "sandyard stop --yard yard-2"
        );
    }
}
