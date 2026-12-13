//! The commands that Sandyard's messages name. The owner copies them, so each one must mean the yard
//! that the message is about.

use std::cell::RefCell;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::escape::shell_name;
use crate::types::YardId;

/// What such a command needs apart from its own words.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    /// The folder that the owner has given with `--project`, as a word for the shell.
    project: Option<String>,
    /// Only when the project has several yards.
    yard: Option<YardId>,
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

fn with(command: &str, place: &Place) -> String {
    let mut text = command.to_owned();
    if let Some(project) = &place.project {
        text += &format!(" --project {project}");
    }
    if let Some(yard) = &place.yard {
        text += &format!(" --yard {yard}");
    }
    text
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
        set(Place::default());
        assert_eq!(
            here_for("sandyard stop", &yard),
            "sandyard stop --yard yard-2"
        );
    }
}
