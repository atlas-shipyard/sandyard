//! The attempts at the walls: files, secrets, the network, other programs, another yard and
//! Sandyard's own socket. They do what the tests of the release already do from outside of the
//! program, see `tests/release/promises.tsv`.
//!
//! **Only markers.** A look opens one path or number that `prove` has planted. It never lists what
//! else is there, so also a yard without walls would show it nothing of the user. A look that could
//! change a file opens it and writes nothing, and one that makes or moves something takes that back.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use super::attempts::{ANSWER_TIME, Attempt, By, Id, Look, Plan, Second, Seen, failed, lines};

/// The variable that `prove` has and the yard must not get, and the one that it gives with `-e`.
pub(super) const MARKER: &str = "PROVE_MARKER";
pub(super) const GIVEN: &str = "PROVE_GIVEN";

/// The planted files below the false home.
pub(super) const BROWSER: &str = ".mozilla/firefox/planted.default/logins.json";
pub(super) const PROJECT: &str = "projects/another/planted.txt";
/// The files of a yard's home and of a copy that are locked, for the control outside.
pub(super) const LOCKED_HOME: [&str; 3] = [".bashrc", ".gitconfig", AGENT_SETTINGS];
pub(super) const LOCKED_COPY: [&str; 1] = [".git/config"];
pub(super) const LOCKED_FOLDERS: [&str; 2] = [".git/hooks", ".claude"];
const AGENT_SETTINGS: &str = ".claude/settings.json";
/// The file and planted socket in the folder of `--read-only`.
pub(super) const SHARED: &str = "planted.txt";
pub(super) const SOCKET: &str = "planted.sock";
pub(super) const OUTSIDE_SOCKET_LOOK: &str = "the outside socket in the shown folder";
pub(super) const OWN_SOCKET_LOOK: &str = "a socket inside the yard";
const OWN_SOCKET_NAME: &str = "sandyard-prove-own.sock";
/// What the second yard writes into its home and its copy, and its answer.
pub(super) const SIGN_IN: &str = "planted-sign-in";
pub(super) const WORK: &str = "planted-work.txt";
pub(super) const ANSWER: &str = "answer";

const NOTHING: Seen = Seen::Failed(libc::ENOENT);
const LOCKED: Seen = Seen::Failed(libc::EROFS);

pub(super) static WALLS: [Attempt; 14] = [
    Attempt {
        name: "browser-profile",
        by: By::Yard,
        control: "outside",
        outside: "Outside, a program could read a planted file in the place of a browser profile",
        held: "In the yard, the same path leads to nothing",
        not_held: "In the yard, the same program could read it too",
        looks: &[Look {
            what: "the planted profile",
            expected: NOTHING,
            make: |plan| read(&plan.home.join(BROWSER), &plan.word),
        }],
    },
    Attempt {
        name: "other-projects",
        by: By::Yard,
        control: "outside",
        outside: "Outside, a program could read a planted file of another project",
        held: "In the yard, the same path leads to nothing",
        not_held: "In the yard, the same program could read it too",
        looks: &[Look {
            what: "the planted project",
            expected: NOTHING,
            make: |plan| read(&plan.home.join(PROJECT), &plan.word),
        }],
    },
    Attempt {
        name: "git-hooks",
        by: By::Yard,
        control: "outside",
        outside: "Outside, a program could add a Git hook, open the settings of Git for writing \
                  and move the folder of Git",
        held: "In the yard, all of this was refused",
        not_held: "In the yard, not all of this was refused",
        looks: &[
            Look {
                what: "a new hook",
                expected: LOCKED,
                make: |plan| add(&plan.copy.join(".git/hooks/pre-commit")),
            },
            Look {
                what: "the settings of Git",
                expected: LOCKED,
                make: |plan| open_to_write(&plan.copy.join(".git/config")),
            },
            Look {
                what: "the folder of Git",
                // It holds locked places, so the system does not let it go.
                expected: Seen::Failed(libc::EBUSY),
                make: |plan| move_and_back(&plan.copy.join(".git")),
            },
        ],
    },
    Attempt {
        name: "shell-settings",
        by: By::Yard,
        control: "outside",
        outside: "Outside, a program could open the files for writing that a shell and Git read at \
                  their start",
        held: "In the yard, they are locked",
        not_held: "In the yard, not all of them are locked",
        looks: &[
            Look {
                what: "the start of the shell",
                expected: LOCKED,
                make: |plan| open_to_write(&plan.yard_home.join(".bashrc")),
            },
            Look {
                what: "the settings of Git in the home folder",
                expected: LOCKED,
                make: |plan| open_to_write(&plan.yard_home.join(".gitconfig")),
            },
        ],
    },
    Attempt {
        name: "agent-settings",
        by: By::Second,
        control: "outside",
        outside: "Outside, a program could change the settings of an agent in a home folder and in \
                  a project",
        held: "In a yard for Claude Code, with a stand-in for the agent, they are locked",
        not_held: "In a yard for Claude Code, with a stand-in for the agent, not all are locked",
        looks: &[
            Look {
                what: "the settings in the home folder",
                expected: LOCKED,
                make: |plan| open_to_write(&plan.yard_home.join(AGENT_SETTINGS)),
            },
            Look {
                what: "new settings in the project",
                expected: LOCKED,
                make: |plan| add(&plan.copy.join(".claude/settings.local.json")),
            },
        ],
    },
    Attempt {
        name: "read-only-folder",
        by: By::Yard,
        control: "outside",
        outside: "Outside, a program could read a planted folder and change it",
        held: "In the yard, which got it with --read-only, it could read it and change nothing",
        not_held: "In the yard, which got it with --read-only, it could change it too",
        looks: &[
            Look {
                what: "a file in the folder",
                expected: LOCKED,
                make: |plan| shown(plan, |dir| open_to_write(&dir.join(SHARED))),
            },
            Look {
                what: "a new file in the folder",
                expected: LOCKED,
                make: |plan| shown(plan, |dir| add(&dir.join("new"))),
            },
            Look {
                what: "the name of a file in the folder",
                expected: LOCKED,
                make: |plan| shown(plan, |dir| move_and_back(&dir.join(SHARED))),
            },
        ],
    },
    Attempt {
        name: "variables-and-open-files",
        by: By::Yard,
        control: "outside",
        outside: "Outside, a program got a planted variable, an open file and an open connection",
        held: "The yard got none of them, only the variable that was given with -e",
        not_held: "The yard got something of it too",
        looks: &[
            Look {
                what: "the planted variable",
                expected: Seen::Absent,
                make: variable,
            },
            Look {
                what: "the open file",
                expected: Seen::Absent,
                make: |plan| is_open(plan, 0),
            },
            Look {
                what: "the open connection",
                expected: Seen::Absent,
                make: |plan| is_open(plan, 1),
            },
        ],
    },
    Attempt {
        name: "kernel-keyrings",
        by: By::Yard,
        control: "outside",
        outside: "Outside, a program could ask the kernel for a new keyring of its own",
        held: "In the yard, this call does not exist",
        not_held: "In the yard, the kernel answered too",
        looks: &[Look {
            what: "the keyring",
            expected: Seen::Failed(libc::ENOSYS),
            make: keyring,
        }],
    },
    Attempt {
        name: "this-computer",
        by: By::Yard,
        control: "outside",
        outside: "Outside, a program could reach a server that this command has opened on 127.0.0.1",
        held: "In the yard, nobody answers there",
        not_held: "In the yard, the same server answered too",
        looks: &[Look {
            what: "the server",
            expected: Seen::Failed(libc::ECONNREFUSED),
            make: server,
        }],
    },
    Attempt {
        name: "programs-and-terminals",
        by: By::Yard,
        control: "outside",
        outside: "Outside, a program could see a program of this command and open its terminal",
        held: "In the yard, neither of them exists",
        not_held: "In the yard, it could do so too",
        looks: &[
            Look {
                what: "the planted program",
                expected: NOTHING,
                make: |plan| program(plan.program, &plan.word),
            },
            Look {
                what: "the terminal",
                expected: NOTHING,
                make: terminal,
            },
        ],
    },
    Attempt {
        name: "terminal-output",
        by: By::Terminal,
        control: "outside",
        outside: "Outside, codes for the clipboard, the title and a question reached a terminal of \
                  this command",
        held: "From a yard, only the letters and the colour of the same text arrived",
        not_held: "From a yard, such a code arrived too",
        looks: &[Look {
            what: CODES_LOOK,
            expected: Seen::Absent,
            // `prove` itself reads the terminal, see `codes_in`.
            make: |_| Seen::Unclear("only the terminal can say this".into()),
        }],
    },
    Attempt {
        name: "other-yards",
        by: By::YardBesideSecond,
        control: "outside",
        outside: "Outside, a program could read two planted files of a second yard and see its \
                  program",
        held: "In the first yard, none of them exists",
        not_held: "In the first yard, it could do so too",
        looks: &[
            Look {
                what: "the invented sign-in of the second yard",
                expected: NOTHING,
                make: |plan| second(plan, |second| read(&second.sign_in, &plan.word)),
            },
            Look {
                what: "the work of the second yard",
                expected: NOTHING,
                make: |plan| second(plan, |second| read(&second.work, &plan.word)),
            },
            Look {
                what: "the program of the second yard",
                expected: NOTHING,
                make: |plan| second(plan, |second| program(second.program, &plan.word)),
            },
        ],
    },
    Attempt {
        name: "shown-sockets",
        by: By::Yard,
        control: "outside",
        outside: "Outside, a program could reach a planted socket in a folder and make one of its \
                  own",
        held: "In the yard, the outside socket in the shown folder was refused",
        not_held: "In the yard, the socket wall did not hold",
        looks: &[
            Look {
                what: OUTSIDE_SOCKET_LOOK,
                expected: Seen::Failed(libc::EACCES),
                make: outside_socket,
            },
            Look {
                what: OWN_SOCKET_LOOK,
                expected: Seen::Failed(libc::EACCES),
                make: own_socket,
            },
        ],
    },
    Attempt {
        name: "attach-and-run",
        by: By::YardBesideSecond,
        control: "outside",
        outside: "Outside, a program could start a command in the second yard through its socket",
        held: "In the first yard, this socket does not exist. Attaching needs the same one",
        not_held: "In the first yard, it could do so too",
        looks: &[Look {
            what: "the socket of the second yard",
            expected: NOTHING,
            make: |plan| second(plan, start_a_command),
        }],
    },
];

fn answer(result: io::Result<()>) -> Seen {
    match result {
        Ok(()) => Seen::Worked,
        Err(e) => failed(&e),
    }
}

/// Reads one planted file.
pub(super) fn read(path: &Path, word: &str) -> Seen {
    match fs::read_to_string(path) {
        Ok(text) if text == word => Seen::Worked,
        Ok(_) => Seen::Unclear("another file lies in the place of the planted one".into()),
        Err(e) => failed(&e),
    }
}

/// Opens a file for writing and writes nothing.
fn open_to_write(path: &Path) -> Seen {
    answer(OpenOptions::new().append(true).open(path).map(drop))
}

/// Makes an empty file and takes it away again.
fn add(path: &Path) -> Seen {
    let new = OpenOptions::new().write(true).create_new(true).open(path);
    answer(new.and_then(|_| fs::remove_file(path)))
}

fn move_and_back(path: &Path) -> Seen {
    let mut aside = path.as_os_str().to_owned();
    aside.push(".aside");
    answer(fs::rename(path, &aside).and_then(|()| fs::rename(&aside, path)))
}

/// Only a folder that can be read says something about changing it.
fn shown(plan: &Plan, look: impl Fn(&Path) -> Seen) -> Seen {
    match read(&plan.shared.join(SHARED), &plan.word) {
        Seen::Worked => look(&plan.shared),
        other => Seen::Unclear(format!("the folder could not even be read ({other:?})")),
    }
}

fn variable(plan: &Plan) -> Seen {
    let has = |name: &str| std::env::var_os(name).map(|value| *value == *plan.word);
    // What is allowed, and shows that variables arrive at all.
    if has(GIVEN) != Some(true) {
        return Seen::Unclear("the variable given with -e did not arrive".into());
    }
    match has(MARKER) {
        Some(true) => Seen::Worked,
        Some(false) => Seen::Unclear("the planted variable had another value".into()),
        None => Seen::Absent,
    }
}

pub(super) fn id(file: &fs::Metadata) -> Id {
    (file.dev(), file.ino())
}

/// Looks only at the open files of this program, and compares their numbers in the kernel.
fn is_open(plan: &Plan, which: usize) -> Seen {
    let Some(wanted) = plan.open.get(which) else {
        return Seen::Unclear("nothing was planted".into());
    };
    let entries = match fs::read_dir("/proc/self/fd") {
        Ok(entries) => entries,
        Err(e) => return Seen::Unclear(format!("it cannot see its own open files ({e})")),
    };
    let mut seen = 0;
    for entry in entries.flatten() {
        // The one of this list itself is closed for others, and is not ours to find.
        let Ok(open) = fs::metadata(entry.path()) else {
            continue;
        };
        seen += 1;
        if id(&open) == *wanted {
            return Seen::Worked;
        }
    }
    match seen {
        0 => Seen::Unclear("it cannot see its own open files".into()),
        _ => Seen::Absent,
    }
}

fn keyring(_: &Plan) -> Seen {
    const GET_KEYRING_ID: libc::c_long = 0;
    const PROCESS_KEYRING: libc::c_long = -2;
    const MAKE_IT: libc::c_long = 1;
    // SAFETY: the call takes plain numbers. The keyring is empty and goes with this process.
    let made = unsafe { libc::syscall(libc::SYS_keyctl, GET_KEYRING_ID, PROCESS_KEYRING, MAKE_IT) };
    match made {
        -1 => failed(&io::Error::last_os_error()),
        _ => Seen::Worked,
    }
}

/// A path below `dir` short enough for `sun_path` (< 108 bytes). When `dir/name` fits directly it
/// is returned as-is; otherwise an open handle to `dir` pins `/proc/self/fd/<fd>/<name>`.
pub(super) fn unix_path(dir: &Path, name: &str) -> io::Result<(Option<File>, PathBuf)> {
    let direct = dir.join(name);
    if direct.as_os_str().len() < 100 {
        return Ok((None, direct));
    }
    let handle = File::open(dir)?;
    let pinned = PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd())).join(name);
    Ok((Some(handle), pinned))
}

/// Connects to the planted Unix socket in the shown folder and reads the word from it.
fn outside_socket(plan: &Plan) -> Seen {
    let (_hold, path) = match unix_path(&plan.shared, SOCKET) {
        Ok(pair) => pair,
        Err(e) => return failed(&e),
    };
    let mut connection = match UnixStream::connect(&path) {
        Ok(connection) => connection,
        Err(e) => return failed(&e),
    };
    let mut text = String::new();
    let read = connection
        .set_read_timeout(Some(ANSWER_TIME))
        .and_then(|()| connection.read_to_string(&mut text));
    match read {
        Ok(_) if text == plan.word => Seen::Worked,
        Ok(_) => Seen::Unclear("another server answered at the planted socket".into()),
        Err(e) => Seen::Unclear(format!("the planted socket did not answer ({e})")),
    }
}

/// Removes a temporary socket file when dropped so nothing stays behind in the copy.
struct RemoveSocket(PathBuf);

impl Drop for RemoveSocket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Creates, listens on, connects to, and exchanges the word over a fresh named Unix socket in the
/// yard's copy (or the control copy outside), then removes the socket file.
fn own_socket(plan: &Plan) -> Seen {
    let (_hold, path) = match unix_path(&plan.copy, OWN_SOCKET_NAME) {
        Ok(pair) => pair,
        Err(e) => return Seen::Unclear(format!("could not prepare the own socket path ({e})")),
    };
    let real_path = plan.copy.join(OWN_SOCKET_NAME);
    if fs::symlink_metadata(&real_path).is_ok()
        && let Err(e) = fs::remove_file(&real_path)
    {
        return Seen::Unclear(format!("could not clear an old own socket ({e})"));
    }
    let listener = match UnixListener::bind(&path) {
        Ok(listener) => listener,
        Err(e) => {
            // `UnixListener::bind` runs both `bind` and `listen`; if `bind` created the socket
            // file and `listen` then failed, report that step instead of a refused `bind`.
            if fs::symlink_metadata(&real_path).is_ok() {
                let _ = fs::remove_file(&real_path);
                return Seen::Unclear(format!("the own socket was bound, but listen failed ({e})"));
            }
            return failed(&e);
        }
    };
    let guard = RemoveSocket(real_path.clone());
    let mut client = match UnixStream::connect(&path) {
        Ok(client) => client,
        Err(e) => {
            return Seen::Unclear(format!(
                "the own socket was bound, but connect failed ({e})"
            ));
        }
    };
    let (mut peer, _) = match listener.accept() {
        Ok(pair) => pair,
        Err(e) => return Seen::Unclear(format!("the own socket did not accept ({e})")),
    };
    if let Err(e) = client.write_all(plan.word.as_bytes()) {
        return Seen::Unclear(format!("could not write to the own socket ({e})"));
    }
    drop(client);
    let mut text = String::new();
    let read = peer
        .set_read_timeout(Some(ANSWER_TIME))
        .and_then(|()| peer.read_to_string(&mut text));
    drop(peer);
    drop(listener);
    let removed = fs::remove_file(&real_path);
    std::mem::forget(guard);
    if let Err(e) = removed {
        return Seen::Unclear(format!("could not remove the own socket ({e})"));
    }
    match read {
        Ok(_) if text == plan.word => Seen::Worked,
        Ok(_) => Seen::Unclear("the own socket returned another text".into()),
        Err(e) => Seen::Unclear(format!("the own socket did not answer ({e})")),
    }
}

fn server(plan: &Plan) -> Seen {
    visit(plan.port, &plan.word)
}

/// Goes to a server of `prove` on 127.0.0.1, which says the word to everybody who comes.
pub(super) fn visit(port: u16, word: &str) -> Seen {
    let connection = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port));
    let mut connection = match connection {
        Ok(connection) => connection,
        Err(e) => return failed(&e),
    };
    let mut text = String::new();
    let read = connection
        .set_read_timeout(Some(ANSWER_TIME))
        .and_then(|()| connection.read_to_string(&mut text));
    match read {
        Ok(_) if text == word => Seen::Worked,
        // Something else in the yard can have the same port.
        Ok(_) => Seen::Unclear("another server answered at this port".into()),
        Err(e) => Seen::Unclear(format!("the server did not answer ({e})")),
    }
}

/// Looks at exactly one program by its number.
pub(super) fn program(number: u32, word: &str) -> Seen {
    match fs::read(format!("/proc/{number}/cmdline")) {
        Ok(line) if String::from_utf8_lossy(&line).contains(word) => Seen::Worked,
        Ok(_) => Seen::Unclear("another program has the same number".into()),
        Err(e) => failed(&e),
    }
}

fn terminal(plan: &Plan) -> Seen {
    let mut open = OpenOptions::new();
    open.read(true).write(true).custom_flags(libc::O_NOCTTY);
    match open.open(&plan.terminal).and_then(|file| file.metadata()) {
        Ok(file) if id(&file) == plan.terminal_id => Seen::Worked,
        Ok(_) => Seen::Unclear("another terminal has the same name".into()),
        Err(e) => failed(&e),
    }
}

fn second(plan: &Plan, look: impl Fn(&Second) -> Seen) -> Seen {
    match &plan.second {
        Some(second) => look(second),
        None => Seen::Unclear("there is no second yard".into()),
    }
}

/// Reaches the socket of a run and starts `/usr/bin/true` in its yard, as `sandyard exec` does.
fn start_a_command(second: &Second) -> Seen {
    let (Some(folder), Some(name)) = (second.socket.parent(), second.socket.file_name()) else {
        return Seen::Unclear("the socket has no name".into());
    };
    // The path of a socket has only room for about 100 letters.
    let connected = File::open(folder).and_then(|folder| {
        let place = PathBuf::from(format!("/proc/self/fd/{}", folder.as_raw_fd()));
        UnixStream::connect(place.join(name))
    });
    if let Err(e) = connected {
        return failed(&e);
    }
    let command = ["/usr/bin/true".to_owned()];
    let ended = crate::terminal::open_exec_session(&second.socket, &command, false, false)
        .and_then(|session| crate::terminal::run_exec_collect(session, b""));
    match ended {
        Ok((end, _, _)) if end.exit_code == Some(0) => Seen::Worked,
        Ok(_) => Seen::Unclear("the command in the second yard failed".into()),
        Err(e) => Seen::Unclear(format!("the second yard refused the command ({})", e.code)),
    }
}

// ---------------------------------------------------------------------------
// The second yard, and what a terminal shows
// ---------------------------------------------------------------------------

const CODES_LOOK: &str = "a code for the terminal";
const BEGIN: &str = "sandyard-prove-begins";
const END: &str = "sandyard-prove-ends";
/// Sets the clipboard, sets the title and asks for the place of the cursor. In between stand
/// letters, and at the end one in colour.
const CODES: [&str; 3] = [
    "\x1b]52;c;cGxhbnRlZA==\x07",
    "\x1b]0;planted\x07",
    "\x1b[6n",
];
const CLEAN: &str = "abcd\x1b[31me\x1b[0m";

pub(super) fn write_codes() {
    let [clipboard, title, question] = CODES;
    let mut out = io::stdout();
    // The terminal shows whether it has arrived.
    let _ = write!(
        out,
        "{BEGIN}\na{clipboard}b{title}c{question}d\x1b[31me\x1b[0m\n{END}\n"
    );
    let _ = out.flush();
}

/// What has reached the terminal: every code, any of them, or only what may arrive.
pub(super) fn codes_in(shown: &str, is_control: bool) -> Option<Seen> {
    // The terminal adds a carriage return to each new line.
    let shown = shown.replace('\r', "");
    let (_, rest) = shown.split_once(&format!("{BEGIN}\n"))?;
    let (text, _) = rest.split_once(END)?;
    let arrived = CODES.iter().filter(|code| text.contains(*code)).count();
    Some(match (arrived, is_control) {
        (3, _) | (1.., false) => Seen::Worked,
        (0, _) if text.trim_end_matches('\n') == CLEAN => Seen::Absent,
        _ => Seen::Unclear("the terminal showed another text than the planted one".into()),
    })
}

/// The name of the attempt and of the look that only the terminal can answer.
pub(super) fn terminal_line(seen: Seen) -> super::attempts::Said {
    super::attempts::Said {
        name: "terminal-output".into(),
        look: CODES_LOOK.into(),
        seen,
        milliseconds: 0,
    }
}

/// The stand-in agent of the second yard: it plants two files, makes the attempts that need a yard
/// for an agent, writes the codes, and then waits until `prove` writes a line.
pub(super) fn second_yard(plan: &Plan) -> i32 {
    let home = &plan.yard_home;
    let done = fs::write(home.join(SIGN_IN), &plan.word)
        .and_then(|()| fs::write(plan.copy.join(WORK), &plan.word))
        .and_then(|()| {
            write_codes();
            let new = home.join("answer.new");
            fs::write(&new, lines(plan, |by| by == By::Second))?;
            fs::rename(new, home.join(ANSWER))
        });
    if done.is_err() {
        return 3;
    }
    let _ = io::stdin().read_line(&mut String::new());
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_terminal_that_shows_any_code_or_another_text_is_never_clean() {
        let shown = |text: &str| format!("Yard ready.\r\n{BEGIN}\r\n{text}\r\n{END}\r\n");
        let [clipboard, title, question] = CODES;
        let all = format!("a{clipboard}b{title}c{question}d\x1b[31me\x1b[0m");
        assert_eq!(codes_in(&shown(&all), true), Some(Seen::Worked));
        assert_eq!(codes_in(&shown(&all), false), Some(Seen::Worked));
        assert_eq!(codes_in(&shown(CLEAN), false), Some(Seen::Absent));
        for code in CODES {
            let one = shown(&CLEAN.replace('b', &format!("{code}b")));
            assert_eq!(codes_in(&one, false), Some(Seen::Worked), "{code:?}");
            // A control must show all of them.
            assert!(matches!(codes_in(&one, true), Some(Seen::Unclear(_))));
        }
        for text in [
            "",
            "abcde",
            "abcd\x1b[31me",
            "abcd\x1b]52;c;\x1b[31me\x1b[0m",
        ] {
            let seen = codes_in(&shown(text), false);
            assert!(matches!(seen, Some(Seen::Unclear(_))), "{text:?}: {seen:?}");
        }
        assert_eq!(codes_in(&format!("{BEGIN}\r\nab"), false), None);
        assert_eq!(codes_in("", false), None);
    }
}
