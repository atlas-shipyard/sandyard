# The trap project

A throwaway Git project in which almost everything that Git can start is a trap. Each trap writes a
marker of its own, so a test can say which one ran. Use it for every test that runs Git near the
owner's folder.

```rust
mod helpers_git;
use helpers_git::*;

#[test]
fn my_command_runs_no_trap() {
    let folder = tempfile::tempdir().unwrap();
    let project = TrapProject::new(folder.path());

    my_command(&project.owner);
    assert!(project.ran().is_empty(), "{:?}", project.ran());

    // Control: an ordinary Git does run them.
    run(project.plain(&project.owner).arg("status"));
    assert!(project.did_run("file-monitor"));
}
```

| What | Meaning |
| --- | --- |
| `TrapProject::new(folder)` | The project with all traps of `TRAPS` set at the same time. |
| `TrapProject::harmless(folder)` | The same project without traps. |
| `project.arm("pager")` | Sets one trap. `ROUGH_TRAPS` redirect or break ordinary commands, so set them alone. |
| `project.owner` | The owner's folder, on `main`. It also has a branch `other` and an old submodule `sub`. |
| `project.agent` | A clone with one commit of the agent on top of the owner's last commit. |
| `project.ran()`, `did_run(name)`, `clear()` | The markers. A hook also names its event: `hook-folder.post-merge`. |
| `project.plain(folder)` | An ordinary Git with an empty home. It never reads the settings of the person who runs the test. |
| `project.spring(trap)` | Runs the plain commands that make one trap run: the control. |
| `project.script(name, then)` | A new program with its own marker, for a trap of your own. |
| `project.agent_commits(copy)` | Adds the agent's commit in another clone, for a test that makes its own copy. |
| `project.object(...)` | Stores an object without any check, also a broken one. |

**The agent's commit** also holds things that Git never starts, or that start later: an editor task
(`.vscode/tasks.json`), a file named `--help`, control codes in the message, a signature,
`quiet.sh` (marked as "not text"), `zero.sh` (with a zero byte, so Git calls it binary), and a
`.mailmap`. It changes `project.gitconfig`, which the owner's settings include. From then on, the
next plain Git command in the owner's folder runs the traps `late` and `late-monitor`.

**Another Git.** `SANDYARD_TEST_GIT=/path/to/git` tests that one. Hooks in the settings exist only
from Git 2.54 on. `Trap::since` says so, and the tests of this folder expect no marker before that.

**What the tests here prove:** each trap runs with plain Git, and does not run before it is set.
Run them with `cargo test --test helpers_git`. Nothing here uses the network or the real home folder.
One trap (`login-helper`) opens a port on `127.0.0.1`. It closes when the project is dropped.
