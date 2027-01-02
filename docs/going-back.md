# Going back: `checkpoint` and `undo`

`sandyard checkpoint` saves a stopped yard's copy of your project before a risky try, and `sandyard undo` brings the newest saved checkpoint of that worktree back in one step. An old copy from a change of branch counts too, while you are on its branch.

For the full list of commands and options, see [Commands](commands.md). For refusal codes, see [When Sandyard refuses](refusals.md).

## Save a checkpoint

When no run is active in the yard, save its copy from your project folder (or pass `--project FOLDER`, and `--yard NAME` when the project has more than one yard):

```sh
sandyard checkpoint
```

What `sandyard checkpoint` saves:

- The entire project copy of this worktree: committed files, uncommitted edits, untracked and ignored files, file permissions, empty folders, symbolic links (kept as links and never followed), and the copy's `.git` folder.

What `sandyard checkpoint` never saves or touches:

- **The yard's home folder (`/home/yard`) and its sign-ins.** Your agent's sign-in and anything installed in `/home/yard` stay only in the yard's home and never enter the checkpoint store.
- **Your own project folder.** Saving a checkpoint reads only the yard's copy and changes nothing in your checkout.

Each checkpoint is written inside an offline yard with no network and no yard home into `~/.local/share/sandyard/yards/NAME/checkpoints/ID/` (or below `$XDG_DATA_HOME`). `sandyard checkpoint` and `sandyard undo` end only when the disk has every file, so a large copy takes a while, and longer on a slow or busy disk. You can save another checkpoint later; `sandyard undo` brings back the newest one for the current worktree that fits your present branch, and `sandyard undo --checkpoint <ID>` brings back the one with that number.

## Go back to the newest checkpoint

When a run leaves unwanted commits, broken edits, changed permissions, deleted files, or new untracked files, bring the newest checkpoint back while the yard is stopped:

```sh
sandyard undo
```

How `sandyard undo` restores the copy:

1. It duplicates the newest checkpoint of this worktree that fits your present branch, or the one with the number that you give, into a fresh staging folder on the yard's disk inside an offline yard, without following links.
2. It swaps the fresh folder into the copy's place in one atomic rename, so an interruption halfway leaves either the old copy whole or the restored copy whole, never a mix of both.
3. It looks at what the replaced copy holds. Sandyard keeps it for the agent's commits that no branch of yours has, changes that are not committed, new files, files that Git ignores, or empty folders. It then names the command that brings the copy back. A delivery with `sandyard sync` alone does not keep the copy. If no branch or tag of yours still has the commit, Sandyard says so, unless it is already the copy's saved base. When it [suggests a `git branch` command](commands.md#sandyard-prune), run it at once to keep that commit. When nothing keeps the copy, Sandyard removes it without following symbolic links. In both cases the restored copy is exactly the checkpoint, and nothing outside the copy is touched.
4. It marks any earlier review out of date. If you are on the branch and commit the restored copy started from, `sandyard land` refuses with `unreviewed-commit` until you run `sandyard diff` again. Otherwise it refuses first with `branch-moved`. Go back to the copy's branch if necessary. If it has moved, start the yard again to bring in your commits, then run `sandyard diff`.

The checkpoint itself stays in the checkpoint store after `sandyard undo`, so you can try another change and run `sandyard undo` again, until you delete the yard.

If your branches and tags have lost a landing, `undo` warns you and gives a command to save it while Git still has it. A copy made before the landing may never have held any of those commits. When Sandyard can verify that, the warning alone does not make it keep another copy.

When the two copies record different landings, `undo` restores the saved landing with the copy. If the present landing includes the saved one, Sandyard remembers the present landing instead. A branch at its last commit brings both back. A copy set aside by `undo` keeps its own record.

A copy that `sandyard undo` has kept is one of the [old copies](#old-copies-after-a-change-of-branch) of the yard. `sandyard undo` alone never takes it, so that you can go back to the same checkpoint again and again. Only the command with its number does, for example:

```sh
sandyard undo --checkpoint 000002
```

Keeping it takes no more room than before, because the copy only moves. When Sandyard cannot read everything in it, it is kept too, and the message says so.

## When you take a landing back

You have landed the agent's commits and then taken them off your branch again, for example with `git reset`. The next `sandyard run` keeps them in the agent's copy, so that the agent can repair them, and `sandyard diff` shows them again.

If a restored checkpoint already contains those commits, `sandyard delete` and `sandyard prune` count them once, with the missing landing. The count since the saved base lists the other commits.

When your branch has lost other commits too, or has new ones, Sandyard puts the agent's landed commits onto your branch as it is now. They get new numbers. It happens in the agent's copy, inside the walls, and nothing changes in your project. Your own commits that you have taken back do not return, and the start says how many those are. A landed commit that your branch still has, with the same author, time, message and change, is not put there twice, and the start says so too. If you do not want the agent's commits any more, ask the agent to take them out of its branch.

Sandyard does this only when it is sure. In these cases the yard gets a new copy as described below, and the start names the landed commits and a command that gives you a branch with them:

- You are on another branch now.
- A commit of the agent does not fit onto your branch without a conflict.
- It is not certain whether your branch still has a commit. For example, you have changed it with `git commit --amend`, have squashed the landing, or have only a part of a change.
- It is not certain that a commit is the agent's alone. For example, the agent has copied one of your commits, has changed something while merging, or has committed a protected file. Or commits that the landing was built on are gone too, and the yard had landed earlier.

If the agent has new work, the start is refused as before, and the message says how to go on.

## Old copies after a change of branch

When you change to another branch or rewrite your branch, and the agent has no work of its own, the next `sandyard run` gives the yard a new copy of your project. The old copy can still hold things that do not count as work:

- commits that no branch names any more, for example after `git reset`,
- files that Git ignores, such as a build folder or notes,
- empty folders.

When it holds any of these, Sandyard keeps the whole old copy as a checkpoint and says what it holds. The exception: a commit that came with `sandyard sync` and is on no branch or tag of yours can go with a replaced copy (see [Limits](limits.md#other-practical-limits)). When it holds none, the old copy is replaced and nothing is kept. A file that you had admitted does not count: the start names it, and you admit it again.

To get it back, stop the yard and use the branch and checkpoint number shown at the start. For example, if the old copy was number `000001` on `main`, run these commands.

```sh
git switch --no-overwrite-ignore main
sandyard undo --checkpoint 000001
```

If you had started with `--project`, both commands name that folder too, so they work from any other folder: `git -C FOLDER switch --no-overwrite-ignore main`.

- **The copy it replaces.** The [same rules](#go-back-to-the-newest-checkpoint) apply here too. If Sandyard keeps that copy, it names the command that brings it back. A delivery with `sandyard sync` alone does not keep it.
- **Only on its own branch.** On another branch, `sandyard undo` passes over it, and with its number it refuses. There, the next start would put a new copy in its place again. Your own checkpoints come back on every branch, as before.
- **The newest one first.** `sandyard undo` takes the newest state, so a checkpoint that you saved later comes first. It also tells you how to bring back an old copy for this branch with `sandyard undo --checkpoint <ID>`. The count of commits in an old copy dates from when Sandyard kept it. Some may have landed since then.
- **After a rewrite.** The branch has the same name, so `sandyard undo` brings the old copy back at once. But the next start on the rewritten branch makes a new copy again and keeps the old one again. Take what you need out of it before that start.
- **Work stays.** An old copy with commits, or with other work that `sandyard undo` has kept, stays until you bring it back or delete it. These are the ones for which `sandyard delete` refuses. A commit that came with `sandyard sync` counts as work only for `delete`, not for a start, see [Limits](limits.md#other-practical-limits). Once the worktree of an old copy and its Git folder are both gone, neither the preview nor `delete` looks for its last delivery: keep such a commit on a branch or tag first. The next start says once that it is there, how much room it takes, and which commands bring it back or delete it. Such copies can add up, each with its own size. When the agent amends or rebases a commit, its old version remains without a branch, and that alone keeps an old copy, also when the new version has landed.
- **Two old copies per worktree.** This counts copies with only ignored files or empty folders, including those kept by `sandyard undo`. A start names the next one to go with its undo command. Sandyard tells you when it deletes one. To keep one for longer, bring it back and run `sandyard checkpoint`. Your own checkpoints never count towards this limit.
- **One extra copy until the next start.** If the oldest copy records a missing landing, a start names it and keeps it this time. Run the printed `git branch` command in your project before starting again. That saves the commits. The next start may delete the old copy, including its ignored files. If Git cannot tell whether the commits are still there, the copy stays.
- **What counts as saved.** A branch or tag of yours holds the landed commits. For an old copy it also suffices that a commit on one of your branches after the landing's base has exactly the same tree as the landed tip. A squash or a change to the commit message can leave that tree intact. An amend that changes files does not.
- **Checkpoint numbers.** From its first save with 0.6 or newer, a yard shares the last number in `.checkpoint-number`, in the folder above the yards. Even after you delete the yard and use its name again, 0.6 or newer will not give those numbers again. A number can come back if you deleted the yard before its first save with 0.6 or newer, or [went back to 0.5](install.md#going-back-to-05).
- **Not twice.** An old copy that `sandyard undo` has brought back is the copy of the yard again, and is no longer kept beside it. That also holds when `sandyard undo` was ended halfway: the next command finishes it.
- **Room on the disk.** An old copy takes as much room as it did before. When a start, `sandyard checkpoint` or `sandyard undo` refuses because the disk has too little free space, the message names each old copy of this yard with its size, and the command that deletes it; `sandyard undo` leaves out the copy that you are bringing back. A very large one is not counted to its end, and the message then says "at least". Those with commits or other work stand last, under words of their own, because the command deletes that work too.
- **`sandyard delete`.** Ignored files and empty folders alone do not stop `sandyard delete`. A missing landing in an old copy stops it while the project is still there. Both `delete` and `prune` name the landing and give the command to save it while Git still has it. One with commits, or with other work that `sandyard undo` has kept, stops it with `uncommitted-work`. When `sandyard undo` or another command changes the yard while `sandyard delete` looks for work, it deletes nothing and says so.
- **[`sandyard prune`](commands.md#sandyard-prune) and `run --rm`.** Both leave a yard with an old copy alone. `sandyard prune` shows how much room the whole yard takes and names old copies that can hold work, at most five for each yard. It also lists old copies with only ignored files, empty folders or both, each with its size and the command to delete it. When a commit was delivered to an old copy with `sandyard sync`, that copy can hold its last copy, so `prune` gives no such command for it and says why. An ignored file may be your only copy.

After removing the last old copy, run `sandyard delete --dry-run --yard NAME` to clear the empty checkpoint folder under the yard lock. Then run `sandyard prune` again. The list itself leaves the folder in place.

## Protections and limits

- **Stopped yards only.** Both `sandyard checkpoint` and `sandyard undo` refuse with `yard-busy` while a run is working in the yard (`sandyard stop` ends an active run first).
- **No checkpoint.** `sandyard undo` refuses with `unsafe-folder` when this worktree has no checkpoint that fits your present branch. The message names `sandyard checkpoint`, or the command for each old copy that is kept. With a number, it refuses when there is no checkpoint with that number, and names those that there are.
- **A damaged checkpoint.** When Sandyard cannot read the note of one checkpoint, a `.json` file, `sandyard undo` and `sandyard checkpoint` refuse and name it. Move the folder with the same number out of the yard's `checkpoints` folder first, then that file, and then run the command again. All files of the damaged one stay in the folder that you have moved. When only the note is missing, both commands refuse too, name the folder and delete nothing in it.
- **Size of the note.** If the note would exceed 256 KiB, `sandyard checkpoint` refuses before saving the checkpoint. Earlier checkpoints stay usable.
- **Hidden from every yard.** The checkpoint store is never mounted in any running yard, and cannot be reached through `/home/yard`, `/work/shop`, or symbolic links inside the yard.
- **Disk reserve.** A checkpoint (and the fresh staging copy during `sandyard undo`) can be as large as the copy itself. Both commands check the copy's allocated size and entry count against `disk_reserve` in your rules and refuse with `disk-reserve-low` before writing if duplicating would cross the reserve.
- **Deep or unreadable trees.** `sandyard checkpoint` inspects and duplicates the yard's copy, and `sandyard undo` inspects and duplicates the saved checkpoint. If the tree being duplicated is nested deeper than 512 directory levels or contains a folder or file that has lost owner read or search permission (for example `chmod 000` inside the copy), the command refuses with `unsafe-folder` and, for unreadable folders or files, prints the `chmod -R u+rwX` command to restore access. When only the current copy has such a tree, `sandyard undo` can still replace it from an earlier clean checkpoint. It keeps the replaced copy, because nobody can say what is in it.
- **Deleted with the yard.** Ordinary `sandyard delete` and its preview report work in the copies first and mention any checkpoints. Even with clean copies, they refuse if you have saved a checkpoint, or if an old copy that was kept has commits or other work (`uncommitted-work`), or if they cannot be counted (`work-unknown`). `sandyard undo` replaces this worktree’s copy with its newest saved state, and keeps the checkpoint and any work that the replaced copy holds. Only `sandyard delete --force --yard NAME` deletes the yard with its checkpoints.
- **Ordinary yards only.** Checkpoints save the host-side project copy of an ordinary yard (`home` and installed packages outside `/work/shop` are not part of a checkpoint).
