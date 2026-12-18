# Going back: `checkpoint` and `undo`

`sandyard checkpoint` saves a stopped yard's copy of your project before a risky try, and `sandyard undo` brings the newest saved checkpoint of that worktree back in one step.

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

Each checkpoint is written inside an offline yard with no network and no yard home into `~/.local/share/sandyard/yards/NAME/checkpoints/ID/` (or below `$XDG_DATA_HOME`). You can save another checkpoint later; `sandyard undo` always brings back the newest one for the current worktree.

## Go back to the newest checkpoint

When a run leaves unwanted commits, broken edits, changed permissions, deleted files, or new untracked files, bring the newest checkpoint back while the yard is stopped:

```sh
sandyard undo
```

How `sandyard undo` restores the copy:

1. It duplicates the newest checkpoint of this worktree into a fresh staging folder on the yard's disk inside an offline yard, without following links.
2. It swaps the fresh folder into the copy's place in one atomic rename, so an interruption halfway leaves either the old copy whole or the restored copy whole, never a mix of both.
3. It removes the replaced copy without following symbolic links, so files and folders added after the checkpoint disappear while nothing outside the copy is touched.
4. It marks any earlier `sandyard diff` review out of date. `sandyard land` will refuse with `unreviewed-commit` until you run `sandyard diff` again on the restored copy.

The checkpoint itself stays in the checkpoint store after `sandyard undo`, so you can try another change and run `sandyard undo` again, until you delete the yard.

## Protections and limits

- **Stopped yards only.** Both `sandyard checkpoint` and `sandyard undo` refuse with `yard-busy` while a run is working in the yard (`sandyard stop` ends an active run first).
- **Hidden from every yard.** The checkpoint store is never mounted in any running yard, and cannot be reached through `/home/yard`, `/work/shop`, or symbolic links inside the yard.
- **Disk reserve.** A checkpoint (and the fresh staging copy during `sandyard undo`) can be as large as the copy itself. Both commands check the copy's allocated size and entry count against `disk_reserve` in your rules and refuse with `disk-reserve-low` before writing if duplicating would cross the reserve.
- **Deep or unreadable trees.** `sandyard checkpoint` inspects and duplicates the yard's copy, and `sandyard undo` inspects and duplicates the saved checkpoint. If the tree being duplicated is nested deeper than 512 directory levels or contains a folder or file that has lost owner read or search permission (for example `chmod 000` inside the copy), the command refuses with `unsafe-folder` and, for unreadable folders or files, prints the `chmod -R u+rwX` command to restore access. When only the current copy has such a tree, `sandyard undo` can still replace and remove it from an earlier clean checkpoint.
- **Deleted with the yard.** Ordinary `sandyard delete` and its preview report work in the copies first and mention any checkpoints. Even with clean copies, they refuse if checkpoints exist (`uncommitted-work`) or cannot be counted (`work-unknown`). Save any work you need before running `sandyard undo`. It replaces this worktree’s copy with its newest saved state and keeps the checkpoint. Only `sandyard delete --force --yard NAME` deletes the yard with its checkpoints.
- **Ordinary yards only.** Checkpoints save the host-side project copy of an ordinary yard (`home` and installed packages outside `/work/shop` are not part of a checkpoint).
