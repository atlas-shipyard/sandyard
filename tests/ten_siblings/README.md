# Ten-siblings test tools

Standalone tools for proving sibling-yard comparison, waiting lists, five-fact note invalidation,
and ten-yard timings without calling Sandyard's own `compare` or reading Sandyard's notes to
compute truth:

- `lab.py` — isolated owner lab (`HOME`, `XDG_*`, real systemd user session, linked worktrees, and a second unrelated Git project) plus plain-Git truth helpers (`git merge-base`, `git diff-tree --no-renames`, `git status`, `git rev-list`, component-prefix path matching).
- `judge.py` — independent judge checking `diff`, `diff --json`, `land`, `result --json`, `ls --waiting`, and `ls --waiting --json` against plain-Git truth. Fails immediately on any wrong `"No other yard changed these files."` / `"Before landing, no other yard changed these files."`, any missing proven overlap or misattributed yard/worktree/file/category, any missing `Changed on your branch` file, any missing unknown yard in `ls --waiting` text, any leaked yard/file name in `result --json`, or any named known case coming out unknown.
- `planted.py` — ten real yards of one project (including two linked worktrees) plus one yard in another project, followed by fifteen focused edge scenes. Verifies eight named known cases (all-clear including `land`, committed/uncommitted/file-vs-folder/linked-worktree overlaps, pure rename + rename-with-edit + delete where both names count, reverted changes, owner-only `.gitattributes`, clean `land` note renewal + missing landing seen from linked worktree + behind-main `result --json`, `sync` and `--resolve` agent merges), thirteen deterministically planted causes of `"not known"` — each tested alone, beside a known overlap, and in `land` (`partly-on-branch` has edge scenes of its own, and `changed-during` is a transient mid-comparison race covered by unit tests in `src/siblings.rs`) — and fifteen focused edge scenes (two worktree copies of another yard, second copy of the asking yard itself, `Changed on your branch` during refused `branch-moved` diff, partially merged landing, agent-edited admitted file, worktree path attribution in text and JSON, `ls --waiting` plain text for unknown yards, gitignored files leaving a yard known, `land` keeping uncommitted overlap in the renewed note, the owner's branch going back behind a yard, getting a part of a yard's commits with and without a commit on top, a landing taken back after the yard has worked on with the count and next step of the list, one path counting once in every command, and a merge by hand that names no command).
- `plan.py` — seeded 200-step random plan across six real yards on two branches (`main` + linked worktree `side`) plus a yard in another project (`work`, `commit`, `rename`, `delete_file`, `diff`, `land`, `admit`, `undo`, `sync`, `new_branch`, `start_bg`, `kill_bg`, `record_interrupted`, `lock_touch`, `land_stale`, `owner_moves`, `delete`). Computes truth strictly from plain Git (`git merge-base`) and plan records, judges `diff`, `diff --json`, `land`, `result --json`, and `ls --waiting --json`, counts any older-base over-warnings separately, and exercises each of the five sibling-note facts in isolation so disabling any single fact turns the plan red.
- `bench.py` — timing benchmark: 30 alternating `sandyard diff` runs with and without sibling comparison on the exact same ten-yard state (requiring `--without-bin`), plus cold first and warm second `sandyard ls --waiting --json` across ten stopped yards that all have commits (counting how often any yard lands in `not_checked` due to time).
- `test_judge.py` / `main.rs` — fast self-tests for the judge and overlap logic (`cargo test --test ten_siblings`).

## Usage

```sh
# Fast judge self-tests
cargo test --test ten_siblings

# Planted 10-yard + other-project suite
python3 -B tests/ten_siblings/planted.py --bin target/debug/sandyard

# 200-step seeded plan (run with multiple fixed seeds)
python3 -B tests/ten_siblings/plan.py --bin target/debug/sandyard --seed 101 --steps 200

# Manual release timing steps (ONLY inside an already-prepared throwaway machine):
# 1. Build the normal release binary and helper, and place pinned nono and pixi beside them:
cargo build --release --bin sandyard --bin sandyard-wall
install -m755 target/nono/nono target/release/nono
install -m755 target/pixi/pixi target/release/pixi
# 2. Build a throwaway release binary with sibling comparison bypassed in src/report.rs:
python3 -c '
import pathlib
p = pathlib.Path("src/report.rs")
s = p.read_text()
old = "    if no_own_files {"
assert s.count(old) == 1
p.write_text(s.replace(old, "    if std::env::var_os(\"HOME\").is_some() || no_own_files {", 1))
'
cargo build --release --bin sandyard
cp target/release/sandyard /tmp/sandyard-no-compare
git checkout -- src/report.rs
cargo build --release --bin sandyard
# 3. Install the release wall helper (ONLY on a throwaway machine; on Ubuntu, Sandyard checks
#    `/usr/lib/sandyard/sandyard-wall` byte-for-byte against the helper beside the binary).
#    If Sandyard is not installed on that machine yet, run `target/release/sandyard setup` (with
#    `target/release/nono` already beside it from step 1) so the AppArmor rule and `nono` are in
#    place. Otherwise back up the previous helper and restore it after:
sudo cp -p /usr/lib/sandyard/sandyard-wall /tmp/sandyard-wall.orig
sudo install -m755 target/release/sandyard-wall /usr/lib/sandyard/sandyard-wall
# 4. Run the benchmark on a quiet throwaway machine (or label as cloud); bench.py checks
#    `sandyard check` before measuring anything and exits with guidance if the helper does not match:
python3 -B tests/ten_siblings/bench.py \
  --bin target/release/sandyard \
  --without-bin /tmp/sandyard-no-compare \
  --real-disk \
  --label quiet-host
# 5. Restore the previous wall helper and clean up the root-owned backup and throwaway binary:
sudo install -m755 /tmp/sandyard-wall.orig /usr/lib/sandyard/sandyard-wall
sudo rm -f /tmp/sandyard-wall.orig
rm -f /tmp/sandyard-no-compare
```
