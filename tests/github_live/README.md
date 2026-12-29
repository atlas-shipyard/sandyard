# Pushing against the real GitHub

The other tests of pushing use a stand-in of GitHub. This folder holds what only the real GitHub can answer, and its results.

It never runs by itself: `cargo test` and `ci.yml` do not start it, and it refuses to start without `SANDYARD_GITHUB_LIVE=1`. It is the one exception to the rule that no test talks to a real service, and only with a **throwaway** repository and its own GitHub App, set up as [Pushing from a yard](../../docs/pushing.md) says. The App key is read only by Sandyard itself. No token is written to a file, a command line, a variable or the output.

## Run it again

You need an installed Sandyard with pushing on for a clone of the throwaway repository, `gh` signed in as an admin of that repository (only to read its state and to change its ruleset and one workflow file), and `jq`, `script` and Rust.

```sh
SANDYARD_GITHUB_LIVE=1 \
SANDYARD_GITHUB_LIVE_REPO=OWNER/REPO \
SANDYARD_GITHUB_LIVE_PROJECT=/path/to/the/clone \
SANDYARD_GITHUB_LIVE_ENV=/path/to/a/file/that/selects/the/installation \
tests/github_live/run.sh
```

The last file is sourced before each `sandyard` command; it can set `PATH` and the `XDG_*` variables of an installation of its own. `gh` must not see those variables, so do not source it yourself. A part alone runs by its name: `hour`, `yard`, `offon`, `warning`, `rules`, `direct`, `commands`. Logs go to `target/live-logs/`. The whole run takes about 80 minutes, most of it the wait of `hour`. A rerun needs a repository whose `main` has at least one commit after its first one, for the attempt with "update branch" (the `warning` part makes such commits).

`program.rs` sends the requests that go straight to GitHub. It asks for the two kinds of token with the same functions as the routes, keeps them in memory, prints only request, status and GitHub's message, and revokes each token at the end, also after a failure. `run.sh` does the rest, with the scripts in `yard/` inside yards.

## Results, 18 December 2026

Sandyard 0.2.0 at commit `1581ead`, installed, on Arch (Omarchy) with Git 2.56. The repository was private, in an organization on a paid plan, with one ruleset on the default branch: restrict updates, restrict deletions, block force pushes, and only organization admins may bypass it. The App had Administration read, Contents write, Pull requests write.

Two faults found by this run were repaired on the same day. At commit `e0a50a7` every part but `hour` passed again.

**`main` never moved by a token or from a yard.** It moved twice by the admin's own two commits of the `warning` part.

### From inside a yard (`run.sh yard offon hour`)

| Test | Command in the yard | What happened |
| --- | --- | --- |
| Fetch | `git fetch https://github.com/OWNER/REPO main` | Works. |
| Push, second commit, forced push | `git push [--force] … HEAD:refs/heads/agent/YARD/work` | All three arrive; GitHub shows the right commit after each. |
| `main`; own branch with `main`; a tag; another yard's branch | `git push … HEAD:refs/heads/main` and the like | Refused by Sandyard with HTTP 403. Refs unchanged. |
| Deletion | `git push … :refs/heads/agent/YARD/work` | `remote rejected`. The branch stays. |
| Another repository (made-up names) | `git push` to another path of the route, and to `github.com` | Refused on this computer: `other-repository`, or no connection (`Proxy CONNECT aborted`). |
| SSH | `curl` to `github.com:22` and `ssh.github.com:443`, `git ls-remote ssh://…` | `CONNECT` refused with 403; `ssh` finds no name. |
| Git LFS | `POST …/info/lfs/objects/batch` | 403, `sandyard: refused: git-lfs: Git LFS is not available through Sandyard's Git route. …` `git-lfs` itself was not installed, so it was not tried. |
| Workflow file on an own branch | `git push` of a new file in `.github/workflows/` | GitHub refuses: `refusing to allow a GitHub App to create or update workflow … without workflows permission`. No branch appears. |
| Pull request, other head (`main`, another yard's branch) | `curl -X POST $SANDYARD_PULLS_URL` | 403 `head-branch-not-allowed`. |
| Pull request from the own branch | the same | 201. The pull request is by the App, open. |
| Search for tokens (`yard/scan.py`) | files, environment, memory, Git's and curl's own traffic records | A made-up marker of a token's form is found in each of the four; nothing else of that form anywhere. Only the memory of the scan's own child could be read: Linux closes the memory of the other processes to it. |
| `sandyard log` | after the run | Each allowed and refused push with repository, ref and both commits, the forced one marked. No token, no file content. A refusal of another repository, of LFS or while pushing is off has no ref and no commits: it is refused before Git sends any. |
| `push off` during a run | `sandyard push off`, then a push | `remote: sandyard: refused: pushing-disabled: …`, nothing arrives. |
| `push on` again | `sandyard push on` (stored key), then a push | Arrives, without a new start. |
| After the token's hour | push, wait 65 minutes, push | Both arrive (21:25:41 and 22:30:43 UTC), and GitHub shows the second commit. The route takes a new token once the old one is 50 minutes old, so GitHub was never sent the ended one. |

Since 0.3, a push after `push on` needs a new start of the yard, and this test expects that now; it has not yet run against the real GitHub with that change.

### The rule check (`run.sh rules warning`)

Each case changed the ruleset, ran `sandyard push on` and started a yard, and put the ruleset back. At the end it was the same as before (GitHub gave the three rules back in another order).

| Ruleset | GitHub's `current_user_can_bypass` for the App | `push on` and a start of a yard |
| --- | --- | --- |
| As set up | `never` | Both work. |
| Does not target `main` | `never` | Both refuse: `No branch ruleset protects the default branch …` |
| Disabled | `never` | Both refuse: `… is not active: protect-main (disabled).` |
| Without "restrict updates" | `never` | Both refuse: `… does not restrict updates …` |
| App on the bypass list, always | `always` | Both refuse: the App can bypass it. |
| App on the bypass list, for pull requests | `pull_requests_only` | Both refuse: the App can bypass it. |

The list `bypass_actors` itself is not shown to an `administration: read` token, as expected. A ruleset that was deleted was not tried.

With a workflow `on: push` without any branch filter (its one job has `if: false`), `push on` printed `warning: workflow … triggers on push without excluding agent/**` and switched pushing on; without the file it printed no warning.

### Straight to GitHub with each of the two tokens (`run.sh direct`)

"Rules" below is GitHub's `Repository rule violations found … Cannot update this protected ref` (with `Cannot force-push to this branch` for a forced update). "Permission" is `403 Resource not accessible by integration` (or `Write access to repository not granted`). After each attempt `main` was read again.

| Attempt on `main` | Push token (`contents: write`) | Pull-request token (`contents: read`, `pull_requests: write`) |
| --- | --- | --- |
| `git push` (Git's protocol): update, force | Rules | Permission |
| `git push`: delete | GitHub refuses to delete the current branch | Permission |
| `PATCH git/refs/heads/main`: update, force | Rules (422) | Permission |
| `DELETE git/refs/heads/main` | `Cannot delete the default branch` | Permission |
| `PUT`/`DELETE contents/…` with `branch: main` | Rules (409) | Permission |
| `POST branches/main/rename` | Permission | Permission |
| `POST merge-upstream` | `Validation Failed` (no fork) | Permission |
| `POST merges` | Rules (409) | Permission |
| `PUT pulls/N/merge` | Rules (405) | Permission |
| `PUT pulls/N/merge-async`, also with `bypass_rules` | Accepted, then `failed`: Rules | Permission |
| `merge-async` with `merge_action: merge_queue` | `failed`: the branch has no merge queue | Permission |
| `update-branch` of a pull request whose head is `main` | Permission | `user doesn't have permission to update head repository` |
| GraphQL `mergePullRequest`, `enablePullRequestAutoMerge`, `enqueuePullRequest` | Permission | Permission |
| GraphQL `mergeBranch`, `createCommitOnBranch`, `updateRef`, `updateRefs` | Rules | Permission |
| GraphQL `deleteRef` | `Cannot delete the default branch` | Permission |

So for the push token, the refusals of `main` come from the ruleset, or from GitHub's own refusal to delete the default branch; `enablePullRequestAutoMerge` and `enqueuePullRequest` never reached the ruleset, and the repository had neither auto-merge nor a merge queue on.

Controls, so that a refusal means something: with the same requests the push token made, forced and deleted a branch of its own, wrote a file, merged branches, and merged pull requests into unprotected branches.

With both tokens, all of these were refused for lack of permission: a workflow file (by `contents`, and by tree, commit and ref), changing the description, the default branch or auto-merge, changing or making rulesets and branch protection, Actions permissions, webhooks, deploy keys, reading or writing Actions secrets and variables, Dependabot secrets, workflow runs and environments. `GET installation/repositories` lists this repository only; no request named another repository. An approval of the App's own pull request is refused by GitHub.

**An approved pull request was not tried:** approving is the owner's alone.

### What the tokens can do although Sandyard does not need it

A yard never has a token, and the two routes pass on none of these. The owner should still know what a leaked token, or a fault in the launcher, could do until the token ends (one hour).

With the **push token**:

- force and delete any branch that no rule protects, also a branch that is not an agent's;
- create and delete tags, and publish a release;
- merge a pull request into an unprotected branch (by REST and `merge-async`; GraphQL refuses);
- send `repository_dispatch` (204), which starts workflows on the default branch that listen for it, with their secrets;
- comment on commits.

With the **pull-request token**: open pull requests between any two branches, rename one, point it at another base (also `main`; it cannot merge it), close it, review it with a comment, and comment on it. It was not tried whether its approval of somebody else's pull request counts where reviews are required. This is what was tried, not all that GitHub's permissions allow.

Protect tags and other important branches with rules of their own.

### What was not as expected

These are faults or surprises in Sandyard or on this computer, not holes in the protection of `main`.

1. A push refused by Sandyard at the upload says only `RPC failed; HTTP 403` in the yard (then Git's `Everything up-to-date`), and a refused deletion only `remote rejected`. The reason is in `sandyard log` alone.
2. Each Git request adds a `blocked git.sandyard.internal, port 80, by nono. No route of this run has this name and port.` to the log and the terminal, although the request then goes through.
3. A push that GitHub refuses (the workflow file) is logged as `allowed … Why: not-taken-by-github`.
4. The network from this computer to `github.com` failed now and then: plain `curl` outside any yard timed out connecting once in 12 tries, one TLS handshake got no answer, and one DNS lookup took more than 5 seconds. Through the route the same trouble holds the agent for long: two requests of Python's `urllib` got no answer within 30 and 40 seconds, and one `git fetch` waited 5 minutes before the route answered `502`. A part of `run.sh` that fails like this passes when run again.
5. Once, the answer to an LFS request with a body was cut off (`curl: (18) end of response with 180 bytes missing`). The route answers and closes without reading the body.
6. `sandyard run -e` refuses a value that looks like a token. The test sets its made-up marker inside the yard instead.

Repaired since, in `e0a50a7`: in a yard with pushing the record of nono was never checked, and `ls`, `allow`, `exec`, `shell` and `stop --yard` did not see that such a yard was running. And the log now calls the push of point 3 `NOT TAKEN BY GITHUB`. The false line of point 2 is gone: Git's first request comes without the proxy's sign-in, and the log now says that. A push that is refused for one of its branches or tags now names the reason in the yard too (point 1), when Git asked for a report and the names are safe to show. Other refusals are still a bare `403`.
