# Reading inspection results

For a valid command line, each invocation below writes one JSON object and a newline.
The first field is `schema_version` (currently 1). On success `error` is null. On failure
it contains a stable `code`, a human-readable `message` and a nullable `hint`. If
collection failed, `data` can be null. A preview may return partial information with its
refusal. A failed probe returns the full check list and the error code `failed-check`.
Exit codes, and what goes to standard error, are in [Scripts](../scripts.md).

`ls --json`, `ls --waiting --json`, `diff --json` and `log --follow --json` are not in
the list below. [Scripts](../scripts.md) says what they write when they refuse.
[ls.json](ls.json), [waiting.json](waiting.json), [diff.json](diff.json) and
[log.json](log.json) describe a successful object; they have no `error` field.

* `check --json` lists each required probe in `data.checks`. Use `name` for the check,
  `passed` for the outcome, `detail` for the explanation and `advice` for the
  suggested remedy. Apart from `data.checks`, `data.socket_files` reports whether yards on
  this computer allow their own socket files (`allowed`, `summary`, `reason` and nullable
  `help` for blocked systems), without failing `check` when sockets are blocked.
  Only with `--agent NAME` there is `data.agent`. It has `name`, `passed`, `program` (the path
  that a new yard starts, or null), `detail`, `advice` when `passed` is false, and `note` when
  your `PATH` has another program of that name first, or with the warning about a program that
  leads into a Git project (both can stand there, on lines of their own). If `passed` is false, the error code is
  `failed-check`, also when every entry of `data.checks` passed. The agent is not started.
* `prove --json` lists every promise in `data.promises`. `result` is `held`, `not held`,
  `not tested` or `invalid`, and `reason` says why. `control` says where the attempt had to
  work: `outside`, `inside` for one that is only in a yard, or null for `not tested`.
  `milliseconds` says how long its looks took together, without the start of a yard.
  `groups_without_answer` names each group without a `held` or `not held`, and `not_claimed`
  what Sandyard does not promise. `counts` has only the promises. With `--ten`,
  its four answers are in `data.ten.results`. The error code is `failed-proof` when an
  attempt or one of these answers is `not held` or `invalid`, for example. See [prove.json](prove.json).
* `key ls --json` lists public bindings in `keys`. Each key has `name`, `state`
  (`ready`, `no-binding`, `interrupted-update`, `missing-secret`, `not-encrypted`,
  `header-not-taken` or `unfinished-migration`; `header-not-taken` came later than the first
  schema of version 1 and keeps `schema_version` 1, so treat a state that you do not know as a key that no request can use
  and check an output with the schema files of the release that wrote it), `host`, `port`, `header`, `methods`, `paths`,
  `projects` and `unassigned`. Empty `methods` means all seven supported ones. A null host
  means no binding. For a binding, `missing-secret` means the file is absent, lacks a recognized
  header or data after it, or exceeds the reader's size limit. `ready` describes the binding
  and these file checks. `data.secret_values_checked` is always false. Even a key listed as
  `ready` can be incomplete or fail to decrypt.
  An empty project list means no grants. Null `projects` with
  `unassigned` true marks a key without a project. Each project has
  `folder` and `state` (`present`, `gone` or `another-project`).
  `unretired_legacy` names records still awaiting cleanup. Only a key from a
  development version before 0.5 can be unassigned, `unfinished-migration` or in this list.
* `model ls --json` lists owner-named model servers in `servers`. Each server has `name`, `state`
  (`ready`, `missing-key`, `not-encrypted`, `orphan-key` or `damaged`), `program` (`llama-server`,
  `vllm` or null, as the owner named it and not checked), `address`, `place`
  (`this-computer`, `private-network`, `tailscale` or null), `models`, `certificate_sha256`,
  `certificate_expires_at`, `certificate_expired` and `has_key`. `has_key` says whether a stored key
  for this server is there now. It is false when you saved none, and also when its file is
  missing (`missing-key`). A file without a recognized header or data after it, or one exceeding
  [the size limits for API keys](../keys.md#list-keys-and-bindings), gives `damaged` and
  `has_key` false. Listing reads no key, so true
  does not promise that the key can be decrypted or that the server takes it. Never contains a key.
  Only the text of `sandyard model ls` says why a server is `damaged`, how many leftover key
  files an earlier save left, and which unexpected entries its folder has.
  See [model.json](model.json).
* `log --json` gives `run_id`, `yard`, `preset`, `start`, `end`, `reason`,
  `exit_code`, `events`, `problems` and `unbelieved_files`, and `memory_cause`
  when `reason` is `memory-limit-exceeded` and the log records one
  (`for-other-yards`, `for-computer`, `before-memory-guard`, `own-limit`, `shared-limit`,
  `memory-guard`, `computer` or `unknown`). Missing start or end
  fields are null. Each entry in `events` follows [log.json](log.json). Finished
  logs include the final connection byte counts. When a throwaway yard stays, one
  `retained` event after `end` says why. `log --follow --json` stops at the end
  record, so that later `retained` event is in `log --json` and in plain `sandyard log`.
* `result --json` says in numbers what is in a stopped yard's copy now and how its last run ended, and never counts
  as a review. If it cannot match the last run to this worktree, it refuses with
  `unsupported-project`. No text in `data` was chosen by the yard. What nobody knows is null, and a null `run`
  means that no run is recorded or that the last run is not known. `other_yards` gives only three numbers (`yards`, `files`,
  `not_known`) with no yard or file names, or null when this yard's own look is not known, the yard
  or a branch changed after the look, or the yards list could not be read; omitting `--yard` when several yards
  exist refuses without naming the yards and points to `sandyard ls`. When `run.end_reason` is `memory-limit-exceeded` and the log
  records a cause, `run.memory_cause` names it. If `blocked_connections_more` is true, the log is not complete, and
  there can be more. `run.input_cut` is there, and true, only when the log says that the command got only a part of
  its input. `last_test` says how the last `sandyard test` of this commit ended, without its command. It is
  null when that test does not count any more, and left out when none is recorded. `worktree_id`, `shown_by_diff`
  and `on_your_branch` say what became of these commits, and `last_landing` what the last `land` knew. It is left out
  when no landing is recorded, and `not-known` when `land` was interrupted after Git had begun to change your branch.
  After an earlier interruption it still says what it said before. On a disk that keeps no time of birth for folders it
  is always `not-known`. `result` compares the state of the yard and of your branch before its look and after it. A change
  that is taken back within the look is not seen. After a change it looks again, at most three times in all, and it does
  not wait for a command that holds the yard then. If no look ends without a change, or the state cannot be read,
  `last_landing` is `not-known` too, also when nothing has landed, `last_test` (if one is recorded), `on_your_branch`
  and `other_yards` are null, and `shown_by_diff` is false. All other facts, also `up_to_date`, are then those of the
  last look that came to its end. The fields are in
  [result.json](result.json).
* `delete --dry-run --json` gives `would_delete`, `yard`, `project`, `copies`,
  `checkpoints`, `sign_ins` and `named_first`. Each copy has `folder`, `gone`,
  `safe`, `look` and `reason`. Each sign-in has `preset` and `state` (`there` or
  `maybe`, which it always is for OMP).
  `look` has `commits`, `unnamed`, `places`, `more_places`, `changed`,
  `staged`, `unstaged`, `new`, `hidden`, `nested`, `ignored`, `folders`,
  `admitted`, `unfinished` and `worktrees` (`names` and `more`). `staged` and
  `unstaged` split the files of `changed`, and one file can be in both. `nested`
  counts repositories inside a folder with committed files. A null `look` has a
  `reason` (`missing_copy` or `unreadable`). This includes `unreadable` when Git
  can no longer count the landed commits that your branches and tags have lost.
  Null `checkpoints` means unknown.
  Early refusals can leave lists empty. Each place or ignored folder is a pair
  containing its name and count. If only a rest of an unfinished deletion is there,
  nothing is looked at: the lists are empty, and `project` and `checkpoints` are null.
  `named_first` is true if the first run of the yard ended before the yard had its name,
  and this command has given it its name. Nothing else is changed, except that this command,
  like every other one, first finishes what a killed command has left in the yard.
  `safe` means that `delete` would not refuse because of that copy. It does not look for
  a dropped stash, or for the commits of a worktree that is gone.

After JSON decoding, project and copy folders are ordinary strings. Invalid UTF-8
in filesystem paths becomes U+FFFD. Key fields retain their original punctuation.
Log event text, probe explanations and work names in `places`, `folders` and
`worktrees.names` already contain display escapes for unsafe characters.
Treat all decoded strings as untrusted before displaying them.

* `prune --json` and `prune --dry-run --json` give the same read-only list, in `yards`, in
  catalog order. `id`, `project`, `last_run`, `stopped_at` and `stopped_for_seconds` are null
  when they are not known, and a stop in the future has no age. `bytes` is the apparent length
  of regular files, each once, over the yard and its review storage; `bytes_complete` is false
  when anything could not be counted. `removable` is true only when `keep` is empty and the
  ID, the last stop and the review token are known. `token` is the review token of a removable
  yard and null for every other: its version, the yard ID, the end of the last stop in
  milliseconds and a SHA-256 digest over the yard's identity, last stop, copies, lock file and
  the names, inodes, sizes, modes and change times of all its files with its home and review
  storage. Two lists give the same token as long as nothing of that changed. A token permits
  nothing by itself. `keep` lists each reason as it is serialized in
  [prune.json](prune.json). For a `delivery` reason, `detail` identifies the earlier
  commit and gives the branch command when it is available. The same warnings appear
  in the optional `copies[].look.deliveries` list of a deletion preview.
  `warning` is non-null exactly when a removable yard is listed.
  Nothing is changed.
* `prune --yes TOKEN... --json` gives `chosen`, one entry for each token in the order given:
  the `token`, the yard `id` in it, the name of the yard with this ID as `yard` (null when
  none was found) and `outcome`. `removed` means that this command removed the yard with its
  home; the logs stay, and `last_run` names the last one. `kept` means that nothing of the yard
  was removed, and `reason` says why: `unchanged`, `replaced`, `gone`, `started_again`,
  `changed_files`, `new_checkpoint`, `busy`, `still_writing`, `unreadable`, `out_of_time`
  or `stopped` (Ctrl-C), with each finding in `keep`. `unchanged` is a schema fallback meaning nothing
  spoke against the yard, though normal runs rewrite that case to `busy` or `unreadable`. `partly_removed` means that the yard lost its name
  and is gone for every command, but a part of it is still there: `left` says what, and
  `next` how to finish it. `not_looked_at` means that Ctrl-C ended the command before this
  yard. `error` is null only when every chosen yard is `removed`, and the exit code is then 0;
  else its code is `not-all-removed`. The second line of [prune.golden.json](prune.golden.json)
  shows what the entries can look like.
