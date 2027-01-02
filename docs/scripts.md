# Scripts

This page is the one table for a program that runs `sandyard` and reads JSON. The fields of each answer are in [Reading inspection results](schema/inspection.md) and in the schema file named there. A refusal code is explained in [When Sandyard refuses](refusals.md).

Every JSON line begins with `schema_version`, currently 1. Exit `69` means the command or the option is not built yet. No other refusal uses `69`.

A command-line syntax error on any command except `prune` writes no JSON, prints the refusal to standard error, and exits `1`. For `test --json`, an unparseable `--time-limit` such as `0s`, a missing unit, or overflow does the same. `--rm` on `task` does the same. A syntax error of `prune --json` writes the JSON object, prints the refusal, and exits `2`.

| Command | Form | Exit codes | Standard error |
| --- | --- | --- | --- |
| `task` | `sandyard task --time-limit TIME claude -- -p TEXT` | `0` with commits, `10` without commits, `11` the command failed, `12` not started, `13` stopped, `14` a limit, `15` not known, `16` the report could not be written, `1` a syntax error or `--rm`. See [sandyard task](commands.md#sandyard-task). | A syntax error or `--rm` writes no JSON. An ordinary refused start gives `not-started` (`12`). During startup, a recognized stop gives `stopped` (`13`) and a time, memory or disk limit gives `limit` (`14`), even before the command runs. See [sandyard task](commands.md#sandyard-task). |
| `test --json` | `sandyard test --json -- COMMAND` | `0` the command ended well, `11` it failed, `12` not started, `13` stopped, `14` a limit, `15` not known, `16` the report could not be written, `1` a syntax error or an unparseable `--time-limit`. See [sandyard test](commands.md#sandyard-test). | A syntax error or an unparseable `--time-limit` writes no JSON. An ordinary refused start gives `not-started` (`12`). During startup, a recognized stop gives `stopped` (`13`) and a time, memory or disk limit gives `limit` (`14`), even before the command runs. A parseable `--time-limit` that is only too large gives `not-started` (`12`). See [sandyard test](commands.md#sandyard-test). |
| `check --json` | `sandyard check --json` | `0` every check passed, `1` a check failed or the command refused. See [sandyard check](commands.md#sandyard-check). | The refusal text, except `failed-check`: that code is only in the JSON. |
| `prove --json` | `sandyard prove --json` | `0` only when every tried promise held, `1` otherwise. With `--ten --json`, also give `--yes`. See [sandyard prove](commands.md#sandyard-prove). | Progress lines go here. `failed-proof` omits the refusal line. |
| `key ls --json` | `sandyard key ls --json` | `0` or `1`. See [sandyard key](commands.md#sandyard-key). | The refusal text. The same refusal is in the JSON `error`. |
| `model ls --json` | `sandyard model ls --json` | `0` or `1`. See [sandyard model](commands.md#sandyard-model). | The refusal text. The same refusal is in the JSON `error`. |
| `delete --dry-run --json` | `sandyard delete --dry-run --json` | `0` the yard would be deleted, `1` it would not, or the command refused. See [sandyard delete](commands.md#sandyard-delete). | The refusal text. The same refusal is in the JSON `error`. |
| `result --json` | `sandyard result --json` | `0` means the inspection succeeded. `1` is a refusal. Check the run outcome. See [sandyard result](commands.md#sandyard-result). | The refusal text. The same refusal is in the JSON `error`. |
| `log --json` | `sandyard log --json` | `0` means the inspection succeeded. `1` is a refusal. Check the run outcome. See [sandyard log](commands.md#sandyard-log). | The refusal text. The same refusal is in the JSON `error`. |
| `prune --json` | `sandyard prune --json` | Require exit `0` and a complete JSON object containing `data.yards`. Exit `2` covers usage errors and the initial check for owner folders inside a yard. Other refusals exit `1`. See [sandyard prune](commands.md#sandyard-prune). | The refusal text. The same refusal is in the JSON `error`. |
| `prune --yes` | `sandyard prune --yes TOKEN... --json` | `0` every chosen yard was removed. Exit 1 can mean some yards were already deleted. Check each `data.chosen` entry before retrying. Exit `2` covers usage errors and the initial check for owner folders inside a yard. See [sandyard prune](commands.md#sandyard-prune). | `not-all-removed` is only in the JSON. |
| `ls --json` | `sandyard ls --json` | Require exit `0` and a complete JSON list. Check any `unknown` entries. See [sandyard ls](commands.md#sandyard-ls). | The refusal alone. |
| `ls --waiting --json` | `sandyard ls --waiting --json` | Require exit `0` and a complete JSON list. Check any `not_checked` entries. See [sandyard ls](commands.md#sandyard-ls). | The refusal alone. |
| `diff --json` | `sandyard diff --json` | `0` only when the review was saved. `1` when it refused. See [sandyard diff](commands.md#sandyard-diff). | An early refusal writes no JSON. A late save failure can leave complete JSON. Require both `reviewed: true` and exit `0`. This counts toward landing despite omitted file contents. |
| `log --follow --json` | `sandyard log --follow --json` | Set a deadline. It can exit `0` without an end record, or wait with a damaged start and unresponsive user systemd. A later error exits `1`. See [sandyard log](commands.md#sandyard-log). | A refusal before the first line goes here alone. After that, each event is one JSON line. |

`task` and `test --json` write a flat report with `end`. `ls --json`, `ls --waiting --json`, `diff --json` and `log --follow --json` have no `error` field. The other commands in the table write one object with `schema_version`, `data` and `error`.

When `HOME` is unset, or the folders of Sandyard cannot be found, a command with an `error` field still writes that object and exits `1`. `task` and `test --json` write `not-started` JSON and exit `12`, unless a syntax error or an unparseable `--time-limit` on `test --json` exits `1` with no JSON. `ls`, `ls --waiting`, `diff` and `log --follow` write the refusal to standard error alone.

[`sandyard compare`](commands.md#sandyard-compare) has no `--json`. It writes text for a person, and exits `0` when it has shown both yards and `1` when it refuses. For the numbers of each yard, a program reads `sandyard result --json --yard NAME`.

`sandyard task` prints no warning that the yard ends when your last login session ends. The yard still ends then, unless linger is on. See [Install](install.md#after-the-installation).
