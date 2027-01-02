# Install, update and remove

This page says how to install, update and remove Sandyard, `nono` and `pixi` for your own user.

A yard is an isolated workspace on this computer with its own copy of a project. `nono` is the sandbox inside each yard that enforces its file and network rules. `pixi` lets an agent install command-line tools and libraries into a yard without root.

## Install or update

Pick your system and run the commands in an empty folder, as your own user (the `curl` command replaces any `install.sh` there). Ubuntu and Arch finish in one block; on Debian 13, sign out and in again between the two blocks if `dbus-user-session` was just installed. Each step runs only if the one before it succeeded. You can also [check the file first](#check-the-file-first).

<!-- os-tabs -->
<!-- os-tab:ubuntu:Ubuntu -->

### Ubuntu (24.04 and 26.04)

```sh
sudo apt-get update &&
sudo apt-get install -y bubblewrap git curl ca-certificates apparmor &&
curl --proto '=https' --tlsv1.2 -fsSL \
  https://github.com/atlas-shipyard/sandyard/releases/latest/download/install.sh \
  -o install.sh &&
sh install.sh &&
export PATH="$HOME/.local/bin:$PATH" && sandyard setup && sandyard check
```

<!-- os-tab:debian:Debian 13 -->

### Debian 13

```sh
sudo apt-get update &&
sudo apt-get install -y bubblewrap git curl ca-certificates dbus-user-session &&
curl --proto '=https' --tlsv1.2 -fsSL \
  https://github.com/atlas-shipyard/sandyard/releases/latest/download/install.sh \
  -o install.sh &&
sh install.sh
```

If you just installed `dbus-user-session`, end all your sessions, wait about ten seconds and sign in again (or restart). If you gave root a password in the installer and `sudo` does not work for your user, run both `apt-get` commands as `root` (`su -`) without `sudo`, and the rest as your own user. Then check (in bash or zsh):

```sh
export PATH="$HOME/.local/bin:$PATH" && sandyard check
```

<!-- os-tab:arch:Arch -->

### Arch and Omarchy

```sh
sudo pacman -Syu --needed bubblewrap git curl ca-certificates &&
curl --proto '=https' --tlsv1.2 -fsSL \
  https://github.com/atlas-shipyard/sandyard/releases/latest/download/install.sh \
  -o install.sh &&
sh install.sh &&
export PATH="$HOME/.local/bin:$PATH" && sandyard check
```

Arch and Omarchy do not need `sandyard setup`.

<!-- /os-tabs -->

All blocks use bash or zsh for `PATH`; see [After the installation](#after-the-installation) for fish and new terminals, and [What you need](#what-you-need) for package details. On Ubuntu, run `sandyard setup` again after every update. If you update from 0.6 or older and use a preset such as `claude`: Sandyard now looks for the agent in each of your `tool_dirs` and then its `bin` folder before the next one, so if two of them hold the agent, another one can start.

## Check the file first

To check `install.sh` against its checksum before it runs, use these commands instead. Each runs only if the one before it succeeded.

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/atlas-shipyard/sandyard/releases/latest/download/install.sh -o install.sh &&
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/atlas-shipyard/sandyard/releases/latest/download/install.sh.sha256 -o install.sh.sha256 &&
sha256sum -c install.sh.sha256 && sh install.sh
```

To read `install.sh` before running it, leave out `&& sh install.sh` at the end, inspect `install.sh`, and then run `sh install.sh`. Comparing `install.sh` with `install.sh.sha256` (and Sandyard's archive with `ARCHIVE.sha256`) uses checksums served from the same release page as the files themselves, so it shows only that a download arrived whole, not that the release page is genuine.

## What you need

- Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04 or Ubuntu 26.04 on a 64-bit PC (`x86_64`), with an active `systemd --user` session (`systemctl --user status` shows it). The installer refuses any other architecture: on 32-bit x86 it prints `"Sandyard runs only on 64-bit PCs (x86_64)."`, on Arm64 (`aarch64`) it prints `"Unsupported system ... Arm64 Linux is not supported in this build."`, and on other processors it prints `"Unsupported system ..."` with the detected system and architecture. Windows is not supported. Sandyard does not support Linux inside Windows (WSL 2).
- The system packages `bubblewrap`, `git` (2.43 or newer), `curl` and `ca-certificates`, on Ubuntu also `apparmor` (`/usr/sbin/apparmor_parser`, which `sandyard setup` runs), on Debian also `dbus-user-session` (gives your user a message bus; no `apparmor` package is needed; Debian 13's Linux 6.12 kernel, `bubblewrap` 0.12 and `git` meet the Linux 6.8 and Landlock v4 minimum), alongside the base tools `tar`, `gzip`, `sha256sum`, `flock`, `awk` and `sync`. See the [install blocks above](#install-or-update) for each system's package command (`pacman -Syu` also updates Arch, as Arch wants; on Debian without `sudo`, run both `apt-get` commands as `root` via `su -`).
- No Rust toolchain is needed to install or run Sandyard.
- To build the archive yourself, use Rust `1.100.1` (pinned in `rust-toolchain.toml`) with Cargo and the standard library licence files, a C compiler with the static C library, and Python 3.11 or newer. On Ubuntu 24.04 and 26.04, `sudo apt-get install build-essential python3` supplies the system build tools. The first build downloads the crates listed in `Cargo.lock` unless already cached.

## Install from an archive

Download `install.sh` as above. Replace `ARCHIVE` below with the path or HTTPS address of `sandyard-x86_64-linux.tar.gz`. Its `.sha256` file must be alongside it. Run this in the folder holding `install.sh`.

```sh
sh install.sh ARCHIVE
```

To install offline when you have also downloaded `nono-v0.83.0-x86_64-unknown-linux-gnu.tar.gz` and `pixi-x86_64-unknown-linux-musl.tar.gz` yourself:

```sh
sh install.sh ARCHIVE nono-v0.83.0-x86_64-unknown-linux-gnu.tar.gz pixi-x86_64-unknown-linux-musl.tar.gz
```

## Build the archive yourself

For building or testing from source, follow the [Rust installation instructions](https://rust-lang.org/tools/install/) to install `rustup` as your ordinary user. With the default installation, these commands put Cargo on the current shell's PATH and install the toolchain for this checkout. Run them from the repository root.

```sh
. "$HOME/.cargo/env"
rustup toolchain install 1.100.1 --profile minimal --component rustfmt,clippy
rustc --version
cargo --version
```

Build the release archive on Ubuntu 24.04 with Rust `1.100.1` so it also works with the older C library on that system, then install Sandyard, `nono` `0.83.0` and `pixi` `0.87.0` from the checkout:

```sh
sh packaging/archive.sh target/dist
sh packaging/install.sh target/dist/sandyard-x86_64-linux.tar.gz
```

For an archive built from a Git checkout, `sandyard --version` names the version of this page and the source, for example with `(source 0123456789ab)` after that version. These are the first digits of a checksum over the files that the program is built from, which `packaging/program-files.txt` lists. The source of a released version is the commit with its tag. In a clone, `sh packaging/archive.sh --source` with that tag prints its checksum. The archive script adds `, changed` when one of these files differs from the commit. A plain `cargo build` or a build from unpacked sources without `.git` says `(source unknown)`. A number ending in `-dev` belongs to an unreleased version. Up to 0.6.0 the digits, without the word `source`, are those of a commit.

To compare a build with a published release, check out its tag in a clone (for example `git checkout v0.7.0`), run `sh packaging/archive.sh target/dist --reproduce` and compare the checksum with the release page (matching bytes also require the same compiler, C library, tar and gzip). On another computer, put `packaging/install.sh`, `target/dist/sandyard-x86_64-linux.tar.gz` and its `.sha256` file together in one folder and run `sh install.sh sandyard-x86_64-linux.tar.gz` (without network, follow the [offline instructions](#install-from-an-archive)).

## What the installer checks and writes

- The files go to `~/.local/lib/sandyard/`: one version folder `v.XXXXXXXX` for the release (holding `sandyard`, `sandyard-wall`, `nono`, `pixi`, `root` and the notices) and the link `~/.local/lib/sandyard/current` to the version in use. The link `~/.local/bin/sandyard` points to `current/sandyard`. Including the static `pixi` binary (`76,195,616` bytes, about `73 MiB`) increases each installed version folder by about `73 MiB`.
- The installer itself needs no administrator rights, changes no file of your shell, and starts nothing that it has downloaded. The system packages need administrator rights, and so does `sandyard setup` on Ubuntu (it uses `sudo`), without which no yard starts there. If you do not have them, ask an administrator to install the packages and to run `sandyard setup` of the same version of Sandyard as yours.
- The installer downloads over HTTPS (`--proto '=https' --proto-redir '=https'`) and checks SHA-256 before switching to the new version.
  - Sandyard's archive is checked against `ARCHIVE.sha256` and checked to hold only the expected regular files before unpacking.
  - `nono-needed` inside the verified Sandyard archive names the pinned `nono` version (`0.83.0`) and the SHA-256 checksum of the `nono` **program** (`1a4f3d08b981bf3bf201559161d68a84a1929e9e7697e598b1a934227ba0b4b3`, not the checksum of the `.tar.gz` archive). When `~/.local/lib/sandyard/current/nono` does not already match that checksum, `install.sh` downloads `nono-v0.83.0-x86_64-unknown-linux-gnu.tar.gz` from `https://github.com/nolabs-ai/nono/releases/download/v0.83.0/nono-v0.83.0-x86_64-unknown-linux-gnu.tar.gz`, extracts only `nono` (capped at 64 MiB), and checks its SHA-256 checksum.
  - `pixi-needed` inside the verified Sandyard archive names the pinned `pixi` version (`0.87.0`) and the SHA-256 checksum of the static musl `pixi` **program** (`51d801ebdaec6e04d8f3c50bc1d011b3781124314d9847ad46ce84034d9f4723`, not the checksum of the `.tar.gz` archive). When `~/.local/lib/sandyard/current/pixi` does not already match that checksum, `install.sh` downloads `pixi-x86_64-unknown-linux-musl.tar.gz` from `https://github.com/prefix-dev/pixi/releases/download/v0.87.0/pixi-x86_64-unknown-linux-musl.tar.gz`, extracts only `pixi` (capped at 128 MiB), and checks its SHA-256 checksum.
  - If a checksum differs, `install.sh` refuses with `sandyard: refused:` and leaves the current version in place.
- Until the new version stands, the installer deletes only the version folder that it made in the same run. Afterwards it keeps the new version and the one that was in use before, and deletes older ones. So a third version folder needs room during an update. If the installer cannot find out which version was in use before, it keeps all of them and names them, and the next update deletes what is not needed.
- Run the installer again to update. `sandyard` itself never downloads `nono`, `pixi` or updates.
- An update refuses while a yard is running or in use, or another `sandyard` command is using your keys or yards. To end a run, use `sandyard stop --yard=NAME` in the project folder with the name from `sandyard ls`. On a first start, use `sandyard stop --run NAME` with the run name from the first message. For other commands, wait until they end. The installer switches `current` in one atomic rename. Your yards (with their sign-ins and copies), custom `config.toml` settings and run logs stay intact.
- `cpus` below 0.1, which 0.5.0 took, is refused after an update. Write at least `0.1` in [your settings](settings.md#your-rules).

See [Tools and libraries inside a yard](tools.md) for how an agent installs tools and libraries with `pixi`, and what still does not work.

## After the installation

If `~/.local/bin` is missing from `PATH`, run the line for your shell. Bash and zsh use a startup file. Fish saves the change in `fish_user_paths`.

```sh
# bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
# zsh
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
# fish (3.2 or newer), which also changes this terminal at once
fish_add_path ~/.local/bin
```

In bash or zsh, the line reaches new terminals only. For this terminal, run `export PATH="$HOME/.local/bin:$PATH"` too. Until `PATH` has it, `~/.local/bin/sandyard` starts Sandyard by its full name.

On either Ubuntu release, run `sandyard setup` once, and again after every update. It uses `sudo` and asks for your password to install `sandyard-wall`, `nono`, the empty root folder and Sandyard's narrow AppArmor rule under `/usr/lib/sandyard` and `/etc/apparmor.d/sandyard` while leaving Ubuntu's user-namespace protection on:

```sh
sandyard setup
```

When the rule or the folder that is there differs from the one of this version, for example because it is older or you have changed it, setup says so before it asks for your password, and when it cannot read one of them before that, it says so too. It replaces it and keeps the old one beside it, under a name with the date: `/etc/apparmor.d/.sandyard.old-DATE` and `/usr/lib/.sandyard.old-DATE`, with a number after it for a second one of the same day. Setup writes and checks the dated copy of a changed rule before it replaces the rule. You can read the copy without `sudo`. If setup fails and restores the rule, it removes the copy it just made. When setup cannot read the old rule at the end, it leaves it where it is, at `/etc/apparmor.d/.sandyard.setup`, and says so; the next `sandyard setup` keeps it beside in the same way. AppArmor does not load a file whose name starts with a dot. `sandyard setup --remove` does not put the old one back, but names it before the password question; delete it when you do not need it. When an update was interrupted after it had replaced one of them, `sandyard setup --remove` keeps the old one beside it in the same way and names it at the end.

Debian 13, Arch and Omarchy do not need `sandyard setup`. Their standard kernels let ordinary users start `bubblewrap` in a user namespace without an AppArmor rule.

Unless the setting was changed, `systemd` stops your user services and running yards when your last login session ends, on a headless Debian 13 server as on the other systems. Saved work in each yard stays on disk. To let unattended or detached runs keep going after logout, run `loginctl enable-linger "$(id -u)"` without `sudo` in bash or zsh. It then keeps all your user services running, not only Sandyard's. Sandyard prints that command in a warning: before an unattended run starts, and for a detached run when you detach. A run that `sandyard task` waits for also ends at that logout, unless linger is on. That command prints no such warning, because its standard error has only fixed sentences and the program that waits reads the report. See [Service-bound API keys](keys.md#where-keys-are-stored-on-the-host) for how keys are stored, and [Limits](limits.md#other-practical-limits) for what was not tested on Debian 13.

Run `sandyard check`, follow the advice for any failed check, and run it again before starting a yard. In a Git repository on a branch with at least one commit, preview a run without starting a yard:

```sh
sandyard run --dry-run -- /usr/bin/true
```

A preview shows the plan and reserves nothing (`/usr/bin/true` does nothing and exits `0`). The real start checks the protections and available resources again. To try it, run `sandyard run -- /usr/bin/true`. On success it exits `0` and leaves a stopped yard. Use `sandyard ls` to see its name.

## Going back to 0.9

Install 0.9 with `sh install.sh https://github.com/atlas-shipyard/sandyard/releases/download/v0.9.0/sandyard-x86_64-linux.tar.gz` (without an address, `install.sh` takes the latest release), and on Ubuntu run `sandyard setup`: until then no yard starts. 0.10 saves nothing that 0.9 does not know, so your yards, settings, logs and test records stay as they are. But you lose this:

- **A key route of 0.9 does not refuse a method named in the query or an answer `206 Partial Content`, and it passes on the headers `Range` and `If-Range`.** 0.9 also puts a key in `Accept-Encoding`, `Range`, `If-Range` or `_http_method` when its binding names that header.
- In a running live yard, 0.9's `allow` can open a server even while a stored key of this project, or of no project, is bound to it.
- At the key prompt of `sandyard key add` and `sandyard model add` with `--key`, Ctrl-D after typed text stores that text as the key.
- In 0.9, a file of another key with a second link stops `sandyard key revoke` and `sandyard key rm`.
- 0.9 refuses a limit with a space before its unit, such as `memory = "6 GiB"`, and then starts no yard with these rules. Write `"6GiB"`, which both take.
- 0.9's `prune` can offer a command that deletes an old copy that can hold the last copy of a delivery.
- In an Oh My Pi yard, 0.9's `admit` does not check the files that the preset protects, such as `AGENTS.md`.
- 0.9 has no `compare`.

## Going back to 0.8

Install 0.8 with `sh install.sh https://github.com/atlas-shipyard/sandyard/releases/download/v0.8.0/sandyard-x86_64-linux.tar.gz` (without an address, `install.sh` takes the latest release), and on Ubuntu run `sandyard setup`: until then no yard starts. 0.9 saves nothing that 0.8 does not know, so your yards, settings, logs and test records stay as they are. But you lose this:

- **Do not paste a key at a question of 0.8's `sandyard push on`:** 0.8 reads one line, so the other lines go to your shell, and a refusal can repeat what you typed.
- **0.8 can delete the last copy of a commit.** Its `delete` does not look at your branches again just before it removes a yard, and does not keep a yard that alone still has a commit that you gave to it. `prune --yes` and `run --rm` do look again, but can miss a commit that came and went during their first look. Do not reset or delete a branch while one of the three runs.
- 0.8 does not warn when your agent's program leads into a Git project where agents work.
- When the command of a yard ends, 0.8 can lose the end of an answer on a published port.

## Going back to 0.7

Install 0.7 with `sh install.sh https://github.com/atlas-shipyard/sandyard/releases/download/v0.7.0/sandyard-x86_64-linux.tar.gz` (without an address, `install.sh` takes the latest release), and on Ubuntu run `sandyard setup`: until then no yard starts. 0.8 saves nothing that 0.7 does not know, so your yards, settings, logs and test records stay as they are, and 0.7 reads the folders that `sandyard tools add` has listed. But you lose this:

- **0.7 starts what 0.8 refuses:** a yard with a tool folder inside its project, and an agent whose program lies in the project or leads into it. Work that you land can then change which program starts. Keep both outside the project.
- 0.7 has no `sandyard tools add`, and its `sandyard check` has no `--agent`.
- `sandyard result` says `"unfinished": false` while Git still has commits to pick, or changes put aside for a merge. `sandyard task` says `true`.
- `sandyard ls --waiting` counts commits that your branch had before, for example before `git reset`, and does not say that it may.
- 0.7 `sandyard test` reads the input it was started with. In a shell loop, give that command `</dev/null`, or the loop loses the rest of its list.

## Going back to 0.6

Your yards go on in 0.6. You can run, review and land them. Some things change:

- 0.6 does not know `sandyard test`. `diff`, `land` and `result` say nothing about a test.
- `sandyard prune` in 0.6 keeps a yard that has a record of a test, also one without work, and names a file that it does not know. With 0.7 or newer again, `prune` can remove it.
- When 0.6 writes its note about a copy, for example at `diff` or `land`, the record of the last landing is gone. No commit is lost.
- 0.6 looks in all your `tool_dirs` first, and then in their `bin` folders. Another program of the same name can start.
- In 0.6, paste a key as one line. Of a key that was broken over two lines, it stores only the first.

## Going back to 0.5

Do not reuse the name of a deleted yard in 0.5. It can give the same checkpoint number again. An old `sandyard undo --checkpoint <ID>` command can then restore a different copy, even after you return to a newer version.

Read the logs of runs of 0.6 and newer before going back: 0.5 keeps the files but answers some questions about them differently. If a request went out with a key and no answer came back, it calls the next line damaged and skips it. That request may already have taken effect.

## Remove

The script removes Sandyard (and the `nono` and `pixi` installed beside it) while keeping your yards. Run it in the folder that holds `install.sh` (from a checkout, use `packaging/install.sh`). The first line asks if you have any yards; `--yes` skips the prompt. If a yard runs or is replaced while you read the work preview, removal stops; run it again.

```sh
sh install.sh --remove
sh install.sh --remove --yes
```

On a computer that several people use, their installations share the files of `sandyard setup`, so they need the same version of Sandyard, and `sh install.sh --remove --keep-administrator-files` removes only your own and leaves those files.

Removing starts the installed `sandyard`: it looks for work in your yards, and on Ubuntu it runs `sandyard setup --remove` to take away what `sandyard setup` installed. Taking away the administrator's files on Ubuntu needs your password; if removal fails, run the script again with your password or use `--keep-administrator-files`.

If you start a command during the password question, removal gives it time to stop waiting for the stores. If the administrator files have gone and removal still stops, run `sh install.sh --remove` again to finish or `sandyard setup` to keep using Sandyard.

Removal refuses while a yard is running or in use. In its project folder, use `sandyard stop --yard=NAME` with the yard name from `sandyard ls`. On a first start, use `sandyard stop --run NAME` with the run name from the first message. Wait for any other Sandyard command to end. The script also refuses when Sandyard itself is running (the message names the process, and `ps -fp` with that number shows it), or when started as `root` (run it as your own user, without `sudo`). Without a terminal, pass `--remove --yes`.

What it deletes: the version folders that the script made (including `nono` and `pixi` inside them), the administrator files from `sandyard setup`, and `~/.local/bin/sandyard`. The script keeps your settings in `~/.config/sandyard`, your logs in `~/.local/state/sandyard`, and your stored API keys, bindings, push settings and yards with their sign-ins in `~/.local/share/sandyard`. If set to absolute paths, `XDG_CONFIG_HOME`, `XDG_STATE_HOME` and `XDG_DATA_HOME` replace the respective parent folders. Installing Sandyard again brings the yards back. Without `~/.local/lib/sandyard` the script deletes nothing of yours, also not `~/.local/bin/sandyard`.

Three small files can also stay in `/run/user/UID`, the folder that `$XDG_RUNTIME_DIR` usually names: `sandyard-orders` (which yard ends first when memory runs short), and `sandyard-offline-1.lock` and `sandyard-offline-2.lock` (the queue of commands that run without network). An empty folder `sandyard`, for the sockets of the runs, can stay in `$XDG_RUNTIME_DIR`. None of them holds your work. This folder is in memory: the system empties it when you have logged out everywhere, or with linger on, when the computer restarts.

To delete a yard for good, do it before you remove Sandyard: in the folder of its project, check what would be removed with `sandyard delete --dry-run --yard=NAME`, save any ignored or admitted files, files in the yard's home, or delivered commits you still need, and then run `sandyard delete --yard=NAME`. `sandyard delete` works only while Sandyard is installed. If the script already asks whether to remove Sandyard, answer `n` first.

### Remove everything

This destroys all work in your yards that you have not landed, and your stored keys, sign-ins, settings and logs. Nothing brings them back. First run `sandyard ls`. In the folder of each project that it names, preview each yard with `sandyard delete --dry-run --yard=NAME` before deleting it: `sandyard delete` without `--force` refuses while a yard has commits that are not on your branch, uncommitted files, a checkpoint, a landed commit that your branches and tags no longer hold, or the last copy of a commit you gave the yard when your project no longer holds it or Git cannot tell. It removes ignored files, unchanged files from `sandyard admit`, the yard's home folder, and a delivered commit that your project's Git still holds. Save any ignored or admitted files, files in the yard's home, or delivered commits you still need first. Then run `sandyard delete --yard=NAME` (adding `--force` only after saving anything that made it refuse) until `sandyard ls` lists none. Then remove Sandyard with `sh install.sh --remove`, or on a computer that several people use with `sh install.sh --remove --keep-administrator-files`, and delete its three folders. If you have set `XDG_CONFIG_HOME`, `XDG_STATE_HOME` or `XDG_DATA_HOME` to absolute paths, the folders are there instead:

```sh
rm -rf ~/.config/sandyard ~/.local/state/sandyard ~/.local/share/sandyard
```

If you added `~/.local/bin` only for Sandyard, remove the `PATH` line from `~/.bashrc` or `~/.zshrc`. In fish, remove just that entry instead.

```fish
set -l i (contains -i ~/.local/bin $fish_user_paths); and set -e fish_user_paths[$i]
```

If you switched linger on for Sandyard and need it for nothing else, run `loginctl disable-linger "$(id -u)"` without `sudo` in bash or zsh. The keys were stored only in the folder `secrets` in `~/.local/share/sandyard`, so also revoke them where you got them, and delete the key of your GitHub App in its settings at GitHub.

## Paths that Sandyard creates

An absolute `XDG_CONFIG_HOME`, `XDG_DATA_HOME` or `XDG_STATE_HOME` replaces `~/.config`, `~/.local/share` or `~/.local/state`. A relative value counts as not set. `$XDG_RUNTIME_DIR` is usually `/run/user/UID`. Without an absolute `XDG_RUNTIME_DIR`, Sandyard puts its sockets in `~/.local/state/run/sandyard/`, or in `$XDG_STATE_HOME/run/sandyard/`.

| Path | How to get rid of it |
| --- | --- |
| `~/.local/bin/sandyard` | `sh install.sh --remove` |
| `~/.local/lib/sandyard/` | `sh install.sh --remove`. This holds each installed version, with `nono` and `pixi`. |
| `~/.config/sandyard/` | Delete the folder after Sandyard is removed. It holds `config.toml`. |
| `~/.local/state/sandyard/logs/` | Delete `~/.local/state/sandyard` after Sandyard is removed. The logs stay when a yard is deleted. |
| `~/.local/share/sandyard/yards/` | `sandyard delete` for each yard, before you remove Sandyard. |
| `~/.local/share/sandyard/reviews/` | Goes with the yard. Deleting `~/.local/share/sandyard` also removes work and keys that can lie in that folder. |
| `~/.local/share/sandyard/secrets/` | Delete `~/.local/share/sandyard` only after every yard is deleted and Sandyard is removed. Work, keys or reviews can lie in that folder. Also revoke each key where you got it. |
| `~/.local/share/sandyard/keys/` | Delete `~/.local/share/sandyard` only after every yard is deleted and Sandyard is removed. Work, keys or reviews can lie in that folder. |
| `~/.local/share/sandyard/models/` | Delete `~/.local/share/sandyard` only after every yard is deleted and Sandyard is removed. Work, keys or reviews can lie in that folder. |
| `~/.local/share/sandyard/push/` | Delete `~/.local/share/sandyard` only after every yard is deleted and Sandyard is removed. Work, keys or reviews can lie in that folder. |
| `~/.local/share/sandyard/approvals/` | Delete `~/.local/share/sandyard` only after every yard is deleted and Sandyard is removed. Work, keys or reviews can lie in that folder. |
| `~/.local/share/sandyard/denials/` | Delete `~/.local/share/sandyard` only after every yard is deleted and Sandyard is removed. Work, keys or reviews can lie in that folder. |
| `~/.local/share/sandyard/tests/` | A finished test removes its own folder. A leftover folder under `tests/` can hold work: delete only that leftover, or delete `~/.local/share/sandyard` after every yard is deleted and Sandyard is removed. Work, keys or reviews can lie in that folder. |
| `~/.local/share/sandyard/upgrade/` | Delete `~/.local/share/sandyard` only after every yard is deleted and Sandyard is removed. Work, keys or reviews can lie in that folder. |
| `~/.local/share/sandyard/.checkpoint-number` | Delete `~/.local/share/sandyard` only after every yard is deleted and Sandyard is removed. Work, keys or reviews can lie in that folder. |
| `$XDG_RUNTIME_DIR/sandyard/` | The run removes its sockets. An empty folder can stay until you have logged out everywhere, or until the computer restarts if linger is on. Without an absolute `XDG_RUNTIME_DIR`, the sockets lie in `~/.local/state/run/sandyard/` or `$XDG_STATE_HOME/run/sandyard/`. |
| `/run/user/UID/sandyard-orders` | The same logout or restart. |
| `/run/user/UID/sandyard-offline-1.lock` and `sandyard-offline-2.lock` | The same logout or restart. |
| `/usr/lib/sandyard/` | On Ubuntu, `sh install.sh --remove` runs `sandyard setup --remove`. |
| `/etc/apparmor.d/sandyard` | The same removal. |
| `/etc/apparmor.d/.sandyard.old-*` and `/usr/lib/.sandyard.old-*` | `setup --remove` leaves them. Save needed backups first. Delete them yourself. They need `sudo`. |
| `/etc/apparmor.d/.sandyard.setup` and `/usr/lib/.sandyard.setup` | Retry setup before deleting staging files. They can hold the only old rule. Save needed backups first. |
| `/run/sandyard-setup.lock` | Goes when the computer restarts. |
| `~/.local/lib/sandyard-prove/` | `sandyard prove` removes it. After a kill, allow four minutes for proof yards to stop. Rerun prove for cleanup. Inspect any refused folder before deleting it. |
| `$XDG_RUNTIME_DIR/sandyard-prove/` | The same as the prove folder above. |
| `~/.local/bin/yard-task` | Delete the file if you installed `yard-task`. |
| `~/.config/yard-task/` | The `yard-task` script reads this. Delete the folder if you made settings there. |
| `~/.local/state/yard-task/` | Finish pending tasks and save reports before deleting yard-task state. It holds recovery records too. |
