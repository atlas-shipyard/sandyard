# Install, update and remove

This page says how to install, update and remove Sandyard, `nono` and `pixi` for your own user.

A yard is an isolated workspace on this computer with its own copy of a project. `nono` is the sandbox inside each yard that enforces its file and network rules. `pixi` lets an agent install command-line tools and libraries into a yard without root.

## Install or update in one command

First install `bubblewrap`, `git`, `curl` and `ca-certificates` on Arch, Omarchy, Debian 13, Ubuntu 24.04 and Ubuntu 26.04. On Ubuntu also install `apparmor`, on Debian also `dbus-user-session`. See [What you need](#what-you-need) for the full list and package commands. If you just installed `dbus-user-session`, end all your sessions, wait about ten seconds and sign in again, or restart the computer.

Run this command in an empty folder, as your own user. It replaces any `install.sh` there and installs or updates Sandyard, `nono` `0.83.0` and `pixi` `0.87.0`. You can also [check the file first](#check-the-file-first).

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/atlas-shipyard/sandyard/releases/latest/download/install.sh -o install.sh && sh install.sh
```

After a successful install, add Sandyard to this terminal's `PATH`. On Ubuntu run `sandyard setup` after every install or update. Then check the protections on any system. These lines are for bash or zsh. In fish, take [its line](#after-the-installation) for the `PATH`, and then run `sandyard setup` (on Ubuntu) and `sandyard check`.

```sh
export PATH="$HOME/.local/bin:$PATH"
if grep -qx 'ID=ubuntu' /etc/os-release; then sandyard setup; fi
sandyard check
```

See [After the installation](#after-the-installation) for new terminals and other shells.

## Check the file first

To check `install.sh` against its checksum before it runs, use these commands instead. Each runs only if the one before it succeeded.

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/atlas-shipyard/sandyard/releases/latest/download/install.sh -o install.sh &&
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/atlas-shipyard/sandyard/releases/latest/download/install.sh.sha256 -o install.sh.sha256 &&
sha256sum -c install.sh.sha256 && sh install.sh
```

To read `install.sh` before running it, leave out `&& sh install.sh` at the end, inspect `install.sh`, and then run:

```sh
sh install.sh
```

Comparing `install.sh` with `install.sh.sha256` (and Sandyard's archive with `ARCHIVE.sha256`) uses checksums served from the same release page as the files themselves, so it shows only that a download arrived whole, not that the release page is genuine.

## What you need

- Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04 or Ubuntu 26.04 on a 64-bit PC (`x86_64`), with an active `systemd --user` session. The installer refuses any other architecture: `"Sandyard runs only on 64-bit PCs (x86_64)."` Windows is not supported. Sandyard does not support Linux inside Windows (WSL 2).
- The system packages `bubblewrap`, `git` (2.43 or newer), `curl` and `ca-certificates`, on Ubuntu also `apparmor`, on Debian also `dbus-user-session`, alongside the base tools `tar`, `gzip`, `sha256sum`, `flock`, `awk` and `sync`:
  - On Arch or Omarchy: `sudo pacman -S --needed bubblewrap git curl ca-certificates`
  - On both Ubuntu releases: `sudo apt-get update && sudo apt-get install -y bubblewrap git curl ca-certificates apparmor` (`apparmor` holds `/usr/sbin/apparmor_parser`, which `sandyard setup` runs)
  - On Debian 13: `sudo apt-get update && sudo apt-get install -y bubblewrap git curl ca-certificates dbus-user-session`; if you gave root a password in the installer, `sudo` does not work for your user, so run both `apt-get` commands as root (`su -`) without it. No `apparmor` package is needed. `dbus-user-session` gives your user a message bus. Debian 13's Linux 6.12 kernel meets the Linux 6.8 and Landlock v4 minimum that Sandyard and `nono` `0.83.0` need. Its `bubblewrap` 0.12 and `git` packages are also new enough.
- No Rust toolchain is needed to install or run Sandyard.
- To build the archive yourself, use Rust `1.100.1` (pinned in `rust-toolchain.toml`) with Cargo and the standard library licence files, a C compiler with the static C library, and Python 3.11 or newer. On Ubuntu 24.04, `sudo apt-get install build-essential python3` supplies the system build tools. The first build downloads the crates listed in `Cargo.lock` unless already cached.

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

Build the release archive on Ubuntu 24.04 with Rust `1.100.1` so it also works with the older C library on that system. From a checkout of this repository, run:

```sh
sh packaging/archive.sh target/dist
```

For an archive built from a Git checkout, `sandyard --version` names the commit, for example `sandyard 0.5.0 (0123456789ab)`. The archive script adds `, changed` when a tracked file differs from that commit. A plain `cargo build` says `(commit unknown)`, even in a checkout. A number ending in `-dev` belongs to an unreleased version.

To build an archive from unpacked sources without `.git`, set `SOURCE_DATE_EPOCH` to the file timestamp you want, in seconds since the Unix epoch. The program will say `(commit unknown)`.

To compare a build with a published release, check out its release commit (before any later documentation changes). Run `sh packaging/archive.sh target/dist --reproduce` and compare the resulting checksum with the one on the release page. This uses the original build's commit ID and file time recorded in the public commit message. Matching bytes also require the same compiler, C library, tar and gzip.

From the checkout, install Sandyard, `nono` `0.83.0` and `pixi` `0.87.0`.

```sh
sh packaging/install.sh target/dist/sandyard-x86_64-linux.tar.gz
```

On another computer, put `packaging/install.sh`, `target/dist/sandyard-x86_64-linux.tar.gz` and its `.sha256` file together in one folder. From that folder run `sh install.sh sandyard-x86_64-linux.tar.gz`. Without network access, follow the [offline instructions](#install-from-an-archive).

## What the installer checks and writes

- The files go to `~/.local/lib/sandyard/`: one version folder `v.XXXXXXXX` for the release (holding `sandyard`, `sandyard-wall`, `nono`, `pixi`, `root` and the notices) and the link `~/.local/lib/sandyard/current` to the version that counts. The link `~/.local/bin/sandyard` points to `current/sandyard`. Including the static `pixi` binary (`76,195,616` bytes, about `73 MiB`) increases each installed version folder by about `73 MiB`.
- The installer itself needs no administrator rights, changes no file of your shell, and starts nothing that it has downloaded. The system packages need administrator rights, and so does `sandyard setup` on Ubuntu (it uses `sudo`), without which no yard starts there. If you do not have them, ask an administrator to install the packages and to run `sandyard setup` of the same version of Sandyard as yours.
- The installer downloads over HTTPS (`--proto '=https' --proto-redir '=https'`) and checks SHA-256 before switching to the new version.
  - Sandyard's archive is checked against `ARCHIVE.sha256` and checked to hold only the expected regular files before unpacking.
  - `nono-needed` inside the verified Sandyard archive names the pinned `nono` version (`0.83.0`) and the SHA-256 checksum of the `nono` **program** (`1a4f3d08b981bf3bf201559161d68a84a1929e9e7697e598b1a934227ba0b4b3`, not the checksum of the `.tar.gz` archive). When `~/.local/lib/sandyard/current/nono` does not already match that checksum, `install.sh` downloads `nono-v0.83.0-x86_64-unknown-linux-gnu.tar.gz` from `https://github.com/nolabs-ai/nono/releases/download/v0.83.0/nono-v0.83.0-x86_64-unknown-linux-gnu.tar.gz`, extracts only `nono` (capped at 64 MiB), and checks its SHA-256 checksum.
  - `pixi-needed` inside the verified Sandyard archive names the pinned `pixi` version (`0.87.0`) and the SHA-256 checksum of the static musl `pixi` **program** (`51d801ebdaec6e04d8f3c50bc1d011b3781124314d9847ad46ce84034d9f4723`, not the checksum of the `.tar.gz` archive). When `~/.local/lib/sandyard/current/pixi` does not already match that checksum, `install.sh` downloads `pixi-x86_64-unknown-linux-musl.tar.gz` from `https://github.com/prefix-dev/pixi/releases/download/v0.87.0/pixi-x86_64-unknown-linux-musl.tar.gz`, extracts only `pixi` (capped at 128 MiB), and checks its SHA-256 checksum.
  - If a checksum differs, `install.sh` refuses with `sandyard: refused:` and leaves the current version in place.
- Run the installer again to update. `sandyard` itself never downloads `nono`, `pixi` or updates.
- Updating refuses while any yard is running or in use (if a run is going, end it with `sandyard stop`; if another Sandyard command is using the yard, wait until it ends) and while another `sandyard` command uses your keys or yards, and swaps `current` atomically in one rename. Your yards (with their sign-ins and copies), custom `config.toml` settings and run logs stay intact.

See [Tools and libraries inside a yard](tools.md) for how an agent installs tools and libraries with `pixi`, and what still does not work.

## After the installation

If `~/.local/bin` is not in your `PATH`, add it in the startup file of your shell. Run the line for your shell:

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

Debian 13, Arch and Omarchy do not need `sandyard setup`. Their standard kernels let ordinary users start `bubblewrap` in a user namespace without an AppArmor rule.

Unless the setting was changed, `systemd` stops your user services and running yards when your last login session ends, on a headless Debian 13 server as on the other systems. Saved work in each yard stays on disk. To let unattended or detached runs keep going after logout, run `loginctl enable-linger "$(id -u)"` without `sudo` in bash or zsh. Sandyard prints that command in a warning: before an unattended run starts, and for a detached run when you detach. See [Service-bound API keys](keys.md#where-keys-are-stored-on-the-host) for how keys are stored, and [Limits](limits.md#other-practical-limits) for what was not tested on Debian 13.

Check the protections required for a yard. Follow the advice for each failed check and run the command again before starting a yard.

```sh
sandyard check
```

In a Git repository on a branch with at least one commit, preview a run without starting a yard.

```sh
sandyard run --dry-run -- /usr/bin/true
```

A preview shows the plan and reserves nothing. The real start checks the protections and available resources again. To try it, run `sandyard run -- /usr/bin/true`. On success it exits `0` and leaves a stopped yard. Use `sandyard ls` to see its name.

## Remove

The script removes Sandyard (and the `nono` and `pixi` installed beside it) in two ways. Run it in the folder that holds `install.sh`; if you no longer have the file, download it again. From a checkout of this repository, write `packaging/install.sh` instead.

```sh
sh install.sh --remove
```

This removes Sandyard and keeps your yards. It asks first if you have any.

```sh
sh install.sh --remove --yes
```

This is the same without asking.

On a computer that several people use, their installations share the files of `sandyard setup`, so they need the same version of Sandyard, and `sh install.sh --remove --keep-administrator-files` removes only your own and leaves those files.

Removing starts the installed `sandyard`: it looks for work in your yards, and on Ubuntu it runs `sandyard setup --remove` to take away what `sandyard setup` installed. Taking away the administrator's files on Ubuntu needs your password; if removal fails, run the script again with your password or use `--keep-administrator-files`.

The script refuses when a yard is running or in use (if a run is going, end it with `sandyard stop` in the folder of its project, or with `sandyard stop --run NAME` from the first message of a first start; if another Sandyard command is using the yard, wait until it ends), when Sandyard itself is running (the message names the process, and `ps -fp` with that number shows it), or when started as `root` (run it as your own user, without `sudo`). Without a terminal, pass `--remove --yes`.

What it deletes: the version folders that the script made (including `nono` and `pixi` inside them), the administrator files from `sandyard setup`, and `~/.local/bin/sandyard`. The script keeps your settings in `~/.config/sandyard`, your logs in `~/.local/state/sandyard`, and your stored API keys, bindings, push settings and yards with their sign-ins in `~/.local/share/sandyard`. If set to absolute paths, `XDG_CONFIG_HOME`, `XDG_STATE_HOME` and `XDG_DATA_HOME` replace the respective parent folders. Installing Sandyard again brings the yards back.

To delete a yard for good, do it before you remove Sandyard: run `sandyard delete --yard NAME` in the folder of its project. `sandyard delete` works only while Sandyard is installed. If the script already asks whether to remove Sandyard, answer `n` first.

### Remove everything

This destroys all work in your yards that you have not landed, and your stored keys, sign-ins, settings and logs. Nothing brings them back. First run `sandyard ls`. In the folder of each project that it names, run `sandyard delete --yard NAME` for each of its yards, until `sandyard ls` lists none. `sandyard delete` refuses while a yard has work that is nowhere else, or a checkpoint. Save what you need, and then add `--force`. Then remove Sandyard with `sh install.sh --remove`, or on a computer that several people use with `sh install.sh --remove --keep-administrator-files`, and delete its three folders. If you have set `XDG_CONFIG_HOME`, `XDG_STATE_HOME` or `XDG_DATA_HOME` to absolute paths, the folders are there instead:

```sh
rm -rf ~/.config/sandyard ~/.local/state/sandyard ~/.local/share/sandyard
```

Then take the `PATH` line out of the startup file of your shell. If you switched linger on for Sandyard and need it for nothing else, run `loginctl disable-linger "$(id -u)"` without `sudo` in bash or zsh. A `sandyard prove` that was killed can leave `~/.local/lib/sandyard-prove` and `$XDG_RUNTIME_DIR/sandyard-prove`; delete them too. The services of the runs end with each run, and `sh install.sh --remove` takes away what `sandyard setup` installed. The keys were stored only in the folder `secrets` in `~/.local/share/sandyard`, so also revoke them where you got them, and delete the key of your GitHub App in its settings at GitHub.
