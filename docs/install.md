# Install, update and remove

This page says how to install, update and remove Sandyard, `nono` and `pixi` for your own user.

Nothing is released yet. The release address in `install.sh` does not work until a release is published on GitHub. Once a release is published, one command installs Sandyard, `nono` `0.83.0` and `pixi` `0.87.0` on a clean computer without Rust. Before then, build the release archive once on a machine with Rust and run `install.sh` with that archive.

## What you need

- Arch, Omarchy or Ubuntu 24.04 on a 64-bit PC (`x86_64`), with an active `systemd --user` session. The installer refuses any other architecture: `"Sandyard runs only on 64-bit PCs (x86_64)."`
- The system packages `bubblewrap`, `git` (2.43 or newer, as Ubuntu 24.04 and Arch ship) and `curl`, alongside the base tools `tar`, `gzip`, `sha256sum`, `flock` and `sync`:
  - On Arch or Omarchy: `sudo pacman -S --needed bubblewrap git curl`
  - On Ubuntu 24.04: `sudo apt-get update && sudo apt-get install -y bubblewrap git curl`
- No Rust toolchain is needed to install or run Sandyard.
- Only to build the archive from source before a release is published: Rust `1.100.1` (pinned in `rust-toolchain.toml`), a C compiler and `python3`.

## Install or update in one command

Once releases are published, one command downloads `install.sh` over HTTPS into the current folder (replacing any `install.sh` file already there) and installs or updates Sandyard, `nono` `0.83.0` and `pixi` `0.87.0` for your own user:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/atlas-shipyard/sandyard/releases/latest/download/install.sh -o install.sh && sh install.sh
```

To read `install.sh` before running it, run the `curl` command first, inspect `install.sh`, and then run:

```sh
sh install.sh
```

Comparing `install.sh` with `install.sh.sha256` (and Sandyard's archive with `ARCHIVE.sha256`) uses checksums served from the same release page as the files themselves, so it shows only that a download arrived whole, not that the release page is genuine.

To install or update from a release archive already on disk or at an `https://` address (with its checksum in `ARCHIVE.sha256`):

```sh
sh install.sh ARCHIVE
```

To install offline when you have also downloaded `nono-v0.83.0-x86_64-unknown-linux-gnu.tar.gz` and `pixi-x86_64-unknown-linux-musl.tar.gz` yourself:

```sh
sh install.sh ARCHIVE nono-v0.83.0-x86_64-unknown-linux-gnu.tar.gz pixi-x86_64-unknown-linux-musl.tar.gz
```

## Build the archive from source (before a release)

From a checkout of this repository on a machine with Rust `1.100.1`, build the release archive and its `.sha256` file:

```sh
sh packaging/archive.sh target/dist
```

Then install Sandyard, `nono` `0.83.0` and `pixi` `0.87.0` with one command (either on the same computer or after copying `packaging/install.sh`, `sandyard-x86_64-linux.tar.gz` and `sandyard-x86_64-linux.tar.gz.sha256` to a clean computer without Rust):

```sh
sh packaging/install.sh target/dist/sandyard-x86_64-linux.tar.gz
```

## What the installer checks and writes

- The files go to `~/.local/lib/sandyard/`: one version folder `v.XXXXXXXX` for the release (holding `sandyard`, `sandyard-wall`, `nono`, `pixi`, `root` and the notices) and the link `~/.local/lib/sandyard/current` to the version that counts. The link `~/.local/bin/sandyard` points to `current/sandyard`. Including the static `pixi` binary (`76,195,616` bytes, about `73 MiB`) increases each installed version folder by about `73 MiB`.
- It needs no administrator rights, changes no file of your shell, and starts nothing that it has downloaded.
- Every download uses HTTPS (`--proto '=https' --proto-redir '=https'`) and is verified by SHA-256 before anything changes:
  - Sandyard's archive is checked against `ARCHIVE.sha256` and checked to hold only the expected regular files before unpacking.
  - `nono-needed` inside the verified Sandyard archive names the pinned `nono` version (`0.83.0`) and the SHA-256 checksum of the `nono` **program** (`1a4f3d08b981bf3bf201559161d68a84a1929e9e7697e598b1a934227ba0b4b3`, not the checksum of the `.tar.gz` archive). When `~/.local/lib/sandyard/current/nono` does not already match that checksum, `install.sh` downloads `nono-v0.83.0-x86_64-unknown-linux-gnu.tar.gz` from `https://github.com/nolabs-ai/nono/releases/download/v0.83.0/nono-v0.83.0-x86_64-unknown-linux-gnu.tar.gz`, extracts only `nono` (capped at 64 MiB), and checks its SHA-256 checksum.
  - `pixi-needed` inside the verified Sandyard archive names the pinned `pixi` version (`0.87.0`) and the SHA-256 checksum of the static musl `pixi` **program** (`51d801ebdaec6e04d8f3c50bc1d011b3781124314d9847ad46ce84034d9f4723`, not the checksum of the `.tar.gz` archive). When `~/.local/lib/sandyard/current/pixi` does not already match that checksum, `install.sh` downloads `pixi-x86_64-unknown-linux-musl.tar.gz` from `https://github.com/prefix-dev/pixi/releases/download/v0.87.0/pixi-x86_64-unknown-linux-musl.tar.gz`, extracts only `pixi` (capped at 128 MiB), and checks its SHA-256 checksum.
  - If any byte of Sandyard's archive, `nono` or `pixi` does not match, `install.sh` refuses with `sandyard: refused:` and changes nothing.
- Only `install.sh` ever fetches anything over the network. `sandyard` itself never downloads `nono`, `pixi` or updates.
- Updating refuses while any yard is running or in use (`sandyard stop` first), and swaps `current` atomically in one rename. Your yards (with their sign-ins and copies), custom `config.toml` settings and run logs stay intact.

See [Tools and libraries inside a yard](tools.md) for how an agent installs tools and libraries with `pixi`, and what still does not work.

## After the installation

If `~/.local/bin` is not in your `PATH`, add it in your shell:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

On Ubuntu 24.04, run `sandyard setup` once, and again after every update. It asks for your password to install `sandyard-wall`, `nono`, the empty root folder and Sandyard's narrow AppArmor rule under `/usr/lib/sandyard` and `/etc/apparmor.d/sandyard` while leaving Ubuntu's user-namespace protection on:

```sh
sandyard setup
```

Then verify that every protection works:

```sh
sandyard check
```

Inside any Git repository with at least one commit, `sandyard run -- /usr/bin/true` starts a yard and exits `0`.

## Remove

The script removes Sandyard (and the `nono` and `pixi` installed beside it) in two ways. Before a release it is `packaging/install.sh` in your checkout of this repository:

```sh
sh install.sh --remove
```

This removes Sandyard and keeps your yards. It asks first if you have any.

```sh
sh install.sh --remove --yes
```

This is the same without asking.

Removing starts the installed `sandyard`: it looks for work in your yards, and on Ubuntu it runs `sandyard setup --remove` to take away what `sandyard setup` installed. Taking away the administrator's files on Ubuntu needs your password; if they remain, nothing of yours is removed, and you must run the script again and give your password.

The script refuses when a yard is running or in use (`sandyard stop` first), when Sandyard itself is running (`pgrep -af sandyard` shows it), or when started as `root` (run it as your own user, without `sudo`). Without a terminal, pass `--remove --yes`.

What it deletes: the version folders that the script made (including `nono` and `pixi` inside them), the administrator files from `sandyard setup`, and `~/.local/bin/sandyard`. What stays: your settings (`~/.config/sandyard`), your logs (`~/.local/state/sandyard`), and, in `~/.local/share/sandyard` (or below `$XDG_DATA_HOME`), your stored API keys, bindings, push settings, and yards with their sign-ins. Installing Sandyard again brings the yards back.

To delete a yard for good, do it before you remove Sandyard: run `sandyard delete --yard NAME` in the folder of its project. `sandyard delete` works only while Sandyard is installed. If the script already asks whether to remove Sandyard, answer `n` first.
