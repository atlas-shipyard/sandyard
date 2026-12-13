# Install, update and remove

This page says how to install, update and remove Sandyard for your own user.

Nothing is released yet. The release address in the script does not work until then, so today you build the archive from this repository first. After a release is published, you will only need to download `install.sh` from the release page and run `sh install.sh`.

## What you need

- Arch, Omarchy or Ubuntu 24.04 on a 64-bit PC. The script refuses any other machine: "Sandyard runs only on 64-bit PCs (x86_64)."
- The programs `curl`, `tar`, `sha256sum`, `flock` and `sync`. The script runs them but does not check for them first: if one is missing, the script stops.
- To build from source before a release: Rust `1.100.1` (pinned in `rust-toolchain.toml`), a C compiler, `python3`, `gzip`, `bubblewrap` and `git`.
- The program nono, in the version that the script names. The script reads this version, and its checksum, from the file `nono-needed` in the archive.

## Build and install from source (before a release)

From a checkout of this repository, build the release archive and install it:

```sh
sh packaging/archive.sh target/dist
sh packaging/install.sh target/dist/sandyard-x86_64-linux.tar.gz
```

If `~/.local/bin` is not in your `PATH`, add it in your shell:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

## Install or update

Once releases are published, the script installs or updates in two ways:

```sh
sh install.sh
```

This installs or updates from the release page.

```sh
sh install.sh ARCHIVE
```

This does the same from a file or an https address, with the checksum in `ARCHIVE.sha256`.

What it does:

- The files go to `~/.local/lib/sandyard/`: one folder for each version, and the link `~/.local/lib/sandyard/current` to the folder that counts. The link `~/.local/bin/sandyard` goes to the program.
- It needs no administrator rights, and it changes no file of your shell.
- Installing starts nothing that it has downloaded.
- It compares the checksum of the archive with `ARCHIVE.sha256`. When the checksum is not there or not right, nothing is changed.
- An update keeps your yards, settings and logs. The script says: "Your yards, settings and logs are as before."
- If `~/.local/bin` is not in `PATH`, add it yourself. The script only tells you to do it; it changes no file of your shell.

## nono

Sandyard needs the program nono. nono is not in the archive, and nothing downloads it for you.

Get `nono-vVERSION-x86_64-unknown-linux-gnu.tar.gz` from the official page `https://github.com/nolabs-ai/nono/releases/tag/vVERSION`, and unpack it. Write the version that the script names in place of `VERSION`.

Compare the checksum of the program nono (not of the archive):

```sh
sha256sum nono
```

It must print the number that the script prints. Then run:

```sh
install -m755 nono ~/.local/lib/sandyard/current/nono
```

## After the installation

On Ubuntu, run `sandyard setup`, also after every update. It asks for your password.

Then run `sandyard check`. It says whether this computer is ready.

## Remove

The script removes Sandyard in two ways. Before a release it is `packaging/install.sh` in your checkout of this repository:

```sh
sh install.sh --remove
```

This removes Sandyard and keeps your yards. It asks first if you have any.

```sh
sh install.sh --remove --yes
```

This is the same without asking.

Removing starts the installed sandyard: it looks for work in your yards, and it takes away what `sandyard setup` has installed. On Ubuntu, taking away the files of the administrator needs your password; if they are still there, nothing of yours is removed, and you must run the script again and give your password.

The script refuses when a yard is running or in use. Stop it with `sandyard stop`, then run the script again. It refuses when Sandyard itself is running; `pgrep -af sandyard` shows it. Stop it, then run again. Without a terminal, run `sh install.sh --remove --yes`. The script also refuses to run as the root user: run it as your own user, without `sudo`.

What it deletes: the version folders that the script made, with the nono beside them, and the link `~/.local/bin/sandyard`. What stays: your settings and logs, and your yards with their sign-ins, in `~/.local/share/sandyard/yards` (or below `$XDG_DATA_HOME`, if you have set it). Installing Sandyard again brings the yards back.

To delete a yard for good, do it before you remove Sandyard: run `sandyard delete --yard NAME` in the folder of its project. `sandyard delete` works only while Sandyard is installed. If the script already asks whether to remove Sandyard, answer no first.
