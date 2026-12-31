# Tools and libraries inside a yard

Every yard includes a pinned, checksum-checked `pixi` (`0.87.0`) mounted read-only at `/run/pixi/pixi`. An agent can install command-line tools and C or C++ libraries inside the yard's own home (`/home/yard/env`) without `sudo`, without changing `/usr` or your real home folder, and without touching your Git copy.

## Allowing the package server

`conda.anaconda.org` is on no preset's default server list. Before a yard can download packages from `conda-forge`, allow it for that yard (or `--global` for all yards that have no [list of their own](settings.md#your-rules)). Run the command in the project folder, replacing `hello` with the yard's name. When the project has several yards at the start, the `pixi` instructions in `/run/sandyard/yard.json` include the yard name. The command needs a yard. If the project has none yet, `sandyard run -- /usr/bin/true` makes one, and `sandyard ls` shows its name.

```sh
sandyard allow conda.anaconda.org --yard hello
```

> **Note:** Sandyard's network rules check server names and ports, not URL paths. Allowing `conda.anaconda.org` opens every channel stored on `conda.anaconda.org`, not only `conda-forge`, and the rule cannot tell them apart.

`pixi`'s telemetry server (`installation-ping.prefix.dev`) is on no preset's list. It stays blocked unless you allow it.

## Installing a command-line tool

Inside the yard, `PIXI_HOME` is `/home/yard/env`, `PIXI_CACHE_DIR` is `/home/yard/env/cache`, and `PATH` puts `/run/pixi` first and `/home/yard/env/bin` last (`/run/pixi:/usr/local/bin:/usr/bin:/bin:/home/yard/env/bin`). Putting `/run/pixi` first guarantees `pixi` always resolves to the pinned binary rather than any other copy on the host system, while putting `/home/yard/env/bin` last means tools installed with `pixi` can never replace programs that the computer already has (such as `git`, `sh`, or other system tools).

To install a global tool such as `jq` or `ffmpeg`:

```sh
pixi global install jq
```

Installed shims appear in `/home/yard/env/bin`. If the computer does not already have a program of that name, it runs directly by name (also in later runs of the same yard). A program of the system wins over the same program installed with `pixi` (for example, on Ubuntu `jq` runs `/usr/bin/jq` rather than the newly installed `jq`); to run the installed version in that case, invoke its whole path (`/home/yard/env/bin/jq --version`).

## Installing a library and building against it

To install libraries without putting `.pixi` or `pixi.lock` inside `/work/shop`, create an environment under `/home/yard/env` and pass `--manifest-path`:

```sh
pixi init /home/yard/env/dev
pixi add --manifest-path /home/yard/env/dev/pixi.toml pkg-config json-c
```

When building C or C++ code against the installed library, point `pkg-config` and the compiler/linker at that environment. This example needs GCC on your computer and a `main.c` in the project:

```sh
export PKG_CONFIG_PATH=/home/yard/env/dev/.pixi/envs/default/lib/pkgconfig
/usr/bin/gcc main.c -o main \
  $(/home/yard/env/dev/.pixi/envs/default/bin/pkg-config --cflags --libs json-c) \
  -Wl,-rpath,/home/yard/env/dev/.pixi/envs/default/lib
```

Because both `PIXI_HOME` and `PIXI_CACHE_DIR` live on the yard's disk (not the memory-backed `/tmp`), cached packages hard-link into the environment, count against the yard's disk reserve, and are removed completely by `sandyard delete`. If an agent runs `pixi` directly in `/work/shop` and commits a `.pixi/` folder, `sandyard diff` lists `.pixi` under dependency-folder risks.

## Node, Python, Rust and Go

A yard runs programs from its `PATH` (`/run/pixi:/usr/local/bin:/usr/bin:/bin:/home/yard/env/bin`). Sandyard does not read `.nvmrc`, `.python-version`, `rust-toolchain.toml` or `go.mod`.

- `node` ignores `.nvmrc`, and `python3` ignores `.python-version`.
- On Ubuntu 24.04 and Debian 13, `apt` `npm` 9.2 can end `npm install` with `E407`: [the repair](problems.md#npm-install-ends-with-e407).
- A Rust toolchain mounted from `~/.rustup/toolchains/...` ignores `rust-toolchain.toml`. The yard does not show `~/.cargo/bin` unless that folder is in `tool_dirs`. If you mount it, its `cargo` is rustup: it reads `rust-toolchain.toml`, then looks for toolchains under `/home/yard`, so it does not find yours.
- `go` reads the `go` and `toolchain` lines in `go.mod`. If `GOTOOLCHAIN` is `auto` and those lines ask for a newer version than the yard has, `go` tries to download it from `proxy.golang.org` and checks it with `sum.golang.org`. Allow these two servers, show the yard a newer `go`, or set `GOTOOLCHAIN=local` inside the command. `-e GOTOOLCHAIN=...` is refused.

Three ways to run a program:

1. **A system program** in `/usr/local/bin`, `/usr/bin` or `/bin` runs by its name:

```sh
sandyard run -- python3 --version
```

2. **`pixi` inside the yard** installs a program after you allow `conda.anaconda.org`:

```sh
pixi global install python
```

If the computer already has a program of the same name, that one comes first on the `PATH`, so call the new one with its full path, `/home/yard/env/bin/python3`.

3. **A folder from your computer** with [`sandyard tools add`](commands.md#sandyard-tools), or with `tool_dirs` at the top of `~/.config/sandyard/config.toml`. The yard sees it read-only at the same path. It is not on the `PATH`, so put its `bin` folder on the `PATH` inside the command.

```sh
sandyard tools add -- /home/you/.rustup/toolchains/stable-x86_64-unknown-linux-gnu
```

```sh
sandyard run -- sh -c 'export PATH="/home/you/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH"; cargo --version'
```

## What does not work

Three things do not work with `pixi` in an ordinary yard:

1. **System services and programs that talk over named Unix sockets** (such as a local PostgreSQL server listening on a filesystem socket, or systemd services): where the strict socket filter (`af_unix_mediation`) holds, connections over named Unix sockets stay blocked in yards. The exception for named sockets inside a yard is Arch `x86_64` (and an Omarchy whose `/etc/os-release` says `ID=arch`, though Omarchy itself was not tried) running a tried standard Arch kernel (7.1, 7.2 or 7.3) in a non-OMP yard (OMP yards keep the strict filter everywhere); see [Sockets on Arch](limits.md#sockets-on-arch).
2. **Docker**: running Docker or a container daemon inside an ordinary yard is not supported.
3. **Packages that `conda-forge` does not have**: only packages available on `conda-forge` (and other channels on `conda.anaconda.org` when allowed) can be installed this way; package names can differ from Debian or Arch package names, and packages outside `conda.anaconda.org` (such as PyPI packages) require allowing their own servers separately.
