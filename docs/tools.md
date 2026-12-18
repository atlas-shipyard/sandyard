# Tools and libraries inside a yard

Every yard includes a pinned, checksum-checked `pixi` (`0.87.0`) mounted read-only at `/run/pixi/pixi`. An agent can install command-line tools and C or C++ libraries inside the yard's own home (`/home/yard/env`) without `sudo`, without changing `/usr` or your real home folder, and without touching your Git copy.

## Allowing the package server

`conda.anaconda.org` is on no preset's default server list. Before a yard can download packages from `conda-forge`, allow it for that yard (or `--global` for all yards):

```sh
sandyard allow conda.anaconda.org
```

> **Note:** Sandyard's network rules check server names and ports, not URL paths. Allowing `conda.anaconda.org` opens every channel stored on `conda.anaconda.org`, not only `conda-forge`, and the rule cannot tell them apart.

`pixi`'s telemetry server (`installation-ping.prefix.dev`) is never allowed by default and stays blocked.

## Installing a command-line tool

Inside the yard, `PIXI_HOME` is `/home/yard/env`, `PIXI_CACHE_DIR` is `/home/yard/env/cache`, and `PATH` puts `/run/pixi` first and `/home/yard/env/bin` last (`/run/pixi:/usr/local/bin:/usr/bin:/bin:/home/yard/env/bin`). Putting `/run/pixi` first guarantees `pixi` always resolves to the pinned binary rather than any other copy on the host system, while putting `/home/yard/env/bin` last means tools installed with `pixi` can never replace programs that the computer already has (such as `git`, `sh`, or other system tools).

To install a global tool such as `jq` or `ffmpeg`:

```sh
pixi global install jq
```

Installed shims appear in `/home/yard/env/bin`. If the computer does not already have a program of that name, it runs directly by name (also in later runs of the same yard). A program of the system wins over the same program installed with `pixi` (for example, on Ubuntu `jq` runs `/usr/bin/jq` rather than the newly installed `jq`); to run the installed version in that case, invoke its whole path (`/home/yard/env/bin/jq --version`) or `pixi run ...`.

## Installing a library and building against it

To install libraries without putting `.pixi` or `pixi.lock` inside `/work/shop`, create an environment under `/home/yard/env` and pass `--manifest-path`:

```sh
pixi init /home/yard/env/dev
pixi add --manifest-path /home/yard/env/dev/pixi.toml pkg-config json-c
```

When building C or C++ code against the installed library, point `pkg-config` and the compiler/linker at that environment:

```sh
PKG_CONFIG_PATH=/home/yard/env/dev/.pixi/envs/default/lib/pkgconfig \
  /usr/bin/gcc main.c -o main \
  $(/home/yard/env/dev/.pixi/envs/default/bin/pkg-config --cflags --libs json-c) \
  -Wl,-rpath,/home/yard/env/dev/.pixi/envs/default/lib
```

Because both `PIXI_HOME` and `PIXI_CACHE_DIR` live on the yard's disk (not the memory-backed `/tmp`), cached packages hard-link into the environment, count against the yard's disk reserve, and are removed completely by `sandyard delete`. If an agent runs `pixi` directly in `/work/shop` and commits a `.pixi/` folder, `sandyard diff` lists `.pixi` under dependency-folder risks.

## What does not work

Three things do not work with `pixi` in an ordinary yard, and Sandyard does not open exceptions for them:

1. **System services and programs that talk over named Unix sockets** (such as a local PostgreSQL server listening on a filesystem socket, or systemd services): strict socket filtering (`af_unix_mediation`) stays enforced in ordinary yards and blocks connections over named Unix sockets.
2. **Docker**: running Docker or a container daemon inside an ordinary yard is not supported.
3. **Packages that `conda-forge` does not have**: only packages available on `conda-forge` (and other channels on `conda.anaconda.org` when allowed) can be installed this way; package names can differ from Debian or Arch package names, and packages outside `conda.anaconda.org` (such as PyPI packages) require allowing their own servers separately.
