# Common problems

What to do when something fails inside a yard. For refusal codes printed by `sandyard` itself, see [When Sandyard refuses](refusals.md).

## A server is blocked

A yard starts with only the servers its preset needs (or none, when you run a command with `--`). Every other server is blocked.

**How to find which server was blocked:**

- After an interactive run ends, Sandyard prints each blocked server and the `sandyard allow` command to allow it.
- During an unattended or non-terminal run, Sandyard prints those lines to stderr right away.
- At any time, run `sandyard log` (or `sandyard log --follow` to stream live events, or `sandyard log --run NAME`) from outside the yard.
- Inside the yard, `/run/sandyard/blocked` lists the same blocked servers and commands.

**How to allow it:**

```sh
sandyard allow registry.npmjs.org
```

Add `:PORT` for ports other than 443 (for example `sandyard allow example.com:8443`). Port 80 is always refused, and wildcards, IP addresses, or short names without a dot are refused. Add `--global` to allow the server for all yards instead of only the current project's yard.

In an ordinary yard, the change takes effect at the next start. In a yard started with `--live`, the server opens right away (within two seconds). To remove a server from every running yard of this project (with `--global`, of every project) and cut open connections at once, run `sandyard deny`. It does not close key routes or the push route (see [Limits](limits.md#16-checkpoints-and-live-server-rules)). Keep the list short: some servers host many sites, and data can leave through any server you allow (see [Limits](limits.md#4-data-can-leave-through-an-allowed-server)).

## A file is missing in the yard

A yard receives only the files committed on your current branch. Uncommitted, untracked, and ignored files (such as `.env` or local test fixtures) stay in your project folder and are listed when the yard starts.

To copy one uncommitted file into the yard while no run is using it:

```sh
sandyard admit .env
```

Keep these rules in mind:

- `sandyard admit` accepts only files that are not in your last commit (`HEAD`). To bring in edits to a committed file, commit them first; the yard merges new commits on the next start.
- You admit one ordinary file at a time, up to 16 MiB. Folders, symbolic links, hard links, and files inside submodules or nested Git repositories are refused.
- `sandyard admit` refuses if the agent already created or changed a file with the same name in its copy.
- Once admitted, the agent can read the file, send its contents to allowed servers, and commit it even if `.gitignore` ignores it.

## A tool that installs Git hooks

Hook installers such as `husky`, `pre-commit`, and `lefthook` fail inside a yard.

**Why they fail:** Sandyard mounts `.git/hooks`, `.git/config`, `.git/config.worktree`, `.git/info`, and `.git/commondir` read-only so an agent cannot plant hooks that run later.

- `husky` tries to run `git config core.hooksPath ...` and fails with `error: could not write config file /work/shop/.git/config: Device or resource busy`.
- `pre-commit install` and `lefthook install` try to write files into `.git/hooks/` and fail with `Read-only file system`.

**Ways around it:**

- **husky:** husky's installer skips `git config` when `HUSKY=0` is set:
  ```sh
  HUSKY=0 npm install
  ```
  You can also skip install scripts with `npm install --ignore-scripts`. To run a hook script manually, invoke it directly (for example `sh .husky/pre-commit`).
- **lefthook:** `LEFTHOOK=0` does not stop lefthook's npm postinstall script. The script runs `lefthook install` unless `CI` is set (and `LEFTHOOK` is not), and it ignores any failure so `npm install` still completes. You can ignore the message, or skip the install step with `CI=1 npm install`. To run checks without installing hooks, run `lefthook run pre-commit`.
- **pre-commit:** skip `pre-commit install` inside the yard and run the checks directly instead:
  ```sh
  pre-commit run --all-files
  ```
  `pre-commit run` clones the hook repositories in `.pre-commit-config.yaml` and installs their tool environments into `~/.cache/pre-commit`. Allow the servers your hooks need before starting — typically `github.com` plus the package registries for the hook languages (such as `pypi.org` and `files.pythonhosted.org` for Python hooks, or `registry.npmjs.org` for Node hooks). Remember that allowing `github.com` lets the agent send data there.

Keep the Git files locked; Sandyard does not offer an option to make `.git/hooks` or `.git/config` writable.

## Files with Git filters (Git LFS, git-crypt)

Git filters (`clean`, `smudge`, `process`) run external programs when Git reads or writes files. Because a hostile commit can configure a filter to run arbitrary code on your computer, Sandyard turns off all Git filters whenever it runs Git on your project folder.

- **Inside the yard:** for Git LFS, the copy contains only the text pointers to those files (Sandyard notes this when the yard starts). For `git-crypt`, the copy contains the raw encrypted bytes stored in Git.
- **When you land:** if the agent changes or deletes a file tracked by a filter, `sandyard land` refuses because the filtered file in your folder does not match the raw bytes stored in Git, and names the file and filter. If the agent adds a new file that matches a filter, `sandyard land` writes the raw stored bytes and names the file. All other files land normally.

Ask the agent not to edit filtered files inside the yard, or apply changes to those files outside the yard. If tests need a single unfiltered data file that is not in `HEAD`, you can bring it in with `sandyard admit FILE` (up to 16 MiB).

## A server behind address translation, or with a private address

There are two separate cases:

- **The machine running Sandyard is behind NAT (address translation):** Sandyard inspects your computer's network interfaces so yards cannot connect back to your machine. Some cloud providers route a public IP address to a server via NAT without assigning that IP to the server's network interface. Add that public IP to `own_addresses` in `~/.config/sandyard/config.toml` so yards cannot reach your server through it:
  ```toml
  own_addresses = ["203.0.113.10"]
  ```
  Entries in the global file and a yard's rules file are combined.
- **The server you want the agent to reach has a private or local address:** Sandyard refuses connections to loopback (`127.0.0.0/8`, `::1`), private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), link-local ranges (`169.254.0.0/16`, `fe80::/10`), Tailscale / shared address space (`100.64.0.0/10`), cloud metadata addresses (such as `169.254.169.254` and `fd00:ec2::254`), your computer's own addresses, and every directly connected network on your interfaces. If an allowed server name resolves to any of those addresses, even alongside a public address, the connection is refused (`address-refused`). Sandyard has no setting to allow private or local servers. If a public internet server is refused as part of a directly connected interface network, check the netmask on the interface named in the error.

## Tools that ignore the proxy, and Gradle

A yard has no direct route to the internet. All allowed connections go through the local proxy given in `HTTPS_PROXY` and `HTTP_PROXY`. Most tools (`curl`, Git over HTTPS, `npm`, `cargo`, Python `urllib`/`requests`, Go, Claude Code, Codex) use those variables, and Sandyard sets `NODE_USE_ENV_PROXY=1` for Node's `fetch` and `https`.

For tools that ignore those variables by default:

- **Python `aiohttp`:** pass `trust_env=True` when creating a `ClientSession`.
- **Git over SSH:** switch the remote URL to HTTPS instead, because Git over SSH ignores `HTTPS_PROXY` and port 22 is closed by default. When pushing is switched on with `sandyard push on`, Sandyard routes the repository's HTTPS URL through `git.sandyard.internal` and keeps `github.com:22` and `ssh.github.com` closed.

**Gradle does not work in a yard.** Even with `GRADLE_USER_HOME=/home/yard/.gradle` (needed because Java reads `user.home` from `/etc/passwd`) and `--no-daemon`, Gradle fails before starting any task (`Could not determine a usable wildcard IP for this machine` / `Operation not permitted` in `NetworkInterface.getNetworkInterfaces()`). Its file-lock communicator opens UDP and netlink sockets that a yard blocks.

## A package that needs a local socket

Sandyard enables strict local Unix-socket filtering (`af_unix_mediation: "pathname"`) so code inside a yard cannot reach host services over local sockets. Programs that create or connect to local Unix sockets are blocked.

These do **not** work in an ordinary yard (also when installed with `pixi`):

- Python 3.14's `multiprocessing.Pool`
- `tsx`
- `tmux`
- PostgreSQL (over a local Unix socket)

Where a tool has a single-process or non-daemon mode, use that instead (for example, Codex runs with `--no-daemon`, and running plain `node` works where `tsx` fails). Otherwise, run those tools outside the yard.
