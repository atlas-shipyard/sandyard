# Threat model

Status: design stage. Nothing below is built or tested. Each claim becomes real only when an escape test shows it.

## The attacker

The agent, and anything it runs, inside a yard. Assume it is confused or prompt-injected and will try whatever its user account allows. It runs with approvals off.

## What a yard aims to protect against

- The agent reading your files, your keys, or other yards' work.
- The agent changing anything outside its yard.
- The agent reaching your home network, your tailnet, or any host not on its list.
- On Linux, the agent using up the machine's memory, CPU or processes. (macOS has no per-user memory cap, so there only process and file limits apply.)

## What it does not protect against

- **Kernel or hypervisor bugs.** A yard is an OS user plus a kernel sandbox profile, not a VM. An optional VM backend is planned for people who need that.
- **Data sent out through an allowed host.** If github.com is allowed, a push to an attacker's GitHub repo is still a push to github.com.
- **Harmful calls made with a credential the yard is allowed to use.** The proxy can keep a key out of the yard's reach, but the yard can still ask the proxy to use it.
- **Files the agent writes that you later run outside the yard:** build scripts, package scripts, Git hooks, editor tasks. A planned `sandyard diff` will flag them; you still review.
- **Malicious packages from allowed registries.**
- **The root helper itself.** It is the one part that runs as root. It is meant to be small, with fixed verbs, so it can be read in one sitting; it still has to be right.

## Escape tests planned for the first milestone

From inside a yard, each of these must fail:

- read `~/.ssh` or the host user's keychain files;
- read or write another yard's home or workspace;
- reach a host on the local network or tailnet;
- reach an internet host not on the yard's list;
- write outside the yard's home, workspace and temp.

Results, including failures, will be published in this repository.
