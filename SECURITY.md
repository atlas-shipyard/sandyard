# Security

## Status

Sandyard is version 0.1 (Linux only: Arch, Omarchy, and Ubuntu 24.04 on 64-bit PCs) and is not released yet. Unattended use is being tested. Do not rely on this repository to protect secrets or isolate untrusted code until a version is tested and released.

## Reporting a vulnerability

Report security problems privately through GitHub's private vulnerability reporting: open the **Security** tab of this repository and select **Report a vulnerability**. Do not open a public issue for security bugs.

Include, if you can:

- What the attacker controls (usually the agent and what it runs inside a yard).
- What it can reach or change that it should not.
- The Linux distribution, kernel version, and `sandyard --version`.
- Minimal steps or a proof of concept to reproduce the issue.

## Scope

In scope: anything that lets code inside a yard read, modify, exhaust, or reach resources outside the boundaries in [docs/threat-model.md](docs/threat-model.md), or that causes `sandyard` commands to run untrusted code on the host.

Out of scope by design for version 0.1 (see [docs/limits.md](docs/limits.md)):

- Bugs in the Linux kernel or underlying hardware.
- Other programs running under your own user account reaching into a yard, its sign-ins, or its logs.
- The agent reading the sign-in stored inside its own yard.
- Data sent through an allowed server, including other sites hosted on the same shared server.
- Destructive or unwanted actions taken using a credential or sign-in the yard is allowed to use.
- Landed files that you later run, build, or open outside the yard, and malicious packages from allowed registries.

## Ubuntu setup note

Anyone who can write to the folder containing `sandyard` can gain administrator rights the next time you run `sandyard setup`. After `sandyard setup --remove`, AppArmor may keep a compiled cache copy, though it does not reload it without the policy file.
