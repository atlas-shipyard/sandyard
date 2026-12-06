# Security

## Status

Sandyard is at the design stage. There is no released code, nothing has been tested against escapes, and nothing has been audited. Don't use anything in this repository as your only protection.

When code exists, every protection it claims will come with an escape test that shows it, run in CI. A protection without a test is marked "to be proven".

## Reporting a problem

Please report security problems privately, through GitHub's private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. Don't open a public issue for them.

Design flaws are welcome too, even now. If you see a way out of a yard as designed in [docs/design.md](docs/design.md), report it the same way, or open a normal issue if it is already public knowledge.

What to include, if you can:

- what the attacker controls (usually: the agent and everything it runs inside a yard);
- what it can reach that it shouldn't;
- the OS and version;
- steps or a proof of concept.

## What to expect

This is a small project run by one maintainer in spare time. Expect an acknowledgment within 7 days. Fixes will be credited to the reporter unless you'd rather not be named.

## Scope

In scope: anything that lets code inside a yard read, change or reach what the [threat model](docs/threat-model.md) says it shouldn't.

Out of scope, because the threat model already says Sandyard does not protect against them:

- kernel or hypervisor bugs;
- data sent out through a host the yard is allowed to reach;
- harmful calls made with a credential the yard is allowed to use;
- files the agent writes that you later run outside the yard;
- malicious packages from allowed registries.
