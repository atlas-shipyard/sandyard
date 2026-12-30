# Requests to a model server

`cargo test --test model_request --test model_memory` needs no network, no yard and no account.
The requests in this folder are made up. They have the shapes that Claude Code and Codex really
send, and none of their words.

- `claude.json` and `codex.json` hold each field of their table once. `*-sent.json` is what the
  server gets of them.
- `second_reader.py` makes 100,000 more, half of them with a fault, and judges what comes out: it
  must mean the same to another reader, less the fields that are left out.
- `model_memory` prints how much memory the largest requests take.
