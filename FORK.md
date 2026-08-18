# Our Buzz fork (`anindyar/buzz`)

This is our maintained fork of upstream **`block/buzz`**. We carry local
changes here (starting with the `buzz node` CLI command) instead of pushing
them upstream, and periodically pull upstream's latest so we stay current.

- `origin`   → `https://github.com/anindyar/buzz.git` (our fork; `main` is our version)
- `upstream` → `https://github.com/block/buzz.git` (read-only source of truth)

Our `main` = upstream `main` + our patches on top. Keep it that way: rebase our
patches onto fresh upstream rather than merging upstream into ours, so our
changes stay a clean, reviewable layer at the tip of history.

## One-time remote setup (fresh clone)

```bash
git clone https://github.com/anindyar/buzz.git && cd buzz
git remote add upstream https://github.com/block/buzz.git
```

## Upgrade to the latest upstream (do this frequently)

```bash
git fetch upstream
git checkout main
git rebase upstream/main       # replay our patches on top of upstream's latest
# resolve any conflicts (they'll be in the files we changed — see "Our patches")
git push --force-with-lease origin main
```

`--force-with-lease` (not `--force`) refuses to clobber the remote if someone
else pushed in the meantime.

If a rebase conflict is gnarly, abort and reassess rather than guessing:

```bash
git rebase --abort
```

## Build & smoke-test after every upgrade

```bash
# Compilation env note (Buzz agent host only): the AppImage pollutes
# LD_LIBRARY_PATH, which breaks the TLS link. Prefix cargo/git/gh with:
env -u LD_LIBRARY_PATH cargo build -p buzz-cli --release
# binary: target/release/buzz

# Live smoke test of our `buzz node` command against a running node:
target/release/buzz node exec --target <node-pubkey> --timeout 20 "uptime"
```

## Our patches (what to watch during a rebase)

Conflicts during `git rebase upstream/main` will only appear in files we touch.
Current local changes:

| Area | Files | What |
|------|-------|------|
| `buzz node` command | `crates/buzz-cli/src/commands/node.rs` | New: exec/stream/get/put controller for buzz-node devices |
| CLI wiring | `crates/buzz-cli/src/commands/mod.rs`, `crates/buzz-cli/src/lib.rs` | Register `node` module + `Cmd::Node` variant/dispatch |
| Client accessor | `crates/buzz-cli/src/client.rs` | `BuzzClient::auth_tag()` getter for the live WS session |
| Deps | `Cargo.toml` | Add `nip59` feature to the workspace `nostr` dependency |

`buzz node` speaks the same NIP-59 gift-wrapped, allowlisted, audited protocol
(inner rumor kind `24135`) as the standalone `buzzctl` reference client in
`anindyar/buzz-node`. If the node's wire protocol (`internal/protocol`) changes,
update both. See the module doc-comment in `node.rs` for the protocol contract,
including why the gift wrap's outer `created_at` must be pinned to now.
