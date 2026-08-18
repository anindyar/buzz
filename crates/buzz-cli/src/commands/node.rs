//! `buzz node` — drive a buzz-node remote-ops device over the relay.
//!
//! A buzz-node is a small daemon dropped on a remote host (e.g. a VAPT jump
//! box). It is NOT a chat user: it never reads channel messages. It only
//! executes NIP-59 gift-wrapped, allowlisted, audited command events p-tagged
//! to its device key. This module is the controller side — it speaks the exact
//! same wire protocol as the standalone `buzzctl` reference client:
//!
//!   * the controller gift-wraps a [`Command`] to the node's pubkey (kind 1059,
//!     inner rumor kind 24135, NIP-44 encrypted, sender-authenticated);
//!   * the node checks the unwrapped rumor's author against its allowlist,
//!     runs the command, and gift-wraps a [`NodeResult`] back;
//!   * command text and output are never plaintext on the relay, and every
//!     call is written to the node's audit log = engagement chain-of-custody.
//!
//! Subcommands: `exec` (one-shot), `stream` (live output, no cap), `get`
//! (pull a file), `put` (push a file). Keys/relay/auth-tag come from the same
//! env as the rest of the CLI ($BUZZ_PRIVATE_KEY / $BUZZ_RELAY_URL /
//! $BUZZ_AUTH_TAG).

use std::collections::HashSet;
use std::io::Write as _;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::time::Duration;

use nostr::nips::nip44::{self, Version};
use nostr::nips::nip59::extract_rumor;
use nostr::{EventBuilder, JsonUtil, Kind, PublicKey, Tag, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::json;

use buzz_ws_client::{NostrWsConnection, RelayMessage};

use crate::client::BuzzClient;
use crate::error::CliError;

/// Inner rumor kind carrying a Command or Result. The relay only ever sees the
/// kind 1059 gift wrap, so this value is a private convention between the
/// controller and the node; it must match the node's `protocol.RumorKind`.
const RUMOR_KIND: u16 = 24135;
const KIND_GIFT_WRAP: u16 = 1059;

/// Raw file payload per chunk. Must match the node's `fileio.ChunkSize`. Each
/// chunk is base64-expanded and then NIP-44-sealed TWICE (rumor->seal->wrap),
/// and each layer pads + base64-expands under a ~64KB plaintext ceiling; 16KB
/// raw (~22KB base64) clears it with headroom. Do not raise without re-checking
/// the gift-wrap size budget.
const CHUNK_SIZE: usize = 16 * 1024;

/// Message types (must match the node's `protocol` constants).
const TYPE_EXEC: &str = "exec";
const TYPE_FILE_GET: &str = "file_get";
const TYPE_FILE_PUT: &str = "file_put";
const TYPE_FILE_PUT_CHUNK: &str = "file_put_chunk";
const TYPE_FILE_PUT_END: &str = "file_put_end";

const TYPE_ACK: &str = "ack";
const TYPE_EXEC_RESULT: &str = "exec_result";
const TYPE_EXEC_CHUNK: &str = "exec_chunk";
const TYPE_FILE_CHUNK: &str = "file_chunk";
const TYPE_FILE_END: &str = "file_end";
const TYPE_ERROR: &str = "error";

/// `buzz node` subcommands.
#[derive(clap::Subcommand)]
pub enum NodeCmd {
    /// Run a one-shot command on the node and print its buffered output.
    Exec {
        /// Node device pubkey (hex or npub).
        #[arg(long)]
        target: String,
        /// Seconds before the node aborts the command (node default when 0).
        #[arg(long, default_value_t = 30)]
        timeout: i64,
        /// The command and its arguments (joined with spaces, run via the node's shell).
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },
    /// Run a command on the node and stream its output live, with no time cap.
    Stream {
        /// Node device pubkey (hex or npub).
        #[arg(long)]
        target: String,
        /// The command and its arguments (joined with spaces, run via the node's shell).
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },
    /// Pull a file off the node to a local path.
    Get {
        /// Node device pubkey (hex or npub).
        #[arg(long)]
        target: String,
        /// Absolute path of the file on the node.
        remote: String,
        /// Local destination path (defaults to the remote basename in the cwd).
        local: Option<String>,
    },
    /// Push a local file onto the node.
    Put {
        /// Node device pubkey (hex or npub).
        #[arg(long)]
        target: String,
        /// Local source path.
        local: String,
        /// Absolute destination path on the node.
        remote: String,
    },
}

/// Controller -> node command. Field names and omit-empty semantics mirror the
/// node's Go `protocol.Command` so the two implementations interoperate.
#[derive(Serialize, Default)]
struct Command {
    #[serde(rename = "type")]
    typ: String,
    id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    command: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    timeout: i64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    stream: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    data: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    offset: i64,
    #[serde(skip_serializing_if = "is_zero_u32")]
    mode: u32,
    #[serde(skip_serializing_if = "is_zero_i64")]
    seq: i64,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}
fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// Node -> controller result. All fields default so partial messages parse.
#[derive(Deserialize, Default)]
struct NodeResult {
    #[serde(rename = "type", default)]
    typ: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    output: String,
    #[serde(default)]
    exit_code: i64,
    #[serde(default)]
    error: String,
    #[serde(default)]
    #[allow(dead_code)]
    seq: i64,
    #[serde(default)]
    stream: String,
    #[serde(default)]
    data: String,
    #[serde(default)]
    offset: i64,
    #[serde(default)]
    size: i64,
}

pub async fn dispatch(sub: NodeCmd, client: &BuzzClient) -> Result<(), CliError> {
    match sub {
        NodeCmd::Exec {
            target,
            timeout,
            command,
        } => run_exec(client, &target, command.join(" "), timeout, false).await,
        NodeCmd::Stream { target, command } => {
            run_exec(client, &target, command.join(" "), 0, true).await
        }
        NodeCmd::Get {
            target,
            remote,
            local,
        } => run_get(client, &target, &remote, local.as_deref()).await,
        NodeCmd::Put {
            target,
            local,
            remote,
        } => run_put(client, &target, &local, &remote).await,
    }
}

/// A live, NIP-42-authenticated relay session subscribed for gift-wrapped
/// results addressed to us. Wraps the plumbing shared by every subcommand.
struct Session<'a> {
    conn: NostrWsConnection,
    keys: &'a nostr::Keys,
    recipient: PublicKey,
    seen: HashSet<String>,
}

impl<'a> Session<'a> {
    async fn open(client: &'a BuzzClient, target: &str) -> Result<Session<'a>, CliError> {
        let keys = client.keys();
        let recipient = PublicKey::parse(target)
            .map_err(|e| CliError::Usage(format!("invalid --target pubkey: {e}")))?;
        let ws_url = to_ws_url(client.relay_url());

        let mut conn =
            NostrWsConnection::connect_authenticated(&ws_url, keys, client.auth_tag())
                .await
                .map_err(|e| CliError::Auth(format!("relay connect/auth failed: {e}")))?;

        // Subscribe for gift wraps (kind 1059) p-tagged to us. The relay p-gates
        // 1059 REQs, so the #p filter is mandatory. `since` is pulled back a few
        // seconds to absorb clock skew; stale results are filtered by id below.
        let my_hex = keys.public_key().to_hex();
        let since = Timestamp::now().as_secs().saturating_sub(15);
        conn.send_raw(&json!([
            "REQ",
            "buzz-node",
            { "kinds": [KIND_GIFT_WRAP], "#p": [my_hex], "since": since }
        ]))
        .await
        .map_err(|e| CliError::Other(format!("subscribe failed: {e}")))?;

        Ok(Session {
            conn,
            keys,
            recipient,
            seen: HashSet::new(),
        })
    }

    /// Gift-wrap `cmd` to the node and publish it (waits for the relay OK).
    async fn send(&mut self, cmd: &Command) -> Result<(), CliError> {
        let body = serde_json::to_string(cmd)
            .map_err(|e| CliError::Other(format!("encode command: {e}")))?;
        let wrap = gift_wrap(self.keys, &self.recipient, body)?;
        let ok = self
            .conn
            .send_event(wrap)
            .await
            .map_err(|e| CliError::Other(format!("publish command: {e}")))?;
        if !ok.accepted {
            return Err(CliError::Relay {
                status: 400,
                body: ok.message,
            });
        }
        Ok(())
    }

    /// Wait for the next result for command `id`, skipping unrelated/duplicate
    /// gift wraps. `idle` bounds how long we wait for a single message.
    async fn next(&mut self, id: &str, idle: Duration) -> Result<NodeResult, CliError> {
        loop {
            let msg = self
                .conn
                .next_event(idle)
                .await
                .map_err(|e| CliError::Other(format!("relay recv: {e}")))?;
            let event = match msg {
                RelayMessage::Event { event, .. } => event,
                RelayMessage::Closed { message, .. } => {
                    return Err(CliError::Other(format!("subscription closed: {message}")));
                }
                _ => continue,
            };
            if !self.seen.insert(event.id.to_hex()) {
                continue;
            }
            let unwrapped = match extract_rumor(self.keys, &event).await {
                Ok(u) => u,
                Err(_) => continue, // not for us / undecryptable
            };
            if unwrapped.sender != self.recipient {
                continue; // only trust results from the node we addressed
            }
            let res: NodeResult = match serde_json::from_str(&unwrapped.rumor.content) {
                Ok(r) => r,
                Err(_) => continue,
            };
            if res.id != id {
                continue;
            }
            return Ok(res);
        }
    }
}

async fn run_exec(
    client: &BuzzClient,
    target: &str,
    command: String,
    timeout: i64,
    stream: bool,
) -> Result<(), CliError> {
    let mut sess = Session::open(client, target).await?;
    let id = new_id();
    sess.send(&Command {
        typ: TYPE_EXEC.into(),
        id: id.clone(),
        command,
        timeout,
        stream,
        ..Default::default()
    })
    .await?;

    // One-shot: bound by the node's timeout plus slack. Streaming: no cap, so
    // allow long idle gaps (a quiet scan may not emit for a while).
    let idle = if stream {
        Duration::from_secs(6 * 3600)
    } else {
        Duration::from_secs((timeout.max(0) as u64) + 30)
    };

    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    loop {
        let res = sess.next(&id, idle).await?;
        match res.typ.as_str() {
            TYPE_ACK => continue,
            TYPE_EXEC_CHUNK => {
                if res.stream == "stderr" {
                    let mut h = stderr.lock();
                    let _ = h.write_all(res.output.as_bytes());
                    let _ = h.flush();
                } else {
                    let mut h = stdout.lock();
                    let _ = h.write_all(res.output.as_bytes());
                    let _ = h.flush();
                }
            }
            TYPE_EXEC_RESULT => {
                if !res.output.is_empty() {
                    let mut h = stdout.lock();
                    let _ = h.write_all(res.output.as_bytes());
                    let _ = h.flush();
                }
                if res.exit_code != 0 {
                    eprintln!("[buzz node] remote exit code {}", res.exit_code);
                    return Err(CliError::Other(format!(
                        "remote command exited {}",
                        res.exit_code
                    )));
                }
                return Ok(());
            }
            TYPE_ERROR => {
                return Err(CliError::Other(format!("node error: {}", res.error)));
            }
            _ => continue,
        }
    }
}

async fn run_get(
    client: &BuzzClient,
    target: &str,
    remote: &str,
    local: Option<&str>,
) -> Result<(), CliError> {
    let local_path = local
        .map(|s| s.to_string())
        .unwrap_or_else(|| basename(remote));
    let file = std::fs::File::create(&local_path)
        .map_err(|e| CliError::Other(format!("create {local_path}: {e}")))?;

    let mut sess = Session::open(client, target).await?;
    let id = new_id();
    sess.send(&Command {
        typ: TYPE_FILE_GET.into(),
        id: id.clone(),
        path: remote.into(),
        ..Default::default()
    })
    .await?;

    let idle = Duration::from_secs(300);
    loop {
        let res = sess.next(&id, idle).await?;
        match res.typ.as_str() {
            TYPE_ACK => continue,
            TYPE_FILE_CHUNK => {
                let data = base64_decode(&res.data)?;
                // Write at the reported offset so relay reordering can't corrupt
                // the result.
                file.write_all_at(&data, res.offset as u64)
                    .map_err(|e| CliError::Other(format!("write {local_path}: {e}")))?;
            }
            TYPE_FILE_END => {
                file.sync_all()
                    .map_err(|e| CliError::Other(format!("sync {local_path}: {e}")))?;
                eprintln!("← wrote {local_path} ({} bytes)", res.size);
                return Ok(());
            }
            TYPE_ERROR => {
                let _ = std::fs::remove_file(&local_path);
                return Err(CliError::Other(format!("node error: {}", res.error)));
            }
            _ => continue,
        }
    }
}

async fn run_put(
    client: &BuzzClient,
    target: &str,
    local: &str,
    remote: &str,
) -> Result<(), CliError> {
    let bytes = std::fs::read(local).map_err(|e| CliError::Other(format!("read {local}: {e}")))?;
    let mode = std::fs::metadata(local)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o644);

    let mut sess = Session::open(client, target).await?;
    let id = new_id();

    // Open the transfer and wait for the node's ack (or an error) before
    // streaming chunks.
    sess.send(&Command {
        typ: TYPE_FILE_PUT.into(),
        id: id.clone(),
        path: remote.into(),
        mode,
        ..Default::default()
    })
    .await?;
    let opened = sess.next(&id, Duration::from_secs(60)).await?;
    if opened.typ == TYPE_ERROR {
        return Err(CliError::Other(format!("node error: {}", opened.error)));
    }

    let mut seq: i64 = 0;
    for chunk in bytes.chunks(CHUNK_SIZE) {
        sess.send(&Command {
            typ: TYPE_FILE_PUT_CHUNK.into(),
            id: id.clone(),
            seq,
            data: base64_encode(chunk),
            ..Default::default()
        })
        .await?;
        seq += 1;
    }

    sess.send(&Command {
        typ: TYPE_FILE_PUT_END.into(),
        id: id.clone(),
        ..Default::default()
    })
    .await?;

    loop {
        let res = sess.next(&id, Duration::from_secs(120)).await?;
        match res.typ.as_str() {
            TYPE_FILE_END => {
                eprintln!(
                    "← committed {remote} ({} bytes, {} sent)",
                    res.size,
                    bytes.len()
                );
                return Ok(());
            }
            TYPE_ERROR => return Err(CliError::Other(format!("node error: {}", res.error))),
            _ => continue,
        }
    }
}

/// Build a NIP-59 gift wrap of `payload` addressed to `recipient`.
///
/// Unlike the stock `EventBuilder::gift_wrap`, this pins the OUTER wrap's
/// `created_at` to now. That is load-bearing: the node subscribes with
/// `since=<startup>`, and the default NIP-59 helper back-dates the wrap by up
/// to two days, which would fall below the node's `since` and never be
/// delivered. The inner seal/rumor timestamps are also pinned to now (they are
/// encrypted, so the relay never sees them).
fn gift_wrap(
    keys: &nostr::Keys,
    recipient: &PublicKey,
    payload: String,
) -> Result<nostr::Event, CliError> {
    let now = Timestamp::now();

    // Rumor: unsigned, authored by us (the node authenticates the sender by the
    // rumor's pubkey), kind 24135.
    let rumor = EventBuilder::new(Kind::Custom(RUMOR_KIND), payload)
        .custom_created_at(now)
        .build(keys.public_key());

    // Seal: kind 13, signed by us, NIP-44 encrypting the rumor to the recipient.
    let seal_content = nip44::encrypt(
        keys.secret_key(),
        recipient,
        rumor.as_json(),
        Version::V2,
    )
    .map_err(|e| CliError::Other(format!("seal encrypt: {e}")))?;
    let seal = EventBuilder::new(Kind::Seal, seal_content)
        .custom_created_at(now)
        .sign_with_keys(keys)
        .map_err(|e| CliError::Other(format!("seal sign: {e}")))?;

    // Wrap: kind 1059, signed by a throwaway key, NIP-44 encrypting the seal.
    let ephemeral = nostr::Keys::generate();
    let wrap_content = nip44::encrypt(
        ephemeral.secret_key(),
        recipient,
        seal.as_json(),
        Version::V2,
    )
    .map_err(|e| CliError::Other(format!("wrap encrypt: {e}")))?;
    let wrap = EventBuilder::new(Kind::Custom(KIND_GIFT_WRAP), wrap_content)
        .tags([Tag::public_key(*recipient)])
        .custom_created_at(now)
        .sign_with_keys(&ephemeral)
        .map_err(|e| CliError::Other(format!("wrap sign: {e}")))?;
    Ok(wrap)
}

fn to_ws_url(http_url: &str) -> String {
    http_url
        .replace("https://", "wss://")
        .replace("http://", "ws://")
}

/// Fresh, unguessable correlation id echoed on every result for a command.
fn new_id() -> String {
    nostr::Keys::generate().public_key().to_hex()[..16].to_string()
}

fn basename(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_string()
}

fn base64_encode(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn base64_decode(s: &str) -> Result<Vec<u8>, CliError> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| CliError::Other(format!("bad base64 chunk: {e}")))
}
