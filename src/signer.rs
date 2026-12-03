//! Signing and self-encryption, either through a NIP-5F signer socket such as
//! nostrd's (so the drive never holds the user's key) or with a local key.
//!
//! NIP-5F logins: `get_public_key` is the login and always asks the user, so
//! din-drive calls it only to log in (`din-drive init`, or when the signer
//! says it isn't logged in any more), saves the account it gets, and names
//! that account as the last param of every request. The signer may hand out a
//! client secret at a login; it's kept, with the account, in `login.json` in
//! the state directory (mode 0600) and sent in the hello on every connection.

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex as SyncMutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use anyhow::{Context, bail};
use nostr::nips::nip44;
use nostr::prelude::{Event, FinalizeEvent, Keys, PublicKey, ToBech32, UnsignedEvent};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Mutex;

use crate::Result;
use crate::model::{KIND_BLOSSOM_AUTH, KIND_DRIVE_INFO, KIND_DRIVE_KEY, KIND_NODE, KIND_VERSION};

/// What din-drive signs, asked for at login so the user can allow it once.
const SIGNED_KINDS: [u16; 5] = [
    KIND_NODE,
    KIND_DRIVE_KEY,
    KIND_DRIVE_INFO,
    KIND_VERSION,
    KIND_BLOSSOM_AUTH,
];
/// The login and secret, in the state directory.
const LOGIN_FILE: &str = "login.json";

/// NIP-5F's error 4: not logged in to that account, or it doesn't exist.
pub const NOT_LOGGED_IN: i64 = 4;
/// NIP-5F's error 5: declined, or nobody answered.
pub const DECLINED: i64 = 5;

/// An error the signer answered with.
#[derive(Debug, thiserror::Error)]
#[error("signer: {method}: {message} (error {code})")]
pub struct SignerError {
    pub method: String,
    pub code: i64,
    pub message: String,
}

/// Logging in needs the user: retrying on its own won't help.
#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    #[error("din-drive isn't logged in to the signer; run `din-drive init` to log in")]
    NotSetUp,
    #[error("logging in to the signer didn't happen ({0}); run `din-drive init` to log in")]
    Declined(String),
    #[error(
        "the signer logged din-drive in as {got}, but this drive belongs to {expected}; \
         log in as that account, or run `din-drive init` to use {got}'s drive"
    )]
    WrongAccount { expected: String, got: String },
}

fn npub(pk: &PublicKey) -> String {
    pk.to_bech32().unwrap_or_else(|_| pk.to_hex())
}

fn code_of(e: &anyhow::Error) -> Option<i64> {
    e.downcast_ref::<SignerError>().map(|e| e.code)
}

pub enum Signer {
    Local(Keys),
    Nostrd(Nostrd),
}

impl Signer {
    /// The account the drive acts as. For a signer, the saved login, checked
    /// without asking (`ping`), and logged in again only if the signer forgot.
    pub async fn public_key(&self) -> Result<PublicKey> {
        match self {
            Signer::Local(keys) => Ok(keys.public_key()),
            Signer::Nostrd(n) => n.account().await,
        }
    }

    pub async fn sign(&self, unsigned: UnsignedEvent) -> Result<Event> {
        let event = match self {
            Signer::Local(keys) => unsigned.finalize(keys)?,
            Signer::Nostrd(n) => {
                let account = n.account().await?;
                if unsigned.pubkey != account {
                    bail!(
                        "asked to sign as {}, but logged in as {}",
                        npub(&unsigned.pubkey),
                        npub(&account)
                    );
                }
                // Exactly these four: pubkey, id or sig would be error 3.
                let template = json!({
                    "kind": unsigned.kind.as_u16(),
                    "content": unsigned.content,
                    "tags": unsigned.tags,
                    "created_at": unsigned.created_at.as_secs(),
                });
                let v = n.call_as("sign_event", vec![template]).await?;
                let event: Event = match v {
                    Value::String(s) => Event::from_json(s)?,
                    other => serde_json::from_value(other).context("sign_event: not an event")?,
                };
                if event.pubkey != account || event.kind != unsigned.kind || event.content != unsigned.content
                {
                    bail!("sign_event: the signer returned a different event");
                }
                event
            }
        };
        event.verify()?;
        Ok(event)
    }

    /// NIP-44 encrypt to the user's own pubkey.
    pub async fn encrypt_to_self(&self, plaintext: &str) -> Result<String> {
        match self {
            Signer::Local(keys) => Ok(nip44::encrypt(
                keys.secret_key(),
                &keys.public_key(),
                plaintext,
                nip44::Version::V2,
            )?),
            Signer::Nostrd(n) => {
                let me = n.account().await?.to_hex();
                let v = n
                    .call_as("nip44_encrypt", vec![json!(me), json!(plaintext)])
                    .await?;
                Ok(v.as_str().context("nip44_encrypt: not a string")?.to_string())
            }
        }
    }

    /// NIP-44 decrypt something encrypted to the user's own pubkey.
    pub async fn decrypt_from_self(&self, payload: &str) -> Result<String> {
        match self {
            Signer::Local(keys) => Ok(nip44::decrypt(keys.secret_key(), &keys.public_key(), payload)?),
            Signer::Nostrd(n) => {
                let me = n.account().await?.to_hex();
                let v = n
                    .call_as("nip44_decrypt", vec![json!(me), json!(payload)])
                    .await?;
                Ok(v.as_str().context("nip44_decrypt: not a string")?.to_string())
            }
        }
    }
}

/// The NIP-5F socket: `$NOSTR_SIGNER_SOCKET` (or `$DIN_NOSTRD_SOCKET`), else
/// `~/.local/share/nostr/signer.sock`.
pub fn default_socket() -> PathBuf {
    for var in ["NOSTR_SIGNER_SOCKET", "DIN_NOSTRD_SOCKET"] {
        if let Some(p) = std::env::var_os(var).filter(|p| !p.is_empty()) {
            return PathBuf::from(p);
        }
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local/share/nostr/signer.sock")
}

/// What `login.json` keeps.
#[derive(Serialize, Deserialize, Default, Clone)]
struct Saved {
    /// The account din-drive is logged in to, hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account: Option<String>,
    /// The client secret the signer gave, sent in every hello.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret: Option<String>,
}

struct Conn {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
}

/// A NIP-5F client. One connection, reopened if it breaks.
pub struct Nostrd {
    path: PathBuf,
    state_root: PathBuf,
    conn: Mutex<Option<Conn>>,
    next_id: AtomicU64,
    saved: SyncMutex<Saved>,
    /// The account checked or logged in to by this process.
    account: SyncMutex<Option<PublicKey>>,
    /// One login at a time, so requests failing together ask the user once.
    login_lock: Mutex<()>,
    /// Counts logins, so a request that failed before one doesn't log in again.
    logins: AtomicU64,
    /// A login was declined: don't ask again until restarted.
    declined: AtomicBool,
}

impl Nostrd {
    /// A client of the signer at `path`, keeping its login in `state_root`.
    pub fn new(path: PathBuf, state_root: PathBuf) -> Self {
        let saved = read_saved(&state_root.join(LOGIN_FILE)).unwrap_or_else(|e| {
            tracing::warn!("ignoring {}: {e:#}", state_root.join(LOGIN_FILE).display());
            Saved::default()
        });
        Self {
            path,
            state_root,
            conn: Mutex::new(None),
            next_id: 1.into(),
            saved: SyncMutex::new(saved),
            account: SyncMutex::new(None),
            login_lock: Mutex::new(()),
            logins: 0.into(),
            declined: false.into(),
        }
    }

    /// Log in (`get_public_key`, which asks the user to pick an account), and
    /// keep whichever account they pick: `din-drive init`, setting up the
    /// drive, is where the account is chosen. Logs out of a previous account
    /// that's no longer the drive's.
    pub async fn login(&self) -> Result<PublicKey> {
        let _guard = self.login_lock.lock().await;
        let previous = self.saved_account();
        let pk = self.get_public_key().await?;
        self.set_account(pk)?;
        if let Some(old) = previous.filter(|old| *old != pk)
            && let Err(e) = self.call("disconnect", vec![json!(old.to_hex())]).await
        {
            tracing::debug!("logging out of {}: {e:#}", npub(&old));
        }
        Ok(pk)
    }

    /// The account to act as: the one this process already checked, else the
    /// saved login if the signer still knows it (`ping`, which never asks).
    /// If it doesn't, or nothing is saved, this logs in again, accepting only
    /// the drive's account (the saved one, or with none saved, one that has a
    /// drive on this computer from before logins).
    pub async fn account(&self) -> Result<PublicKey> {
        if let Some(pk) = *self.account.lock().unwrap() {
            return Ok(pk);
        }
        let _guard = self.login_lock.lock().await;
        if let Some(pk) = *self.account.lock().unwrap() {
            return Ok(pk);
        }
        match self.saved_account() {
            Some(pk) => match self.call("ping", vec![json!(pk.to_hex())]).await {
                Ok(_) => {
                    *self.account.lock().unwrap() = Some(pk);
                    Ok(pk)
                }
                Err(e) if code_of(&e) == Some(NOT_LOGGED_IN) => self.login_as(&[pk]).await,
                Err(e) => Err(e),
            },
            None => {
                let known = local_accounts(&self.state_root);
                if known.is_empty() {
                    bail!(LoginError::NotSetUp);
                }
                self.login_as(&known).await
            }
        }
    }

    /// Call a method that acts as the account, which goes last in `params`.
    /// If the signer says din-drive isn't logged in, log in again (once) and
    /// retry.
    pub async fn call_as(&self, method: &str, params: Vec<Value>) -> Result<Value> {
        let logins = self.logins.load(Ordering::SeqCst);
        let pk = self.account().await?;
        let with = |pk: PublicKey| {
            let mut p = params.clone();
            p.push(json!(pk.to_hex()));
            p
        };
        match self.call(method, with(pk)).await {
            Err(e) if code_of(&e) == Some(NOT_LOGGED_IN) => {
                tracing::info!(
                    "the signer logged din-drive out of {}; logging in again",
                    npub(&pk)
                );
                let pk = {
                    let _guard = self.login_lock.lock().await;
                    if self.logins.load(Ordering::SeqCst) != logins
                        && let Some(pk) = *self.account.lock().unwrap()
                    {
                        pk // Another request already logged in again.
                    } else {
                        *self.account.lock().unwrap() = None;
                        self.login_as(&[pk]).await?
                    }
                };
                self.call(method, with(pk)).await
            }
            other => other,
        }
    }

    fn saved_account(&self) -> Option<PublicKey> {
        let saved = self.saved.lock().unwrap();
        saved.account.as_deref().and_then(|a| PublicKey::from_hex(a).ok())
    }

    fn set_account(&self, pk: PublicKey) -> Result<()> {
        let saved = {
            let mut saved = self.saved.lock().unwrap();
            saved.account = Some(pk.to_hex());
            saved.clone()
        };
        *self.account.lock().unwrap() = Some(pk);
        self.logins.fetch_add(1, Ordering::SeqCst);
        self.declined.store(false, Ordering::SeqCst);
        self.write_saved(&saved)
    }

    /// Log in again, holding `login_lock`, accepting only one of `allowed`.
    async fn login_as(&self, allowed: &[PublicKey]) -> Result<PublicKey> {
        if self.declined.load(Ordering::SeqCst) {
            bail!(LoginError::Declined("declined earlier".into()));
        }
        let pk = match self.get_public_key().await {
            Err(e) if e.downcast_ref::<LoginError>().is_some() => {
                self.declined.store(true, Ordering::SeqCst);
                return Err(e);
            }
            other => other?,
        };
        if !allowed.contains(&pk) {
            self.declined.store(true, Ordering::SeqCst);
            // Not an account this drive will use: don't stay logged in to it.
            let _ = self.call("disconnect", vec![json!(pk.to_hex())]).await;
            bail!(LoginError::WrongAccount {
                expected: allowed.iter().map(npub).collect::<Vec<_>>().join(" or "),
                got: npub(&pk),
            });
        }
        self.set_account(pk)?;
        Ok(pk)
    }

    /// The login itself. Declined, or no account to give (error 4 from a
    /// signer with nobody to ask), is a `LoginError`.
    async fn get_public_key(&self) -> Result<PublicKey> {
        let mut permissions: Vec<Value> = SIGNED_KINDS
            .iter()
            .map(|k| json!({"type": "sign_event", "kind": k}))
            .collect();
        permissions.push(json!({"type": "nip44_encrypt"}));
        permissions.push(json!({"type": "nip44_decrypt"}));
        let v = match self.call("get_public_key", vec![Value::Array(permissions)]).await {
            Err(e) if matches!(code_of(&e), Some(NOT_LOGGED_IN | DECLINED)) => {
                bail!(LoginError::Declined(e.to_string()))
            }
            other => other?,
        };
        let hex = v.as_str().context("get_public_key: not a string")?;
        PublicKey::from_hex(hex).with_context(|| format!("get_public_key: not a pubkey: {hex}"))
    }

    fn write_saved(&self, saved: &Saved) -> Result<()> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.state_root)?;
        let path = self.state_root.join(LOGIN_FILE);
        let tmp = self.state_root.join(format!(".{LOGIN_FILE}.tmp"));
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(&serde_json::to_vec_pretty(saved)?)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path).with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }

    async fn connect(&self) -> Result<Conn> {
        let stream = UnixStream::connect(&self.path)
            .await
            .with_context(|| format!("connecting to signer at {}", self.path.display()))?;
        let (r, mut writer) = stream.into_split();
        let mut reader = BufReader::new(r);
        let mut handshake = String::new();
        if reader.read_line(&mut handshake).await? == 0 {
            bail!("the signer closed the connection");
        }
        let handshake: Value = serde_json::from_str(&handshake).context("the signer's handshake")?;
        tracing::debug!("signer: {handshake}");
        let mut hello = json!({"client": "din-drive", "url": env!("CARGO_PKG_REPOSITORY")});
        if let Some(secret) = self.saved.lock().unwrap().secret.clone() {
            hello["secret"] = json!(secret);
        }
        let mut line = serde_json::to_string(&hello)?;
        line.push('\n');
        writer.write_all(line.as_bytes()).await?;
        Ok(Conn { reader, writer })
    }

    /// One request; the signer's errors are `SignerError`s. A broken
    /// connection is reopened and the request sent again, except a login,
    /// which would ask the user twice.
    pub async fn call(&self, method: &str, params: Vec<Value>) -> Result<Value> {
        let mut guard = self.conn.lock().await;
        let attempts = if method == "get_public_key" { 1 } else { 2 };
        let mut response = None;
        for attempt in 0..attempts {
            if guard.is_none() {
                *guard = Some(self.connect().await?);
            }
            match self.request(guard.as_mut().unwrap(), method, &params).await {
                Ok(v) => {
                    response = Some(v);
                    break;
                }
                Err(e) => {
                    *guard = None;
                    if attempt + 1 == attempts {
                        return Err(e);
                    }
                    tracing::debug!("signer connection broke ({e:#}), reconnecting");
                }
            }
        }
        drop(guard);
        let mut v = response.expect("a response or an error");
        if let Some(secret) = v.get("secret").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            let saved = {
                let mut saved = self.saved.lock().unwrap();
                saved.secret = Some(secret.to_string());
                saved.clone()
            };
            self.write_saved(&saved)
                .context("saving the signer's client secret")?;
        }
        if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
            bail!(SignerError {
                method: method.to_string(),
                // Unknown or missing codes are internal errors.
                code: err.get("code").and_then(Value::as_i64).unwrap_or(10),
                message: err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("error")
                    .to_string(),
            });
        }
        Ok(v.get_mut("result").map(Value::take).unwrap_or(Value::Null))
    }

    /// Send one request and read its response. Errors here mean the
    /// connection broke.
    async fn request(&self, conn: &mut Conn, method: &str, params: &[Value]) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed).to_string();
        let mut line = serde_json::to_string(&json!({"id": id, "method": method, "params": params}))?;
        line.push('\n');
        conn.writer.write_all(line.as_bytes()).await?;
        loop {
            let mut buf = String::new();
            if conn.reader.read_line(&mut buf).await? == 0 {
                bail!("the signer closed the connection");
            }
            let Ok(v) = serde_json::from_str::<Value>(&buf) else {
                bail!("the signer sent something that isn't JSON");
            };
            match v.get("id") {
                Some(Value::String(got)) if *got == id => return Ok(v),
                // An error the signer couldn't match to a request. Only one
                // request is ever waiting on this connection, so it's this
                // one's (a line it couldn't read, say).
                Some(Value::Null) if v.get("error").is_some_and(|e| !e.is_null()) => return Ok(v),
                // Another request's, or a line without an id (an event).
                _ => continue,
            }
        }
    }
}

fn read_saved(path: &Path) -> Result<Saved> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Saved::default()),
        Err(e) => Err(e.into()),
    }
}

/// Accounts with a drive on this computer: state directories named by pubkey.
fn local_accounts(state_root: &Path) -> Vec<PublicKey> {
    let Ok(entries) = std::fs::read_dir(state_root) else {
        return vec![];
    };
    let mut found: Vec<PublicKey> = entries
        .flatten()
        .filter(|e| e.path().join("drive.db").is_file())
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let hex = name.len() == 64 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            hex.then(|| PublicKey::from_hex(&name).ok()).flatten()
        })
        .collect();
    found.sort_by_key(|pk| pk.to_hex());
    found
}
