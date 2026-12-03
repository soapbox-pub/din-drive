//! din-drive as a NIP-5F client, against a signer that checks the protocol.

mod common;

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use common::{data, env, read_all, write_file};
use din_drive::drive::{Drive, Options};
use din_drive::keys::ROOT;
use din_drive::signer::{LoginError, Nostrd, Signer};
use nostr::nips::nip44;
use nostr::prelude::{FinalizeEvent, Keys, Kind, PublicKey, Tags, Timestamp, UnsignedEvent};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

#[derive(Default)]
struct State {
    accounts: Vec<Keys>,
    /// Which account the user picks at a login.
    pick: usize,
    decline: bool,
    /// Answer the next request with an unmatched error.
    null_id_next: bool,
    /// Secret → the accounts that client is logged in to.
    logins: HashMap<String, HashSet<String>>,
    hellos: Vec<Value>,
    calls: Vec<(String, Value)>,
}

#[derive(Clone)]
struct Fake {
    socket: PathBuf,
    state: Arc<Mutex<State>>,
}

impl Fake {
    fn start(dir: &Path, accounts: Vec<Keys>) -> Fake {
        let socket = dir.join("signer.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let state = Arc::new(Mutex::new(State {
            accounts,
            ..Default::default()
        }));
        let s = state.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, s.clone()));
            }
        });
        Fake { socket, state }
    }

    fn methods(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap()
            .calls
            .iter()
            .map(|(m, _)| m.clone())
            .collect()
    }

    fn clear(&self) {
        self.state.lock().unwrap().calls.clear();
    }
}

fn err(code: i64, message: &str) -> Value {
    json!({"code": code, "message": message})
}

async fn serve(stream: tokio::net::UnixStream, state: Arc<Mutex<State>>) {
    let (r, mut w) = stream.into_split();
    let mut lines = BufReader::new(r).lines();
    w.write_all(b"{\"name\":\"fake\",\"supported_methods\":[\"get_public_key\",\"sign_event\",\"nip44_encrypt\",\"nip44_decrypt\",\"ping\",\"disconnect\"]}\n")
        .await
        .unwrap();
    let mut secret: Option<String> = None;
    let mut first = true;
    while let Ok(Some(line)) = lines.next_line().await {
        let msg: Value = serde_json::from_str(&line).unwrap();
        if first && msg.get("method").is_none() {
            first = false;
            let mut s = state.lock().unwrap();
            let given = msg["secret"].as_str().map(str::to_string);
            secret = given.filter(|g| s.logins.contains_key(g));
            s.hellos.push(msg);
            continue;
        }
        first = false;
        let id = msg["id"].clone();
        let method = msg["method"].as_str().unwrap().to_string();
        let params = msg["params"].as_array().cloned().unwrap_or_default();
        let mut reply = json!({"id": id, "result": null, "error": null});
        {
            let mut s = state.lock().unwrap();
            s.calls.push((method.clone(), Value::Array(params.clone())));
            let logged_in = |s: &State, pk: &Value| {
                let pk = pk.as_str().unwrap_or("");
                secret
                    .as_ref()
                    .and_then(|x| s.logins.get(x))
                    .is_some_and(|set| set.contains(pk))
            };
            let keys_of = |s: &State, pk: &Value| {
                s.accounts
                    .iter()
                    .find(|k| Some(k.public_key().to_hex().as_str()) == pk.as_str())
                    .cloned()
            };
            if s.null_id_next {
                s.null_id_next = false;
                reply = json!({"id": null, "result": null, "error": err(1, "invalid request")});
            } else {
                match method.as_str() {
                    "get_public_key" => {
                        assert!(params.len() <= 1, "get_public_key takes [permissions?]");
                        if s.decline {
                            reply["error"] = err(5, "user declined");
                        } else {
                            let pk = s.accounts[s.pick].public_key().to_hex();
                            if secret.is_none() {
                                let new = hex::encode(rand::random::<[u8; 32]>());
                                reply["secret"] = json!(new);
                                secret = Some(new);
                            }
                            s.logins
                                .entry(secret.clone().unwrap())
                                .or_default()
                                .insert(pk.clone());
                            reply["result"] = json!(pk);
                        }
                    }
                    "ping" => match params.first() {
                        Some(pk) if !logged_in(&s, pk) => reply["error"] = err(4, "not logged in"),
                        _ => reply["result"] = json!("pong"),
                    },
                    "disconnect" => {
                        if let Some(set) = secret.as_ref().and_then(|x| s.logins.get_mut(x)) {
                            set.remove(params[0].as_str().unwrap());
                        }
                        reply["result"] = json!(true);
                    }
                    "sign_event" | "nip44_encrypt" | "nip44_decrypt" => {
                        let pk = params.last().cloned().unwrap_or(Value::Null);
                        let hex = pk.as_str().unwrap_or("");
                        if hex.len() != 64
                            || hex
                                .bytes()
                                .any(|b| !b.is_ascii_hexdigit() || b.is_ascii_uppercase())
                        {
                            reply["error"] = err(3, "account must be 64 lowercase hex");
                        } else if !logged_in(&s, &pk) {
                            reply["error"] = err(4, "not logged in");
                        } else {
                            let keys = keys_of(&s, &pk).unwrap();
                            reply["result"] = run(&method, &params, &keys).unwrap_or_else(|e| {
                                reply["error"] = err(3, &e);
                                Value::Null
                            });
                        }
                    }
                    _ => reply["error"] = err(2, "method not supported"),
                }
            }
        }
        // An event line without an id first, which clients ignore.
        let mut out = "{\"event\":\"accounts_changed\"}\n".to_string();
        out.push_str(&reply.to_string());
        out.push('\n');
        if w.write_all(out.as_bytes()).await.is_err() {
            return;
        }
    }
}

fn run(method: &str, params: &[Value], keys: &Keys) -> Result<Value, String> {
    match method {
        "sign_event" => {
            if params.len() != 2 {
                return Err("sign_event takes [template, account]".into());
            }
            let t = params[0].as_object().ok_or("the template must be an object")?;
            let mut fields: Vec<&str> = t.keys().map(String::as_str).collect();
            fields.sort();
            if fields != ["content", "created_at", "kind", "tags"] {
                return Err(format!("template has {fields:?}"));
            }
            let tags: Tags = serde_json::from_value(t["tags"].clone()).map_err(|e| e.to_string())?;
            let unsigned = UnsignedEvent::new(
                keys.public_key(),
                Timestamp::from(t["created_at"].as_u64().ok_or("created_at")?),
                Kind::from(t["kind"].as_u64().ok_or("kind")? as u16),
                tags,
                t["content"].as_str().ok_or("content")?,
            );
            let event = unsigned.finalize(keys).map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(event).unwrap())
        }
        "nip44_encrypt" | "nip44_decrypt" => {
            if params.len() != 3 {
                return Err(format!("{method} takes [peer, text, account]"));
            }
            let peer = PublicKey::from_hex(params[0].as_str().ok_or("peer")?).map_err(|e| e.to_string())?;
            let text = params[1].as_str().ok_or("text")?;
            let out = if method == "nip44_encrypt" {
                nip44::encrypt(keys.secret_key(), &peer, text, nip44::Version::V2)
            } else {
                nip44::decrypt(keys.secret_key(), &peer, text)
            };
            Ok(json!(out.map_err(|e| e.to_string())?))
        }
        _ => unreachable!(),
    }
}

fn login_file(state: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(state.join("login.json")).unwrap()).unwrap()
}

#[tokio::test]
async fn logs_in_once_and_names_the_account() {
    let env = env().await;
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let fake = Fake::start(dir.path(), vec![env.keys.clone()]);
    let opts = || Options {
        relays: vec![env.relay_url.clone()],
        servers: vec![env.blossom_url.clone()],
        state_root: state.clone(),
        cache_limit: 1 << 30,
    };
    let me = env.keys.public_key().to_hex();

    // Setting up logs in, asking for what the drive does, and keeps the
    // account and the secret where only the user can read them.
    let n = Nostrd::new(fake.socket.clone(), state.clone());
    assert_eq!(n.login().await.unwrap().to_hex(), me);
    let perms = fake.state.lock().unwrap().calls[0].1[0].clone();
    assert!(
        perms
            .as_array()
            .unwrap()
            .contains(&json!({"type": "sign_event", "kind": 30440}))
    );
    assert!(
        perms
            .as_array()
            .unwrap()
            .contains(&json!({"type": "nip44_decrypt"}))
    );
    let saved = login_file(&state);
    assert_eq!(saved["account"], json!(me));
    let secret = saved["secret"].as_str().unwrap().to_string();
    let mode = std::fs::metadata(state.join("login.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(fake.state.lock().unwrap().hellos[0]["client"], json!("din-drive"));

    let drive = Drive::open(Signer::Nostrd(n), opts(), true).await.unwrap();
    let d = drive.create_file(ROOT, "a.bin").unwrap();
    write_file(&drive, &d, &data(100_000, 1)).await;
    drive.flush().await.unwrap();
    drive.shutdown().await;
    let methods = fake.methods();
    assert_eq!(
        methods.iter().filter(|m| *m == "get_public_key").count(),
        1,
        "{methods:?}"
    );
    assert!(methods.contains(&"sign_event".to_string()));
    assert!(methods.contains(&"nip44_encrypt".to_string()));

    // A later run: the secret in the hello, the login checked without
    // asking, and no login.
    fake.clear();
    let n = Nostrd::new(fake.socket.clone(), state.clone());
    let drive = Drive::open(Signer::Nostrd(n), opts(), false).await.unwrap();
    let d = drive.resolve("a.bin").unwrap();
    assert_eq!(read_all(&drive, &d).await, data(100_000, 1));
    drive.shutdown().await;
    assert_eq!(
        fake.state.lock().unwrap().hellos.last().unwrap()["secret"],
        json!(secret)
    );
    let calls = fake.state.lock().unwrap().calls.clone();
    assert_eq!(calls[0], ("ping".to_string(), json!([me])));
    assert!(calls.iter().all(|(m, _)| m != "get_public_key"), "{calls:?}");
}

#[tokio::test]
async fn logs_in_again_when_the_signer_forgets() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let keys = Keys::generate();
    let fake = Fake::start(dir.path(), vec![keys.clone()]);
    let n = Nostrd::new(fake.socket.clone(), state.clone());
    n.login().await.unwrap();
    let signer = Signer::Nostrd(n);
    let ct = signer.encrypt_to_self("hello").await.unwrap();

    // The signer forgets every login (the user logged din-drive out).
    fake.state.lock().unwrap().logins.clear();
    fake.clear();
    assert_eq!(signer.decrypt_from_self(&ct).await.unwrap(), "hello");
    assert_eq!(
        fake.methods(),
        ["nip44_decrypt", "get_public_key", "nip44_decrypt"]
    );

    // An error the signer can't match to a request fails that request only.
    fake.state.lock().unwrap().null_id_next = true;
    let e = signer.encrypt_to_self("x").await.unwrap_err();
    assert!(format!("{e:#}").contains("invalid request"), "{e:#}");
    assert_eq!(signer.decrypt_from_self(&ct).await.unwrap(), "hello");
}

#[tokio::test]
async fn keeps_to_the_drives_account() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (a, b) = (Keys::generate(), Keys::generate());
    let fake = Fake::start(dir.path(), vec![a.clone(), b.clone()]);

    // Never set up: nothing to log in to, and nobody is asked.
    let n = Nostrd::new(fake.socket.clone(), state.clone());
    let e = n.account().await.unwrap_err();
    assert!(matches!(
        e.downcast_ref::<LoginError>(),
        Some(LoginError::NotSetUp)
    ));
    assert!(fake.methods().is_empty());

    // A drive from before logins: a login must give its account.
    std::fs::create_dir_all(state.join(a.public_key().to_hex())).unwrap();
    std::fs::write(state.join(a.public_key().to_hex()).join("drive.db"), b"").unwrap();
    fake.state.lock().unwrap().pick = 1;
    let n = Nostrd::new(fake.socket.clone(), state.clone());
    let e = n.account().await.unwrap_err();
    assert!(
        matches!(
            e.downcast_ref::<LoginError>(),
            Some(LoginError::WrongAccount { .. })
        ),
        "{e:#}"
    );
    assert_eq!(fake.methods(), ["get_public_key", "disconnect"]);
    // Asked once: not again in this process.
    assert!(n.account().await.is_err());
    assert_eq!(fake.methods().len(), 2);

    fake.state.lock().unwrap().pick = 0;
    let n = Nostrd::new(fake.socket.clone(), state.clone());
    assert_eq!(n.account().await.unwrap(), a.public_key());
    assert_eq!(login_file(&state)["account"], json!(a.public_key().to_hex()));

    // Declined: a LoginError, which the service doesn't retry.
    fake.state.lock().unwrap().decline = true;
    let n = Nostrd::new(fake.socket.clone(), state.clone());
    let e = n.login().await.unwrap_err();
    assert!(
        matches!(e.downcast_ref::<LoginError>(), Some(LoginError::Declined(_))),
        "{e:#}"
    );

    // Setting up again may choose another account, and logs out of the old.
    fake.state.lock().unwrap().decline = false;
    fake.state.lock().unwrap().pick = 1;
    fake.clear();
    assert_eq!(n.login().await.unwrap(), b.public_key());
    assert_eq!(fake.methods(), ["get_public_key", "disconnect"]);
    assert_eq!(
        fake.state.lock().unwrap().calls[1].1,
        json!([a.public_key().to_hex()])
    );
    assert_eq!(login_file(&state)["account"], json!(b.public_key().to_hex()));
}

/// Against a real signer: `DIN_DRIVE_TEST_SIGNER=<socket> cargo test -- --ignored`.
/// A signer that asks the user will ask once, to log in.
#[tokio::test]
#[ignore]
async fn with_a_real_signer() {
    let Some(socket) = std::env::var_os("DIN_DRIVE_TEST_SIGNER") else {
        return;
    };
    let env = env().await;
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().to_path_buf();
    let n = Nostrd::new(socket.clone().into(), state.clone());
    let me = n.login().await.unwrap();
    let opts = Options {
        relays: vec![env.relay_url.clone()],
        servers: vec![env.blossom_url.clone()],
        state_root: state.clone(),
        cache_limit: 1 << 30,
    };
    let drive = Drive::open(Signer::Nostrd(n), opts, true).await.unwrap();
    assert_eq!(drive.pubkey, me);
    let d = drive.create_file(ROOT, "a.bin").unwrap();
    write_file(&drive, &d, &data(70_000, 2)).await;
    drive.flush().await.unwrap();
    drive.shutdown().await;

    // A second run, from what's saved, without logging in.
    let n = Nostrd::new(socket.into(), state.clone());
    let signer = Signer::Nostrd(n);
    assert_eq!(signer.public_key().await.unwrap(), me);
    let ct = signer.encrypt_to_self("hi").await.unwrap();
    assert_eq!(signer.decrypt_from_self(&ct).await.unwrap(), "hi");
}
