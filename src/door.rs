// Stark Access — the door controller.
// Runs beside a door. It keeps its own copy of who may enter, so it keeps working when the
// network is down, decides at the reader, opens the lock, and reports every attempt.
// Until real hardware is attached it runs as a simulated door in the terminal: type
// `card 04A1B2C3` or `pin 4711` and it answers UNLOCKED or DENIED, exactly as a door would.
// Copyright 2026 Stark Mechanical Kernel (StarkMK). Licensed under the Apache License 2.0.

use crate::proto::{decide, cred_hash, normalise, AccessList, CredKind, DoorMode, FromDoor, ToDoor};
use anyhow::{bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::{Arc, Mutex}, time::Duration};
use tokio::{io::{AsyncBufReadExt, BufReader}, sync::mpsc};
use tokio_tungstenite::tungstenite::Message;

const MAX_PENDING: usize = 5000;
/// This many wrong PIN codes within this many seconds, and the keypad has to wait. Cards and phones still work.
const WRONG_PINS: usize = 5;
const PIN_WAIT: i64 = 300;

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct DoorFile {
    pub manager: String,
    pub door_id: Option<i64>,
    pub secret: Option<String>,
    pub site_key: Option<String>,
    #[serde(default)]
    pub list: AccessList,
    /// Events that happened while offline, sent when the connection is back.
    #[serde(default)]
    pub pending: Vec<FromDoor>,
}

pub fn now() -> i64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 }

pub fn default_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    if std::path::Path::new("/etc").exists() && std::env::var("USER").map(|u| u == "root").unwrap_or(false) {
        return PathBuf::from("/etc/stark-access/door.json");
    }
    let base = if cfg!(target_os = "macos") { PathBuf::from(home).join("Library/Application Support") } else { std::env::var("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from(home).join(".config")) };
    base.join("stark-access").join("door.json")
}

fn save(path: &PathBuf, f: &DoorFile) -> Result<()> {
    if let Some(d) = path.parent() { std::fs::create_dir_all(d)?; }
    let tmp = path.with_extension("tmp");
    let data = serde_json::to_vec(f)?;
    #[cfg(unix)]
    {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let mut o = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        o.write_all(&data)?;
    }
    #[cfg(not(unix))]
    std::fs::write(&tmp, &data)?;
    std::fs::rename(tmp, path)?;
    Ok(())
}

pub struct DoorArgs {
    pub config: PathBuf,
    pub manager: Option<String>,
    pub join: Option<String>,
    pub name: Option<String>,
    /// Run this command to open the lock (hardware); STARK_UNLOCK_SECONDS is set. Without it, the door is simulated.
    pub on_unlock: Option<String>,
    pub quiet_prompt: bool,
}

struct Shared {
    path: PathBuf,
    file: Mutex<DoorFile>,
    online: Mutex<Option<mpsc::Sender<FromDoor>>>,
    on_unlock: Option<String>,
    /// When wrong PIN codes were typed, so nobody can try them all.
    wrong_pins: Mutex<Vec<i64>>,
}

impl Shared {
    fn record(&self, ev: FromDoor) {
        let tx = self.online.lock().unwrap().clone();
        if let Some(tx) = tx {
            if tx.try_send(ev.clone()).is_ok() { return; }
        }
        let mut f = self.file.lock().unwrap();
        let mut ev = ev;
        if let FromDoor::Event { offline, .. } = &mut ev { *offline = true; }
        f.pending.push(ev);
        if f.pending.len() > MAX_PENDING { let n = f.pending.len() - MAX_PENDING; f.pending.drain(..n); }
        let _ = save(&self.path, &f);
    }
}

pub async fn run(a: DoorArgs) -> Result<()> {
    let mut file: DoorFile = std::fs::read(&a.config).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    if let Some(m) = a.manager { file.manager = m; }
    if file.manager.is_empty() { bail!("no server address — use --manager wss://your-server/door"); }
    if file.secret.is_none() && a.join.is_none() { bail!("this door hasn't joined yet — use --join CODE from the Doors page"); }
    let shared = Arc::new(Shared { path: a.config.clone(), file: Mutex::new(file), online: Mutex::new(None), on_unlock: a.on_unlock, wrong_pins: Default::default() });

    // Network: connect, keep the access list up to date, send events, take remote unlocks.
    let net = shared.clone();
    let mut join = a.join;
    let name = a.name;
    tokio::spawn(async move {
        let mut backoff = 2u64;
        loop {
            match session(&net, join.as_deref(), name.as_deref()).await {
                Ok(true) => { join = None; backoff = 2; continue; }
                Ok(false) => { backoff = 2; }
                Err(e) => { eprintln!("[door] {e:#}"); if e.to_string().contains("join refused") || e.to_string().contains("removed") { std::process::exit(2); } }
            }
            *net.online.lock().unwrap() = None;
            tokio::time::sleep(Duration::from_secs(backoff)).await;
            backoff = (backoff * 2).min(60);
        }
    });

    // Reader and keypad. Simulated with the terminal: "card 04A1B2C3", "pin 4711", "status", "help".
    if !a.quiet_prompt {
        println!("Simulated door. Type `card 04A1B2C3`, `pin 4711`, `status` or `help`. Ctrl-C to stop.");
    }
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        let mut it = line.split_whitespace();
        let (cmd, val) = (it.next().unwrap_or(""), it.collect::<Vec<_>>().join(""));
        match cmd {
            "card" | "c" => present(&shared, CredKind::Card, &val).await,
            "pin" | "p" => present(&shared, CredKind::Pin, &val).await,
            "status" | "s" => {
                let f = shared.file.lock().unwrap();
                println!("door #{} · {} · list v{} with {} entries · mode {:?} · {} events waiting to send",
                    f.door_id.map(|d| d.to_string()).unwrap_or("?".into()),
                    if shared.online.lock().unwrap().is_some() { "online" } else { "OFFLINE (deciding from its own copy)" },
                    f.list.version, f.list.entries.len(), f.list.mode, f.pending.len());
            }
            "" => {}
            _ => println!("Commands: card <number>, pin <digits>, status"),
        }
    }
    Ok(())
}

async fn present(sh: &Arc<Shared>, kind: CredKind, raw: &str) {
    let too_many = kind == CredKind::Pin && {
        let mut w = sh.wrong_pins.lock().unwrap();
        w.retain(|t| (0..PIN_WAIT).contains(&(now() - t)));
        w.len() >= WRONG_PINS
    };
    let (decision, seconds, cred) = {
        let f = sh.file.lock().unwrap();
        let key = f.site_key.as_deref().and_then(|k| hex::decode(k).ok()).unwrap_or_default();
        let cred = normalise(kind, raw).filter(|_| !key.is_empty()).map(|n| cred_hash(&key, kind, &n));
        let d = if too_many { crate::proto::Decision { granted: false, person: None, name: None, reason: "too many wrong PIN codes, wait a few minutes".into() } }
            else if key.is_empty() { crate::proto::Decision { granted: false, person: None, name: None, reason: "this door has no access list yet".into() } } else { decide(&f.list, &key, kind, raw, now()) };
        (d, f.list.unlock_seconds.max(1), cred)
    };
    if decision.granted {
        println!("UNLOCKED ({seconds} s) — {}", decision.name.clone().unwrap_or_default());
        unlock(sh, seconds).await;
    } else {
        if kind == CredKind::Pin && !too_many && decision.person.is_none() { sh.wrong_pins.lock().unwrap().push(now()); }
        println!("DENIED — {}", decision.reason);
    }
    sh.record(FromDoor::Event { ts: now(), how: kind.as_str().into(), granted: decision.granted, person: decision.person, reason: decision.reason, cred, offline: false });
}

async fn unlock(sh: &Arc<Shared>, seconds: u32) {
    if let Some(cmd) = &sh.on_unlock {
        let r = tokio::process::Command::new("sh").arg("-c").arg(cmd).env("STARK_UNLOCK_SECONDS", seconds.to_string()).status().await;
        if !r.map(|s| s.success()).unwrap_or(false) { eprintln!("[door] the unlock command failed"); }
    } else {
        let s = seconds;
        tokio::spawn(async move { tokio::time::sleep(Duration::from_secs(s as u64)).await; println!("locked again"); });
    }
}

/// One connection. Ok(true) = just joined (reconnect at once), Ok(false) = connection lost.
async fn session(sh: &Arc<Shared>, join: Option<&str>, name: Option<&str>) -> Result<bool> {
    let (manager, door_id, secret, list_version) = {
        let f = sh.file.lock().unwrap();
        (f.manager.clone(), f.door_id, f.secret.clone(), f.list.version)
    };
    let (ws, _) = tokio_tungstenite::connect_async(manager.as_str()).await.with_context(|| format!("connecting to {manager}"))?;
    let (mut sink, mut stream) = ws.split();
    let hello = FromDoor::Hello { join: if secret.is_none() { join.map(str::to_string) } else { None }, door_id, secret: secret.clone(), name: name.map(str::to_string), version: env!("CARGO_PKG_VERSION").into(), list_version };
    sink.send(Message::Text(serde_json::to_string(&hello)?.into())).await?;
    let first = tokio::time::timeout(Duration::from_secs(15), stream.next()).await.context("the server didn't answer")?;
    let first: ToDoor = match first { Some(Ok(Message::Text(t))) => serde_json::from_str(&t)?, _ => bail!("the server closed the connection") };
    match first {
        ToDoor::Welcome { door_id, secret } => {
            let mut f = sh.file.lock().unwrap();
            f.door_id = Some(door_id); f.secret = Some(secret);
            save(&sh.path, &f)?;
            eprintln!("[door] joined as door #{door_id}; settings saved to {}", sh.path.display());
            return Ok(true);
        }
        ToDoor::Ready { door_id, site_key } => {
            let mut f = sh.file.lock().unwrap();
            f.site_key = Some(site_key);
            save(&sh.path, &f)?;
            eprintln!("[door] connected as door #{door_id}");
        }
        ToDoor::Bye { reason } => bail!("{} {reason}", if secret.is_none() { "join refused:" } else { "removed:" }),
        _ => bail!("unexpected first message"),
    }

    // Send what happened while offline, then go live.
    let pending: Vec<FromDoor> = std::mem::take(&mut sh.file.lock().unwrap().pending);
    for ev in &pending { sink.send(Message::Text(serde_json::to_string(ev)?.into())).await?; }
    { let f = sh.file.lock().unwrap(); save(&sh.path, &f)?; }
    let (tx, mut rx) = mpsc::channel::<FromDoor>(256);
    *sh.online.lock().unwrap() = Some(tx);
    let writer = tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            let Ok(s) = serde_json::to_string(&ev) else { continue };
            if sink.send(Message::Text(s.into())).await.is_err() { break; }
        }
    });

    let lost = loop {
        let Some(msg) = stream.next().await else { break false };
        let text = match msg { Ok(Message::Text(t)) => t, Ok(Message::Close(_)) | Err(_) => break false, _ => continue };
        match serde_json::from_str::<ToDoor>(&text) {
            Ok(ToDoor::List(l)) => {
                let mut f = sh.file.lock().unwrap();
                let changed = f.list.version != l.version || f.list.mode != l.mode;
                if f.list.mode != l.mode {
                    match l.mode { DoorMode::Lockdown => println!("LOCKDOWN — nobody gets in"), DoorMode::HeldOpen => println!("HELD OPEN"), DoorMode::Normal => println!("back to normal") }
                }
                f.list = l;
                if changed { let _ = save(&sh.path, &f); }
            }
            Ok(ToDoor::Unlock { seconds, by }) => {
                println!("UNLOCKED ({seconds} s) — opened by {by}");
                unlock(sh, seconds).await;
            }
            Ok(ToDoor::Bye { reason }) => { writer.abort(); bail!("removed: {reason}"); }
            _ => {}
        }
    };
    *sh.online.lock().unwrap() = None;
    writer.abort();
    let _ = lost;
    eprintln!("[door] connection lost — still deciding from its own copy");
    Ok(false)
}
