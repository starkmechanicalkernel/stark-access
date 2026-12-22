// Stark Access — the server: web page, accounts, people, roles, doors, events and the audit log.
// Copyright 2026 Stark Mechanical Kernel (StarkMK). Licensed under the Apache License 2.0.

use crate::proto::{cred_hash, normalise, AccessList, CredKind, DoorMode, Entry, FromDoor, ToDoor, Window};
use anyhow::{bail, Context, Result};
use argon2::{password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString}, Argon2};
use axum::{
    extract::{ws::{Message, WebSocket, WebSocketUpgrade}, ConnectInfo, FromRequestParts, Path, Query, State},
    http::{header, request::Parts, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::Path as FsPath,
    sync::{atomic::{AtomicU64, Ordering}, Arc, Mutex},
    time::Duration,
};
use tokio::sync::mpsc;

const SESSION_SECS: i64 = 12 * 3600;

pub fn now() -> i64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 }
fn sha(s: &str) -> String { hex::encode(Sha256::digest(s.as_bytes())) }
fn token(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut b);
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, b)
}
fn join_code() -> String {
    const A: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut b = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut b);
    let s: String = b.iter().map(|x| A[(*x as usize) % A.len()] as char).collect();
    format!("{}-{}-{}", &s[0..4], &s[4..8], &s[8..12])
}
pub fn hash_password(p: &str) -> Result<String> {
    Ok(Argon2::default().hash_password(p.as_bytes(), &SaltString::generate(&mut OsRng)).map_err(|e| anyhow::anyhow!("{e}"))?.to_string())
}
fn check_password(hash: &str, p: &str) -> bool {
    PasswordHash::new(hash).map(|h| Argon2::default().verify_password(p.as_bytes(), &h).is_ok()).unwrap_or(false)
}


// ---------------- errors and auth ----------------

pub struct ApiErr(StatusCode, String);
impl IntoResponse for ApiErr {
    fn into_response(self) -> Response { (self.0, Json(json!({ "error": self.1 }))).into_response() }
}
fn bad(msg: impl Into<String>) -> ApiErr { ApiErr(StatusCode::BAD_REQUEST, msg.into()) }
impl From<anyhow::Error> for ApiErr { fn from(e: anyhow::Error) -> Self { ApiErr(StatusCode::BAD_REQUEST, format!("{e:#}")) } }
impl From<rusqlite::Error> for ApiErr { fn from(e: rusqlite::Error) -> Self { ApiErr(StatusCode::INTERNAL_SERVER_ERROR, format!("database: {e}")) } }
type Res<T> = std::result::Result<T, ApiErr>;

#[derive(Clone)]
pub struct User { id: i64, name: String, role: String }
impl User {
    fn rank(&self) -> u8 { match self.role.as_str() { "owner" => 3, "admin" => 2, _ => 1 } }
    fn need(&self, role: &str) -> Res<()> {
        let want = match role { "owner" => 3, "admin" => 2, _ => 1 };
        if self.rank() >= want { Ok(()) } else { Err(ApiErr(StatusCode::FORBIDDEN, format!("this needs the {role} role"))) }
    }
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';')).filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| *k == name).map(|(_, v)| v.to_string())
}

impl FromRequestParts<St> for User {
    type Rejection = ApiErr;
    async fn from_request_parts(parts: &mut Parts, st: &St) -> Res<Self> {
        // Changes must come from our own page: browsers can't add this header cross-site without permission.
        if parts.method != Method::GET && parts.headers.get("x-stark").is_none() {
            return Err(ApiErr(StatusCode::FORBIDDEN, "missing x-stark header".into()));
        }
        let tok = cookie(&parts.headers, "ss").ok_or(ApiErr(StatusCode::UNAUTHORIZED, "sign in first".into()))?;
        let db = st.db.lock().unwrap();
        db.query_row("SELECT u.id, u.name, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?1 AND s.expires > ?2",
            params![sha(&tok), now()], |r| Ok(User { id: r.get(0)?, name: r.get(1)?, role: r.get(2)? }))
            .optional()?.ok_or(ApiErr(StatusCode::UNAUTHORIZED, "your session has ended — sign in again".into()))
    }
}

fn client_ip(peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    // The proxy in front adds the real address last. Anything before that could be made up by the visitor.
    if peer.ip().is_loopback() {
        if let Some(ip) = headers.get_all("x-forwarded-for").iter().last().and_then(|v| v.to_str().ok()).and_then(|v| v.rsplit(',').next()).and_then(|v| v.trim().parse().ok()) {
            return ip;
        }
    }
    peer.ip()
}


// ---------------- accounts ----------------

#[derive(Deserialize)]
struct LoginReq { name: String, password: String }

async fn login(State(st): State<St>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(r): Json<LoginReq>) -> Res<Response> {
    if headers.get("x-stark").is_none() { return Err(ApiErr(StatusCode::FORBIDDEN, "missing x-stark header".into())); }
    let ip = client_ip(peer, &headers);
    if st.too_many_failures(ip) { return Err(ApiErr(StatusCode::TOO_MANY_REQUESTS, "too many attempts — wait 15 minutes".into())); }
    let row: Option<(i64, String, String)> = st.db.lock().unwrap()
        .query_row("SELECT id, pass, role FROM users WHERE name = ?1", params![r.name], |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?))).optional()?;
    let ok = match &row { Some((_, h, _)) => check_password(h, &r.password), None => { let _ = hash_password(&r.password); false } };
    if !ok {
        st.fail(ip);
        st.audit(&r.name, &format!("failed sign-in from {ip}"));
        return Err(ApiErr(StatusCode::UNAUTHORIZED, "wrong name or password".into()));
    }
    let (uid, _, role) = row.unwrap();
    let tok = token(32);
    {
        let db = st.db.lock().unwrap();
        db.execute("DELETE FROM sessions WHERE expires < ?1", params![now()])?;
        db.execute("INSERT INTO sessions(token, user_id, expires) VALUES (?1, ?2, ?3)", params![sha(&tok), uid, now() + SESSION_SECS])?;
    }
    st.audit(&r.name, &format!("signed in from {ip}"));
    let c = format!("ss={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECS}{}", if st.secure_cookie { "; Secure" } else { "" });
    let mut resp = Json(json!({ "name": r.name, "role": role })).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&c).unwrap());
    Ok(resp)
}

async fn logout(State(st): State<St>, u: User, headers: HeaderMap) -> Res<Response> {
    if let Some(t) = cookie(&headers, "ss") { st.db.lock().unwrap().execute("DELETE FROM sessions WHERE token = ?1", params![sha(&t)])?; }
    st.audit(&u.name, "signed out");
    let mut resp = Json(json!({})).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_static("ss=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"));
    Ok(resp)
}

async fn me(u: User) -> Json<Value> { Json(json!({ "name": u.name, "role": u.role })) }

#[derive(Deserialize)]
struct PwReq { old: String, new: String }
async fn change_password(State(st): State<St>, u: User, Json(r): Json<PwReq>) -> Res<Json<Value>> {
    if r.new.chars().count() < 10 { return Err(bad("passwords need at least 10 characters")); }
    let hash: String = st.db.lock().unwrap().query_row("SELECT pass FROM users WHERE id = ?1", params![u.id], |x| x.get(0))?;
    if !check_password(&hash, &r.old) { return Err(bad("your current password is wrong")); }
    let db = st.db.lock().unwrap();
    db.execute("UPDATE users SET pass = ?1 WHERE id = ?2", params![hash_password(&r.new)?, u.id])?;
    db.execute("DELETE FROM sessions WHERE user_id = ?1", params![u.id])?;
    drop(db);
    st.audit(&u.name, "changed their password");
    Ok(Json(json!({})))
}

async fn list_users(State(st): State<St>, u: User) -> Res<Json<Value>> {
    u.need("owner")?;
    let db = st.db.lock().unwrap();
    let mut q = db.prepare("SELECT id, name, role, created FROM users ORDER BY name")?;
    let rows: Vec<Value> = q.query_map([], |r| Ok(json!({ "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "role": r.get::<_, String>(2)?, "created": r.get::<_, i64>(3)? })))?.collect::<std::result::Result<_, _>>()?;
    Ok(Json(json!(rows)))
}

#[derive(Deserialize)]
struct NewUser { name: String, role: String }
async fn add_user(State(st): State<St>, u: User, Json(r): Json<NewUser>) -> Res<Json<Value>> {
    u.need("owner")?;
    if !["owner", "admin", "viewer"].contains(&r.role.as_str()) { return Err(bad("role must be owner, admin or viewer")); }
    let pw = token(12);
    create_user(&st.db.lock().unwrap(), &r.name, &pw, &r.role)?;
    st.audit(&u.name, &format!("added {} as {}", r.name, r.role));
    Ok(Json(json!({ "name": r.name, "password": pw })))
}

async fn remove_user(State(st): State<St>, u: User, Path(id): Path<i64>) -> Res<Json<Value>> {
    u.need("owner")?;
    if id == u.id { return Err(bad("you can't remove yourself")); }
    let db = st.db.lock().unwrap();
    let name: Option<String> = db.query_row("SELECT name FROM users WHERE id = ?1", params![id], |r| r.get(0)).optional()?;
    let name = name.ok_or(bad("no such user"))?;
    db.execute("DELETE FROM users WHERE id = ?1", params![id])?;
    drop(db);
    st.audit(&u.name, &format!("removed user {name}"));
    Ok(Json(json!({})))
}


// ---------------- database ----------------

pub fn open_db(dir: &FsPath) -> Result<Connection> {
    std::fs::create_dir_all(dir)?;
    let c = Connection::open(dir.join("stark-access.db"))?;
    c.execute_batch(r#"
        PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, pass TEXT NOT NULL, role TEXT NOT NULL, created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, user_name TEXT, what TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS join_codes(code TEXT PRIMARY KEY, name TEXT, expires INTEGER NOT NULL, created_by TEXT);
        CREATE TABLE IF NOT EXISTS doors(id INTEGER PRIMARY KEY, name TEXT NOT NULL, secret TEXT NOT NULL, created INTEGER NOT NULL, last_seen INTEGER, mode TEXT NOT NULL DEFAULT 'normal', unlock_seconds INTEGER NOT NULL DEFAULT 5);
        CREATE TABLE IF NOT EXISTS people(id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT, active INTEGER NOT NULL DEFAULT 1, valid_from INTEGER, valid_until INTEGER, phone_token TEXT, note TEXT, created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS credentials(id INTEGER PRIMARY KEY, person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE, kind TEXT NOT NULL, cred TEXT NOT NULL, label TEXT, created INTEGER NOT NULL, UNIQUE(kind, cred));
        CREATE TABLE IF NOT EXISTS schedules(id INTEGER PRIMARY KEY, name TEXT NOT NULL, windows TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS roles(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT);
        CREATE TABLE IF NOT EXISTS role_doors(role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE, door_id INTEGER NOT NULL REFERENCES doors(id) ON DELETE CASCADE, schedule_id INTEGER NOT NULL REFERENCES schedules(id), PRIMARY KEY(role_id, door_id));
        CREATE TABLE IF NOT EXISTS person_roles(person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE, role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE, until INTEGER, PRIMARY KEY(person_id, role_id));
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, door_id INTEGER REFERENCES doors(id) ON DELETE SET NULL, door_name TEXT, person_id INTEGER REFERENCES people(id) ON DELETE SET NULL, person_name TEXT, how TEXT, granted INTEGER NOT NULL, reason TEXT, cred TEXT, offline INTEGER NOT NULL DEFAULT 0);
        CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
    "#)?;
    if c.query_row("SELECT COUNT(*) FROM schedules", [], |r| r.get::<_, i64>(0))? == 0 {
        c.execute("INSERT INTO schedules(id, name, windows) VALUES (1, 'Always', ?1)", params![serde_json::to_string(&vec![Window::always()])?])?;
        c.execute("INSERT INTO schedules(name, windows) VALUES ('Weekdays 07–18', ?1)", params![serde_json::to_string(&vec![Window { days: vec![1, 2, 3, 4, 5], from: 7 * 60, to: 18 * 60 }])?])?;
    }
    if c.query_row("SELECT value FROM settings WHERE key='site_key'", [], |r| r.get::<_, String>(0)).optional()?.is_none() {
        let mut k = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut k);
        c.execute("INSERT INTO settings(key, value) VALUES ('site_key', ?1)", params![hex::encode(k)])?;
        c.execute("INSERT OR IGNORE INTO settings(key, value) VALUES ('tz_base', '60'), ('tz_eu_dst', '1'), ('list_version', '1')", [])?;
    }
    crate::starkid::migrate(&c);
    let _ = c.execute("ALTER TABLE people ADD COLUMN id_off INTEGER NOT NULL DEFAULT 0", []);
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(dir.join("stark-access.db"), std::fs::Permissions::from_mode(0o600)); }
    Ok(c)
}

pub fn create_user(c: &Connection, name: &str, password: &str, role: &str) -> Result<()> {
    if !valid_user(name) { bail!("names are 1–40 letters, digits, '.', '_' or '-'"); }
    if password.chars().count() < 10 { bail!("passwords need at least 10 characters"); }
    c.execute("INSERT INTO users(name, pass, role, created) VALUES (?1, ?2, ?3, ?4)", params![name, hash_password(password)?, role, now()])
        .map_err(|_| anyhow::anyhow!("that name is taken"))?;
    Ok(())
}
fn valid_user(n: &str) -> bool { !n.is_empty() && n.len() <= 40 && n.chars().all(|c| c.is_alphanumeric() || "._-".contains(c)) }

fn setting(db: &Connection, key: &str) -> Option<String> {
    db.query_row("SELECT value FROM settings WHERE key=?1", params![key], |r| r.get(0)).optional().ok().flatten()
}
fn set_setting(db: &Connection, key: &str, v: &str) -> rusqlite::Result<()> {
    db.execute("INSERT INTO settings(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![key, v]).map(|_| ())
}

/// Local offset from UTC now: a base offset, plus one hour in EU summer time
/// (last Sunday of March 01:00 UTC to last Sunday of October 01:00 UTC) when enabled.
pub fn utc_offset(base_min: i32, eu_dst: bool, now: i64) -> i32 {
    if !eu_dst { return base_min; }
    let year = 1970 + (now / 31_556_952); // close enough to pick the year; checked below
    let last_sunday_1am = |y: i64, month: u32| -> i64 {
        // days from 1970-01-01 to the first day of the following month, minus one = last day of month
        let days = days_from_civil(y, month + 1, 1) - 1;
        let weekday = (days + 3).rem_euclid(7); // 0 = Monday … 6 = Sunday
        let last_sun = days - ((weekday + 1) % 7);
        last_sun * 86_400 + 3600
    };
    for y in [year - 1, year, year + 1] {
        if now >= last_sunday_1am(y, 3) && now < last_sunday_1am(y, 10) { return base_min + 60; }
    }
    base_min
}
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let (y, m) = if m > 12 { (y + 1, m - 12) } else { (y, m) };
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

// ---------------- state ----------------

struct DoorConn { tx: mpsc::Sender<ToDoor>, conn: u64, version: String }

pub struct AppState {
    db: Mutex<Connection>,
    doors: Mutex<HashMap<i64, DoorConn>>,
    failures: Mutex<HashMap<IpAddr, (u32, i64)>>,
    conn_counter: AtomicU64,
    secure_cookie: bool,
}
type St = Arc<AppState>;

impl AppState {
    fn audit(&self, user: &str, what: &str) {
        let _ = self.db.lock().unwrap().execute("INSERT INTO audit(ts, user_name, what) VALUES (?1, ?2, ?3)", params![now(), user, what]);
    }
    fn too_many_failures(&self, ip: IpAddr) -> bool {
        let mut f = self.failures.lock().unwrap();
        let e = f.entry(ip).or_insert((0, now()));
        if now() - e.1 > 900 { *e = (0, now()); }
        e.0 >= 10
    }
    fn fail(&self, ip: IpAddr) { let mut f = self.failures.lock().unwrap(); let e = f.entry(ip).or_insert((0, now())); e.0 += 1; }
    fn site_key(&self) -> Vec<u8> { hex::decode(setting(&self.db.lock().unwrap(), "site_key").unwrap_or_default()).unwrap_or_default() }

    /// Something that affects access changed: bump the version and send every door its new list.
    fn changed(&self) {
        {
            let db = self.db.lock().unwrap();
            let v: i64 = setting(&db, "list_version").and_then(|v| v.parse().ok()).unwrap_or(1) + 1;
            let _ = set_setting(&db, "list_version", &v.to_string());
        }
        self.push_all();
    }
    fn push_all(&self) {
        let ids: Vec<i64> = self.doors.lock().unwrap().keys().copied().collect();
        for id in ids { self.push(id); }
    }
    fn push(&self, door: i64) {
        let list = match build_list(&self.db.lock().unwrap(), door) { Ok(l) => l, Err(e) => { eprintln!("list for door {door}: {e:#}"); return; } };
        if let Some(c) = self.doors.lock().unwrap().get(&door) { let _ = c.tx.try_send(ToDoor::List(list)); }
    }
}

/// The access list for one door: an entry per (credential, role) that reaches this door.
pub fn build_list(db: &Connection, door: i64) -> Result<AccessList> {
    let (mode, unlock): (String, i64) = db.query_row("SELECT mode, unlock_seconds FROM doors WHERE id=?1", params![door], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let base: i32 = setting(db, "tz_base").and_then(|v| v.parse().ok()).unwrap_or(60);
    let dst = setting(db, "tz_eu_dst").as_deref() != Some("0");
    let version: i64 = setting(db, "list_version").and_then(|v| v.parse().ok()).unwrap_or(1);
    let mut q = db.prepare(r#"
        SELECT c.cred, c.kind, p.id, p.name, p.valid_from, p.valid_until, pr.until, s.windows
        FROM credentials c
        JOIN people p ON p.id = c.person_id AND p.active = 1
        JOIN person_roles pr ON pr.person_id = p.id
        JOIN role_doors rd ON rd.role_id = pr.role_id AND rd.door_id = ?1
        JOIN schedules s ON s.id = rd.schedule_id
        WHERE (pr.until IS NULL OR pr.until > ?2) AND (p.valid_until IS NULL OR p.valid_until > ?2)"#)?;
    let entries = q.query_map(params![door, now()], |r| {
        let kind: String = r.get(1)?;
        let until_p: Option<i64> = r.get(5)?;
        let until_r: Option<i64> = r.get(6)?;
        let windows: String = r.get(7)?;
        Ok(Entry {
            cred: r.get(0)?, kind: if kind == "pin" { CredKind::Pin } else { CredKind::Card }, person: r.get(2)?, name: r.get(3)?,
            valid_from: r.get(4)?, valid_until: match (until_p, until_r) { (Some(a), Some(b)) => Some(a.min(b)), (a, b) => a.or(b) },
            windows: serde_json::from_str(&windows).unwrap_or_default(),
        })
    })?.collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(AccessList {
        version, generated: now(), utc_offset_min: utc_offset(base, dst, now()),
        mode: match mode.as_str() { "lockdown" => DoorMode::Lockdown, "held-open" => DoorMode::HeldOpen, _ => DoorMode::Normal },
        unlock_seconds: unlock.clamp(1, 120) as u32, entries,
    })
}

// ---------------- web page ----------------

const INDEX: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const APP_CSS: &str = include_str!("../web/app.css");
const PHONE: &str = include_str!("../web/phone.html");
const PHONE_JS: &str = include_str!("../web/phone.js");
const SERIF: &[u8] = include_bytes!("../web/serif.woff2");

fn page(body: &'static str, kind: &'static str) -> Response {
    let mut r = body.into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    r
}

pub async fn serve(data: &FsPath, bind: SocketAddr, secure_cookie: bool) -> Result<()> {
    let db = open_db(data)?;
    let users: i64 = db.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
    if users == 0 { bail!("no accounts yet — run `stark-access init --owner YOURNAME` first"); }
    let st: St = Arc::new(AppState { db: Mutex::new(db), doors: Default::default(), failures: Default::default(), conn_counter: AtomicU64::new(1), secure_cookie });
    // Refresh every door's list now and then: time zone changes and expiry dates.
    let t = st.clone();
    tokio::spawn(async move { loop { tokio::time::sleep(Duration::from_secs(300)).await; t.push_all(); } });

    let app = Router::new()
        .route("/", get(|| async { page(INDEX, "text/html; charset=utf-8") }))
        .route("/app.js", get(|| async { page(APP_JS, "text/javascript; charset=utf-8") }))
        .route("/app.css", get(|| async { page(APP_CSS, "text/css; charset=utf-8") }))
        .route("/phone.js", get(|| async { page(PHONE_JS, "text/javascript; charset=utf-8") }))
        .route("/p/{token}", get(|| async { page(PHONE, "text/html; charset=utf-8") }))
        .route("/serif.woff2", get(|| async { let mut r = SERIF.into_response(); r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("font/woff2")); r }))
        .route("/door", get(door_ws))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/me/password", post(change_password))
        .route("/api/users", get(list_users).post(add_user))
        .route("/api/users/{id}", delete(remove_user))
        .route("/api/audit", get(audit_log))
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/doors", get(list_doors))
        .route("/api/doors/{id}", delete(remove_door).put(update_door))
        .route("/api/doors/{id}/unlock", post(remote_unlock))
        .route("/api/lockdown", post(lockdown_all))
        .route("/api/join-codes", post(new_join_code))
        .route("/api/people", get(list_people).post(add_person))
        .route("/api/people/{id}", get(person_detail).put(update_person).delete(remove_person))
        .route("/api/people/{id}/credentials", post(add_credential))
        .route("/api/people/{id}/roles", post(give_role))
        .route("/api/people/{id}/roles/{role}", delete(take_role))
        .route("/api/people/{id}/phone-link", post(phone_link))
        .route("/api/credentials/{id}", delete(remove_credential))
        .route("/api/roles", get(list_roles).post(add_role))
        .route("/api/roles/{id}", delete(remove_role))
        .route("/api/roles/{id}/doors", post(role_add_door))
        .route("/api/roles/{id}/doors/{door}", delete(role_remove_door))
        .route("/api/schedules", get(list_schedules).post(add_schedule))
        .route("/api/schedules/{id}", delete(remove_schedule))
        .route("/api/events", get(list_events))
        .route("/api/p/{token}", get(phone_doors))
        .route("/api/p/{token}/open/{door}", post(phone_open))
        .merge(crate::starkid::routes::<AppState>())
        .with_state(st);
    let listener = tokio::net::TcpListener::bind(bind).await.with_context(|| format!("listening on {bind}"))?;
    eprintln!("Stark Access on http://{bind}  (put it behind HTTPS before using it over the internet)");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}

fn rows(db: &Connection, sql: &str, p: impl rusqlite::Params, f: impl Fn(&rusqlite::Row) -> rusqlite::Result<Value>) -> rusqlite::Result<Vec<Value>> {
    let mut q = db.prepare(sql)?;
    let v = q.query_map(p, |r| f(r))?.collect();
    v
}

async fn audit_log(State(st): State<St>, u: User) -> Res<Json<Value>> {
    u.need("admin")?;
    let db = st.db.lock().unwrap();
    Ok(Json(json!(rows(&db, "SELECT ts, user_name, what FROM audit ORDER BY id DESC LIMIT 300", [], |r| Ok(json!({ "ts": r.get::<_, i64>(0)?, "user": r.get::<_, Option<String>>(1)?, "what": r.get::<_, String>(2)? })))?)))
}

async fn get_settings(State(st): State<St>, u: User) -> Res<Json<Value>> {
    u.need("admin")?;
    let db = st.db.lock().unwrap();
    let base: i32 = setting(&db, "tz_base").and_then(|v| v.parse().ok()).unwrap_or(60);
    let dst = setting(&db, "tz_eu_dst").as_deref() != Some("0");
    Ok(Json(json!({ "tz_base": base, "tz_eu_dst": dst, "offset_now": utc_offset(base, dst, now()) })))
}
#[derive(Deserialize)]
struct SettingsReq { tz_base: i32, tz_eu_dst: bool }
async fn put_settings(State(st): State<St>, u: User, Json(r): Json<SettingsReq>) -> Res<Json<Value>> {
    u.need("owner")?;
    if !(-720..=840).contains(&r.tz_base) { return Err(bad("that time zone offset isn't possible")); }
    { let db = st.db.lock().unwrap(); set_setting(&db, "tz_base", &r.tz_base.to_string())?; set_setting(&db, "tz_eu_dst", if r.tz_eu_dst { "1" } else { "0" })?; }
    st.audit(&u.name, &format!("set the time zone to UTC{:+} h{}", r.tz_base as f32 / 60.0, if r.tz_eu_dst { " with EU summer time" } else { "" }));
    st.changed();
    Ok(Json(json!({})))
}

// ---------------- doors ----------------

async fn list_doors(State(st): State<St>, _u: User) -> Res<Json<Value>> {
    let online: HashMap<i64, String> = st.doors.lock().unwrap().iter().map(|(k, v)| (*k, v.version.clone())).collect();
    let db = st.db.lock().unwrap();
    let v = rows(&db, r#"SELECT d.id, d.name, d.mode, d.unlock_seconds, d.last_seen, d.created,
        (SELECT json_object('ts', e.ts, 'granted', e.granted, 'who', e.person_name, 'how', e.how, 'reason', e.reason) FROM events e WHERE e.door_id = d.id ORDER BY e.id DESC LIMIT 1)
        FROM doors d ORDER BY d.name"#, [], |r| {
        let id: i64 = r.get(0)?;
        Ok(json!({ "id": id, "name": r.get::<_, String>(1)?, "mode": r.get::<_, String>(2)?, "unlock_seconds": r.get::<_, i64>(3)?, "last_seen": r.get::<_, Option<i64>>(4)?, "created": r.get::<_, i64>(5)?,
            "last_event": r.get::<_, Option<String>>(6)?.and_then(|s| serde_json::from_str::<Value>(&s).ok()), "online": online.contains_key(&id), "version": online.get(&id) }))
    })?;
    Ok(Json(json!(v)))
}

#[derive(Deserialize)]
struct DoorUpdate { name: Option<String>, mode: Option<String>, unlock_seconds: Option<i64> }
async fn update_door(State(st): State<St>, u: User, Path(id): Path<i64>, Json(r): Json<DoorUpdate>) -> Res<Json<Value>> {
    u.need("admin")?;
    let mut what = vec![];
    {
        let db = st.db.lock().unwrap();
        if db.query_row("SELECT 1 FROM doors WHERE id=?1", params![id], |_| Ok(())).optional()?.is_none() { return Err(bad("no such door")); }
        if let Some(n) = r.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) { db.execute("UPDATE doors SET name=?1 WHERE id=?2", params![n.chars().take(60).collect::<String>(), id])?; what.push(format!("renamed to {n}")); }
        if let Some(m) = &r.mode {
            if !["normal", "lockdown", "held-open"].contains(&m.as_str()) { return Err(bad("mode must be normal, lockdown or held-open")); }
            db.execute("UPDATE doors SET mode=?1 WHERE id=?2", params![m, id])?; what.push(format!("mode {m}"));
        }
        if let Some(s) = r.unlock_seconds { db.execute("UPDATE doors SET unlock_seconds=?1 WHERE id=?2", params![s.clamp(1, 120), id])?; what.push(format!("opens for {} s", s.clamp(1, 120))); }
    }
    st.audit(&u.name, &format!("door #{id}: {}", what.join(", ")));
    st.push(id);
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct LockdownReq { on: bool }
async fn lockdown_all(State(st): State<St>, u: User, Json(r): Json<LockdownReq>) -> Res<Json<Value>> {
    u.need("admin")?;
    st.db.lock().unwrap().execute("UPDATE doors SET mode=?1", params![if r.on { "lockdown" } else { "normal" }])?;
    st.audit(&u.name, if r.on { "LOCKED DOWN all doors" } else { "ended the lockdown of all doors" });
    st.push_all();
    Ok(Json(json!({})))
}

async fn remove_door(State(st): State<St>, u: User, Path(id): Path<i64>) -> Res<Json<Value>> {
    u.need("admin")?;
    let name: Option<String> = st.db.lock().unwrap().query_row("SELECT name FROM doors WHERE id=?1", params![id], |r| r.get(0)).optional()?;
    let name = name.ok_or(bad("no such door"))?;
    if let Some(c) = st.doors.lock().unwrap().remove(&id) { let _ = c.tx.try_send(ToDoor::Bye { reason: "removed from Stark Access".into() }); }
    st.db.lock().unwrap().execute("DELETE FROM doors WHERE id=?1", params![id])?;
    st.audit(&u.name, &format!("removed door {name}"));
    Ok(Json(json!({})))
}

fn log_event(st: &AppState, door: i64, person: Option<i64>, how: &str, granted: bool, reason: &str, cred: Option<&str>, offline: bool, ts: i64) {
    let db = st.db.lock().unwrap();
    let door_name: Option<String> = db.query_row("SELECT name FROM doors WHERE id=?1", params![door], |r| r.get(0)).optional().ok().flatten();
    let person_name: Option<String> = person.and_then(|p| db.query_row("SELECT name FROM people WHERE id=?1", params![p], |r| r.get(0)).optional().ok().flatten());
    let _ = db.execute("INSERT INTO events(ts, door_id, door_name, person_id, person_name, how, granted, reason, cred, offline) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![ts, door, door_name, person.filter(|_| person_name.is_some()), person_name, how, granted as i64, reason, cred, offline as i64]);
}

async fn remote_unlock(State(st): State<St>, u: User, Path(id): Path<i64>) -> Res<Json<Value>> {
    u.need("admin")?;
    let secs: i64 = st.db.lock().unwrap().query_row("SELECT unlock_seconds FROM doors WHERE id=?1", params![id], |r| r.get(0)).optional()?.ok_or(bad("no such door"))?;
    let tx = st.doors.lock().unwrap().get(&id).map(|c| c.tx.clone()).ok_or(ApiErr(StatusCode::CONFLICT, "this door is offline".into()))?;
    tx.send(ToDoor::Unlock { seconds: secs as u32, by: u.name.clone() }).await.map_err(|_| ApiErr(StatusCode::CONFLICT, "this door just went offline".into()))?;
    log_event(&st, id, None, "remote", true, &format!("opened remotely by {}", u.name), None, false, now());
    st.audit(&u.name, &format!("opened door #{id} remotely"));
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct JoinReq { name: Option<String> }
async fn new_join_code(State(st): State<St>, u: User, headers: HeaderMap, Json(r): Json<JoinReq>) -> Res<Json<Value>> {
    u.need("admin")?;
    let code = join_code();
    let expires = now() + 24 * 3600;
    let name = r.name.map(|n| n.trim().chars().take(60).collect::<String>()).filter(|n| !n.is_empty());
    st.db.lock().unwrap().execute("INSERT INTO join_codes(code, name, expires, created_by) VALUES (?1, ?2, ?3, ?4)", params![sha(&code), name, expires, u.name])?;
    st.audit(&u.name, &format!("made a door join code{}", name.as_deref().map(|n| format!(" for {n}")).unwrap_or_default()));
    let host = headers.get("x-forwarded-host").or_else(|| headers.get(header::HOST)).and_then(|v| v.to_str().ok()).unwrap_or("localhost");
    let https = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()) == Some("https") || st.secure_cookie;
    let url = format!("{}://{host}/door", if https { "wss" } else { "ws" });
    Ok(Json(json!({ "code": code, "expires": expires,
        "command": format!("stark-access door --manager {url} --join {code}{}", name.as_deref().map(|n| format!(" --name \"{}\"", n.replace('"', ""))).unwrap_or_default()) })))
}

async fn door_ws(State(st): State<St>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, ws: WebSocketUpgrade) -> Response {
    let ip = client_ip(peer, &headers);
    ws.max_message_size(1 << 20).on_upgrade(move |s| async move { if let Err(e) = door_session(st, s, ip).await { eprintln!("door {ip}: {e:#}"); } })
}

async fn door_session(st: St, socket: WebSocket, ip: IpAddr) -> Result<()> {
    let (mut sink, mut stream) = socket.split();
    let first = tokio::time::timeout(Duration::from_secs(10), stream.next()).await.context("no hello")?;
    let Some(Ok(Message::Text(t))) = first else { bail!("no hello") };
    let FromDoor::Hello { join, door_id, secret, name, version, .. } = serde_json::from_str(&t)? else { bail!("expected hello") };
    let send = |m: &ToDoor| Message::Text(serde_json::to_string(m).unwrap().into());
    if st.too_many_failures(ip) { let _ = sink.send(send(&ToDoor::Bye { reason: "too many failed attempts — wait 15 minutes".into() })).await; return Ok(()); }

    if let Some(code) = join {
        let code = code.trim().to_uppercase();
        let found: Option<Option<String>> = {
            let db = st.db.lock().unwrap();
            let row = db.query_row("SELECT name FROM join_codes WHERE code=?1 AND expires>?2", params![sha(&code), now()], |r| r.get::<_, Option<String>>(0)).optional()?;
            if row.is_some() { db.execute("DELETE FROM join_codes WHERE code=?1", params![sha(&code)])?; }
            row
        };
        let Some(code_name) = found else { st.fail(ip); let _ = sink.send(send(&ToDoor::Bye { reason: "that join code is wrong, used or expired".into() })).await; return Ok(()); };
        let secret = token(32);
        let label = code_name.or(name).filter(|n| !n.trim().is_empty()).unwrap_or_else(|| "New door".into());
        let id = { let db = st.db.lock().unwrap(); db.execute("INSERT INTO doors(name, secret, created, last_seen) VALUES (?1, ?2, ?3, ?3)", params![label, sha(&secret), now()])?; db.last_insert_rowid() };
        st.audit("door", &format!("door {label} joined from {ip}"));
        sink.send(send(&ToDoor::Welcome { door_id: id, secret })).await?;
        return Ok(());
    }

    let (Some(id), Some(secret)) = (door_id, secret) else { bail!("hello without join code or secret") };
    let known: Option<String> = st.db.lock().unwrap().query_row("SELECT secret FROM doors WHERE id=?1", params![id], |r| r.get(0)).optional()?;
    if known.as_deref() != Some(sha(&secret).as_str()) {
        st.fail(ip);
        let _ = sink.send(send(&ToDoor::Bye { reason: "this door is not known to the server (removed, or wrong secret)".into() })).await;
        return Ok(());
    }
    st.db.lock().unwrap().execute("UPDATE doors SET last_seen=?1 WHERE id=?2", params![now(), id])?;
    sink.send(send(&ToDoor::Ready { door_id: id, site_key: hex::encode(st.site_key()) })).await?;
    let list = build_list(&st.db.lock().unwrap(), id)?;
    sink.send(send(&ToDoor::List(list))).await?;

    let (tx, mut rx) = mpsc::channel::<ToDoor>(64);
    let conn = st.conn_counter.fetch_add(1, Ordering::Relaxed);
    if let Some(old) = st.doors.lock().unwrap().insert(id, DoorConn { tx, conn, version }) { let _ = old.tx.try_send(ToDoor::Bye { reason: "replaced by a newer connection".into() }); }
    let writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await { let bye = matches!(m, ToDoor::Bye { .. }); if sink.send(send(&m)).await.is_err() || bye { break; } }
    });
    while let Some(Ok(msg)) = stream.next().await {
        let Message::Text(t) = msg else { if matches!(msg, Message::Close(_)) { break } else { continue } };
        if let Ok(FromDoor::Event { ts, how, granted, person, reason, cred, offline }) = serde_json::from_str::<FromDoor>(&t) {
            let how = if matches!(how.as_str(), "card" | "pin") { how } else { "other".into() };
            let ts = ts.clamp(now() - 90 * 86_400, now() + 300);
            log_event(&st, id, person, &how, granted, &reason.chars().take(200).collect::<String>(), cred.as_deref().filter(|c| c.len() == 64 && c.chars().all(|x| x.is_ascii_hexdigit())), offline, ts);
            st.db.lock().unwrap().execute("UPDATE doors SET last_seen=?1 WHERE id=?2", params![now(), id])?;
        }
    }
    writer.abort();
    { let mut d = st.doors.lock().unwrap(); if d.get(&id).map(|c| c.conn) == Some(conn) { d.remove(&id); } }
    let _ = st.db.lock().unwrap().execute("UPDATE doors SET last_seen=?1 WHERE id=?2", params![now(), id]);
    Ok(())
}

// ---------------- people ----------------

async fn list_people(State(st): State<St>, _u: User) -> Res<Json<Value>> {
    let db = st.db.lock().unwrap();
    Ok(Json(json!(rows(&db, r#"SELECT p.id, p.name, p.email, p.active, p.valid_until,
        (SELECT COUNT(*) FROM credentials c WHERE c.person_id=p.id),
        (SELECT group_concat(r.name, ', ') FROM person_roles pr JOIN roles r ON r.id=pr.role_id WHERE pr.person_id=p.id AND (pr.until IS NULL OR pr.until > ?1))
        FROM people p ORDER BY p.active DESC, p.name"#, params![now()], |r| Ok(json!({ "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "email": r.get::<_, Option<String>>(2)?,
        "active": r.get::<_, i64>(3)? == 1, "valid_until": r.get::<_, Option<i64>>(4)?, "credentials": r.get::<_, i64>(5)?, "roles": r.get::<_, Option<String>>(6)? })))?)))
}

#[derive(Deserialize)]
struct PersonReq { name: Option<String>, email: Option<String>, active: Option<bool>, valid_from: Option<i64>, valid_until: Option<i64>, clear_until: Option<bool>, note: Option<String> }
async fn add_person(State(st): State<St>, u: User, Json(r): Json<PersonReq>) -> Res<Json<Value>> {
    u.need("admin")?;
    let name = r.name.as_deref().map(str::trim).filter(|n| !n.is_empty() && n.chars().count() <= 80).ok_or(bad("give the person a name (up to 80 characters)"))?.to_string();
    let id = { let db = st.db.lock().unwrap(); db.execute("INSERT INTO people(name, email, valid_from, valid_until, note, created) VALUES (?1,?2,?3,?4,?5,?6)", params![name, r.email, r.valid_from, r.valid_until, r.note, now()])?; db.last_insert_rowid() };
    st.audit(&u.name, &format!("added person {name}"));
    Ok(Json(json!({ "id": id })))
}

async fn person_detail(State(st): State<St>, _u: User, Path(id): Path<i64>) -> Res<Json<Value>> {
    let db = st.db.lock().unwrap();
    let mut p = db.query_row("SELECT id, name, email, active, valid_from, valid_until, note, created, phone_token IS NOT NULL FROM people WHERE id=?1", params![id], |r| Ok(json!({
        "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "email": r.get::<_, Option<String>>(2)?, "active": r.get::<_, i64>(3)? == 1,
        "valid_from": r.get::<_, Option<i64>>(4)?, "valid_until": r.get::<_, Option<i64>>(5)?, "note": r.get::<_, Option<String>>(6)?, "created": r.get::<_, i64>(7)?, "has_phone_link": r.get::<_, bool>(8)? })))
        .optional()?.ok_or(ApiErr(StatusCode::NOT_FOUND, "no such person".into()))?;
    p["credentials"] = json!(rows(&db, "SELECT id, kind, label, created FROM credentials WHERE person_id=?1 ORDER BY id", params![id], |r| Ok(json!({ "id": r.get::<_, i64>(0)?, "kind": r.get::<_, String>(1)?, "label": r.get::<_, Option<String>>(2)?, "created": r.get::<_, i64>(3)? })))?);
    p["roles"] = json!(rows(&db, "SELECT r.id, r.name, pr.until FROM person_roles pr JOIN roles r ON r.id=pr.role_id WHERE pr.person_id=?1 ORDER BY r.name", params![id], |r| Ok(json!({ "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "until": r.get::<_, Option<i64>>(2)? })))?);
    p["doors"] = json!(rows(&db, r#"SELECT DISTINCT d.id, d.name, s.name FROM person_roles pr JOIN role_doors rd ON rd.role_id=pr.role_id JOIN doors d ON d.id=rd.door_id JOIN schedules s ON s.id=rd.schedule_id
        WHERE pr.person_id=?1 AND (pr.until IS NULL OR pr.until > ?2) ORDER BY d.name"#, params![id, now()], |r| Ok(json!({ "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "schedule": r.get::<_, String>(2)? })))?);
    p["events"] = json!(rows(&db, "SELECT ts, door_name, how, granted, reason FROM events WHERE person_id=?1 ORDER BY id DESC LIMIT 30", params![id], |r| Ok(json!({ "ts": r.get::<_, i64>(0)?, "door": r.get::<_, Option<String>>(1)?, "how": r.get::<_, Option<String>>(2)?, "granted": r.get::<_, i64>(3)? == 1, "reason": r.get::<_, Option<String>>(4)? })))?);
    Ok(Json(p))
}

async fn update_person(State(st): State<St>, u: User, Path(id): Path<i64>, Json(r): Json<PersonReq>) -> Res<Json<Value>> {
    u.need("admin")?;
    let mut what = vec![];
    {
        let db = st.db.lock().unwrap();
        let name: String = db.query_row("SELECT name FROM people WHERE id=?1", params![id], |r| r.get(0)).optional()?.ok_or(bad("no such person"))?;
        what.push(name);
        if let Some(n) = r.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) { db.execute("UPDATE people SET name=?1 WHERE id=?2", params![n, id])?; what.push(format!("renamed {n}")); }
        if let Some(e) = &r.email { db.execute("UPDATE people SET email=?1 WHERE id=?2", params![e.trim(), id])?; }
        if let Some(a) = r.active { db.execute("UPDATE people SET active=?1 WHERE id=?2", params![a as i64, id])?; what.push(if a { "switched on".into() } else { "SWITCHED OFF".into() }); }
        if let Some(v) = r.valid_until { db.execute("UPDATE people SET valid_until=?1 WHERE id=?2", params![v, id])?; what.push(format!("access ends {v}")); }
        if r.clear_until == Some(true) { db.execute("UPDATE people SET valid_until=NULL WHERE id=?1", params![id])?; what.push("no end date".into()); }
        if let Some(n) = &r.note { db.execute("UPDATE people SET note=?1 WHERE id=?2", params![n, id])?; }
    }
    st.audit(&u.name, &format!("changed person {}", what.join(": ")));
    st.changed();
    Ok(Json(json!({})))
}

async fn remove_person(State(st): State<St>, u: User, Path(id): Path<i64>) -> Res<Json<Value>> {
    u.need("admin")?;
    let name: Option<String> = st.db.lock().unwrap().query_row("SELECT name FROM people WHERE id=?1", params![id], |r| r.get(0)).optional()?;
    let name = name.ok_or(bad("no such person"))?;
    st.db.lock().unwrap().execute("DELETE FROM people WHERE id=?1", params![id])?;
    st.audit(&u.name, &format!("removed person {name}"));
    st.changed();
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct CredReq { kind: String, value: Option<String>, from_event: Option<i64>, label: Option<String> }
async fn add_credential(State(st): State<St>, u: User, Path(id): Path<i64>, Json(r): Json<CredReq>) -> Res<Json<Value>> {
    u.need("admin")?;
    let kind = match r.kind.as_str() { "card" => CredKind::Card, "pin" => CredKind::Pin, _ => return Err(bad("kind must be card or pin")) };
    let cred = if let Some(ev) = r.from_event {
        // Enrol by tapping: the card was presented at a door; we only ever saw its fingerprint.
        let c: Option<Option<String>> = st.db.lock().unwrap().query_row("SELECT cred FROM events WHERE id=?1 AND how='card'", params![ev], |r| r.get(0)).optional()?;
        c.flatten().ok_or(bad("that event has no card to use"))?
    } else {
        let n = normalise(kind, r.value.as_deref().unwrap_or("")).ok_or(bad(match kind { CredKind::Card => "a card number is 4–32 hex characters, e.g. 04:A1:B2:C3", CredKind::Pin => "a PIN is 4–12 digits" }))?;
        if kind == CredKind::Pin && n.chars().all(|c| c == n.chars().next().unwrap()) { return Err(bad("choose a PIN that isn't the same digit repeated")); }
        cred_hash(&st.site_key(), kind, &n)
    };
    let name: String = st.db.lock().unwrap().query_row("SELECT name FROM people WHERE id=?1", params![id], |r| r.get(0)).optional()?.ok_or(bad("no such person"))?;
    st.db.lock().unwrap().execute("INSERT INTO credentials(person_id, kind, cred, label, created) VALUES (?1,?2,?3,?4,?5)", params![id, kind.as_str(), cred, r.label, now()])
        .map_err(|_| bad(match kind { CredKind::Card => "that card already belongs to someone", CredKind::Pin => "that PIN is already used — choose another" }))?;
    st.audit(&u.name, &format!("gave {name} a {}", kind.as_str()));
    st.changed();
    Ok(Json(json!({})))
}

async fn remove_credential(State(st): State<St>, u: User, Path(id): Path<i64>) -> Res<Json<Value>> {
    u.need("admin")?;
    let row: Option<(String, String)> = st.db.lock().unwrap().query_row("SELECT p.name, c.kind FROM credentials c JOIN people p ON p.id=c.person_id WHERE c.id=?1", params![id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
    let (name, kind) = row.ok_or(bad("no such card or PIN"))?;
    st.db.lock().unwrap().execute("DELETE FROM credentials WHERE id=?1", params![id])?;
    st.audit(&u.name, &format!("removed a {kind} from {name}"));
    st.changed();
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct GiveRole { role: i64, until: Option<i64> }
async fn give_role(State(st): State<St>, u: User, Path(id): Path<i64>, Json(r): Json<GiveRole>) -> Res<Json<Value>> {
    u.need("admin")?;
    let (pname, rname): (String, String) = {
        let db = st.db.lock().unwrap();
        let p: String = db.query_row("SELECT name FROM people WHERE id=?1", params![id], |x| x.get(0)).optional()?.ok_or(bad("no such person"))?;
        let ro: String = db.query_row("SELECT name FROM roles WHERE id=?1", params![r.role], |x| x.get(0)).optional()?.ok_or(bad("no such role"))?;
        db.execute("INSERT INTO person_roles(person_id, role_id, until) VALUES (?1,?2,?3) ON CONFLICT(person_id, role_id) DO UPDATE SET until=excluded.until", params![id, r.role, r.until])?;
        (p, ro)
    };
    st.audit(&u.name, &format!("gave {pname} the role {rname}{}", r.until.map(|t| format!(" until {t}")).unwrap_or_default()));
    st.changed();
    Ok(Json(json!({})))
}
async fn take_role(State(st): State<St>, u: User, Path((id, role)): Path<(i64, i64)>) -> Res<Json<Value>> {
    u.need("admin")?;
    st.db.lock().unwrap().execute("DELETE FROM person_roles WHERE person_id=?1 AND role_id=?2", params![id, role])?;
    st.audit(&u.name, &format!("took role #{role} from person #{id}"));
    st.changed();
    Ok(Json(json!({})))
}

async fn phone_link(State(st): State<St>, u: User, Path(id): Path<i64>, headers: HeaderMap) -> Res<Json<Value>> {
    u.need("admin")?;
    let t = token(24);
    let name: String = st.db.lock().unwrap().query_row("SELECT name FROM people WHERE id=?1", params![id], |r| r.get(0)).optional()?.ok_or(bad("no such person"))?;
    st.db.lock().unwrap().execute("UPDATE people SET phone_token=?1 WHERE id=?2", params![sha(&t), id])?;
    st.audit(&u.name, &format!("made a new phone link for {name} (the old one stops working)"));
    let host = headers.get("x-forwarded-host").or_else(|| headers.get(header::HOST)).and_then(|v| v.to_str().ok()).unwrap_or("localhost");
    let https = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()) == Some("https") || st.secure_cookie;
    Ok(Json(json!({ "url": format!("{}://{host}/p/{t}", if https { "https" } else { "http" }) })))
}

// ---------------- roles and schedules ----------------

async fn list_roles(State(st): State<St>, _u: User) -> Res<Json<Value>> {
    let db = st.db.lock().unwrap();
    let mut roles = rows(&db, "SELECT id, name, description, (SELECT COUNT(*) FROM person_roles pr WHERE pr.role_id=roles.id AND (pr.until IS NULL OR pr.until > ?1)) FROM roles ORDER BY name", params![now()], |r| Ok(json!({ "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "description": r.get::<_, Option<String>>(2)?, "people": r.get::<_, i64>(3)? })))?;
    for role in roles.iter_mut() {
        let id = role["id"].as_i64().unwrap();
        role["doors"] = json!(rows(&db, "SELECT d.id, d.name, s.id, s.name FROM role_doors rd JOIN doors d ON d.id=rd.door_id JOIN schedules s ON s.id=rd.schedule_id WHERE rd.role_id=?1 ORDER BY d.name", params![id], |r| Ok(json!({ "door": r.get::<_, i64>(0)?, "door_name": r.get::<_, String>(1)?, "schedule": r.get::<_, i64>(2)?, "schedule_name": r.get::<_, String>(3)? })))?);
    }
    Ok(Json(json!(roles)))
}
#[derive(Deserialize)]
struct RoleReq { name: String, description: Option<String> }
async fn add_role(State(st): State<St>, u: User, Json(r): Json<RoleReq>) -> Res<Json<Value>> {
    u.need("admin")?;
    let name = r.name.trim();
    if name.is_empty() || name.chars().count() > 60 { return Err(bad("role names are 1–60 characters")); }
    st.db.lock().unwrap().execute("INSERT INTO roles(name, description) VALUES (?1, ?2)", params![name, r.description]).map_err(|_| bad("a role with that name exists"))?;
    st.audit(&u.name, &format!("made the role {name}"));
    Ok(Json(json!({})))
}
async fn remove_role(State(st): State<St>, u: User, Path(id): Path<i64>) -> Res<Json<Value>> {
    u.need("admin")?;
    st.db.lock().unwrap().execute("DELETE FROM roles WHERE id=?1", params![id])?;
    st.audit(&u.name, &format!("removed role #{id}"));
    st.changed();
    Ok(Json(json!({})))
}
#[derive(Deserialize)]
struct RoleDoor { door: i64, schedule: i64 }
async fn role_add_door(State(st): State<St>, u: User, Path(id): Path<i64>, Json(r): Json<RoleDoor>) -> Res<Json<Value>> {
    u.need("admin")?;
    st.db.lock().unwrap().execute("INSERT INTO role_doors(role_id, door_id, schedule_id) VALUES (?1,?2,?3) ON CONFLICT(role_id, door_id) DO UPDATE SET schedule_id=excluded.schedule_id", params![id, r.door, r.schedule])
        .map_err(|_| bad("unknown role, door or time plan"))?;
    st.audit(&u.name, &format!("role #{id} may use door #{} (time plan #{})", r.door, r.schedule));
    st.changed();
    Ok(Json(json!({})))
}
async fn role_remove_door(State(st): State<St>, u: User, Path((id, door)): Path<(i64, i64)>) -> Res<Json<Value>> {
    u.need("admin")?;
    st.db.lock().unwrap().execute("DELETE FROM role_doors WHERE role_id=?1 AND door_id=?2", params![id, door])?;
    st.audit(&u.name, &format!("role #{id} may no longer use door #{door}"));
    st.changed();
    Ok(Json(json!({})))
}

async fn list_schedules(State(st): State<St>, _u: User) -> Res<Json<Value>> {
    let db = st.db.lock().unwrap();
    Ok(Json(json!(rows(&db, "SELECT id, name, windows FROM schedules ORDER BY id", [], |r| Ok(json!({ "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "windows": serde_json::from_str::<Value>(&r.get::<_, String>(2)?).unwrap_or(json!([])) })))?)))
}
#[derive(Deserialize)]
struct ScheduleReq { name: String, windows: Vec<Window> }
async fn add_schedule(State(st): State<St>, u: User, Json(r): Json<ScheduleReq>) -> Res<Json<Value>> {
    u.need("admin")?;
    let name = r.name.trim();
    if name.is_empty() || r.windows.is_empty() { return Err(bad("give the time plan a name and at least one time window")); }
    for w in &r.windows {
        if w.days.is_empty() || w.days.iter().any(|d| !(1..=7).contains(d)) || w.from >= w.to || w.to > 24 * 60 { return Err(bad("each window needs days and a start before its end")); }
    }
    st.db.lock().unwrap().execute("INSERT INTO schedules(name, windows) VALUES (?1, ?2)", params![name, serde_json::to_string(&r.windows).unwrap()])?;
    st.audit(&u.name, &format!("made the time plan {name}"));
    Ok(Json(json!({})))
}
async fn remove_schedule(State(st): State<St>, u: User, Path(id): Path<i64>) -> Res<Json<Value>> {
    u.need("admin")?;
    if id == 1 { return Err(bad("'Always' can't be removed")); }
    st.db.lock().unwrap().execute("DELETE FROM schedules WHERE id=?1", params![id]).map_err(|_| bad("this time plan is still used by a role"))?;
    st.audit(&u.name, &format!("removed time plan #{id}"));
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct EventsQ { limit: Option<i64> }
async fn list_events(State(st): State<St>, _u: User, Query(q): Query<EventsQ>) -> Res<Json<Value>> {
    let db = st.db.lock().unwrap();
    Ok(Json(json!(rows(&db, r#"SELECT e.id, e.ts, e.door_id, e.door_name, e.person_id, e.person_name, e.how, e.granted, e.reason, e.offline,
        (e.how='card' AND e.cred IS NOT NULL AND e.person_id IS NULL AND NOT EXISTS (SELECT 1 FROM credentials c WHERE c.kind='card' AND c.cred=e.cred))
        FROM events e ORDER BY e.id DESC LIMIT ?1"#, params![q.limit.unwrap_or(200).clamp(1, 1000)], |r| Ok(json!({
        "id": r.get::<_, i64>(0)?, "ts": r.get::<_, i64>(1)?, "door": r.get::<_, Option<i64>>(2)?, "door_name": r.get::<_, Option<String>>(3)?, "person": r.get::<_, Option<i64>>(4)?,
        "person_name": r.get::<_, Option<String>>(5)?, "how": r.get::<_, Option<String>>(6)?, "granted": r.get::<_, i64>(7)? == 1, "reason": r.get::<_, Option<String>>(8)?,
        "offline": r.get::<_, i64>(9)? == 1, "unknown_card": r.get::<_, bool>(10)? })))?)))
}

// ---------------- phone ----------------

fn person_by_token(st: &AppState, t: &str) -> Res<(i64, String)> {
    st.db.lock().unwrap().query_row("SELECT id, name FROM people WHERE phone_token=?1 AND active=1", params![sha(t)], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?.ok_or(ApiErr(StatusCode::NOT_FOUND, "this link doesn't work any more — ask for a new one".into()))
}

/// Doors this person may open right now, using the same rules a door uses.
fn phone_allowed(st: &AppState, person: i64) -> Result<Vec<(i64, String, bool)>> {
    let db = st.db.lock().unwrap();
    let doors: Vec<(i64, String)> = {
        let mut q = db.prepare("SELECT DISTINCT d.id, d.name FROM person_roles pr JOIN role_doors rd ON rd.role_id=pr.role_id JOIN doors d ON d.id=rd.door_id WHERE pr.person_id=?1 ORDER BY d.name")?;
        let v = q.query_map(params![person], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<std::result::Result<_, _>>()?;
        v
    };
    let mut out = vec![];
    for (id, name) in doors {
        let list = build_list(&db, id)?;
        let (wd, min) = crate::proto::local_parts(now(), list.utc_offset_min);
        let ok = list.mode != DoorMode::Lockdown && list.entries.iter().filter(|e| e.person == person).any(|e| {
            !e.valid_from.is_some_and(|f| now() < f) && !e.valid_until.is_some_and(|u| now() >= u) && e.windows.iter().any(|w| w.days.contains(&wd) && min >= w.from && min < w.to)
        });
        // People without a card or PIN still get phone access through their roles.
        let ok = ok || (list.mode != DoorMode::Lockdown && phone_only_allowed(&db, person, id, wd, min, list.utc_offset_min)?);
        out.push((id, name, ok));
    }
    Ok(out)
}
fn phone_only_allowed(db: &Connection, person: i64, door: i64, wd: u8, min: u16, _off: i32) -> Result<bool> {
    let mut q = db.prepare(r#"SELECT s.windows FROM people p JOIN person_roles pr ON pr.person_id=p.id JOIN role_doors rd ON rd.role_id=pr.role_id AND rd.door_id=?2 JOIN schedules s ON s.id=rd.schedule_id
        WHERE p.id=?1 AND p.active=1 AND (pr.until IS NULL OR pr.until > ?3) AND (p.valid_until IS NULL OR p.valid_until > ?3) AND (p.valid_from IS NULL OR p.valid_from <= ?3)"#)?;
    let ws: Vec<String> = q.query_map(params![person, door, now()], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
    Ok(ws.iter().any(|w| serde_json::from_str::<Vec<Window>>(w).unwrap_or_default().iter().any(|w| w.days.contains(&wd) && min >= w.from && min < w.to)))
}

async fn phone_doors(State(st): State<St>, Path(t): Path<String>) -> Res<Json<Value>> {
    let (pid, name) = person_by_token(&st, &t)?;
    let online: Vec<i64> = st.doors.lock().unwrap().keys().copied().collect();
    let doors: Vec<Value> = phone_allowed(&st, pid)?.into_iter().map(|(id, n, ok)| json!({ "id": id, "name": n, "allowed_now": ok, "online": online.contains(&id) })).collect();
    Ok(Json(json!({ "name": name, "doors": doors })))
}

async fn phone_open(State(st): State<St>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path((t, door)): Path<(String, i64)>) -> Res<Json<Value>> {
    if headers.get("x-stark").is_none() { return Err(ApiErr(StatusCode::FORBIDDEN, "missing x-stark header".into())); }
    let ip = client_ip(peer, &headers);
    if st.too_many_failures(ip) { return Err(ApiErr(StatusCode::TOO_MANY_REQUESTS, "too many attempts — wait 15 minutes".into())); }
    let (pid, name) = person_by_token(&st, &t).inspect_err(|_| st.fail(ip))?;
    let allowed = phone_allowed(&st, pid)?.into_iter().find(|(id, _, _)| *id == door);
    let Some((_, door_name, ok)) = allowed else { return Err(ApiErr(StatusCode::FORBIDDEN, "you don't have access to that door".into())); };
    if !ok {
        log_event(&st, door, Some(pid), "phone", false, "outside the allowed times or the door is locked down", None, false, now());
        return Err(ApiErr(StatusCode::FORBIDDEN, "you can't open this door right now".into()));
    }
    let secs: i64 = st.db.lock().unwrap().query_row("SELECT unlock_seconds FROM doors WHERE id=?1", params![door], |r| r.get(0))?;
    let tx = st.doors.lock().unwrap().get(&door).map(|c| c.tx.clone()).ok_or(ApiErr(StatusCode::CONFLICT, "the door is offline right now — use your card or PIN".into()))?;
    tx.send(ToDoor::Unlock { seconds: secs as u32, by: format!("{name} (phone)") }).await.map_err(|_| ApiErr(StatusCode::CONFLICT, "the door just went offline".into()))?;
    log_event(&st, door, Some(pid), "phone", true, "opened with phone", None, false, now());
    Ok(Json(json!({ "door": door_name, "seconds": secs })))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn eu_summer_time() {
        // 2026: summer time from 29 March 01:00 UTC to 25 October 01:00 UTC.
        assert_eq!(utc_offset(60, true, 1_798_000_000), 60); // late December 2026
        assert_eq!(utc_offset(60, true, 1_782_000_000), 120); // June 2026
        assert_eq!(utc_offset(60, true, 1_774_745_999), 60); // 29 March 2026 00:59:59 UTC
        assert_eq!(utc_offset(60, true, 1_774_746_000), 120); // 29 March 2026 01:00 UTC
        assert_eq!(utc_offset(60, false, 1_782_000_000), 60);
    }
}

// ---------------- Stark ID ----------------

impl crate::starkid::Host for AppState {
    fn db(&self) -> &Mutex<Connection> { &self.db }
    fn audit(&self, who: &str, what: &str) { AppState::audit(self, who, what) }
    fn secure_cookie(&self) -> bool { self.secure_cookie }
    /// Switching someone off in Stark ID takes away their door access here at once (matched by email).
    /// Switching them back on gives it back, but only if Stark ID was what took it away.
    fn account_event(&self, kind: &str, _sub: &str, email: Option<&str>) {
        let Some(email) = email.map(str::trim).filter(|e| !e.is_empty()) else { return };
        let n = {
            let db = self.db.lock().unwrap();
            match kind {
                "account-disabled" | "account-deleted" => db.execute("UPDATE people SET active = 0, id_off = 1 WHERE active = 1 AND email IS NOT NULL AND lower(email) = lower(?1)", params![email]).unwrap_or(0),
                "account-enabled" => db.execute("UPDATE people SET active = 1, id_off = 0 WHERE id_off = 1 AND email IS NOT NULL AND lower(email) = lower(?1)", params![email]).unwrap_or(0),
                _ => 0,
            }
        };
        if n > 0 {
            let what = if kind == "account-enabled" { "gave door access back to" } else { "took door access away from" };
            AppState::audit(self, "Stark ID", &format!("{what} {email} (account {} in Stark ID)", kind.trim_start_matches("account-")));
            self.changed();
        }
    }
}
