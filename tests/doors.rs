// Runs a real server and a real (simulated) door, and tries to get in without permission.
use serde_json::{json, Value};
use std::{fs, io::{BufRead, BufReader, Write}, sync::{Arc, Mutex}, net::TcpListener, path::PathBuf, process::{Child, Command, Stdio}, time::{Duration, Instant}};

const BIN: &str = env!("CARGO_BIN_EXE_stark-access");
struct Running(Child);
impl Drop for Running { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }

struct Site { port: u16, dir: PathBuf, run: Running }
#[derive(Clone, Default)]
struct Who { cookie: String, from: String }
fn until(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() { assert!(t.elapsed() < Duration::from_secs(20), "gave up waiting: {what}"); std::thread::sleep(Duration::from_millis(50)); }
}
impl Site {
    fn new(name: &str) -> Site {
        let dir = std::env::temp_dir().join(format!("stark-access-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let init = |pw: &str| Command::new(BIN).args(["init", "--owner", "olga", "--data"]).arg(dir.join("m")).env("STARK_ACCESS_PASSWORD", pw).output().unwrap().status.success();
        assert!(!init("short"), "short passwords are refused");
        assert!(init("a-long-password"));
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut s = Site { port, dir, run: Running(Command::new("true").spawn().unwrap()) };
        s.start();
        s
    }
    fn start(&mut self) {
        self.run = Running(Command::new(BIN).args(["run", "--bind", &format!("127.0.0.1:{}", self.port), "--data"]).arg(self.dir.join("m")).stderr(Stdio::null()).spawn().unwrap());
        until("the server starts", || std::net::TcpStream::connect(("127.0.0.1", self.port)).is_ok());
    }
    fn call(&self, who: &Who, method: &str, path: &str, body: Value, ours: bool) -> (u16, Value, String) {
        let a: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
        let mut r = ureq::http::Request::builder().method(method).uri(format!("http://127.0.0.1:{}{path}", self.port)).header("content-type", "application/json");
        if ours { r = r.header("x-stark", "1"); }
        if !who.cookie.is_empty() { r = r.header("cookie", &who.cookie); }
        if !who.from.is_empty() { r = r.header("x-forwarded-for", &who.from); }
        let r = r.body(body.to_string()).unwrap();
        // A request that is refused before it is read can end with a reset connection: ask again.
        let mut res = (0..5).find_map(|_| if method == "GET" { a.run(r.clone().map(|_| ())) } else { a.run(r.clone()) }.ok()).expect("an answer");
        let cookie = res.headers().get("set-cookie").map(|c| c.to_str().unwrap().split(';').next().unwrap().to_string()).unwrap_or_default();
        (res.status().as_u16(), serde_json::from_str(&res.body_mut().read_to_string().unwrap()).unwrap_or(Value::Null), cookie)
    }
    fn get(&self, w: &Who, p: &str) -> (u16, Value) { let r = self.call(w, "GET", p, Value::Null, true); (r.0, r.1) }
    fn post(&self, w: &Who, p: &str, b: Value) -> (u16, Value) { let r = self.call(w, "POST", p, b, true); (r.0, r.1) }
    fn login(&self, name: &str, pw: &str) -> Who {
        let r = self.call(&Who::default(), "POST", "/api/login", json!({ "name": name, "password": pw }), true);
        assert_eq!(r.0, 200, "{}", r.1);
        Who { cookie: r.2, ..Default::default() }
    }
}
impl Drop for Site { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.dir); } }

struct Door { child: Running, out: Arc<Mutex<Vec<String>>> }
impl Door {
    fn new(s: &Site, more: &[&str]) -> Door {
        let mut c = Command::new(BIN).args(["door", "--quiet", "--manager", &format!("ws://127.0.0.1:{}/door", s.port), "--config"]).arg(s.dir.join("door.json")).args(more)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
        let out: Arc<Mutex<Vec<String>>> = Default::default();
        let (o, r) = (out.clone(), c.stdout.take().unwrap());
        std::thread::spawn(move || for l in BufReader::new(r).lines().map_while(Result::ok) { o.lock().unwrap().push(l) });
        Door { child: Running(c), out }
    }
    /// Shows something to the door and returns its answer.
    fn show(&mut self, what: &str) -> String {
        self.out.lock().unwrap().clear();
        writeln!(self.child.0.stdin.as_mut().unwrap(), "{what}").unwrap();
        let mut a = String::new();
        until(what, || { a = self.out.lock().unwrap().iter().find(|l| l.starts_with("UNLOCKED") || l.starts_with("DENIED") || l.starts_with("door #")).cloned().unwrap_or_default(); !a.is_empty() });
        a
    }
    fn becomes(&mut self, what: &str, start: &str) { let mut last = String::new(); let t = Instant::now(); while !last.starts_with(start) { assert!(t.elapsed() < Duration::from_secs(10), "{what}: wanted {start}, got {last}"); last = self.show(what); std::thread::sleep(Duration::from_millis(60)); } }
}

#[test]
fn sign_in_and_roles() {
    let s = Site::new("roles");
    let nobody = Who::default();
    for p in ["/api/me", "/api/doors", "/api/people", "/api/people/1", "/api/roles", "/api/schedules", "/api/events", "/api/audit", "/api/users", "/api/settings"] { assert_eq!(s.get(&nobody, p).0, 401, "{p}"); }
    assert_eq!(s.call(&nobody, "POST", "/api/login", json!({ "name": "olga", "password": "a-long-password" }), false).0, 403, "only from our own page");
    let olga = s.login("olga", "a-long-password");
    let (_, v) = s.post(&olga, "/api/users", json!({ "name": "vera", "role": "viewer" }));
    let vera = s.login("vera", v["password"].as_str().unwrap());
    assert_eq!(s.get(&vera, "/api/people").0, 200, "viewers may look");
    for (p, b) in [("/api/people", json!({ "name": "X" })), ("/api/roles", json!({ "name": "X" })), ("/api/join-codes", json!({})), ("/api/lockdown", json!({ "on": false })), ("/api/doors/1/unlock", json!({})),
        ("/api/people/1/credentials", json!({ "kind": "pin", "value": "4711" })), ("/api/people/1/roles", json!({ "role": 1 })), ("/api/people/1/phone-link", json!({})), ("/api/users", json!({ "name": "v2", "role": "owner" }))] {
        assert_eq!(s.post(&vera, p, b).0, 403, "a viewer can't change {p}");
    }
    assert_eq!(s.call(&olga, "POST", "/api/lockdown", json!({ "on": false }), false).0, 403, "another website can't use someone's sign-in");
}

#[test]
fn guessing_is_stopped() {
    let s = Site::new("guess");
    let guess = |n: usize, pw: &str| s.post(&Who { from: format!("10.9.9.{n}, 203.0.113.7"), ..Default::default() }, "/api/login", json!({ "name": "olga", "password": pw })).0;
    for n in 0..10 { assert_eq!(guess(n, "wrong-password"), 401); }
    assert_eq!(guess(99, "a-long-password"), 429, "even the right password has to wait");
}

#[test]
fn who_gets_in() {
    let mut s = Site::new("door");
    let olga = s.login("olga", "a-long-password");
    let post = |p: &str, b: Value| { let (c, v) = s.post(&olga, p, b); assert_eq!(c, 200, "{p}: {v}"); v };
    let code = post("/api/join-codes", json!({ "name": "Front" }))["command"].as_str().unwrap().split("--join ").nth(1).unwrap().split(' ').next().unwrap().to_string();
    let mut d = Door::new(&s, &["--join", &code]);
    until("the door is online", || s.get(&olga, "/api/doors").1[0]["online"] == true);
    let door = s.get(&olga, "/api/doors").1[0]["id"].as_i64().unwrap();
    d.becomes("card 04A1B2C3", "DENIED — unknown");
    let ada = post("/api/people", json!({ "name": "Ada" }))["id"].as_i64().unwrap();
    post(&format!("/api/people/{ada}/credentials"), json!({ "kind": "card", "value": "04:A1:B2:C3" }));
    post(&format!("/api/people/{ada}/credentials"), json!({ "kind": "pin", "value": "471147" }));
    assert_eq!(s.post(&olga, &format!("/api/people/{ada}/credentials"), json!({ "kind": "pin", "value": "0000" })).0, 400, "too easy");
    assert!(d.show("card 04A1B2C3").starts_with("DENIED"), "a card without a role opens nothing");
    // A role opens the door, on the times it is for.
    post("/api/roles", json!({ "name": "Staff" }));
    let role = s.get(&olga, "/api/roles").1[0]["id"].as_i64().unwrap();
    post(&format!("/api/roles/{role}/doors"), json!({ "door": door, "schedule": 1 }));
    post(&format!("/api/people/{ada}/roles"), json!({ "role": role }));
    d.becomes("card 04A1B2C3", "UNLOCKED"); d.becomes("pin 471147", "UNLOCKED");
    let link = post(&format!("/api/people/{ada}/phone-link"), json!({}))["url"].as_str().unwrap().rsplit('/').next().unwrap().to_string();
    let phone = |t: &str| s.post(&Who::default(), &format!("/api/p/{t}/open/{door}"), json!({})).0;
    assert_eq!((phone(&link), phone("made-up")), (200, 404));
    assert_eq!(s.call(&Who::default(), "POST", &format!("/api/p/{link}/open/{door}"), json!({}), false).0, 403, "a link on another website can't open a door");
    // Lockdown stops everyone, phones too.
    post("/api/lockdown", json!({ "on": true })); d.becomes("card 04A1B2C3", "DENIED — the door is locked down"); assert_eq!(phone(&link), 403);
    post("/api/lockdown", json!({ "on": false })); d.becomes("card 04A1B2C3", "UNLOCKED");
    // Ended, switched off, and taken away.
    post(&format!("/api/people/{ada}/roles"), json!({ "role": role, "until": 1000 })); d.becomes("card 04A1B2C3", "DENIED"); assert_eq!(phone(&link), 403);
    post(&format!("/api/people/{ada}/roles"), json!({ "role": role })); d.becomes("card 04A1B2C3", "UNLOCKED");
    let put = |b: Value| assert_eq!(s.call(&olga, "PUT", &format!("/api/people/{ada}"), b, true).0, 200);
    put(json!({ "active": false })); d.becomes("card 04A1B2C3", "DENIED"); assert_eq!(phone(&link), 404);
    put(json!({ "active": true })); d.becomes("card 04A1B2C3", "UNLOCKED");
    // Guessing PIN codes is stopped at the door itself, while cards still work.
    for n in 0..5 { assert!(d.show(&format!("pin 90000{n}")).contains("unknown")); }
    assert_eq!(d.show("pin 471147"), "DENIED — too many wrong PIN codes, wait a few minutes");
    assert!(d.show("card 04A1B2C3").starts_with("UNLOCKED"));
    // No card number or PIN can be read from the server or the door.
    let raw: Vec<u8> = fs::read_dir(s.dir.join("m")).unwrap().map(|f| f.unwrap().path()).chain([s.dir.join("door.json")]).flat_map(|f| fs::read(f).unwrap()).collect();
    for secret in ["04A1B2C3", "471147", &link, "a-long-password"] { assert!(!raw.windows(secret.len()).any(|w| w == secret.as_bytes()), "{secret} is readable"); }
    // Without the server the door still decides, and sends what happened later.
    let count = s.get(&olga, "/api/events").1.as_array().unwrap().len();
    drop(std::mem::replace(&mut s.run, Running(Command::new("true").spawn().unwrap())));
    until("the door notices", || d.show("status").contains("OFFLINE"));
    assert!(d.show("card 04A1B2C3").starts_with("UNLOCKED") && d.show("card DEADBEEF").starts_with("DENIED"));
    s.start();
    until("offline events arrive", || { let e = s.get(&olga, "/api/events").1; e.as_array().is_some_and(|e| e.len() >= count + 2 && e.iter().filter(|x| x["offline"] == true).count() == 2) });
    // A removed door is shut out.
    assert_eq!(s.call(&olga, "DELETE", &format!("/api/doors/{door}"), Value::Null, true).0, 200);
    until("the removed door stops", || d.child.0.try_wait().unwrap().is_some());
}
