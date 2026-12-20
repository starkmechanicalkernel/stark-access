// Stark Access — the access list a door keeps, the decision it makes, and the messages
// between a door controller and the server.
// Copyright 2026 Stark Mechanical Kernel (StarkMK). Licensed under the Apache License 2.0.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CredKind { Card, Pin }

impl CredKind {
    pub fn as_str(self) -> &'static str { match self { CredKind::Card => "card", CredKind::Pin => "pin" } }
}

/// Normalise what a reader or keypad produced: card numbers as upper-case hex without
/// separators, PIN codes as digits only. Returns None when the input can't be a credential.
pub fn normalise(kind: CredKind, raw: &str) -> Option<String> {
    match kind {
        CredKind::Card => {
            let s: String = raw.chars().filter(|c| !matches!(c, ':' | '-' | ' ')).collect::<String>().to_uppercase();
            (s.len() >= 4 && s.len() <= 32 && s.chars().all(|c| c.is_ascii_hexdigit())).then_some(s)
        }
        CredKind::Pin => {
            let s = raw.trim();
            (s.len() >= 4 && s.len() <= 12 && s.chars().all(|c| c.is_ascii_digit())).then(|| s.to_string())
        }
    }
}

/// The keyed fingerprint stored instead of the card number or PIN. Without the site key,
/// a copied access list reveals neither.
pub fn cred_hash(site_key: &[u8], kind: CredKind, normalised: &str) -> String {
    let mut m = <Hmac<Sha256>>::new_from_slice(site_key).expect("any key length works");
    m.update(kind.as_str().as_bytes());
    m.update(b":");
    m.update(normalised.as_bytes());
    hex::encode(m.finalize().into_bytes())
}

/// A time window in local time. Days are 1 = Monday … 7 = Sunday; minutes from midnight, `to` exclusive.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Window { pub days: Vec<u8>, pub from: u16, pub to: u16 }

impl Window {
    pub fn always() -> Window { Window { days: (1..=7).collect(), from: 0, to: 24 * 60 } }
    fn contains(&self, weekday: u8, minute: u16) -> bool { self.days.contains(&weekday) && minute >= self.from && minute < self.to }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum DoorMode {
    /// Cards, PINs and phones open the door according to the rules.
    #[default]
    Normal,
    /// Nobody gets in with a card or PIN (emergency).
    Lockdown,
    /// The door stays unlocked (e.g. opening hours of a shop).
    HeldOpen,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Entry {
    pub cred: String,
    pub kind: CredKind,
    pub person: i64,
    pub name: String,
    pub valid_from: Option<i64>,
    pub valid_until: Option<i64>,
    pub windows: Vec<Window>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct AccessList {
    pub version: i64,
    pub generated: i64,
    /// Local time offset from UTC in minutes, used for the time windows.
    pub utc_offset_min: i32,
    pub mode: DoorMode,
    pub unlock_seconds: u32,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Decision { pub granted: bool, pub person: Option<i64>, pub name: Option<String>, pub reason: String }

/// Weekday (1 = Monday) and minute of day for a Unix time shifted by an offset.
pub fn local_parts(unix: i64, offset_min: i32) -> (u8, u16) {
    let t = unix + offset_min as i64 * 60;
    let days = t.div_euclid(86_400);
    let minute = (t.rem_euclid(86_400) / 60) as u16;
    // 1970-01-01 was a Thursday (4).
    let weekday = ((days + 3).rem_euclid(7) + 1) as u8;
    (weekday, minute)
}

/// The door's decision for something presented at the reader. Works offline.
pub fn decide(list: &AccessList, site_key: &[u8], kind: CredKind, raw: &str, now: i64) -> Decision {
    let deny = |reason: &str, e: Option<&Entry>| Decision { granted: false, person: e.map(|e| e.person), name: e.map(|e| e.name.clone()), reason: reason.into() };
    let Some(n) = normalise(kind, raw) else { return deny("not a valid card number or PIN", None) };
    if list.mode == DoorMode::Lockdown { return deny("the door is locked down", None); }
    let h = cred_hash(site_key, kind, &n);
    let matches: Vec<&Entry> = list.entries.iter().filter(|e| e.kind == kind && e.cred == h).collect();
    let Some(first) = matches.first().copied() else { return deny("unknown card or PIN", None) };
    let (wd, min) = local_parts(now, list.utc_offset_min);
    let mut reason = "outside the allowed times";
    for e in &matches {
        if e.valid_from.is_some_and(|f| now < f) { reason = "access hasn't started yet"; continue; }
        if e.valid_until.is_some_and(|u| now >= u) { reason = "access has ended"; continue; }
        if e.windows.iter().any(|w| w.contains(wd, min)) {
            return Decision { granted: true, person: Some(e.person), name: Some(e.name.clone()), reason: "allowed".into() };
        }
    }
    deny(reason, Some(first))
}

// ---------- messages ----------

/// Door controller → server.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "t", rename_all = "kebab-case")]
pub enum FromDoor {
    Hello { join: Option<String>, door_id: Option<i64>, secret: Option<String>, name: Option<String>, version: String, list_version: i64 },
    /// Something happened at the door. `cred` is the keyed fingerprint, never the card number or PIN.
    Event { ts: i64, how: String, granted: bool, person: Option<i64>, reason: String, cred: Option<String>, offline: bool },
}

/// Server → door controller.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "t", rename_all = "kebab-case")]
pub enum ToDoor {
    Welcome { door_id: i64, secret: String },
    Ready { door_id: i64, site_key: String },
    List(AccessList),
    /// Open now (remote or phone), for this many seconds.
    Unlock { seconds: u32, by: String },
    Bye { reason: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: &[u8] = b"test site key 0123456789abcdef!!";

    fn list(windows: Vec<Window>) -> AccessList {
        AccessList { version: 1, generated: 0, utc_offset_min: 60, mode: DoorMode::Normal, unlock_seconds: 5, entries: vec![
            Entry { cred: cred_hash(KEY, CredKind::Card, "04A1B2C3"), kind: CredKind::Card, person: 7, name: "Ada".into(), valid_from: None, valid_until: None, windows: windows.clone() },
            Entry { cred: cred_hash(KEY, CredKind::Pin, "4711"), kind: CredKind::Pin, person: 7, name: "Ada".into(), valid_from: None, valid_until: Some(2_000_000_000), windows },
        ] }
    }

    #[test]
    fn normalising() {
        assert_eq!(normalise(CredKind::Card, "04:a1:b2:c3").as_deref(), Some("04A1B2C3"));
        assert_eq!(normalise(CredKind::Card, "zz"), None);
        assert_eq!(normalise(CredKind::Pin, "12"), None);
        assert_eq!(normalise(CredKind::Pin, "123456").as_deref(), Some("123456"));
    }

    #[test]
    fn weekdays() {
        // 2026-12-21 is a Monday. 09:30 UTC = 10:30 in Oslo (UTC+1).
        let t = 1_797_845_400; // 2026-12-21T09:30:00Z
        assert_eq!(local_parts(t, 60), (1, 10 * 60 + 30));
        assert_eq!(local_parts(t + 6 * 86_400, 60).0, 7);
    }

    #[test]
    fn decisions() {
        let monday_1030 = 1_797_845_400;
        let office = vec![Window { days: vec![1, 2, 3, 4, 5], from: 7 * 60, to: 18 * 60 }];
        let l = list(office);
        assert!(decide(&l, KEY, CredKind::Card, "04:A1:B2:C3", monday_1030).granted);
        assert!(decide(&l, KEY, CredKind::Pin, "4711", monday_1030).granted);
        let d = decide(&l, KEY, CredKind::Card, "04A1B2C3", monday_1030 + 10 * 3600); // 20:30
        assert!(!d.granted && d.reason.contains("times") && d.person == Some(7));
        assert!(!decide(&l, KEY, CredKind::Card, "DEADBEEF", monday_1030).granted);
        assert!(!decide(&l, KEY, CredKind::Pin, "4711", 2_000_000_001).granted);
        let mut locked = l.clone(); locked.mode = DoorMode::Lockdown;
        assert!(!decide(&locked, KEY, CredKind::Card, "04A1B2C3", monday_1030).granted);
        // A different site key never matches.
        assert!(!decide(&l, b"another key", CredKind::Card, "04A1B2C3", monday_1030).granted);
    }
}
