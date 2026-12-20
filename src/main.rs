// Stark Access — access control you host yourself.
// Copyright 2026 Stark Mechanical Kernel (StarkMK) — https://starkmk.com
// Licensed under the Apache License 2.0. See LICENSE and NOTICE.

mod door;
mod manager;
mod proto;
mod starkid;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use std::{net::SocketAddr, path::PathBuf};

#[derive(Parser)]
#[command(name = "stark-access", version, about = "Access control you host yourself: people, roles, doors, cards, PIN codes and phones.\nBy Stark Mechanical Kernel (StarkMK) — https://starkmk.com")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Set up the server and create the owner account (once).
    Init {
        #[arg(long)]
        owner: String,
        #[arg(long, env = "STARK_ACCESS_DATA", default_value = "stark-access-data")]
        data: PathBuf,
    },
    /// Run the server (web page, phone links, and the place doors connect to).
    Run {
        #[arg(long, env = "STARK_ACCESS_DATA", default_value = "stark-access-data")]
        data: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8780")]
        bind: SocketAddr,
        /// Mark the sign-in cookie HTTPS-only. Use this behind HTTPS.
        #[arg(long)]
        https: bool,
    },
    /// Run a door controller. Without --on-unlock it is a simulated door in the terminal.
    Door {
        /// The server's door address, e.g. wss://access.example.com/door (first time only).
        #[arg(long)]
        manager: Option<String>,
        /// The one-time join code from the Doors page (first time only).
        #[arg(long)]
        join: Option<String>,
        #[arg(long)]
        name: Option<String>,
        /// Command that opens the lock on real hardware (STARK_UNLOCK_SECONDS is set), e.g. a GPIO relay script.
        #[arg(long)]
        on_unlock: Option<String>,
        #[arg(long)]
        config: Option<PathBuf>,
        /// Don't print the help line at start (for scripts).
        #[arg(long, hide = true)]
        quiet: bool,
    },
    /// Let people sign in with Stark ID (or another OpenID Connect provider). The secret is read from STARK_ID_SECRET or asked for.
    StarkId {
        /// The Stark ID address, e.g. https://id.example.com
        #[arg(long)]
        issuer: Option<String>,
        #[arg(long)]
        client_id: Option<String>,
        /// This app's own public address, e.g. https://access.example.com
        #[arg(long)]
        public_url: Option<String>,
        #[arg(long, default_value = "access-owner")]
        owner_group: String,
        #[arg(long, default_value = "access-admin")]
        admin_group: String,
        #[arg(long, default_value = "access-viewer")]
        viewer_group: String,
        /// Switch Stark ID sign-in off again.
        #[arg(long)]
        off: bool,
        #[arg(long, env = "STARK_ACCESS_DATA", default_value = "stark-access-data")]
        data: PathBuf,
    },
    /// Set a new password for an account (if someone is locked out).
    ResetPassword {
        #[arg(long)]
        user: String,
        #[arg(long, env = "STARK_ACCESS_DATA", default_value = "stark-access-data")]
        data: PathBuf,
    },
}

fn ask_password() -> Result<String> {
    if let Ok(p) = std::env::var("STARK_ACCESS_PASSWORD") { return Ok(p); }
    let p = rpassword::prompt_password("New password (at least 10 characters): ")?;
    if rpassword::prompt_password("Type it again: ")? != p { bail!("the passwords don't match"); }
    Ok(p)
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await { eprintln!("stark-access: {e:#}"); std::process::exit(2); }
}

async fn run() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Init { owner, data } => {
            let db = manager::open_db(&data)?;
            let n: i64 = db.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
            if n > 0 { bail!("this server already has accounts — use reset-password if you're locked out"); }
            manager::create_user(&db, &owner, &ask_password()?, "owner")?;
            println!("Stark Access is ready. Start it with:\n  stark-access run --data {}", data.display());
        }
        Cmd::Run { data, bind, https } => manager::serve(&data, bind, https).await?,
        Cmd::Door { manager, join, name, on_unlock, config, quiet } => {
            door::run(door::DoorArgs { config: config.unwrap_or_else(door::default_path), manager, join, name, on_unlock, quiet_prompt: quiet }).await?
        }
        Cmd::StarkId { issuer, client_id, public_url, owner_group, admin_group, viewer_group, off, data } => {
            let db = manager::open_db(&data)?;
            if off { starkid::save(&db, None)?; println!("Stark ID sign-in is switched off. Restart the server."); return Ok(()); }
            let (Some(issuer), Some(client_id), Some(public_url)) = (issuer, client_id, public_url) else { bail!("give --issuer, --client-id and --public-url (or --off)"); };
            let clean = |u: String| -> Result<String> { let p = url::Url::parse(&u).map_err(|_| anyhow::anyhow!("{u} is not a full address"))?; if p.scheme() != "https" && !matches!(p.host_str(), Some("localhost") | Some("127.0.0.1")) { bail!("{u} must use https"); } Ok(u.trim_end_matches('/').to_string()) };
            let (issuer, public_url) = (clean(issuer)?, clean(public_url)?);
            let client_secret = match std::env::var("STARK_ID_SECRET") { Ok(s) => s, Err(_) => rpassword::prompt_password("Client secret from Stark ID: ")? };
            if client_secret.trim().is_empty() { bail!("the client secret is empty"); }
            starkid::save(&db, Some(&starkid::Config { issuer: issuer.clone(), client_id, client_secret: client_secret.trim().to_string(), public_url: public_url.clone(), owner_group: owner_group.clone(), admin_group: admin_group.clone(), viewer_group: viewer_group.clone() }))?;
            println!("Stark ID sign-in is on. Restart the server.\n\nIn Stark ID ({issuer}), the app needs:\n  return address:          {public_url}/auth/stark-id/callback\n  after sign-out address:  {public_url}/\n  sign-out notice address: {public_url}/auth/stark-id/backchannel\n  account notice address:  {public_url}/auth/stark-id/events\n\nRoles come from groups: {owner_group} → owner, {admin_group} → admin, {viewer_group} → viewer.");
        }
        Cmd::ResetPassword { user, data } => {
            let db = manager::open_db(&data)?;
            let p = ask_password()?;
            if p.chars().count() < 10 { bail!("passwords need at least 10 characters"); }
            let n = db.execute("UPDATE users SET pass=?1 WHERE name=?2", rusqlite::params![manager::hash_password(&p)?, user])?;
            if n == 0 { bail!("no user called {user}"); }
            db.execute("DELETE FROM sessions WHERE user_id=(SELECT id FROM users WHERE name=?1)", rusqlite::params![user])?;
            println!("New password set for {user}.");
        }
    }
    Ok(())
}
