# Stark Access

**Access control you host yourself.** People, roles, doors, cards, PIN codes and phones in one place. Give someone a role and they can open the right doors at the right times. Switch them off and every door knows at once.

By [Stark Mechanical Kernel (StarkMK)](https://starkmk.com). Free and open source under the Apache License 2.0.

> **Status:** the server, web page, phone page and door controller are complete and tested with a **simulated door**. Support for door hardware (NFC readers, keypads, lock relays) is the next step. See [Hardware](#hardware) and [Safety](#safety-read-this-before-wiring-a-real-door).

## What you get

- **Roles and time plans:** "Office staff: front door and office, weekdays 07–18". Give people roles, with an optional end date, instead of single doors.
- **Three ways in:** NFC **card or key fob**, **PIN code**, or **phone** (a personal link with an Open button for each door they may use right now).
- **Doors that keep working offline:** each door keeps its own copy of who may enter, decides at the door, and sends what happened when the network is back.
- **PIN codes can't be guessed:** after 5 wrong codes, the keypad stops taking PIN codes for up to 5 minutes. Cards and phones still work.
- **No readable card numbers or PINs anywhere:** the server and the doors store only a keyed fingerprint (HMAC-SHA-256). A stolen database or door can't be used to clone cards or read PINs.
- **Enrol cards by tapping:** tap an unknown card on any door, then pick *Give this card to…* on the Events page. No need to know the card number.
- **Emergency controls:** lock down every door at once, hold a door open (shop hours), or open a door remotely.
- **Switch people off instantly,** or give access that ends on a date.
- **Full history:** every opening and refusal, plus a log of every change and sign-in.
- **People who manage it:** owners, admins and viewers, with the same secure sign-in as [Stark Servers](https://github.com/starkmechanicalkernel/stark-servers).

## Quick start (with a simulated door)

```sh
curl -fsSL https://raw.githubusercontent.com/starkmechanicalkernel/stark-access/main/install.sh | sh

stark-access init --owner ada        # choose your password
stark-access run                     # http://127.0.0.1:8780
```

1. Sign in, open **Doors → Add a door**, and make a join code.
2. In another terminal, start a simulated door with the command it shows:
   ```sh
   stark-access door --manager ws://127.0.0.1:8780/door --join ABCD-EFGH-JKLM --name "Front door"
   ```
3. Under **Roles**, make a role and add the door with a time plan.
4. Under **People**, add a person, give them the role, and add a card (`04:A1:B2:C3`) or a PIN.
5. In the door terminal, type `card 04A1B2C3` or `pin 4711`. It answers `UNLOCKED` or `DENIED`, as a real door would.

Make a **phone link** on the person's page and open it on a phone to try opening from there.

## How it works

One program, `stark-access`, plays two parts:

- The **server** (`stark-access run`) holds people, roles, doors and history, and serves the web page and phone pages. Put HTTPS in front of it (e.g. Caddy) and run it with `--https`.
- A **door controller** (`stark-access door`) runs beside each door. It connects *out* to the server, receives its access list whenever something changes, decides at the reader, and reports every attempt. If the connection drops, it keeps deciding from its saved copy.

Doors join with a one-time code (valid 24 hours). Each then has its own secret. Removing a door disconnects it for good.

## Hardware

The door controller is ready for hardware through `--on-unlock`, a command it runs to open the lock (it sets `STARK_UNLOCK_SECONDS`), for example a GPIO relay on a Raspberry Pi:

```sh
stark-access door --on-unlock 'gpioset -t ${STARK_UNLOCK_SECONDS}s,0 gpiochip0 17=1'
```

Planned next:

- **Readers:** NFC readers over USB/serial and OSDP, the open standard for professional readers. Cards should be secure types (MIFARE DESFire EV2/EV3). Old MIFARE Classic cards and plain card serial numbers can be copied.
- **Keypads** for PIN codes, and card + PIN together for sensitive doors.
- **ESP32 firmware** for a low-cost door unit.

## Safety: read this before wiring a real door

- **People must always be able to get out.** Exit doors need a handle or button that works without this system. Fire and building rules (in Norway TEK17) decide which doors must unlock on fire alarm or power loss: use fail-safe or fail-secure locks accordingly.
- **Have locks and wiring installed by an electrician or security installer.** Stark Access decides *who may open*; the building's safety has to come from approved hardware.
- **Test the lockdown and power-cut behaviour** of every door before relying on it.
- Run the server behind HTTPS, keep it updated, and limit who has admin rights.

## Sign in with Stark ID

Connect to [Stark ID](https://github.com/starkmechanicalkernel/stark-id) (or another OpenID Connect provider) so people use one account for all your apps:

```
stark-access stark-id --issuer https://id.example.com --client-id access --public-url https://access.example.com
```

The client secret is read from `STARK_ID_SECRET` or asked for. The command prints the addresses to register in Stark ID. Roles come from groups: `access-owner`, `access-admin` and `access-viewer` (change them with `--owner-group`, `--admin-group` and `--viewer-group`). People in none of these groups are refused. The sign-in page gets a **Sign in with Stark ID** button, and local password accounts keep working. When someone signs out of Stark ID or is switched off there, they are signed out here too.

Also register **`https://access.example.com/auth/stark-id/events`** as the app's *account notice address*. When someone is switched off or removed in Stark ID, Stark Access switches off the person with the same email address, so their cards, PIN codes and phone access stop working on every door. Switching them back on in Stark ID gives the access back, but only if Stark ID was what took it away.

Turn it off with `stark-access stark-id --off`.

## Commands

| Command | What it does |
|---|---|
| `stark-access init --owner NAME` | Creates the server's data and the owner account. |
| `stark-access run` | Runs the server. `--bind` (default `127.0.0.1:8780`), `--https`, `--data`. |
| `stark-access door` | Runs a door controller. First time: `--manager URL --join CODE`; options `--name`, `--on-unlock CMD`, `--config`. Without `--on-unlock` it's a simulated door: type `card …`, `pin …` or `status`. |
| `stark-access stark-id` | Turns on **Sign in with Stark ID**: `--issuer`, `--client-id`, `--public-url`, group options; `--off` to turn it off. |
| `stark-access reset-password --user NAME` | Sets a new password if someone is locked out. |

## Security

- **Card numbers and PINs** are stored only as HMAC-SHA-256 fingerprints with a secret site key, on the server and on doors (files readable only by their owner).
- **Sign-in:** Argon2 password hashing, HttpOnly SameSite=Strict session cookie, lock-out after 10 failed tries, and a header check that blocks cross-site requests.
- **Phone links** are long random tokens, stored only as hashes. Making a new link, or switching the person off, stops the old one. Phone opening uses exactly the same rules as cards, and only works while the door is online.
- **Strict content security policy** on every page, and no outside scripts or fonts.
- **Everything is logged:** door events and every change.

## Credit

If you use or share Stark Access, keep the NOTICE file. If it's part of your product, we'd love a mention:

> Access control by **Stark Access** from StarkMK — https://starkmk.com

## License

Copyright 2026 Stark Mechanical Kernel (StarkMK). Licensed under the [Apache License, Version 2.0](LICENSE).
