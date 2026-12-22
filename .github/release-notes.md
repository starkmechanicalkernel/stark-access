**Stark Access** — access control you host yourself: people, roles, doors, cards, PIN codes and phones in one place. By [StarkMK](https://starkmk.com).

```sh
curl -fsSL https://raw.githubusercontent.com/starkmechanicalkernel/stark-access/main/install.sh | sh
```

The same program is the server (`stark-access run`) and the door controller (`stark-access door`). Without hardware, the door controller runs as a simulated door in the terminal. See the README to get started.

**New in 1.1.0:** people can sign in with [Stark ID](https://github.com/starkmechanicalkernel/stark-id) or another OpenID Connect provider, and get their role from groups. When someone is switched off in Stark ID, Stark Access takes away their access to the doors too. It is off until you turn it on, and local accounts keep working.

**New in 1.1.1, please update both the server and the doors:**
- **PIN codes can no longer be guessed without end.** After 5 wrong codes, a door refuses PIN codes for up to 5 minutes. Cards and phones still work.
- Behind some web servers, someone could fake their address and get around the limit on wrong passwords. That is fixed.
- New automatic tests cover roles, times, lockdown, phone links and doors that lose their connection.

Every download is listed with its SHA-256 checksum in `SHA256SUMS.txt`; the installer checks it for you.
