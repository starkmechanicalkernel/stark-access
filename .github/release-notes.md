**Stark Access** — access control you host yourself: people, roles, doors, cards, PIN codes and phones in one place. By [StarkMK](https://starkmk.com).

```sh
curl -fsSL https://raw.githubusercontent.com/starkmechanicalkernel/stark-access/main/install.sh | sh
```

The same program is the server (`stark-access run`) and the door controller (`stark-access door`). Without hardware, the door controller runs as a simulated door in the terminal. See the README to get started.

**New in 1.1.0:** people can sign in with [Stark ID](https://github.com/starkmechanicalkernel/stark-id) or another OpenID Connect provider, and get their role from groups. When someone is switched off in Stark ID, Stark Access takes away their access to the doors too. It is off until you turn it on, and local accounts keep working.

Every download is listed with its SHA-256 checksum in `SHA256SUMS.txt`; the installer checks it for you.
