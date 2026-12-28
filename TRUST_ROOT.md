# Trust Root and Custody

This page says what Kukunochi trusts in this release, where `kuku` keeps its
private state, and what its signatures, digests and receipts do not prove.

Read [README](README.md) for setup and workflow, [STONES](STONES.md) for the
designated bare-Git SSH host, and [SECURITY](SECURITY.md) for vulnerability
reporting.

## Contents

- [What Ships](#what-ships)
- [Trust Roots](#trust-roots)
- [Where Private State Lives](#where-private-state-lives)
- [What These Do Not Prove](#what-these-do-not-prove)
- [Limits On Your Own Machine](#limits-on-your-own-machine)
- [Multi-Machine Stones Is Not Shipped](#multi-machine-stones-is-not-shipped)

---

## What Ships

- Local protected-line landing (`kuku land`, `kuku rollback`, `kuku qualify`)
  and advisory checks (`kuku check`) on your own machine.
- Local Boughs (`kuku bough`), with `stones` omitted or set to `off`.
- Explicit 1:1 submission to one designated bare-Git SSH host
  (`kuku stones submit`, `query`, `reconcile`, `receive`), described in
  [STONES](STONES.md). Only that host runs its checks and moves its line.
- Offline release verification (`kuku verify-release`) and portable receipts
  (`kuku receipt`), which you can sign with a key of your own.

Multi-machine Stones does not ship. See
[the last section](#multi-machine-stones-is-not-shipped).

## Trust Roots

| Root | Where it comes from | What it binds |
| --- | --- | --- |
| **Publisher key** | The Ed25519 key printed in the [README](README.md) and the [release notes](RELEASE_NOTES.md). Take it from the page, not from the download. | `kuku verify-release` accepts a release only if that key signed its bytes. |
| **Second publisher key** | An ML-DSA key, named by its fingerprint: the SHA-256 of its one-line public key file, the final line feed included, so `sha256sum` prints it. None has been announced, and no release is signed twice yet. When one is, take the fingerprint from the publisher's announcement, not from a release. | With `--second-key`, `kuku verify-release` accepts a release only if both keys signed its bytes. It does not fall back to one signature. `kuku` checks signatures under the keys you pin; it does not judge whether a pinned key is a sound key. |
| **A receipt holder's key** | Made by `kuku receipt keygen` on the holder's machine and sealed under their passphrase. The holder gives you its fingerprint by a route you trust, not inside the receipt. | `kuku receipt verify --pubkey` accepts a receipt only with a detached signature under that key. |
| **Local profile** | Written by `kuku init`. Commands name it as `FILE@SHA256`. | The pinned `jj`, Git and check tools and the check command. A file whose digest differs is refused. |
| **Machine trust of `kuku.toml`** | `kuku.toml` is committed and portable. `kuku config import` asks for terminal confirmation on each new machine. | Tool paths, hashes, the execution home and trust stay private to this machine and its physical repository identity. |
| **Committed policy** | `.kuku/policy.json` committed on the base. | When present on the base, it governs `kuku check`, and `--policy` is refused. |
| **Stones host configuration** | The host account's fixed `~/.config/kuku/stones-host.json`; the client's `.config/kuku/stones-client.json` under the home the system account database gives. | One `(repository, line)` per host account. No path or configuration is taken from the wire. |

## Where Private State Lives

| Path | Holds |
| --- | --- |
| `${XDG_DATA_HOME:-$HOME/.local/share}/kukunochi/home` | The default execution home that `kuku init` creates. |
| `$HOME/.local/state/kukunochi/config-trust` | Private trust and the execution-home anchor. |
| `<kuku-home>/.local/state/kukunochi/<project-key>/receipts` | Local receipts (`*.terminal.json`). |
| `~/.config/kuku/stones-client.json`, `~/.config/kuku/stones-host.json` | Stones SSH client and host settings, only if you configure them. |

None of these are committed. `kuku config export` carries only the portable
`kuku.toml`: never tool pins, execution-home paths, trust or guard history.
Keep this state and use the same client `HOME` on later invocations.

## What These Do Not Prove

| Artifact or check | What it shows | What it does **not** prove |
| --- | --- | --- |
| **Valid Ed25519 release signature** | Someone holding the publisher's private key signed these bytes. | Not entitlement to that key: a copied key signs exactly like the original. |
| **Valid second release signature (Ed25519 and ML-DSA)** | Someone holding both private keys signed these bytes. | Not entitlement to those keys. It adds nothing when the second key's fingerprint came from the download. |
| **`RELEASE_KEYS.json`** | The release names the keys it says it was signed with, and `SHA256SUMS` covers that list. It is a cross-check for a reader who already holds the keys. | Not a trust root: a list inside a download cannot tell you which keys to trust. A `RELEASE_KEYS.json` that `SHA256SUMS` does not list is refused, with one key or two: no signature covers it. |
| **`SHA256SUMS`** | File bytes match the checksum list inside that payload. | Not a publisher signature. Verify the signature with `kuku verify-release`. |
| **Unsigned portable receipt** | Its digest catches careless edits. | It claims no SLSA level. It does not prove who made the file. |
| **Signed portable receipt** | The holder of the named key vouches for these exact receipt bytes. | Not that the checks ran honestly, not who the holder is, not the state of the repository, and no SLSA level. A check runs as you and can copy the sealed key file; the passphrase is what protects the key. |
| **Commit author, email, `--actor`** | Self-declared labels. | Not a cryptographic signature, a person's identity or a grant of authority. |
| **User-owned files (`kuku.toml`, profiles, receipts, trust)** | Fences against accidental drift and wrong flags under your account. | Not isolation from software already running under your own OS account. |
| **Typing `yes` at a prompt** | A terminal answered `yes` after the text was shown. | Not which person typed it; a script driving a terminal can also type `yes`. |

## Limits On Your Own Machine

- **Raw `jj` and `git` are not blocked.** `kuku jj`, `kuku git` and the opt-in
  `PATH` shim (`kuku shim`) guard the commands that go through them. A tool
  that calls `jj` or `git` by its full path can still move `main` under your
  account. `kuku qualify` checks the current protected tip after such a move
  without moving it.
- **Checks run as you.** Isolation is off by default; `--isolation env`,
  `unshare` or `bwrap` strengthens it. See the README's isolation notes for
  what each mode does and does not contain.
- **A receipt key is protected by its passphrase.** `kuku` takes the
  passphrase as the bytes it reads and does not normalise Unicode: the same
  visible text entered another way can be a different passphrase. While
  `kuku` signs, the key is in its memory, and `kuku` does not wipe it
  afterwards. `kuku` refuses a key file that its group or others may access.
  That check reads the file's own permission bits; it does not read access
  control lists, who owns the file, or the folders above it.
- **`kuku` does not judge a receipt key.** It checks a receipt's signature
  under the key you name. Whether that key is a sound key, and whose it is,
  it cannot tell.
- **A signed export writes two files, the receipt first.** Both names must
  be free. If either is occupied when checked, the command exits 1 before
  writing. The two writes are separate. A late failure publishing the
  signature leaves the receipt in place. Preserve both entries, including
  any file another writer created. Check the saved receipt against your
  expectations. To sign it separately, use `kuku receipt sign` with a new
  `--signature` path. Verify with `kuku receipt verify --pubkey` and the
  exact signature path. Obtain the fingerprint from a trusted source.
- A key pair also needs two fresh names. The public file appears first.
  If the second write fails, inspect both names and keep any competing
  writer's file intact. The public file alone cannot sign a receipt.

## Multi-Machine Stones Is Not Shipped

Up to 0.4.0 this page carried a draft design for multi-machine Stones:
enrolled machines agreeing on one checked history, with a root-owned machine
lock, a membership authority key, signed membership epochs and revocation.
None of it ships in this release. No command in this binary enrolls a
machine, writes a machine lock, starts a listener or contacts a peer, and the
`kuku stones-apply` helper that the draft describes is not in this binary.
Settings that ask for a multi-machine Stones provider are refused. Before
`kuku` creates local Boughs it reads `/etc/kukunochi/stones.json` and
`/var/lib/kukunochi/`, if they exist, to confirm that the project was never
in a Stones group; it does not create or change them.

The draft is unchanged in `TRUST_ROOT.md` at tag `v0.4.0`. It is a design,
not a description of any shipped command, and it will be revised before the
feature ships.
