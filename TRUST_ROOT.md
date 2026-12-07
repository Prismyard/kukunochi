# Stones Trust Root and Custody

This page defines the trust root, key roles, on-disk custody boundaries, revocation rules, and non-proof limits for **Stones** — Kukunochi's opt-in multi-machine coordination mode.

Read [README](README.md) for local setup and workflow, and [SECURITY](SECURITY.md) for vulnerability reporting.

> **Status Note (Contractual Model vs Current Baseline):** This document specifies the custody and trust-root model that Stones requires before any peer, record, or line may be treated as authenticated. The current local-only baseline ships with remote coordination off (`stones: off` or omitted). Runtime enrollment, wire-protocol formats, member-side offer issuance, and several operational recovery contracts listed in [Current Baseline vs Open and Held Items](#6-current-baseline-vs-open-and-held-items) remain open or held and are **not** claimed as active in this baseline.

**At a glance:**
- **Never delete** `<state_dir>`, an active staging directory, or custodian authority custody files while a project is admitted or a fabric is active ([see §3.3](#33-why-you-must-not-delete-state_dir-before-leaving)).
- **What stays after `uninstall`:** `/etc/kukunochi/stones.json`, markers, and `/usr/local/libexec/kukunochi/` are removed, while `/var/lib/kukunochi/stones-switch.commit-guard`, `/var/lib/kukunochi/stones-switch/`, `last-uninstall.json`, abandoned project tombstones (all readable by every local user account), **and each project's user-owned `<state_dir>` (holding private node signing keys, NATS JWTs, route TLS keys/pins, and discovery secrets)** remain on disk ([see §3.4](#34-what-root-owned-custody-enforces-and-leaves-behind)).
- **What cannot be undone in place:** `kuku stones-apply abandon` permanently locks out that folder and identity on this machine and **permanently bars this machine, even across `uninstall` and `reinstall`, from rejoining the abandoned group's repository**; from a genuinely new copy with a different path and identity you may start a new group or join a different one, while rejoining the abandoned group from this machine is refused ([see §4.4](#44-local-abandon-authority-unreachable-or-stopping-before-join)).

## Contents

- [Terms Used on This Page](#terms-used-on-this-page)
- [1. Who May Enroll a Node](#1-who-may-enroll-a-node)
- [2. Key and Identity Roles](#2-key-and-identity-roles)
- [3. Where Keys and State Live on Disk](#3-where-keys-and-state-live-on-disk)
- [4. Replacement, Revocation, Lapse, and Abandonment](#4-replacement-revocation-lapse-and-abandonment)
- [5. Explicit Non-Proofs and Honest Limits](#5-explicit-non-proofs-and-honest-limits)
- [6. Current Baseline vs Open and Held Items](#6-current-baseline-vs-open-and-held-items)

---

## Terms Used on This Page

- **Stones:** Kukunochi's opt-in network mode (`off` by default) for agreeing on one checked commit history across explicitly enrolled machines.
- **Protected line:** A branch-like line governed by Kukunochi checks before its tip may move (`main` as the primary line, mapped to `trunk`, or a scoped sub-line called a **Bough**, mapped to `bough.<id>`).
- **Bough:** A second protected line scoped to named project folders with its own check file (**wall**, named with its SHA-256 digest), which can land checked work locally or through Stones when enabled and later fold onto the primary line.
- **Fabric:** One enrolled collaboration group sharing a repository under a unique random `fabric_id` and signed membership history. Two separate collaborations over copies of the same repository are still separate fabrics.
- **Machine lock:** The administrator-controlled (`uid 0`) configuration file at `/etc/kukunochi/stones.json` that authorizes Stones on this machine and pins admitted projects.
- **Project request:** Your user-owned Stones setting (`stones = "nats"` or `"off"`) plus its hash-chained local request receipt log.
- **Manifest and epoch:** A numbered, authority-signed membership statement (`epoch` 1, 2, ...) listing enrolled node identities, operational keys, confirmation policy, and revocations.
- **HOLD / COMMITTED:** The point in a Stones transaction where the group has durably committed (`COMMITTED`) to one exact candidate commit (`HOLD`) before protected references move.
- **Caught-up (`CAUGHT_UP`):** A signed receipt issued by a returning node on the current open head after verifying the missing record chain and object closure, required before it returns to active confirmation and landing.
- **CURRENT / OUT_OF_SYNC / DIVERGED:** Per-line wake states checked against the fabric before a node may start a new change. `CURRENT` means this machine matches the latest authenticated head and is not marked out of sync; `OUT_OF_SYNC` means it is behind or was marked absent on that line until it is caught up; `DIVERGED` means the local protected tip differs from or conflicts with the fabric's head (for example after direct `jj` or `git` edits).
- **Project mismatch fingerprint (and project label):** A non-secret digest derived from a repository's sorted primary-line root commits and optional configured project label (`Registrar.Project` when set, otherwise empty), used solely to reject wrong-project candidates before enrollment.

---

## 1. Who May Enroll a Node

No machine joins a fabric automatically, and no single local file or network message turns Stones on.

### 1.1 Local Authorization on This Machine (Two Keys)

Using Stones on this machine requires **both** independent local keys to agree:

1. **The machine lock (`/etc/kukunochi/stones.json`)**, written only by the system administrator (`root`, `uid 0`, through `sudo`) running the pinned helper `kuku stones-apply` — requiring explicit terminal approval on `/dev/tty`: `"yes"` for host/genesis `install`, non-offer capability `widen` (`discover.*`, `announce`), and `abandon`, or typed `JOIN <code>` for offer-based widening (`widen` / held `--invite`), while pure narrowings (changes that only make the switch allow less) run without a typed `yes`.
2. **The project request**, written by your user account as a frozen profile (`stones = "nats"`) paired with a hash-chained request receipt recording explicit terminal `"yes"` after printing the pre-switch disclosure.

`kuku init` itself never runs `sudo`. In `0.1.0`, configured seeds have no working enrollment lookup or offer route (setup does not offer Step 1 for joining through configured seeds, and no network seeds offer route exists); offline invite admission (`--invite` + `JOIN`) and tailnet offer exchange remain held behind member-offer freeze (see [§6](#6-current-baseline-vs-open-and-held-items)). In the contractual two-handoff fresh join model, setup separates unprivileged user actions from two privileged `sudo` handoffs (no guarantee is made about how many times `sudo` prompts for a password, which depends on the host's `sudo` credential-cache settings):

- **Handoff 1 (host capability):** Installs the pinned root-owned helper and component copies plus `/etc/kukunochi/stones.json` with `enabled: "on"`, an empty `projects: []` list, and all discovery sources off unless explicitly chosen (in `0.1.0`, tailnet discovery can inspect peers, while seeds joining is unavailable and not offered). This installs no background service, opens no listener, and joins nothing.
- **Discovery, request consent, and post-offer consent:** Bounded read-only discovery locates unauthenticated candidate peers on an explicitly chosen source (configured seed probing is reachability only if opted in, with zero network offer fetch). Before connecting to request an offer over Tailnet (or preparing a held offline file request), `kuku` displays the chosen peer/anchor disclosure, that a Tailnet connection exposes this machine's tailnet identity to the chosen peer, every request field this machine sends (stating that the private node key is created at its local path and stays on this machine, together with `node_pubkey`, numeric `owner_uid`, physical folder identity digest, switch generation, requested lines, provider, join scope, time, request nonce, and — in Tailnet mode — target group IDs noted as the IDs the chosen peer sends when connected unless an optional anchor filter is supplied; the local project mismatch fingerprint is shown locally as an early wrong-project sanity check and is not sent inside the request), and requires a separate terminal `"yes"` before any connection or key creation. Only **after** the signed offer returns and verifies against the Fabric authority chain does `kuku` display the verified group identity, epoch, issuing member, provenance, broker endpoints, custodian claim contact, and mismatch-fingerprint check (**never** the pairing code on the joiner) for a second terminal `"yes"` prior to root admission.
- **Handoff 2 (project admission):** Running `kuku stones-apply widen` as `root` independently checks source provenance facts, offer, and anchor bytes offline from bounded retained public records with no network or external-tool query (never opening `.jj` and never reading your private key), renders the exact row diff and notices on `/dev/tty`, requires typing `JOIN ` followed by the pairing comparison code read from the existing member, and pins the exact target IDs (`repository_id`, `fabric_id`, `epoch_one_sha256`), `node_pubkey`, `attempt_id`, `operation_sha256`, and join offer/peer digests in the admitted row.

Genesis setup (`0.1.0`) — and, once offer-based admission ships, verified offline invite files (`--invite`) — may combine host capability and project admission into a single privileged step while retaining the same separate request `"yes"` and pre-apply stage durability checks (the held combined `--invite` step requires typed `JOIN <code>`, never `"yes"`, whereas genesis has no offer or pairing code and uses `"yes"`). `join: "auto"` is unconditionally refused (`JOIN_AUTO_NOT_OPEN`).

If you decline **before** the project-admission `sudo` invocation begins, only that attempt's local staging folder is removed, leaving the repository `off` with no lock row, marker, request receipt, or tombstone (though discovery or opted-in seed probing may already have contacted the chosen peers or seeds). Once that `sudo` invocation starts, canceling or refusing at the root prompt must be classified with read-only `kuku stones-apply verify`: only if the machine lock stays cleanly at the unchanged base generation with no residue from the proposal may the stage be deleted cleanly; otherwise the stage must stay for inspection.

### 1.2 Two Distinct Beginnings

- **Starting a new fabric (`genesis`):** The enrolling owner creates the shared `repository_id`, random `fabric_id`, and epoch-1 membership manifest locally under explicit setup consent. **The machine that starts a fabric becomes its membership authority (no `0.1.0` CLI/setup route configures a separate remote custodian; separate custodian state layouts remain held behind member-offer freeze). Its membership-authority key is the only key that can admit, rotate, or revoke members (see [§4.2](#42-node-key-rotation-tool-repinning-and-authority-key-loss) for loss and backup warnings).** Starting a new fabric requires an explicit listener or transport choice (`--serve leaf|base` or at least one `--seed`); no network listener starts silently by default. Initial commit tips are excluded from the root-pinned genesis operation and captured separately under the repository lock after admission so ongoing local work does not break setup.
- **Joining an existing fabric (`join`):** Requires **both**:
  1. explicit local consent on the joining machine (the two local keys, request disclosure consent, per-source discovery consent, and root admission confirmation); and
  2. authorization from the fabric's **current membership authority** (the authority key declared in the active signed membership manifest, chaining cleanly from the pinned epoch-1 manifest).

  A joining machine cannot enroll itself, and an ordinary member that does not hold membership-authority standing cannot admit another node alone.

### 1.3 Ordered Activation Before Use

An accepted join does **not** become active merely because a new manifest was signed:

1. Every existing enrolled member must fetch the new signed manifest (epoch `N+1`), verify it against the pinned epoch-1 authority chain, durably accept it, and activate it line by line through an ordered activation record on each `OPEN` protected line (`trunk`, `bough.<id>`).
2. Manifests carry negotiated feature levels so new record formats are emitted only after every current member advertises support.
3. In-flight transactions freeze membership from `TURN` through `RELEASE`; membership additions, rotations, and revocations activate only while a line is `OPEN`.
4. Repositories with divergent commit histories are refused (no merge or choose-source flow is admitted in `0.1.0`), and a candidate sharing the same mismatch fingerprint under a different `fabric_id` or membership authority is refused with zero partial membership.

### 1.4 What Never Grants Enrollment or Consent

**Discovery suggests; enrollment consents.** None of the following ever enrolls a node, grants membership, or turns Stones on:

- configured seed endpoints (`tls://host:port`);
- Tailscale status output, peer lists, or tailnet tags (under either default discovery adapter checks or strict root-pinned machine-lock custody);
- mDNS interface-scoped on-link multicast broadcasts or responses (advertising only joined-interface local addresses; opt-in, off by default, and still held pending admission before release freeze);
- NATS server gossip or broker credentials / JWTs;
- IP addresses, DNS names, hostnames, or network presence;
- repository directory names, `Registrar.Project` labels, or project mismatch fingerprints;
- exported `kuku.toml` files (`kuku config export` / `kuku config import`);
- copied profile, lock, draft, or receipt files from another machine or path;
- environment variables or non-terminal CLI flags.

---

## 2. Key and Identity Roles

Stones isolates trust across six distinct cryptographic and identity roles so compromise or disclosure of one transport or locator layer cannot forge membership authority or cross-fabric identity.

| Role | Identifier / Artifact | Who Controls or Signs It | What It Proves (and Nothing More) |
| --- | --- | --- | --- |
| **1. Fabric & repo identity anchor** | `repository_id`, random `fabric_id`, `epoch_one_sha256` (plus local physical `repository_identity_sha256` dev/ino triple) | Created at genesis; externally pinned at enrollment | Binds records and membership strictly to one collaboration fabric and binds the local directory to its machine-lock row |
| **2. Membership / epoch authority key** | Authority signing key declared per manifest epoch | Self-hosted authority custodian (`0700`/`0600` state dir or exact-operation signer helper); managed-deployment custody held | Authorizes epoch `N+1` manifests, admissions, operational key rotations, and `Revocations` from epoch `N`; strictly separate from node keys |
| **3. Per-node identity & operational key** | `node_id`, `incarnation`, `node_pubkey` (`key_id`, `key_epoch`), private `key` (`0600`) | Enrolled machine's user UID (public key pinned in machine lock and manifest) | Signs line records (`TURN`, `HOLD`, `RELEASE`, withdrawal, line-scoped OOS) and detached receipts (`PREPARED`, `APPLIED`, `CAUGHT_UP`, `leave`) |
| **4. NATS account signer & user JWTs** | Separate NATS account signing key; revocable per-node user JWT(s) | Account signer custodian (`0700`/`0600` state dir or exact-operation signer helper); user JWTs issued to nodes at admission | Authorizes broker/stream/object-bucket transport access only; **never** grants Stones membership or line authority |
| **5. Route TLS CA / pinned route certs** | Separate route CA or `node_id`-pinned route certificate | Fabric transport setup; strictly separate from leaf/client TLS CAs | Authenticates cluster route peers by cryptographic `node_id`, not mutable hostnames/IPs |
| **6. Discovery secret & check strings** | Keyed discovery secret (`>= 32` bytes), mismatch fingerprint, `JOIN XXXX-XXXX-XXXX` code | Fabric secret (enrolled nodes only); deterministic digests | Keyed HMAC-SHA256 prevents raw fingerprint broadcast; pairing code checks human offer agreement out of band |

### Key Separation Rules

- **Chained authority, never self-promotion:** Epoch `1` has an empty `membership_genesis_sha256` and its complete canonical SHA-256 (`epoch_one_sha256`) is pinned at enrollment. Every later manifest carries `epoch_one_sha256` unchanged plus `previous_manifest_sha256`, and must verify under the **previous epoch's declared membership authority** — never merely under a key introduced by the new manifest or under a node's own operational key.
- **Line-by-line activation frontier:** Historical operational keys remain verifiable for reading past records; append authority on a protected line requires the key, `incarnation`, and `key_epoch` active in the manifest governing that line's current frontier.
- **Transport isolation:** A NATS user JWT or client/leaf TLS certificate cannot stand in for membership consent, cannot authorize a line transition, and — because route TLS uses a separate CA or pinned `node_id` route certificates — a leaf/client certificate cannot open a NATS cluster route.
- **Privacy-preserving discovery:** Enrolled nodes announcing themselves (`announce: on`) emit only bounded, time-windowed tokens keyed by a fabric discovery secret (`>= 32` bytes) using HMAC-SHA256. Unenrolled machines announce nothing, and raw project mismatch fingerprints are never broadcast over discovery networks.
- **Out-of-band pairing code:** `JOIN XXXX-XXXX-XXXX` is computed from the first 60 bits of the SHA-256 over a fixed domain label and the canonical signed offer's 32-byte digest (`offer_sha256`), displayed **only on the existing member**, and verified privately by the joiner's root helper against the canonical signed offer it independently received. It is a public comparison string, never a secret.

---

## 3. Where Keys and State Live on Disk

Kukunochi separates **user-owned state** (which guards against configuration drift and mistakes under your UID) from **root-owned state** (which stops unprivileged processes under your UID from silently enabling Stones or removing project locks).

### 3.1 Summary of Locations and Custody

| Path | Owner & Mode | Who Reads / Writes | Contains Keys or Secrets? |
| --- | --- | --- | --- |
| `<passwd-home>/.local/state/kukunochi/stones/<key>/` (`<state_dir>`) | User UID; dir `0700`, private key `0600`, records `0444` | User UID reads/writes; root helper reads only bounded public files (never private keys or `.jj`) before lock wait | **Yes:** private node signing key, NATS user JWTs, route TLS key/pins, discovery secret (and proposed `offers/` delivery state, held behind member-offer freeze) |
| `<passwd-home>/.local/state/kukunochi/staging/<attempt_id>/` | User UID; dir `0700`, key `0600`, metadata `0444` | User UID writes & promotes atomically into `<state_dir>/attempts/` | **Yes:** staged private node key prior to post-admission promotion |
| Authority / account custodian private state (self-hosted only; custodian host; exact path layout open/held) | Custodian UID (`0700` dir, `0600` key) or exact-operation signer helper | Custodian UID or exact-operation signer helper only; never copied to joining members | **Yes:** self-hosted membership authority signing key and NATS account signing key (distinct from ordinary node keys; exact path layout & managed-deployment custody held) |
| `/etc/kukunochi/stones.json` | `uid 0` (`root`), `0444`, single link (dir `0755` `uid 0`) | Any local user can **read**; only `root` writes via `kuku stones-apply` | **No private keys.** Exposes admitted or abandoned repository paths, labels, `<state_dir>`, group IDs (`repository_id`, `fabric_id`, `epoch_one_sha256`), `node_pubkey`, typed `reason`, `sudo_user`, and numeric `sudo_uid` |
| `/var/lib/kukunochi/stones-switch.commit-guard` | `uid 0` (`root`), `0644`, single link (empty regular file; no group/world write) | Permanent empty OFD lock inode (`F_RDLCK` `O_RDONLY` readers, `F_WRLCK` `root` only via owner write bit) | **No** |
| `/var/lib/kukunochi/stones-admitted/<marker-key>` | `uid 0` (`root`), `0444`, single link | Root writes/removes; readers `lstat` when scoping damaged locks | **No** |
| `/var/lib/kukunochi/stones-switch/` | `uid 0` (`root`), `0755`/`0444` records | Any local user can read log & `last-uninstall.json`; `root` writes logs, `.durable`, `disable-intents/`, `last-uninstall.json` | **No private keys.** Exposes same switch attribution and history across uninstall (paths, labels, `<state_dir>`, group IDs, `node_pubkey`, typed reasons, `sudo_user`, numeric `sudo_uid`) |
| `/usr/local/libexec/kukunochi/tools/<sha256>/<component>` | `uid 0` (`root`), `0555` binaries (dirs `0755`) | Any user can execute pinned binaries (including `kuku` and the sync/broker components); `root` installs & updates via release SHA-256 check | **No** |
| External `tailscale` executable (e.g. `/usr/bin/tailscale`, when tailnet is enabled) | **Strict machine-lock custody:** `uid 0` (`root`) regular non-symlink binary (`nlink == 1`, no group/world write) + root-owned non-symlink ancestor walk to `/` + required SHA-256 digest pin. **Default discovery adapter check:** allows `uid 0` or caller EUID across non-symlink ancestors to `/` with optional SHA-256 pin | Executed unprivileged (`status --json`, empty env, bounded output) only when explicitly enabled. This includes unprivileged pre-request Tailnet fetch, greeting, offer, and claim routes verifying the answering peer and tag against strict root-pinned custody while host capability and tailnet admission are active. The privileged joining step (Handoff 2) runs no Tailnet tool and makes no network query; it checks only bounded retained public offer, anchor, and provenance bytes offline | **No** |

*(Here `<passwd-home>` is resolved from the OS password database entry for the user ID — never from `$HOME` or `XDG_STATE_HOME` — and `<key>` is the domain-separated SHA-256 of the repository's physical device/inode triple (`repository`, `.jj/repo`, `.git`). Once a project is admitted, the resolver reads only the `<state_dir>` path pinned in `/etc/kukunochi/stones.json`. Separately, non-Stones `kuku` profiles, receipts, and `kuku.toml` trust live in `${XDG_DATA_HOME:-$HOME/.local/share}/kukunochi/home` and `$HOME/.local/state/kukunochi/config-trust` as described in [README](README.md).)*

### 3.2 Exactly What Is Inside `<state_dir>` (and Staging)

Each admitted project's `<state_dir>` (`<passwd-home>/.local/state/kukunochi/stones/<key>/`) holds:

1. **This machine's enrollment attempt bundle (`attempts/<attempt_id>/`):**
   - `key` (`0600`, user-owned, `<= 64 KiB`): **this machine's private node signing key** for this project and fabric (its public key matches `node_pubkey` in `/etc/kukunochi/stones.json`).
   - `operation.json` (`0444`): exact canonical operation bytes bound to `operation_sha256` and `attempt_id`.
   - `stage.json` (`0444`): `kukunochi.stones-enrollment-stage.v1` request-consent continuation record.
   - Durable attempt-state metadata used to reconcile interrupted admissions without minting a second key or attempt ID.
2. **Signed enrollment receipt (`enrollment.json`, `0444`):** verified `repository_id`, `fabric_id`, `epoch_one_sha256`, `current_manifest_sha256`, `node_id`, network-wide `lines[]` mapping, adopted broker `endpoints[]`, and any signed `leave` or `line_leaves[]` records.
3. **Request receipt chain (`requests/<epoch:020d>.json`, `0444`):** immutable hash-chained request history (`chain_id`, `admitted_generation`, profile digest, `disclosure_sha256`, terminal consent). Any reset keeps the damaged chain under `requests.damaged.<unix>/`.
4. **Pending switch drafts (`drafts/<sha256>.json`):** unprivileged proposals waiting for `kuku stones-apply`.
5. **Transport credentials and TLS identity (user-owned `0600`/`0700` custody inside `<state_dir>`):** revocable per-node NATS user JWT credential(s), node route TLS certificate/key plus pinned route CA or peer pins, and fabric discovery secret (where enrolled). *(Exact credential filenames are settled at enrollment/transport integration; none are ever placed in `kuku.toml` or `/etc/kukunochi/stones.json`.)*
6. **In-flight transaction and wake state (`0444`):**
   - `decisions/<line_id>.json`: open `CLAIMED` / `PREPARED` / `HOLD` / `APPLIED` / `RELEASING` state and exact switch/request/settings binding.
   - `holds/<sha256>.json`: local same-UID fence written after `COMMITTED HOLD` and checked via `--stones-hold` before moving a protected ref.
   - `wake/<line_id>.json`: display-only last-observed wake state (`UNKNOWN`, `CURRENT`, `OUT_OF_SYNC`, `DIVERGED`).
   - `base-peer.json`: whether this machine is a JetStream `stream_peer` base and whether replacement has been recorded.
7. **Proposed issuer-side one-shot offer state (held behind member-offer freeze; `offers/`, user-owned `0700` dir with `0600`/`0444` records inside `<state_dir>`):** Proposed layout to track issued one-shot enrollment offers and single-delivery state on an issuing custodian/member without storing authority or node private keys inside the offer files. *(Proposed and held behind member-offer freeze — not shipped or active in the current baseline.)*

**Self-hosted authority and NATS account signing keys (custodian-only):** On a self-hosted fabric, the **membership authority signing key** and **NATS account signing key** are strictly separate from every member's per-node key (`attempts/<attempt_id>/key`). They stay **only** under the authority/account custodian's own `0700` state directory as `0600` private key material (or behind a separate exact-operation signer helper when present), never in joining members' `<state_dir>`, never in `kuku.toml`, and never in `/etc/kukunochi/stones.json`. Exact self-hosted custodian path layouts and filenames, together with managed-deployment authority, CA, and NATS-operator key custody, remain open and held pending freeze.

**Pre-admission durable staging (`<passwd-home>/.local/state/kukunochi/staging/<attempt_id>/`):** Before project-admission handoff, `key` (`0600`), `operation.json` (`0444`), and `stage.json` (`0444`) are written and fsynced (including newly created ancestor directories) on persistent storage outside tmpfs, outside the repository, and outside `<state_dir>`. After root admission commits and its `.durable` completion record exists, the original user promotes the bundle atomically without overwrite into `<state_dir>/attempts/<attempt_id>/`, verifies destination durability, and only then removes that staging directory.

### 3.3 Why You Must Not Delete `<state_dir>` Before Leaving

**Do not delete `<state_dir>` (or an active `staging/<attempt_id>/` directory) before you have cleanly left the fabric (or explicitly abandoned the project) and uninstalled.** If you delete those folders while this project is still admitted in `/etc/kukunochi/stones.json`:

- **You lose the private node key (`key`), `enrollment.json`, `attempts/<attempt_id>/`, `requests/`, NATS/TLS credentials, and open decision or base-peer records.**
- **You cannot sign a verified leave:** Leaving requires a signature verified against the fabric's epoch-1 authority chain (`SWITCH_APPLY_LEAVE_REQUIRED`). Deleting local files does not look like "never joined" to the switch — because a user-owned process can delete user files, a missing enrollment file still counts as enrolled.
- **You cannot finish or retry enrollment under that lock row:** An incomplete or key-missing attempt enters `STONES_ENROLLMENT_UNRESOLVED` (`KEY_MISSING` / `EVIDENCE_MISSING`). You cannot mint a substitute key under the existing admitted row, and `kuku land` on synced lines remains blocked (`PAUSED` / `ENROLLING`), as does `kuku stones-apply uninstall`.
- **Peers are not notified:** Other fabric members still count this machine as enrolled (and wait on it or mark it `OUT_OF_SYNC`), and if it was a `serve: base` JetStream peer, the fabric stays short a stream peer until replaced.
- **If you are the fabric's authority or account custodian:** Never delete the custodian state holding the membership authority signing key or NATS account signing key while the fabric remains active — losing the membership authority key permanently blocks admitting, rotating, or revoking members in that fabric (requiring re-genesis with a new `fabric_id`, see §4.2).
- **Recovery after premature deletion:** Contact the fabric's membership authority to inspect and revoke this node externally, or — if the authority is unreachable — have this machine's administrator run `kuku stones-apply abandon` (which still notifies no peers) followed by `kuku stones request off`, or work from a fresh clone under a new identity/fabric.

### 3.4 What Root-Owned Custody Enforces (and Leaves Behind)

- **`/etc/kukunochi/stones.json` and `/var/lib/kukunochi/stones-admitted/`:** Protect admitted projects against silent local tampering by unprivileged user processes. Because `/var/lib/kukunochi/stones-admitted/` scopes lock-damage errors only to admitted repositories, projects that never chose Stones continue working locally even if `stones.json` is damaged.
- **`/var/lib/kukunochi/stones-switch.commit-guard`:** A permanent `0644` `root:root` inode (regular file, size 0, single link, world-readable with no group or world write) published atomically before the first lock, marker, or log entry. Cooperating processes use open-file-description (`OFD`) `fcntl` locks (`F_RDLCK` read-only for unprivileged readers/dispatchers; `F_WRLCK` write-open `uid 0` only via the owner write bit for root commits). Never-Stones `OFF` local operations do not acquire this guard.
- **Disable-intent barriers (`/var/lib/kukunochi/stones-switch/disable-intents/`):** Before waiting for an exclusive lock, disabling root commands (`stop`, `narrow`, `abandon`, `uninstall`) publish a `0444` `disable-intent` record so new Stones network/enrollment starts fail closed immediately (`STONES_DISABLE_PENDING`) even while an active operation finishes.
- **Preserved audit, tombstone, and user-key residue after `uninstall`:** `kuku stones-apply uninstall` refuses while any `admitted` project row exists. Once every project has left cleanly or been abandoned, `uninstall` removes `/etc/kukunochi/stones.json`, project markers, and root tool copies in `/usr/local/libexec/kukunochi/`, while keeping `/var/lib/kukunochi/stones-switch.commit-guard`, the `/var/lib/kukunochi/stones-switch/` log, and `last-uninstall.json` (which preserves abandoned tombstones across reinstall). After `uninstall`, every local account on the machine can still read — for every project that ever joined or was abandoned — its repository path, label, `<state_dir>`, group IDs (`repository_id`, `fabric_id`, `epoch_one_sha256`), `node_pubkey`, the typed reason, and the user name (`sudo_user`) and numeric UID (`sudo_uid`) that ran each step. **In addition, root `uninstall` never deletes user-owned files, so each project's `<state_dir>` (`<passwd-home>/.local/state/kukunochi/stones/<key>/` — containing private node signing keys, NATS JWTs, route TLS keys/pins, and discovery secrets) remains on disk until wiped by that user account.**
- **Nothing in `kuku.toml`:** `kuku config export` writes only portable `kuku.toml` settings (`kuku config import` prompts again for local trust) and never carries keys, credentials, requests, or Stones consent.

---

## 4. Replacement, Revocation, Lapse, and Abandonment

### 4.1 Revoking a Node or Leaving Cleanly (Five Required Steps)

Removing a member — whether voluntary (`leave`) or forced because a machine was lost or compromised (`revoke`) — is complete only when **all five layers** update:

1. **Authority-signed membership epoch (`Revocations`):** The previous epoch's membership authority signs epoch `N+1` adding the node/key to `Revocations`. Revocation is an ordered record cutoff, never an unverified wall-clock timestamp.
2. **Ordered activation on every protected line:** Each line (`trunk`, `bough.<id>`) activates epoch `N+1` through its own ordered `OPEN` activation record (`prev_record_sha256` chaining on that line). Until a line records epoch `N+1`, that line explicitly reports the older epoch `N` as active. *(Narrowing a line class off locally via machine settings must similarly produce a signed line-scoped leave so peers stop waiting on that node; until then the line stays `LEAVE_PENDING`.)*
3. **NATS user JWT revocation:** The node's user JWT(s) are revoked in the fabric's NATS account JWT so a stolen node cannot retain broker or Object Store access on lines not yet updated.
4. **Route TLS pin removal:** Remove the node's pinned route certificate / `node_id` route trust so it cannot open NATS cluster routes.
5. **JetStream base-peer replacement (for `serve: base` nodes):** A `serve: base` node holds a stream peer replica. Before turning off, leaving, or narrowing away from `base`, a replacement JetStream peer must be provisioned and recorded (`base-peer.json` `replacement_recorded: true`); otherwise narrowing refuses (`SWITCH_APPLY_BASE_PEER`) and `serve` stays in finish-only service.

### 4.2 Node Key Rotation, Tool Repinning, and Authority-Key Loss

- **Rotating a node's operational key:** The membership authority signs a new epoch binding the node's new `key_id`, `key_epoch`, and `incarnation`. Old keys remain valid only for verifying historical records signed prior to the epoch transition.
- **Updating pinned tools (`repin`):** Upgrading `kuku` or the sync/broker components copies the new verified binaries into `/usr/local/libexec/kukunochi/tools/<sha256>/<component>` and commits a `repin` lock change (keeping older binaries until `uninstall`). Updating the pinned host `tailscale` executable (such as `/usr/bin/tailscale`) also requires a `repin` lock change under strict root-pinned machine-lock custody (`uid 0` on the regular non-symlink binary and every non-symlink ancestor directory back to `/`, no group or world write, `nlink == 1`, and a required SHA-256 digest pin — distinct from the standalone default discovery adapter check, which allows caller EUID on non-symlink paths with optional SHA-256 unless strict root-pinning is requested). Because `sudoers` rules pin exact binary paths, **delegation does not silently survive a helper-path upgrade** — inspect and update `sudoers` explicitly whenever the helper path changes.
- **Loss or backup of the membership authority key:** If the fabric's membership authority key is permanently lost or compromised, **nobody can admit new nodes, rotate keys, or revoke members inside that fabric again** — recovery requires **re-genesis with a new `fabric_id`** and a new epoch-1 manifest. Kukunochi ships no automatic authority-key backup, escrow, or split custody command in `0.1.0` (exported `kuku.toml` files and Git/jj history never carry keys). If you keep an explicit offline, encrypted backup copy of the custodian authority custody files outside the repository and off joining members' machines to protect against machine loss, understand the exact limit: because software signing keys cannot distinguish a copy from the original (see [§5](#5-explicit-non-proofs-and-honest-limits)), **anyone holding a usable copy holds full membership authority** for that fabric (a backup is a second authority — never run two live copies concurrently, rotate to a new authority key before retiring an old machine whenever possible, and note that a key backup alone does not recreate unbacked-up issuance or claim records).

### 4.3 Offer and Window Lapse (`enroll_by` and Clock Policy)

- Enrollment offers bind a short interactive confirmation window (`issued_unix <= now <= expires_unix`, at most ten minutes / `600` seconds) and an overall enrollment deadline (`enroll_by_unix`, up to `86400` seconds from issuance). That `600`-second (ten-minute) limit restricts **only** how long the offer may be delivered and accepted at Handoff 2 (`expires_unix`), **not** how long the overall enrollment takes — once Handoff 2 succeeds in time, claiming and completing enrollment with the authority may finish up to `enroll_by` (`<= 86400` seconds).
- Default clock verification enforces integer `CLOCK_REALTIME` seconds with **zero automatic issuer-skew grace**, checking both `CLOCK_REALTIME` and `CLOCK_BOOTTIME` before prompting and before commit (refusing `CLOCK` if backward or if elapsed readings diverge by more than one second; never initiating an ambient network time query to patch over a failure).
- Within `enroll_by`, an interrupted enrollment may reconcile or retry **only the exact pinned `attempt_id` and `operation_sha256`** — never substituting a fresh key or altered operation under the admitted row.
- Once `enroll_by` expires without verified completion (`STONES_ENROLLMENT_UNRESOLVED(OFFER_LAPSED)`), silent retry under that row is forbidden; recovery requires authenticated inspection/revocation with the fabric authority (or local `abandon`).
- **If the authority custodian stops or abandons mid-join:** While any custodian machine or project disable-intent is pending, authority claim acceptance pauses; narrowing `invites` to `"closed"` or `join` to `"refuse"` while staying `ON` refuses new offers but lets already-issued offers still be claimed within `enroll_by` unless explicitly revoked. After a committed custodian `stop`, project-stop, `abandon`, or `uninstall`, unsigned offers stop accepting new claims and same-tuple recovery stops under ordinary `off`/row refusals (a joiner with an unsigned claim stays `ENROLLING` until the authority re-enables or `enroll_by` lapses), whereas **once durable membership `SIGNING` has entered, that decision is permanently non-releasable (it never lapses or revokes, waits for re-enable, and finishes the same exact outcome even if completed after `enroll_by`)**.

### 4.4 Local `abandon` (Authority Unreachable or Stopping Before Join)

If the fabric's membership authority cannot be reached — or if you ran the privileged admission step and decided not to join — an administrator (`sudo` + `/dev/tty` `"yes"`) may run `kuku stones-apply abandon --project ROOT --reason TEXT` (refused while any unstranded open decision exists), followed by `kuku stones request off` to restore local `kuku land`.

**What you must know before running `abandon`:**

- **It is local only:** It marks the machine-lock row `state: "abandoned"`, removes the project marker, logs the event, and keeps `<state_dir>` and any keys on disk.
- **It notifies no peers and recalls nothing:** Other fabric members are not told, may still count this machine as enrolled (or `OUT_OF_SYNC`), and keep everything already sent.
- **Missing local files never prove "never joined":** A machine that stopped before joining and a machine that joined and later lost its enrollment files look identical to the local machine lock. Public status and prompts therefore never claim `"removed before joining"`.
- **It cannot be undone in place:** Abandoned tombstones remain across `uninstall` and `reinstall` via `last-uninstall.json` so an abandoned `(repository_root, identity, repository_id)` cannot be laundered back into a clean admission. Abandon also permanently bars this machine, even across `uninstall` and `reinstall`, from rejoining the abandoned group's repository. From a genuinely new copy with a different path and identity you may start a new group, or join a different one; rejoining the abandoned group from this machine is refused, and re-genesis from the abandoned copy itself is also refused.

---

## 5. Explicit Non-Proofs and Honest Limits

| Artifact or Check | What It Actually Shows | What It Does **NOT** Prove |
| --- | --- | --- |
| **Valid Ed25519 signature** | Possession of the private key bytes at signing time | **Not entitlement** to that key. **A copied software key + state is cryptographically indistinguishable from the original** until conflicting use triggers per-line CAS rejection or equivocation quarantine. (`0.1.0` does not require non-exportable hardware keys.) |
| **Pairing code (`JOIN XXXX-XXXX-XXXX`)** | 60-bit display digest over a fixed domain label and the canonical offer's 32-byte digest (`offer_sha256`) | **Not** a secret, credential, capability, or standalone authentication; never replaces authority-signed manifests or source provenance checks. |
| **Discovery candidate, IP, seed, tag, mismatch fingerprint** | Reachability hint or early wrong-project mismatch filter | **Not** identity, authority, or consent; anyone with a public clone can compute a repo's root-commit mismatch fingerprint. |
| **`SHA256SUMS`** | File bytes match the checksum list inside that payload | **Not** a publisher signature or upstream provenance guarantee unless separately verified against a publisher signature/attestation. |
| **Commit author / email / `sudo_user` / actor** | Self-declared metadata or invoking account attribution | **Not** a cryptographic signature, person-identity proof, or authority grant. |
| **User-owned files (`kuku.toml`, profiles, `<state_dir>`, `requests/`, `holds/`)** | Same-UID drift fences against accidents and wrong flags | **Not** security isolation against software already running under your own OS UID. |
| **Typing `"yes"` (stdin or `/dev/tty`)** | A terminal or PTY responded with `"yes"` after the text | **Not** which person typed it; automated PTY scripts can also type `"yes"`. |
| **`approval` names (`verified: false`)** | An approval file digest and distinct name labels were recorded | **Not** cryptographic verification or independent minds; until a signed approval carrier exists, `verified` remains `false`. |

### Host, History, and Network Limits

- **Raw `jj` or `git` under your UID is not blocked:** Stones governs `kuku` commands (`kuku jj` and `kuku git` enforce protected-ref rails whenever Stones is not `off`). Running raw `jj` or `git` directly under your user account can still rewrite local refs. With Stones on, local divergence refuses as `DIVERGED`; with Stones off, nothing watches.
- **Passwordless `sudo` and cached `sudo` credentials collapse separation:** Only `/etc/kukunochi/`, `/var/lib/kukunochi/`, and `/usr/local/libexec/kukunochi/` are enforced by `uid 0`. If `sudo` runs the helper (or full `sudo`) with `NOPASSWD`, or while a terminal `sudo` password cache is warm, any program under your UID can rewrite or delete the machine lock. If `root` deletes `/etc/kukunochi/stones.json`, any still-admitted project with a marker present in `/var/lib/kukunochi/stones-admitted/` refuses on this machine (`SWITCH_INVALID(MARKER_PRESENT)`) until an administrator runs an exact repair (a missing switch with a committed log or marker is a repair state, never a clean start), while projects without an active admitted marker keep working locally; peers still see this machine as out of sync or diverged.
- **Sent history cannot be recalled:** Turning Stones `off`, leaving, or abandoning stops new network sharing; commits, line records, qualification evidence (which can include local paths and tool versions), and bundles already sent remain with enrolled peers and their NATS brokers within their configured retention limits (for example, `max_object_bundle_bytes` defaults to `256 MiB` for Object Store bundles kept through `RELEASE` plus the configured recovery window; broker stream bounds are set by the provider configuration).
- **Who can observe traffic:** Every enrolled member and anyone operating the fabric's NATS brokers receives committed history and signed records. Anyone on the network path — and your tailnet administrator when Tailscale is used — can observe connection endpoints, timing, and traffic volume.
- **Cooperative-peer model and evidence bounds:** Stones is built for cooperative peers under explicit fabric enrollment, not adversarial internet peers. Finite multi-node test runs demonstrate that the tested race, partition, and crash scenarios held under those conditions; they do not prove a universal "never" guarantee, and simultaneous rollback of both the broker stream and every independent high-water witness cannot be detected from an older valid prefix alone.

---

## 6. Current Baseline vs Open and Held Items

This document separates **fixed trust-root rules** from **items still held or finalized during integration**, so public release notes never claim unshipped runtime behavior.

| Area | Fixed Rule / Contractual Model | Open / Held Pending Integration & Release Freeze |
| --- | --- | --- |
| **Local baseline (`0.1.0` today)** | Public baseline ships local-only with `stones: off` (or omitted); zero discovery, provider, listener, or background calls while off | Runtime Stones enrollment, wire sync, and positive multi-node convergence are not yet active in the local-only export |
| **Member offer issuance & inbound join** | Joining requires authority consent + recipient-bound offer + member-only pairing display (`JOIN <code>`) + separate user request `"yes"`; `join: "auto"` always refuses; in `0.1.0`, no network seeds-offer route exists and setup does not offer Step 1 for joining through configured seeds. Draft switch-contract routes define `invites: "closed" \| "one_shot" \| "open"` (`"closed"` default; `"one_shot"` + `join: "ask"` on the issuing member for foreground file and Tailnet routes; `"open"` refuses `VALUE_NOT_SHIPPED`; network seed-serve route not admitted) | Offline `--invite` + `JOIN` and Tailnet offer-issuance/claim state machines (authority, recipient-request binding, `SIGNING` non-releasable barrier serialized with epoch writers, `<state_dir>/offers/` delivery state vs authority claim, `600`s Handoff-2 `expires_unix` vs `86400`s `enroll_by` coupling, and custodian `stop`/project-stop/`abandon`/`uninstall` halting unsigned claims while `SIGNING` waits for re-enable to finish), wire envelopes, and positive join remain held and unshipped until frozen and verified end to end |
| **Wire envelopes & attempt files** | Domain-separated Ed25519 + SHA-256 bindings, immutable `attempt_id`, `operation_sha256`, `enroll_by`, and deterministic 60-bit pairing comparison code (`JOIN XXXX-XXXX-XXXX`) | Exact recipient-request / pairing-offer wire format, exact signed leave and line-leave formats (including single-member group leave semantics), `authority_proof`, canonical `node_pubkey` encoding, exact attempt filename inside `attempts/<attempt_id>/`, and Tailnet/seed-TLS bootstrap proof verification |
| **Discovery adapters** | Configured seeds = bootstrap only (system DNS + optional bare TCP reachability check, not discovery and no offer fetch); bounded `tailscale status --json` = baseline adapter (default adapter check permits `uid 0` or caller EUID across non-symlink ancestors to `/` with optional SHA-256; strict machine-lock custody enforces `uid 0` + root-owned ancestor walk to `/` + required SHA-256 digest pin); raw fingerprints never broadcast; zero work while off | `mDNS` opt-in discovery (interface-scoped on-link multicast on the configured joined interface, advertising joined-interface local addresses only and answering only on-link queries) stays off by default and remains held pending independent testing and admission before release freeze; wrong-project filtering for seeds/tailnet awaits held offer verification |
| **Time & skew policy** | Integer `CLOCK_REALTIME` + `CLOCK_BOOTTIME` drift check (`<= 1s` drift); zero issuer-skew grace | Non-zero issuer-skew grace (if any) stays locked at zero until explicitly specified |
| **Commit-guard recovery** | Permanent `0644` `root:root` `/var/lib/kukunochi/stones-switch.commit-guard`; missing or damaged guard fails closed (never silently replaced) | Explicit quiesce recovery procedure, filesystem OFD edge diagnostics, and safe holder PID diagnostics |
| **Custody & packaging details** | Self-hosted authority and NATS account keys stay in custodian-only `0700`/`0600` custody (or exact-operation signer helper), separate from node keys, `kuku.toml`, and `/etc/kukunochi/stones.json`; pinned `kuku` helper and components run from `/usr/local/libexec/kukunochi/tools/<sha256>/<component>`; strict machine-lock `tailnet.tool` custody requires `uid 0` + root-owned ancestor walk to `/` + required SHA-256 digest pin | Proposed `<state_dir>/offers/` one-shot offer delivery state and exact self-hosted authority/NATS custodian path layouts and on-disk key filenames (held behind member-offer freeze), managed-deployment authority/CA/operator custody, cryptographic approval-signature verification (`approval.verified` stays `false`), final sync/broker component binary names, and per-install `sudoers` verification templates |
