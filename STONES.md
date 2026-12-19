# Stones A Operator Guide (Designated Bare-Git SSH Host)

`kuku stones` submits committed Git objects over OpenSSH (`KUKU-STONES/1`) to one
designated bare Git host, runs host-owned checks over the staged tree, updates
one protected branch reference with compare-and-swap, and returns a durable
terminal disposition. By default, client configuration is absent and `kuku stones`
reports `OFF` (exit `4`).

Multi-machine Stones providers are outside this public build; this document covers
the single-host SSH ingress (`submit`, `query`, `reconcile`, `receive`).

---

## 1. Host Account Contract (1 Account = 1 Repository & Line)

One `kuku stones receive` OS account serves **exactly one `(repository, line)`**
pair:

- `kuku stones receive` accepts **zero CLI arguments** and ignores wire-supplied
  paths or client `HOME` values. Any argument causes usage refusal (exit `64`).
- The receiver resolves the authenticated effective user via the system account
  database (`os.Geteuid() == os.Getuid()`) and reads its fixed configuration at:

  ```text
  $HOME/.config/kuku/stones-host.json
  ```

- Every authorization row in `authorizations` must match that exact configured
  `(repository, line)` pair. Serving two protected lines or two repositories
  simultaneously requires two separate OS accounts, each with its own
  `stones-host.json` and forced-command SSH key entry.

Provision the account and its paths once, as root. The account name, the
paths and the check are this guide's examples; `kuku` is the release binary
for the host's architecture:

```sh
# As root, once per (repository, line).
useradd --create-home --shell /bin/bash stones-proj
install -o root -g root -m 0755 kuku /usr/local/bin/kuku
install -d -o root -g root -m 0755 /srv/stones
install -d -o stones-proj -m 0700 \
  /srv/stones/project.git /var/lib/stones /var/lib/stones/stage
printf '%s\n' 'exit 0' > /srv/stones/check.sh
chmod 0644 /srv/stones/check.sh
```

- `useradd` sets no password. The account is reached only through the
  forced-command key of section 4.
- `/usr/local/bin/kuku` is the path that the forced command and every
  client's `remote_command` name. The executable rules of section 3 apply to
  it.
- `/srv/stones/check.sh` stands in for your real check. Section 4's example
  configuration runs it as `/usr/bin/bash /srv/stones/check.sh`, so it needs
  no execute bit. Keep it owned by root and not writable by group or others.
- Every later step on the host runs as the account, not as root.

---

## 2. Bare Repository Prerequisites & Refusals

As the account, initialize the designated host store in the folder root
created for it, as a **standalone bare SHA-1 Git
repository** using the `files` reference backend and an initialized direct branch
reference (`refs/heads/<line>`):

```sh
git init --bare --object-format=sha1 --initial-branch=main /srv/stones/project.git
```

Seed the initial base commit on `refs/heads/<line>` before the first
submission (the host requires an existing direct, non-symbolic ref matching
`expected`). The first candidate must descend from that commit, so the first
author needs it too. One way is an empty base commit with a fixed identity and
date: the same commands recreate it byte for byte in the author's repository.

```sh
# As the account on the host. In the author's repository, run the same lines
# with that repository's own Git directory.
export GIT_AUTHOR_NAME=base GIT_AUTHOR_EMAIL=base@example.invalid
export GIT_COMMITTER_NAME=base GIT_COMMITTER_EMAIL=base@example.invalid
export GIT_AUTHOR_DATE=2026-01-01T00:00:00Z
export GIT_COMMITTER_DATE=2026-01-01T00:00:00Z
tree=$(git --git-dir=/srv/stones/project.git mktree </dev/null)
base=$(git --git-dir=/srv/stones/project.git commit-tree "$tree" -m base)
git --git-dir=/srv/stones/project.git update-ref refs/heads/main "$base"
printf '%s\n' "$base"
```

Both sides must print the same commit ID. It is the first `--expected`.

Host store, ref, and backend failures split across three distinct outcomes (unlike
read-only `query`, which writes no record, and `BLOCKED` exit `2`, which writes
no new record):

- **Pre-service store validation — exit `4` (`UNAVAILABLE`, zero *new* journal
  record written):** `HostConfig.Open` validates the standalone store before
  opening the journal or invoking `Service.Submit`. This rejects SHA-256 object
  format (only 40-hex SHA-1 is accepted) as well as stores colocated with `.jj`,
  nested inside a Jujutsu internal backing store (`.jj/repo/store/git`),
  targeted by an attached `.jj` directory, or sharing a container/working tree
  with Guard `kuku.toml` (`schema = "kuku.project.v1"`).
- **Post-intake ref refusal on `submit` — exit `4` (`UNAVAILABLE`, `RECEIVED`
  retained in journal):** `Service.Submit` persists `RECEIVED` before its first
  `Head` read, so a missing `refs/heads/<line>` direct ref or a symbolic target
  ref fails post-intake and leaves `RECEIVED` in the journal.
- **Non-`files` reference backend — exit `1` (durable `REFUSED` terminal
  written):** `Head` and admission do not check `ref-format`, so if
  `refs/heads/<line>` resolves as a matching SHA-1 tip and checks pass,
  `Submit` advances through `ADMITTED` and writes the `UNCERTAIN` intent before
  CAS rejects `--show-ref-format != "files"` and writes a durable terminal
  `REFUSED`.

Never assume an error left zero journal records behind: always inspect the
reported state and run `kuku stones query --request-id REQUEST_ID --json` to
confirm whether the request is `ABSENT`, `RECEIVED`, or terminal `REFUSED`.

---

## 3. Canonical JSON, File Permissions, and Physical Paths

Both `stones-host.json` and `stones-client.json` use strict **closed canonical
Go JSON** decoding (`decodeCanonical`):

1. **Exact compact single-line JSON only:** keys must appear in the exact struct
   field order shown below, with **no indentation, no extra spaces, no unknown
   fields, and no trailing newline (`\n`)**. Use `printf '%s'` (or a Go helper),
   never `echo` or a trailing-newline heredoc. Max file size is `65536` bytes.
2. **Private directory and file custody:**
   - Parent directories from `/` down to the config/state directories must be
     physical non-symlink directories owned by the account UID (or root,
     non-group/world-writable unless root-owned with sticky bit).
   - `$HOME/.config/kuku`, `stage_root`, and `filepath.Dir(journal_path)` must
     already exist with mode `0700` owned by the account UID.
   - Config files (`stones-host.json`, `stones-client.json`) must be regular
     files (no symlinks), single hard link (`st_nlink == 1`), owner-only mode
     (`0600` or `0400`).
3. **Physical non-symlink executables (`git_path`, checks `argv[0]`,
   `ssh_path`, `remote_command`):** must be clean absolute paths to regular,
   non-setuid/non-setgid executables owned by the account UID or root, not
   group/world writable. If `/usr/bin/sh` is a symlink on your distribution,
   configure the resolved regular binary such as `/usr/bin/bash` instead.
4. **Non-overlapping mutable paths:** `git_dir`, `journal_path`, and
   `stage_root` must not overlap (none equal to or an ancestor of another), and
   none may equal or contain the account `$HOME`.

---

## 4. Host Configuration (`stones-host.json`) & SSH `authorized_keys`

### `stones-host.json` Schema & Field Order

Exact compact JSON field order (`HostConfig`):

```text
version,git_path,git_dir,journal_path,stage_root,repository,line,git_timeout_seconds,max_tree_bytes,checks,authorizations
```

- `version`: `1`.
- `git_path`: clean absolute regular executable (for example `/usr/bin/git`).
- `git_dir`: clean absolute standalone bare Git directory (`0700`).
- `journal_path`: clean absolute private path (for example
  `/var/lib/stones/journal`); its parent must already exist with mode `0700`.
- `stage_root`: existing `0700` private directory for candidate checkouts.
- `repository`: portable token (`[A-Za-z0-9][A-Za-z0-9._-]{0,127}`).
- `line`: valid protected branch name without `..`, `.lock`, or trailing dots
  (maps to `refs/heads/<line>`).
- `git_timeout_seconds`: `1` to `300`.
- `max_tree_bytes`: `1` to `268435456` (`256 MiB`).
- `checks`: `1` to `64` items, each with exact key order
  `id,argv,timeout_seconds,output_limit`:
  - `id`: unique portable token (max 128 chars).
  - `argv`: `1` to `128` strings; `argv[0]` is a physical regular executable.
  - `timeout_seconds`: `1` to `86400`.
  - `output_limit`: `0` (`1 MiB` default) to `8388608` (`8 MiB`). Do not omit
    this field.
- `authorizations`: `1` to `256` items, each with exact key order
  `principal,actor,repository,line`:
  - `principal`: must match the authenticated host OS account username.
  - `actor`: client `actor` string authorized to push as this host account.
  - `repository`, `line`: must equal the top-level `repository` and `line`.

Example host setup as the dedicated `stones-proj` account (note compact
single-line JSON with `printf '%s'` and no trailing newline):

```sh
umask 077
# /var/lib/stones and /var/lib/stones/stage exist already: root made them in
# section 1.
mkdir -p -m 0700 "$HOME/.config/kuku" "$HOME/.ssh"

printf '%s' '{"version":1,"git_path":"/usr/bin/git","git_dir":"/srv/stones/project.git","journal_path":"/var/lib/stones/journal","stage_root":"/var/lib/stones/stage","repository":"project","line":"main","git_timeout_seconds":30,"max_tree_bytes":67108864,"checks":[{"id":"unit","argv":["/usr/bin/bash","/srv/stones/check.sh"],"timeout_seconds":300,"output_limit":1048576}],"authorizations":[{"principal":"stones-proj","actor":"author-a","repository":"project","line":"main"}]}' > "$HOME/.config/kuku/stones-host.json"

chmod 0600 "$HOME/.config/kuku/stones-host.json"
```

### Check Execution Environment

During admission, checks run inside `<stage_root>/<attempt>/tree` over a fresh
export of the candidate tree with:

- `HOME=<attempt>/home`, `TMPDIR=<attempt>/tmp`
- `PATH=/usr/bin:/bin`, `LC_ALL=C`, `LANG=C`
- `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`,
  `GIT_TERMINAL_PROMPT=0`, `GIT_NO_REPLACE_OBJECTS=1`
- Descendant containment enabled, holding the stage lease descriptor read-only.

Modifying any tracked candidate file during a check causes deterministic
`REFUSED` (exit `1`).

### Forced-Command `authorized_keys` & `sshd` Hardening

Restrict every author public key in `$HOME/.ssh/authorized_keys` (`0600`) to the
exact fixed receiver command:

```text
restrict,command="/usr/local/bin/kuku stones receive" ssh-ed25519 AAAA... author-a
```

Recommended account hardening in `sshd_config` (`Match User stones-proj`):
- `PasswordAuthentication no`
- `KbdInteractiveAuthentication no`
- `PubkeyAuthentication yes`
- `UsePAM no` (if using a dedicated unprivileged user daemon)
- `AllowTcpForwarding no`, `AllowAgentForwarding no`, `X11Forwarding no`,
  `PermitTTY no`
- `ForceCommand /usr/local/bin/kuku stones receive`

Multiple authorized contributors on the same `(repository, line)` share that OS
account with separate `authorizations` entries and distinct public keys in
`authorized_keys`.

---

## 5. Client Configuration (`stones-client.json`)

Default location: `.config/kuku/stones-client.json` under the invoking
account's home directory as the system account database gives it, not under
`$HOME` (the same rule as the host's in section 1), or `--config FILE` on
`submit` / `query`. With `HOME` set to another folder the default file is not
found, and `submit` reports Stones as off (exit `4`) until `--config` names
it. Same strict canonical JSON and `0700` dir / `0600` regular file custody
rules apply.

Exact compact JSON field order (`ClientConfig` and nested `SSHConfig`):

```text
Client: version,mode,actor,ssh
SSH:    ssh_path,host,port,user,known_hosts_file,identity_file,remote_command
```

- `mode`: `"ssh"` (or `"off"` to keep Stones disabled).
- `actor`: portable token matching a host `authorizations[].actor`.
- `ssh_path`, `known_hosts_file`, `identity_file`, `remote_command`: must be
  clean absolute regular paths; `ssh_path`, `known_hosts_file`, and
  `identity_file` must be three distinct files. `identity_file` must not be
  group/world accessible (`0600` or `0400`).
- `host`: lowercase DNS host labels (max 253 bytes).
- `port`: `1` to `65535`.
- `user`: portable token **without dots (`.`)** naming the target OS account on
  the host (for example `"stones-proj"`).

Example client setup:

```sh
umask 077
mkdir -p -m 0700 "$HOME/.config/kuku" "$HOME/.config/kuku/ssh"
ssh-keygen -t ed25519 -N '' -f "$HOME/.config/kuku/ssh/id_ed25519"
# Record the host's key, then compare the printed fingerprint with one the
# host operator gives you by another channel before you rely on it.
ssh-keyscan -p 22 landing.example.invalid > "$HOME/.config/kuku/ssh/known_hosts"
ssh-keygen -l -f "$HOME/.config/kuku/ssh/known_hosts"

printf '%s' '{"version":1,"mode":"ssh","actor":"author-a","ssh":{"ssh_path":"/usr/bin/ssh","host":"landing.example.invalid","port":22,"user":"stones-proj","known_hosts_file":"/home/author-a/.config/kuku/ssh/known_hosts","identity_file":"/home/author-a/.config/kuku/ssh/id_ed25519","remote_command":"/usr/local/bin/kuku"}}' > "$HOME/.config/kuku/stones-client.json"

chmod 0600 "$HOME/.config/kuku/stones-client.json"
```

The JSON is not read by a shell: write your own absolute home path in place
of `/home/author-a`. Give `id_ed25519.pub` to the host operator, who adds it
to the account's `authorized_keys` with the forced command of section 4.

The client always invokes `ssh` with `-F /dev/null`, `BatchMode=yes`,
`StrictHostKeyChecking=yes`, `GlobalKnownHostsFile=/dev/null`,
`IdentitiesOnly=yes`, `IdentityAgent=none`, forwarding disabled, and executes
`<remote_command> stones receive` without shell interpolation.

### Routine Client Commands

```sh
# Submit a linear committed descendant commit (full 40-hex SHA-1 IDs required):
kuku stones submit \
  --repository project \
  --git-dir /srv/author/repo/.git \
  --candidate FULL_CANDIDATE_SHA1 \
  --expected FULL_HOST_TIP_SHA1 \
  --line main \
  --json

# Query an exact request ID after transport loss or interruption:
kuku stones query \
  --repository project \
  --request-id REQUEST_ID \
  --line main \
  --json
```

If `--request-id` is omitted on `submit`, the client computes the deterministic
`Submission.Fingerprint()` from `(actor, repository, line, candidate, expected,
bundle_size, bundle_sha256)`. Reusing the same `--request-id` with different
inputs is permanently `REFUSED` (`ERR_REQUEST_CONFLICT`), while replaying the
exact original inputs returns the existing durable disposition without running a
second CAS.

---

## 6. Journal, Stage Root, Exit Grammar, and Recovery

### Journal & Stage Locations

- **Journal (`journal_path`):** serializes updates under a directory `flock` and
  writes immutable `0444` files atomically via `.stones-request.pending`:
  `request-<sha256(request_id)>.{received,admitted,intent,terminal}.json`.
  - When a CAS ref mover dies unconfirmed, the intent binds
    `repository_identity` + `mover_fenced=true` and retains the `flock` lock so
    new submissions on that line are refused safely as `BLOCKED` until local
    reconciliation runs.
- **Stage root (`stage_root`):** holds `.kuku-stones-<hex>.lease` and
  `.kuku-stones-<hex>/tree` (bounding root scan at `1024` entries). Subsequent
  admissions automatically reclaim stale unleased stages.
  - **Cleanup-debt lines:** if a stale stage payload cannot be reclaimed
    (permissions, foreign UID ownership, depth/entry bounds, cross-device entry,
    or unlink failure), stderr emits bounded closed-grammar diagnostics:

    ```text
    kuku: STONES_CLEANUP_DEBT: stage=<canonical-stage-name> reason=<code>
    kuku: STONES_CLEANUP_DEBT: more=<n>
    ```

    where `<code>` is one of `payload-entry-unopenable`,
    `payload-foreign-directory`, `payload-depth-bound`, `payload-entry-bound`,
    `payload-device-change`, or `payload-unlink-refused`. On `submit`, the
    client surfaces these lines after its own report prefixed with
    `kuku: STONES_UNVERIFIED_REMOTE_DIAGNOSTIC: `. They never alter the outcome
    or exit code; inspect and clean permissions on `stage_root` manually if they
    persist.

### Exit Grammar

| Exit Code | Reported State(s) | Meaning & Next Step |
|---|---|---|
| `0` | `LANDED` | Host updated `refs/heads/<line>` and attached bound terminal `Receipt`. Safe to replay identically. |
| `1` | `REFUSED` | Stale `expected`, check failure, merge/non-linear topology, non-`files` ref backend caught at CAS, or `--request-id` input conflict. Inspect reason; start a new candidate/request if valid. |
| `2` | `BLOCKED` | Designated line is held by an unresolved `UNCERTAIN` request on the host. No journal record written. Wait for host operator `reconcile`, then repeat the exact same submission. |
| `3` | `RECONCILED` | Host operator resolved an `UNCERTAIN` hold (`CONTAINS_CANDIDATE` or `AT_EXPECTED_ABANDONED`). **Never** a landing receipt; send a new request if still desired. |
| `4` | `OFF`, `ABSENT`, `RECEIVED`, `ADMITTED`, `UNCERTAIN`, `UNAVAILABLE` | Missing/invalid config, pre-service store refusal (zero new record), post-intake ref refusal (`RECEIVED` retained on `submit`), interrupted SSH transport, or non-terminal journal phase. Run `kuku stones query`; replay only the exact original submission when safe. |
| `64` | Usage error | Missing required flags, non-40-hex commit IDs, unknown flags, or invalid arguments. |

---

## 7. Host Operator Reconciliation (`kuku stones reconcile`)

When a submission leaves a request `UNCERTAIN` and holds subsequent submits as
`BLOCKED` (exit `2`), the **host account operator** resolves it locally over SSH
or a local shell as the host OS account (`stones-proj`):

1. **List unresolved requests holding the line:**

   ```sh
   kuku stones reconcile --list --json
   ```

   (`--list` is local-only; clients receiving `BLOCKED` never learn the blocker
   ID over SSH.)

2. **Inspect the bare Git store directly before reconciling:**

   ```sh
   git --git-dir=/srv/stones/project.git show-ref --verify refs/heads/main
   ls -la /srv/stones/project.git/refs/heads/main.lock 2>/dev/null || true
   ```

   - Confirm whether `refs/heads/<line>` sits durably at the request's
     `candidate` or `expected` commit, and check whether a dead mover left a
     stale `.lock` file (`kuku stones reconcile` never deletes `.lock` files
     automatically; if a process died leaving a stale `.lock` and you have
     verified no receiver/Git mover is running, remove the stale lock manually
     first).

3. **Resolve the request explicitly based on the durable repo tip:**
   - If the bare ref moved cleanly to `candidate` (`recovery.basis = "CONTAINS_CANDIDATE"`):

     ```sh
     kuku stones reconcile --request-id REQUEST_ID --json
     ```

     Exits `3` (`RECONCILED`), clearing the hold without claiming a landing receipt.
     Do **not** pass `--abandon` when the candidate is already current (reconcile
     defers cleanly).
   - If the bare ref remained at `expected` and the attempt is abandoned
     (`recovery.basis = "AT_EXPECTED_ABANDONED"`):

     ```sh
     kuku stones reconcile --request-id REQUEST_ID --abandon --json
     ```

     Exits `3` (`RECONCILED`), clearing the hold so subsequent submissions can
     proceed. Without `--abandon`, reconcile refuses to discard an unresolved
     request whose tip is still at `expected`.

4. **Deferral behavior (stays `UNCERTAIN`, exit `4`):** reconcile defers safely
   without modifying the journal if the journal `flock` is held by an active
   receiver/unfenced mover (waits up to `5s`), if `<ref>.lock` is present, if
   repository identity changed, or if the ref matches neither `expected` nor
   `candidate`.
