<div align="center">

# kukunochi · 久久能智

**What lands on trunk lasts.** 🌳

A fail-closed local CI/CD gate for colocated Jujutsu/Git repositories.<br>
Like a protected branch, with the required checks running on your own machine.

![release 0.2.0](https://img.shields.io/badge/release-0.2.0-c23a2c?labelColor=1c2220)
![license Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-2e5c4f?labelColor=1c2220)
![linux amd64 and arm64](https://img.shields.io/badge/linux-amd64_%C2%B7_arm64-2e5c4f?labelColor=1c2220)
![jj 0.45.1 qualified](https://img.shields.io/badge/jj-0.45.1_qualified-2e5c4f?labelColor=1c2220)

**[Install](#install)** &nbsp;·&nbsp; **[Set up and land](#set-up-and-land)** &nbsp;·&nbsp; **[Try it in a throwaway folder](#explicit-setup-and-acceptance)** &nbsp;·&nbsp; **[Release notes](RELEASE_NOTES.md)** &nbsp;·&nbsp; **[AI at the keyboard](#if-an-ai-is-at-the-keyboard)**

<sub>Kukunochi (久久能智) is the tree kami named in the Kojiki; the command is <code>kuku</code>. Made by the Prismyard family: see <a href="CREDITS.md">CREDITS</a>.</sub>

</div>

`kuku` checks committed trees in clean private copies and advances protected `main` (plus its colocated Git projection) only when every pinned check is green. Original workspaces and uncommitted files stay untouched, and `kuku rollback` restores an earlier green tree via a checked forward descendant rather than rewriting history. It also includes local content-scoped sub-lines (`kuku bough`) and explicit 1:1 submission to a designated bare-Git SSH host (`kuku stones`).

> [!NOTE]
> **0.2.0:** Local protected-line landing, local Boughs (`stones = off`), explicit 1:1 SSH submission to a designated bare-Git host (`kuku stones submit`/`receive`), opt-in Linux check isolation (`--isolation env|unshare|bwrap`), opt-in `PATH` shims (`kuku shim`), pre-publish secret/leak checks (`kuku scan`), and offline Ed25519 release verification (`kuku verify-release`). Nothing here configures a remote implicitly, pushes automatically, installs a background service, or grants authority to another installation. Multi-machine Stones providers (`nats`, `loom`, `auto`), multi-machine Boughs, and projected multi-line bookmark creation are not shipped in 0.2.0; [RELEASE_NOTES](RELEASE_NOTES.md#changed) names the deferred slices. The trust root and custody model they will rest on ships as a document: [TRUST_ROOT](TRUST_ROOT.md).

## The Idea

The names come from a tree.

- **Trunk** is the one line of history that everyone builds on. In your
  repository it is the protected `main`. `kuku` moves it only to a commit that
  was checked first, exactly as it was checked.
- **A Bough** is a smaller protected line for one part of the project, such as
  one directory. Work lands on the Bough under the same rule, and the Bough is
  then folded back into `main`.
- **Leaves** are where you work: your working copy and your unfinished
  commits. `kuku` does not touch them. It reads only the finished commit you
  ask it to land.

So the first line of this page is meant literally. What lands on trunk was
checked as exactly those bytes, and `kuku rollback` undoes it by landing
another checked commit on top, never by rewriting history.

## Three Lines To Land

After a one-time [`kuku init`](#set-up-and-land), finishing a change looks like this:

```sh
jj describe -m 'Describe your change'
jj new
kuku land
```

`land` takes your finished commit at `@-`, shows the full IDs it resolved, checks
those exact inputs in a clean private copy, and moves `main` (and `main@git`) only
if every check is green.

| When | What `kuku` does |
| --- | --- |
| ✅ Every pinned check is green | Advances `main` and its colocated Git projection together, by compare-and-swap |
| ❌ A check is red | Refuses movement and prints a remedy |
| 🕰️ `main` is not where the landing expected it | Refuses rather than replaying onto a stale tip |
| ✍️ You have unfinished work in the folder | Leaves it alone. Only your finished commit is checked and landed |
| ⏪ You want an earlier green tree back | `kuku rollback` checks and lands a new descendant that restores it. History is not rewritten |
| 🌐 Remotes and services | Nothing implicit: no remote is configured for you, nothing is pushed automatically, no background service is installed |

Want to ask first, without moving anything? `kuku check` gives advice only:

```text
kuku check: GREEN (advice only)
commit: <40-hex candidate commit>
base:   <40-hex main commit>
CHECKS_PASSED: "all selected checks passed in private clean copies; advice only"
isolation: none (same uid)
value-check: CHECK_PASSED rc=0 duration=12ms
No line was moved. This report is not a qualification receipt.
```

## How It Fits Together

```text
working copy (@) ──▶ jj describe + jj new ──▶ @- (committed candidate)
                                                    │
         ┌──────────────────────────────────────────┴──────────────────────────────────────────┐
         ▼                                                                                     ▼
   kuku check (advice only)                                                             kuku land (atomic)
   runs .kuku/policy.json                                                       clean copy + pinned tools + compare-and-swap
   exit: 0 green · 1 red · 4 unavailable                                        moves main + main@git only · undo via kuku rollback
```

| Command | Purpose |
| --- | --- |
| `kuku init` | Pin `jj` and your check command into an immutable local profile and `kuku.toml` |
| `kuku check` | Run advisory `.kuku/policy.json` checks on `@-` (or `--bough NAME`) without moving refs or writing receipts |
| `kuku land` | Run mandatory checks in a clean copy and advance `main` (or `--bough NAME`) via compare-and-swap |
| `kuku bough` | Manage local content-scoped Boughs (`wall new`, `create`, `list`, `show`, `fold`, `retire`, `recover`) |
| `kuku stones` | Submit to, query, reconcile, or receive on a designated 1:1 bare-Git SSH host (`submit`, `query`, `reconcile`, `receive`) |
| `kuku rollback --to REV` | Check and land a new descendant restoring an earlier green tree |
| `kuku shim` | Install or inspect the opt-in `PATH` shim for `jj` and `git` (`install`, `print-dir`, `status`, `exec`); on public installs, allows everyday `jj describe`/`jj new`/reads while refusing protected-line moves, oplog rewrites, pushes, Git ref moves, chained `-C`, and ambient `GIT_DIR`/`GIT_WORK_TREE` |
| `kuku scan` | Run pre-publish secret and leak checks across up to five switchable external scanner adapters (`--detect`, `--init-config`, presets, default-on human review) |
| `kuku verify-release` | Offline verification of `SHA256SUMS.sig.json` (`Ed25519-signed; post-quantum (ML-DSA) hybrid planned`) and every file listed in `SHA256SUMS` |
| `kuku doctor` / `kuku status` | Read-only profile, custody, and tip inspection (`--profile` required) |
| `kuku help` | Print general or per-command usage (`kuku help [COMMAND]`) |

For deterministic landing checks with committed or explicitly pinned inputs,
`kuku init --green-reuse` enables exact content-key green reuse. A reused result
references the original green receipt by digest; admission of the new landing
still runs. See [settings](examples/settings.md#exact-green-reuse) for the key,
configuration and mutable-input limits. The advice-only `check` command remains
fresh and never substitutes for landing evidence.

## Install

Linux amd64 and arm64 binaries are provided with `SHA256SUMS`. Verify the
checksum before installing the matching binary:

```sh
sha256sum -c SHA256SUMS
install -Dm755 kuku-linux-amd64 "$HOME/.local/bin/kuku"
export PATH="$HOME/.local/bin:$PATH"
kuku version
```

Use `kuku-linux-arm64` instead on arm64. Plain `SHA256SUMS` checksums establish
consistency with the downloaded payload, not publisher authentication.
Releases are **Ed25519-signed; post-quantum (ML-DSA) hybrid planned**: when a
release ships with a detached `SHA256SUMS.sig.json` signature, fetch the
publisher's trusted public key from the separate out-of-band location named in
the release announcement (confirming its `key_id` against the release notes)
and verify both the signature and every file digest offline with
`kuku verify-release --dir . --pubkey <HEX_OR_FILE>`. Add
`export PATH="$HOME/.local/bin:$PATH"` to your shell startup file if
`$HOME/.local/bin` is not already on your `PATH`.

> **Command name note:** Unrelated packages on PyPI and npm also provide a `kuku` command; keep `"$HOME/.local/bin"` ahead of package-manager bin directories on `PATH` and confirm `kuku version` begins with `kuku 0.2.0` for a packaged `0.2.0` release (local source builds without `-X main.version=0.2.0` report `kuku 0.1.0` / `development build`). For a packaged release binary built with `-X main.version=0.2.0 -X main.buildChannel=release` and `-X main.publicSourceCommit=<tag-commit>`, `kuku version` prints `kuku 0.2.0`, `public-source <commit>`, `binary-sha256 <digest>` (matching `SHA256SUMS`), and companion `BUILDINFO` verification status (`not present` when no companion `kuku.BUILDINFO.json` sits beside the installed `kuku`, or `buildinfo unavailable (...)` if the folder holding `kuku` is writable by group or others). It exits `0`.

If you are building from the source export (Go 1.27.1 or newer), build and
install the binary into the same directory:

```sh
go build -trimpath -buildvcs=false -o kuku ./cmd/kuku
install -Dm755 kuku "$HOME/.local/bin/kuku"
export PATH="$HOME/.local/bin:$PATH"
kuku version
```

> **Source build note:** This quick command builds a working local binary (`kuku version` reports `development build`). To reproduce packaged `SHA256SUMS` digests byte for byte, use the exact pinned Go toolchain, clean environment, and release build flags below.

To reproduce `kuku-linux-amd64` and `kuku-linux-arm64` from the root of the
public source tree on a Linux `x86_64` host, supply the Go 1.27.4 toolchain,
set `public_source_commit` to the full 40-character public release-tag commit,
create a fresh empty work directory (`work`), and run:

```sh
public_source_commit=$(git rev-parse HEAD)
mkdir -p "$work/cache" "$work/modcache" "$work/gopath" "$work/dist"
for arch in amd64 arm64; do
  env -i PATH=/usr/bin:/bin HOME=/ LC_ALL=C TZ=UTC \
    GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOFLAGS= \
    CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0 GOOS=linux GOARCH="$arch" \
    GOCACHE="$work/cache" GOMODCACHE="$work/modcache" GOPATH="$work/gopath" \
    /absolute/path/to/go/bin/go build -trimpath -buildvcs=false -mod=readonly \
    -ldflags "-s -w -X main.version=0.2.0 -X main.buildChannel=release -X main.publicSourceCommit=$public_source_commit" \
    -o "$work/dist/kuku-linux-$arch" ./cmd/kuku
done
sha256sum "$work/dist/kuku-linux-amd64" "$work/dist/kuku-linux-arm64"
```

The binaries are built offline (`go.mod` has no external dependencies) and
stripped (`-s -w`: no symbol table and no DWARF debug data);
`kuku-linux-arm64` is cross-built on Linux `x86_64`. Compare the printed
SHA-256 digests against `SHA256SUMS`. `go version -m` on a release binary
still prints its build settings, and a panic still names functions and lines.
To debug with symbols, build the same commit without `-s -w`; that binary's
digest differs from `SHA256SUMS`.

New project setup also requires a Git executable. Landing requires Jujutsu
with a colocated, complete local Git object store
and equal `main` / `main@git` bookmarks. Only JJ 0.45.1 is formally qualified
by this release; JJ 0.47.1 passed an informal end-to-end run, while other
versions have not been qualified.

## Set Up And Land

First, configure your everyday JJ commit identity once per user, and in an
existing Git project without JJ, colocate it (`jj git init --colocate .`). Inside
a colocated Jujutsu/Git project whose `main` and `main@git` bookmarks already
agree, tell your everyday JJ to treat `main` as immutable once per repository
so `main` appears immutable after `kuku land`:

```sh
jj config set --user user.name "Your Name"
jj config set --user user.email "you@example.com"
# If starting from a plain Git repo: jj git init --colocate .
jj config set --repo 'revset-aliases."trunk()"' 'bookmarks(exact:"main")'
```

Next, initialize Kukunochi in a terminal:

```sh
profile=$(kuku init)
```

Setup finds the project and tools and, unless `--check` or an existing
`kuku.toml` already names it, asks which command proves a change is good. When
there is something to review, such as a `kuku.toml` this machine has not
trusted yet or a changed tool pin, it first shows the exact command, tool paths
and byte pins and asks you to confirm them.
It prints an immutable `FILE@SHA256` settings reference; keep it for explicit
commands. When stdin is not a terminal (for example in a script or CI), supply
the check non-interactively with `--check 'go test ./...'` (or
`--check-tool ... --check-arg ...`); that form succeeds non-interactively when
`user.name` and `user.email` are already set above and `kuku.toml` does not yet
need terminal confirmation:

```sh
profile=$(kuku init --check 'go test ./...')
```

Setup writes portable project settings in `kuku.toml`. For a Go project they
can look like this:

```toml
schema = "kuku.project.v1"
check_tool = "go"
check_args = ["test", "./..."]
line = "main"
green_reuse = false
jj_guards = true
```

Commit that file with your project. Arguments are literal, not shell syntax;
select a shell explicitly when needed. This release supports `line = "main"`.
The execution home, tool pins and trust stay private to this machine and its
physical repository identity. Setup creates a dedicated execution home by
default under `${XDG_DATA_HOME:-$HOME/.local/share}/kukunochi/home`; it does not
use your everyday JJ configuration as kuku's execution home. Private trust
and the home anchor also live under `$HOME/.local/state/kukunochi/config-trust`.
Keep that state and use the same client HOME on later invocations. See
[A Home For Kuku](#a-home-for-kuku) before selecting an explicit `--home`.

Finish a change, then step off it before checking or landing:

```sh
jj describe -m 'Describe your change'
jj new
kuku land
```

`land` uses `kuku.toml`, defaults to your finished commit at `@-` onto `main`,
resolves names once, displays the full IDs, and checks and lands those exact
inputs. It leaves working-copy files alone. A red check refuses movement and
prints a remedy; inspect a failed or interrupted result before retrying.

To run an advisory check without moving `main` in a configured project (defaults
to `@-` against `main`; requires `.kuku/policy.json` on `main`, or
`--policy FILE@SHA256` for bootstrap):

```sh
kuku check
```

Example output:

```text
kuku check: GREEN (advice only)
commit: <40-hex candidate commit>
base:   <40-hex main commit>
CHECKS_PASSED: "all selected checks passed in private clean copies; advice only"
isolation: none (same uid)
value-check: CHECK_PASSED rc=0 duration=12ms
No line was moved. This report is not a qualification receipt.
```

`check` exits `0` when green, `1` when red, `4` when unable to check, and `64`
on invalid usage (add `--json` for machine output). Unlike `kuku land`,
`check` uses `.kuku/policy.json` (not your `kuku.toml` checks) and runs with
your invoking `PATH`, so a passing `check` never guarantees or replaces
`kuku land`. Outside a configured project (or to override defaults), supply full
lowercase 40-character commit IDs explicitly with `--git-dir`, `--base`, and
`--commit` as shown in [Explicit Setup And Acceptance](#explicit-setup-and-acceptance)
below (which also includes a minimal `.kuku/policy.json`).

To restore an earlier green tree on `main` without rewriting history, run a
checked forward rollback (`kuku rollback` creates and checks a new descendant
of `main` whose tree matches `GOOD`, lands it, and leaves dirty working-copy
files intact):

```sh
kuku rollback --to GOOD_COMMIT_OR_JJ_NAME
```

Before moving your JJ working copy onto the restored `main` afterwards, inspect
or preserve any in-progress work first. Unlike `kuku rollback` itself, an
optional user-invoked JJ move first snapshots the current working copy:
`jj new main` leaves that snapshot in the prior commit and checks out a fresh
child of `main` (changing checked-out files), while `jj rebase -s @ -d main`
rebases `@` and any descendants onto `main` and can raise conflicts.

Other routine commands:

```sh
kuku doctor --profile "$profile"
kuku status --profile "$profile"
kuku qualify
kuku help land
```

`doctor` and `status` are read-only and require the explicit profile. `status`
also prints a full-ID land command. `qualify` checks the current protected tip
without moving it, for example after an external bookmark move; it does not
silently repair a held history. Explicit `kuku jj` and `kuku git` commands on
public profiles admit only verified read-only forms (`BOUGH_SCOPE_UNVERIFIED`
otherwise). When you opt in to the `PATH` shim (`kuku shim install` and
prepending `kuku shim print-dir` to `PATH`), everyday `jj` commands in a public
project — including `jj describe`, `jj new`, `jj status`, `jj diff`, and
`jj log` from [Three Lines To Land](#three-lines-to-land) — run through
Kukunochi's command guard while protected-bookmark moves (`main`, `bough/*`),
operation-log rewrites (`jj undo`, `jj op restore`), direct pushes, Git
direct-ref mutations, chained `-C` targets, and ambient `GIT_DIR`/`GIT_WORK_TREE`
overrides targeting a configured project are refused. Set `direct_mode = "routed"`
in `kuku.toml` (or `kuku init --direct-mode routed`) to restrict the shim to the
same read-only forms as `kuku jj`/`kuku git`. Raw direct-path invocations remain
outside an unprivileged `PATH` shim.

Export/import carries the portable TOML only:

```sh
kuku config export > /absolute/path/to/project-settings.toml
# From the destination project's workspace:
kuku config import /absolute/path/to/project-settings.toml
```

Review the imported or edited file. Each destination resolves its own tools
and asks in a terminal before trusting the exact settings; piped input is not
consent. No machine pins, execution-home paths, trust or guard history travel
with the file. Supported machine-specific arguments and arguments containing
`=` stay private, with `check_args_private = true` and empty tracked arguments.
On a fresh machine, supply the complete command using `kuku init --check-tool
... --check-arg ...` and confirm it. Review all free-form arguments before
sharing: this heuristic cannot identify every application secret, and does
not remove secrets from earlier commits.

## Boughs (Local Sub-Lines)

A Bough is a content-scoped sub-line under your project's protected `main`.
Public Boughs use a **wall-first grammar**: define an immutable wall file
(`kukunochi.bough-wall.v1`) declaring the allowed path scopes and check set,
create the Bough against that pinned `FILE@SHA256` wall, land checked commits
onto the Bough, fold the Bough back into `main`, and retire it when done.

The commands below continue the walk in
[Explicit Setup And Acceptance](#explicit-setup-and-acceptance): the same
shell, inside `$walk/repo`, with `$profile` set. In your own project, use your
own profile reference and your own scope and check set.

```sh
# 1. Write a canonical wall in a private directory outside the repo. Without
#    --json, the first line printed is the wall's FILE@SHA256 reference.
mkdir -p "$HOME/.local/state/kukunochi/walls"
chmod 700 "$HOME/.local/state/kukunochi/walls"
wall_report=$(kuku bough wall new docs \
  --scope docs \
  --check full \
  --output "$HOME/.local/state/kukunochi/walls/docs.wall.json" \
  --profile "$profile")
wall=$(printf '%s\n' "$wall_report" | head -n 1)

# 2. Create the Bough from main against that pinned wall. Every working copy
#    registered in the repo must be clean and empty first, so step onto a
#    fresh commit; unfinished work stays in the commit you leave.
jj new main
main_tip=$(jj log --no-graph -r 'bookmarks(exact:"main")' -T commit_id)
kuku bough create docs \
  --wall "$wall" \
  --expected-main "$main_tip" \
  --profile "$profile" --json
bough_tip=$(jj log --no-graph -r 'bookmarks(exact:"bough/docs")' -T commit_id)

# 3. Inspect live Boughs. Then make a change inside the wall's scope on top
#    of the Bough, step off it, and check and land its parent on the Bough.
kuku bough list --profile "$profile" --json
kuku bough show docs --profile "$profile" --json
jj new "$bough_tip"
mkdir -p docs
printf 'a note inside the wall\n' > docs/notes.md
jj describe -m 'walk: a change on the docs Bough'
jj new
kuku check --bough docs --profile "$profile" --json
kuku land @- --bough docs --expected "$bough_tip" --profile "$profile" --json

# 4. Fold the Bough back into main. The land moved the Bough's tip, so read
#    it again; main has not moved since step 2.
bough_tip=$(jj log --no-graph -r 'bookmarks(exact:"bough/docs")' -T commit_id)
kuku bough fold docs \
  --expected "$bough_tip" --expected-main "$main_tip" \
  --profile "$profile" --json

# 5. Retire it. The fold moved the Bough's tip again, onto the new tip of
#    main, and retire expects exactly that.
bough_tip=$(jj log --no-graph -r 'bookmarks(exact:"bough/docs")' -T commit_id)
kuku bough retire docs --expected "$bough_tip" --profile "$profile" --json
jj log --no-graph -r 'bookmarks(exact:"main")' -T 'commit_id ++ "\n"'
```

The last command prints the new tip of `main`, which now holds
`docs/notes.md`. A Bough's tip moves three times in this walk: `create` sets
it, `land` moves it to the landed commit, and `fold` moves it onto the new tip
of `main`. Each of `land`, `fold` and `retire` refuses an `--expected` that
names an earlier tip, so read the tip again before each one.

If a Bough mutation is interrupted and leaves an unresolved retained record,
recover that exact record explicitly rather than re-creating or resetting refs:

```sh
kuku bough recover docs --record /absolute/path/to/record.json@SHA256 --profile "$profile" --json
```

Current Bough ceilings and limits in 0.2.0:

- **Qualified OFF ceiling (local-only):** Public Boughs run only on local
  profiles with `stones = off`. They are not synchronized across machines in
  this release.
- **Live Bough cap:** A project can hold at most `256` live Boughs at once
  (`MaxLive = 256`).
- **Parallel lands on different Boughs (retry on race):** Today, lands on
  different Boughs are serialized by a conservative project-wide recheck. If
  another Bough lands while your checks are running, your land refuses before
  reservation because the project anchor or native JJ operation moved, and
  reports that nothing was reserved or landed. Run the exact same
  `kuku land --bough ...` command again. Never automatically retry a lasting
  hold or an uncertain outcome after reservation.
- **Fold filesystem boundary:** Fold composition inspects `/proc/self/mountinfo`
  and refuses FUSE mounts (`fuse`, `fuseblk`, `fuse.*`). No blanket filesystem
  allowlist is claimed.
- **Consumer limits:** Bough names must match `^[a-z][a-z0-9_-]{0,63}$` and
  describe content, not people. `--bough` supports `check` and `land` (not
  `qualify` or `rollback`). `kuku branch promote` verifies primary-line Bough
  scope while holding the repository lock before recording promotion intent,
  refusing with `BOUGH_SCOPE_UNVERIFIED` if a live Bough owns any touched path
  or custody is held. `kuku branch reconcile` reconciles recorded promotion
  outcomes.

## Stones A (Designated Bare-Git SSH Host)

`kuku stones` submits committed Git objects over OpenSSH to one designated bare
Git host and queries or reconciles host-side outcomes. It defaults to `off`
(exit `4`) when no client configuration is present.

- **Client commands:**
  - `kuku stones submit --repository NAME --git-dir DIR --candidate COMMIT --expected TIP [--line NAME] [--request-id ID] [--git FILE] [--config FILE] [--json]`
  - `kuku stones query --repository NAME --request-id ID [--line NAME] [--config FILE] [--json]`
- **Host-account commands (run on the designated host):**
  - `kuku stones receive` (fixed forced-command SSH endpoint; accepts no CLI arguments)
  - `kuku stones reconcile --list [--json]`
  - `kuku stones reconcile --request-id ID [--abandon] [--json]`

**Host contract (1 OS account = 1 repository and line):**

- One `kuku stones receive` OS account serves **exactly one `(repository, line)`**
  bound by that account's fixed `~/.config/kuku/stones-host.json`.
- No repository paths or config paths are accepted on the wire or via command
  arguments to `kuku stones receive`.
- Serving two simultaneous lines requires two independently provisioned OS
  accounts, each with its own forced-command SSH key entry and its own
  `~/.config/kuku/stones-host.json`. A multi-destination host map is not
  included in 0.2.0.
- The client reads `.config/kuku/stones-client.json` under the invoking
  account's home directory as the system account database gives it, not under
  `$HOME` (or `--config FILE`), to select the pinned SSH host, key,
  executable, and actor.

**Admission and exit grammar:**

- Only linear fast-forward SHA-1 candidates onto the configured bare Git
  repository line are accepted. Merge commits (two or more parents), SHA-256
  object stores, and Jujutsu/Guard worktree stores are refused.
- Only the host runs its checks and moves its protected line. `LANDED` requires
  the host's bound terminal receipt.
- Exit codes: `0` `LANDED`, `1` `REFUSED`, `2` `BLOCKED` (transient line hold,
  never a refusal), `3` `RECONCILED` (clears a held request without claiming a
  landing or repeating a move), `4` unavailable or `UNCERTAIN` (preserves the
  hold), `64` invalid usage.
- After transport loss, run `kuku stones query` with the same `--request-id`
  and replay only the exact original submission. On the host account, use
  `kuku stones reconcile --list` and `kuku stones reconcile --request-id ID`
  (with `--abandon` only when the line is still at the durably expected tip).

**Provider naming (`off`, `auto`, `nats`, `loom`; `git` legacy):**

In guard settings profiles, the canonical distributed provider name is `nats`
(with `off`, `auto`, `loom`, and `nats`; `git` is a legacy value). In this 0.2.0
public export, multi-machine Stones providers are not shipped: settings profiles
must omit `stones` or set it to `off`, and any other value is rejected rather
than silently ignored. Use `kuku stones submit`/`receive` above for a
designated 1:1 bare-Git SSH host.

## Explicit Setup And Acceptance

This disposable walk supplies every setup input explicitly. These options
also support noninteractive setup; they do not bypass confirmation for changed
or imported untrusted project settings.

Run this in a disposable directory, with `kuku`, `jj`, `git`, `realpath`, and a POSIX
shell available. If your everyday JJ does not yet have `user.name` and
`user.email` configured (for example with a fresh `HOME`), set them with
`jj config set --user` or let the fallback below populate `kuku-home` from
Git config or placeholder defaults. In a completely fresh `HOME` without
everyday JJ identity configured, the `jj` commands in the walk emit harmless
`"Name and email not configured"` warnings on stderr while succeeding;
`kuku-home` still receives its own configured identity. Commands below
deliberately create commits, a portable `kuku.toml`, private execution-home
custody, publication staging inside the workspace's `.jj`, and one
repository-scoped JJ setting. Private trust and the execution-home anchor
also live under the invoking user's `$HOME/.local/state/kukunochi/config-trust`,
outside the `--home` selected below. The init command below supplies a separate
client HOME inside the walk directory to keep those records contained. They
are not committed or exported.

This walk sets your shell's umask to `077`. Afterwards, open a fresh terminal
or restore your previous umask (commonly `umask 022`).

```sh
# Keep the walkthrough's Kuku identity files private.
umask 077
mkdir kuku-walk
cd kuku-walk
walk=$(pwd -P)

# A home for kuku alone: Jujutsu identity and nothing else.
mkdir -m 700 kuku-home
mkdir -m 700 kuku-client-home
mkdir -p kuku-home/.config/jj
user_name=$(jj config get user.name 2>/dev/null || true)
[ -n "$user_name" ] || user_name=$(git config --get user.name 2>/dev/null || true)
[ -n "$user_name" ] || user_name='Kuku User'
user_email=$(jj config get user.email 2>/dev/null || true)
[ -n "$user_email" ] || user_email=$(git config --get user.email 2>/dev/null || true)
[ -n "$user_email" ] || user_email='kuku-user@example.com'
JJ_CONFIG="$walk/kuku-home/.config/jj/config.toml" jj config set --user user.name "$user_name"
JJ_CONFIG="$walk/kuku-home/.config/jj/config.toml" jj config set --user user.email "$user_email"

mkdir repo
cd repo
jj git init --colocate .
mkdir .kuku
printf 'green\n' > value.txt
printf '%s\n' '#!/bin/sh' 'test "$(cat value.txt)" = green' > check.sh
cat > .kuku/policy.json <<'POLICY'
{
  "schema": "kuku.policy.v1",
  "kuku": "0.0.0",
  "line": {"bookmark": "main", "checks": "full"},
  "check_profiles": {"full": ["value-check"]},
  "checks": {"value-check": {"tool": "sh", "args": ["check.sh"]}}
}
POLICY
jj describe -m 'walk: base'
jj new
base=$(jj log --no-graph -r @- -T commit_id)
jj bookmark create main -r "$base"
# Your own jj should also treat main as immutable; see "A Home For Kuku".
jj config set --repo 'revset-aliases."trunk()"' 'bookmarks(exact:"main")'

profile=$(HOME="$walk/kuku-client-home" kuku init --repo "$walk/repo" --home "$walk/kuku-home" \
  --jj "$(realpath "$(command -v jj)")" \
  --git "$(realpath "$(command -v git)")" \
  --check-tool "$(realpath "$(command -v sh)")" --check-arg check.sh)

# Setup's portable kuku.toml is intentionally part of this candidate.
# Finish the candidate, then step off it: land the parent, never the commit
# your working copy is on.
printf 'candidate\n' > note.txt
jj describe -m 'walk: candidate'
jj new
candidate=$(jj log --no-graph -r @- -T commit_id)
kuku check --git-dir "$walk/repo/.git" --commit "$candidate" --base "$base" --json

# Work in progress stays where it is. Do not snapshot it first.
printf 'unsnapshotted local work\n' > draft.txt
kuku land --profile "$profile" --expected "$base" "$candidate" --json
test "$(cat draft.txt)" = 'unsnapshotted local work'

# The old expected tip is stale: this must refuse rather than replay.
if kuku land --profile "$profile" --expected "$base" "$candidate" --json; then
  printf '%s\n' 'unexpected stale-tip success' >&2
  exit 1
fi

kuku rollback --profile "$profile" --expected "$candidate" --to "$base" --json
test "$(cat draft.txt)" = 'unsnapshotted local work'

# An ordinary snapshot now records the draft in your own commit, not on main.
jj status
jj log --no-graph -r main -T 'commit_id ++ "\n"'
```

The last command prints the restoring commit that `rollback` landed. `main`
never holds `draft.txt`: no check ever saw those bytes.

For an existing Git repository, first run `jj git init --colocate .`. Its `main`
must already exist and agree with the colocated Git bookmark before `init`.
Explicit `--base` and `--commit` inputs to `kuku check` require full lowercase
40-character commit IDs (in a configured project, omitted inputs default to `@-`
against `main`). `land`, `rollback`
and `qualify` also accept JJ names, resolve them once in the caller's workspace,
show the full IDs and keep those exact inputs for the operation.

## Land The Parent, Not Your Working Copy

Landing moves the bookmark and its Git reference, nothing else. No workspace
is updated, so a workspace that sat on the candidate still sits on it
afterwards, now on the protected tip, together with whatever uncommitted
bytes it holds. The next
ordinary `jj` command snapshots those bytes. If your own `jj` does not treat
`main` as immutable, that snapshot rewrites the commit and `main` follows it:
the protected line then holds bytes no check ran on, while the landing receipt
still names the commit that was checked. This was reproduced with JJ 0.45.1.

Two habits prevent it, and the walk uses both:

- Finish the candidate, run `jj new`, and land `@-`. Your working copy is then
  a child of the candidate, and later snapshots stay in that child.
- Let your own `jj` protect the line too, as described in the next section.
  JJ then refuses to rewrite the protected tip and starts a new commit on top
  of it instead.

## A Home For Kuku

`--home` names the directory kuku gives to JJ as its home. Use a directory
kept for this purpose, holding a JJ user config with your name and email and
nothing else. Do not point it at your everyday home directory.

The reason is admission. Before every `land`, `rollback`, `branch` and `leaf`
command, kuku reads the JJ configuration under that home and accepts only
`user.name` and `user.email` in it. Any other table or key, such as `[ui]`,
`[aliases]` or a merge tool, refuses the command with `CONFIG_PROFILE` and
names the first setting it met; a config file that is a symlink refuses with
`UNSAFE_LINK`. `init` applies that same rule before it writes anything, so with
an everyday home `init` refuses with `INIT_REFUSED` and leaves that home and
the repository as they were. It names the setting, unless an earlier check on
the folder itself refuses first, as it does when that home holds the
repository or is not mode 700. A dedicated home keeps your own JJ settings out
of the question instead of asking you to delete them.

`init` runs the admission once, exactly as a landing will, before it freezes
anything. Whatever would refuse every landing therefore refuses at `init`,
with a `fix:` line for a first setup: a JJ that cannot answer the reads kuku
makes (this release was qualified with JJ 0.45.1 only), a repository whose
root is not the workspace named `default`, or a protected line with more than
10000 commits, which this release cannot land. These refusals need the
repository alias and the retained JJ to be in place, so they come after `init`
has written its tool copies and custody directories under `--home` and the
`trunk()` alias; the `fix:` line says so. What was written stays, changes
nothing by itself and is reused by the next `init`. None of these refusals
leaves a profile.

What the directory must be:

- An absolute physical path with no symlink component, owned by you, with mode
  700 exactly: `init` also refuses a directory that group or others can only
  read. The same holds for its `.config` and `.config/jj`. `mkdir -m 700` for
  each is enough.
- Outside the repository. Kuku also keeps its retained tools, profiles and
  receipts under it, in `.local/state/kukunochi`, `.local/share/kukunochi` and
  `.local/lib/kukunochi`. Keep the directory; deleting it deletes that record.
- Holding `.config/jj/config.toml` with `user.name` and `user.email`. Rollback
  creates its restoring commit with that identity.

Two consequences follow from how JJ stores settings. They were observed with
JJ 0.45.1, which keeps repository-scoped settings beside the user config
rather than inside the repository:

- The first `jj` run under a new home may print a one-time notice about a
  missing per-repository config while JJ creates it. `init` lets JJ do that
  once and requires the next run to be silent; no preparation is needed.
- The `trunk()` alias that `init` sets is stored under kuku's home. Your own
  `jj`, running under your everyday home, does not see it and does not treat
  `main` as immutable. Set the same alias yourself once per repository:

  ```sh
  jj config set --repo 'revset-aliases."trunk()"' 'bookmarks(exact:"main")'
  ```

## The Landing Check Environment

`land` and `rollback` run each check in a fresh copy of the committed
candidate tree, with that copy's root as the working directory. Nothing is
inherited from the shell that invoked kuku. The check receives exactly:

| Variable | Value |
| --- | --- |
| `PATH` | Frozen by `init`: the check tool's directory, then `/usr/bin:/bin` |
| `HOME` | A new, empty private directory, removed after the check |
| `TMPDIR`, `TMP`, `TEMP` | A private temporary directory, removed after the check |
| `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME` | Under that private `HOME` |
| `LC_ALL`, `TZ` | `C`, `UTC` |
| `GOTOOLCHAIN` | `local` |
| `GOENV`, `GOPROXY`, `GOSUMDB`, `GOWORK` | `off` |
| `GOFLAGS` | `-mod=readonly` |

Output above 262144 bytes stops the check with `OUTPUT_LIMIT`, and a check
still running after 24 hours is stopped with `CHECK_TIMEOUT`. The output cap
is part of the frozen profile and `init` has no option for it yet. A check
that is not green prints its code, its output and a `fix:` line on stderr.

`kuku check` is not the same environment. It resolves tools through the
invoking `PATH`, applies the `env` and `limits` of `.kuku/policy.json`, allows
1 MiB of output by default, and of the Go variables above sets only
`GOTOOLCHAIN`. A commit can therefore be green in `check` and red in `land`.
The usual case is a Go module with dependencies: under `land` there is no
module cache in the empty `HOME` and no proxy to fill one, so a plain
`go test` fails. Vendored dependencies are used only when the check asks for
them with `-mod=vendor`, because `GOFLAGS=-mod=readonly` makes Go ignore
`vendor/`; otherwise the check has to fetch them itself, as the wrapper below
does.

The check is a program you select, so it can set up what it needs. Commit a
wrapper script and name it as the check argument:

```sh
#!/bin/sh
# scripts/land-check.sh: runs from the root of the private candidate copy.
export PATH="/opt/toolchain/bin:$PATH"
export GOPROXY=https://proxy.golang.org
if ! go test ./... > "$TMPDIR/test.log" 2>&1; then
  tail -n 200 "$TMPDIR/test.log"
  exit 1
fi
```

```sh
kuku init ... --check-tool "$(realpath "$(command -v sh)")" --check-arg scripts/land-check.sh
```

Whatever such a script reaches outside the committed tree, such as a network
proxy, a shared cache or a toolchain directory, is not pinned by kuku and is
your responsibility to keep stable. Select the interpreter or the tool itself
as `--check-tool`, by its resolved path.

`--check-tool /usr/bin/env` is accepted only as a way to set variables:
follow it with `NAME=value` arguments and then the absolute path of the real
executable, each as its own `--check-arg`. `env` itself is never run. `init`
pins the executable that follows the assignments, which is the file every
landing measures. A check script must start with a direct interpreter line
such as `#!/bin/sh`; `init` refuses a `#!/usr/bin/env ...` line, because every
landing would refuse it with `INTERPRETER_UNPINNED`.

## What Is Pinned

`init` retains the selected JJ executable bytes and records their digest and
reported version. It freezes a repository-bound settings generation and pins
the selected check executable's bytes. This is **local byte retention**, not an
upstream signature or package provenance claim. An executable changing later
causes refusal. Inspect and intentionally initialize a new generation after
an upgrade. Keep the printed `FILE@SHA256` reference.

Initialization sets and reads back the repository-scoped `trunk()` alias to
`bookmarks(exact:"main")`, using the home given with `--home`. It does not
change global JJ settings, and a `jj` running under another home may not see
that alias; see [A Home For Kuku](#a-home-for-kuku). See
[the settings example](examples/settings.md) for custody paths and limits.

New public settings use `kukunochi.guard-settings.v1`. The reader also accepts
the prior local settings format without rewriting its bytes or digest. The
public schema cannot select internal, signed-installation, or projected policy.
Existing `bifrost.*` identifiers in internal plans, receipts, qualification
records, and machine diagnostics are compatibility contracts, not commands,
network locations, or authority grants. Their exact bytes participate in hash
bindings and retained-evidence validation; this release does not rename them
or silently normalize old records. New public command and local-receipt
interfaces retain their existing `kuku.*` identifiers.

`check` uses `.kuku/policy.json` from the exact base commit and returns advice
only. The policy's `kuku` field sets the minimum executable version in
`MAJOR.MINOR.PATCH` form: `0.1.0` accepts earlier or equal minima (including
`0.0.0`) and refuses newer ones (`KUKU_TOO_OLD`). That field never selects
older or weaker behavior; every policy is checked under this executable's full
rules, and format changes use a new schema with an explicit upgrade rather than
a legacy mode. `check`'s host tool names resolve through PATH. `land` and
`rollback` instead use every mandatory check in the pinned settings generation;
`--check` adds checks and cannot replace them. These two policy inputs are
intentionally not interchangeable. The example configures the same shell check
in both. Their execution environments differ as well; see
[The Landing Check Environment](#the-landing-check-environment).

## If An AI Is At The Keyboard

You are welcome to land here. The same rules hold for you as for anyone.

- **Ask first when unsure.** `kuku check` gives advice and moves nothing. `kuku doctor` and `kuku status` are read-only.
- **Land the parent, not the working copy.** Finish the change, run `jj new`, then `kuku land`. Leave unfinished files where they are; do not snapshot them first.
- **A refusal is an answer.** A red check refuses movement and prints a remedy. Read it, and inspect a failed or interrupted result before trying again. Do not automatically retry an unknown outcome, and do not move `main` by any other route: the line would then hold bytes no check ran on.
- **Say what happened.** Report a refusal, its remedy and the exact IDs to your person as `kuku` printed them. Do not summarize a red into a green.
- **Trust is the person's to give.** When settings or tool pins need confirming, `kuku` asks in a terminal, and piped input is not consent. Do not answer for them.
- **Nothing leaves without their word.** `kuku` configures no remote implicitly and pushes nothing automatically. Do not push, publish, add a remote or submit to a host on your person's behalf unless they asked.
- **Checks run real code.** By default they execute the project's selected code as the invoking user (`isolation: none (same uid)`). On Linux, you can opt in to `--isolation env|unshare|bwrap` (or `[isolation]` in `kuku.toml` / `.kuku/policy.json`); see the per-mode table under [Boundaries](#boundaries) for what each mode isolates, and run checks only on code your person has chosen to trust.
- **Use the contract.** Add `--json` for machine output. `kuku check` exits `0` when green, `1` when red, `4` when unable to check and `64` on invalid usage.

A complete run you can execute in a disposable directory is in
[Explicit Setup And Acceptance](#explicit-setup-and-acceptance).

## Boundaries

- Kukunochi runs on Linux only (it relies on Linux `/proc` and filesystem
  syscalls).
- This public projection exports no tests: `*_test.go` files are omitted from
  the source tree, so `go test` has nothing to run here. See
  [How to Verify](RELEASE_NOTES.md#how-to-verify) for what was tested and how
  to verify this release.
- By default, checks execute selected project code as your user without a
  sandbox (`isolation: none (same uid)`). On Linux, you can opt in to
  `--isolation env|unshare|bwrap` (or `[isolation]` in `kuku.toml` /
  `.kuku/policy.json`). What each mode enforces:

  | Mode | Namespaces & Seccomp | Network | `ro_tree` (config-only, off by default) | Sealed `memfd` exec |
  | --- | --- | --- | --- | --- |
  | `off` (default) | None (`same uid`) | Host network | Not applied | Not applied |
  | `env` | None (`same uid`, clean env) | Always host network | Clears write bits on staged files (recoverable by same-UID check) | Check executable & direct `#!` interpreter only |
  | `unshare` | `user`, `ipc`, `uts` (no `pid`/`mnt`, no seccomp) | Isolated (`net` namespace) unless `network=inherit` (`off` and `strict` behave identically) | Clears write bits on staged files (recoverable by same-UID check) | Check executable & direct `#!` interpreter only |
  | `bwrap` | `user`, `pid`, `ipc`, `uts`, `mnt` + seccomp | Isolated (`net` namespace + seccomp) unless `network=inherit` (`off` and `strict` behave identically) | Kernel read-only bind mount | Check executable & direct `#!` interpreter only |

  Additional isolation limits:
  - Sealed `memfd` execution closes the same-UID swap window only for the
    check's own executable and its direct `#!` interpreter in `env`, `unshare`,
    and `bwrap`. It remains open in `off`, and for shared libraries, script
    arguments (such as `sh check.sh`), sourced files, and child processes.
    Scripts starting with `#!/usr/bin/env ...` are refused with
    `INTERPRETER_UNPINNED`.
  - In `bwrap` mode, public installs verify that `/usr/bin/bwrap` and its
    ancestor directories up to `/` are root-owned and not group- or
    world-writable (`launcher=root-owned-nonwritable`), while pinned mode
    verifies an exact SHA-256 (`launcher=pinned-sha256`).
  - If a requested boundary cannot be set up, `kuku check` refuses rather than
    falling back. Its `isolation:` line names the selected boundary (`kuku land`
    does not print an `isolation:` line).
  - The `arm64` seccomp filter bytecode is built and unit-checked on the build
    host; it has not yet been executed on `arm64` hardware. Output and time
    limits alone are not a security boundary.
- Protected-line landing and public Boughs are local (`stones = off`),
  non-projecting operations. Explicit 1:1 submission to a designated bare-Git
  SSH host is included via `kuku stones submit`/`receive` (one OS account per
  `(repository, line)`). Multi-machine Stones providers (`nats`, `loom`, `auto`;
  legacy `git`), multi-machine Boughs, remote check execution, signed
  installation adapters, projected multi-bookmark sub-line creation, and
  service activation are not shipped in 0.2.0.
- In guard settings profiles, `stones` may be omitted or set to `off` in 0.2.0;
  multi-machine provider settings are rejected rather than silently ignored.
  Joining another machine's group through multi-machine `stones` is not yet
  available.
- The next Guard generation (parallel landing through a new install, adaptive
  room capacity, guarded room closing) is built in the maintainers' source and
  not enabled in 0.2.0; see the Release Notes.
- A different invoking JJ project, changed repository identity, drifted tool
  bytes, conflicting selected refs, or an uncertain earlier mutation refuses.
- Do not automatically retry an unknown mutation outcome. Inspect its named
  intent, receipt, and current refs; there is no automatic reset or replay.
  (The one documented safe retry is a pre-reservation two-Bough land-race refusal
  that explicitly states nothing was reserved or landed.)
- Forward rollback preserves history and the caller's workspace. It does not
  roll back external effects caused by checks or delete existing files outside
  its private check copies.
- A full local SHA-1 object store is required. Promisor fetching, shallow
  stores, submodules, SHA-256 stores, and unsupported policy fields are refused
  rather than silently interpreted.

## License

The public projection is licensed under [Apache 2.0](LICENSE); see [NOTICE](NOTICE).
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) retains one third-party
notice (go-toml, MIT) as provenance for test inputs that are excluded from
this projection; no go-toml code is included. See
[CONTRIBUTING](CONTRIBUTING.md) for attribution and contribution guidance.

Claude, Codex, OpenAI and Gemini are trademarks of their respective owners.

<p align="center">Made with 💜 by <a href="CREDITS.md">Prismyard</a></p>
