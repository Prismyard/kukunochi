<div align="center">

# kukunochi · 久久能智

**What lands on trunk lasts.** 🌳

A fail-closed local CI/CD gate for colocated Jujutsu/Git repositories.<br>
Like a protected branch, with the required checks running on your own machine.

![release 0.4.0](https://img.shields.io/badge/release-0.4.0-c23a2c?labelColor=1c2220)
![license Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-2e5c4f?labelColor=1c2220)
![linux amd64 and arm64](https://img.shields.io/badge/linux-amd64_%C2%B7_arm64-2e5c4f?labelColor=1c2220)
![macOS arm64 and amd64](https://img.shields.io/badge/macOS-arm64_%C2%B7_amd64-2e5c4f?labelColor=1c2220)
![jj 0.45.1 qualified](https://img.shields.io/badge/jj-0.45.1_qualified-2e5c4f?labelColor=1c2220)

**[Install](#install)** &nbsp;·&nbsp; **[Set up and land](#set-up-and-land)** &nbsp;·&nbsp; **[Try it in a throwaway folder](#explicit-setup-and-acceptance)** &nbsp;·&nbsp; **[Release notes](RELEASE_NOTES.md)** &nbsp;·&nbsp; **[AI at the keyboard](#if-an-ai-is-at-the-keyboard)**

<sub>Kukunochi (久久能智) is the tree kami named in the Kojiki; the command is <code>kuku</code>. Made by the Prismyard family: see <a href="CREDITS.md">CREDITS</a>.</sub>

</div>

`kuku` checks committed trees in clean private copies and advances protected `main` (plus its colocated Git projection) only when every pinned check is green. Original workspaces and uncommitted files stay untouched, and `kuku rollback` restores an earlier green tree via a checked forward descendant rather than rewriting history. It also includes local content-scoped sub-lines (`kuku bough`) and explicit 1:1 submission to a designated bare-Git SSH host (`kuku stones`).

> [!NOTE]
> **0.4.0:** New and opt-in: [worksets](#worksets) (`kuku workset`, formerly `kuku branch`) and [portable receipts](#portable-receipts) (`kuku receipt export|verify`). In a `kuku init` project whose `main` has no `.kuku/policy.json`, `kuku check` now runs your local check instead of stopping with exit `4`. The [dedicated check user](#dedicated-check-user-not-available-yet) is not available yet: kuku refuses the setting. Kukunochi runs on macOS; see [Kukunochi on macOS](#kukunochi-on-macos) for what has been run there and what differs.
>
> **0.3.0:** Everything in 0.2.0, plus: landing requires the committed check list, setup refuses rustup dispatchers in place of concrete tools, `--compare-check` compares the inputs behind two green results, `kuku doctor` explains storage failures, a signed-checksum first-install path, and `kuku next attest|verify|compare` for unsigned build statements offline.
>
> **0.2.0:** Local protected-line landing, local Boughs (`stones = off`), explicit 1:1 SSH submission to a designated bare-Git host (`kuku stones submit`/`receive`), opt-in Linux check isolation (`--isolation env|unshare|bwrap`), opt-in `PATH` shims (`kuku shim`), pre-publish secret/leak checks (`kuku scan`), and offline Ed25519 release verification (`kuku verify-release`). Nothing here configures a remote implicitly, pushes automatically, installs a background service, or grants authority to another installation. Multi-machine Stones providers, multi-machine Boughs, and projected multi-line bookmark creation are not shipped in 0.2.0; [RELEASE_NOTES](RELEASE_NOTES.md#changed) names the deferred slices. The trust root and custody model they will rest on ships as a document: [TRUST_ROOT](TRUST_ROOT.md).

## Changes in 0.3.0

Before upgrading, check that the machine can run every check committed in
the base policy. A shorter local list cannot replace the project list.
For Rust, point setup at the concrete installed executable. A rustup proxy
can select another compiler even when the proxy file stays unchanged.

Run `kuku help exits` for exit codes by command. Nested help such as
`kuku help next verify` describes one operation.

You can inspect Rust without a project or a profile. This command hashes
the local `/usr/bin/cargo` proxy and the concrete toolchain's `bin`, `lib`
and `libexec` trees. It does not launch Cargo or Rust.

```sh
kuku doctor --cargo-root /absolute/path/to/concrete-toolchain --json
```

Omit `--json` for text. To compare against trusted SHA-256 digests, add
both `--proxy-sha256 HEX` and `--closure-sha256 HEX`. This measurement
excludes registry contents, the host linker and project inputs.

When two machines disagree, copy the `TREE@SHA256` value after
`CHECK_IDENTITY` from the first machine. On the other copy, select the
same base and candidate and run:

```sh
kuku check --profile "$profile" --base "$base" --commit "$candidate" \
  --compare-check "$identity"
```

`DIFFERENT_TREE` means the copies cannot be compared. `CHECK_INPUT_DRIFT`
means the tree matches but the checks or their inputs differ. Review the
selected checks, executable pins and environment. `CHECK_INPUT_MATCH`
does not authorize a land or reuse a previous result. For storage errors,
run `kuku doctor` and inspect free space, quotas and file-size limits before
changing the candidate.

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
policy: local-profile
profile: <profile path>@<sha256>
CHECKS_PASSED: "all selected checks passed in private clean copies; advice only"
isolation: none (same uid)
tools: measured executable and direct interpreter bytes; runtime libraries and dynamically loaded code are not pinned. CHECK_IDENTITY <40-hex candidate tree>@<sha256>
local-check: CHECK_PASSED rc=0 duration=12ms
No line was moved. This report is not a qualification receipt.
```

## How It Fits Together

```text
working copy (@) ──▶ jj describe + jj new ──▶ @- (committed candidate)
                                                    │
         ┌──────────────────────────────────────────┴──────────────────────────────────────────┐
         ▼                                                                                     ▼
   kuku check (advice only)                                                             kuku land (atomic)
   base policy, --policy, or consented local profile                              clean copy + pinned tools + compare-and-swap
   exit: 0 green · 1 red · 4 unavailable                                        moves main + main@git only · undo via kuku rollback
```

| Command | Purpose |
| --- | --- |
| `kuku init` | Pin `jj` and your check command into an immutable local profile and `kuku.toml` |
| `kuku check` | Run advisory checks on `@-` (or `--bough NAME`) using base `.kuku/policy.json`, `--policy`, or the consented local profile without moving refs or writing receipts |
| `kuku land` | Run mandatory checks in a clean copy and advance `main` (or `--bough NAME`) via compare-and-swap |
| `kuku bough` | Manage local content-scoped Boughs (`wall new`, `create`, `list`, `show`, `fold`, `retire`, `recover`) |
| `kuku stones` | Submit to, query, reconcile, or receive on a designated 1:1 bare-Git SSH host (`submit`, `query`, `reconcile`, `receive`) |
| `kuku rollback --to REV` | Check and land a new descendant restoring an earlier green tree |
| `kuku shim` | Install or inspect the opt-in `PATH` shim for `jj` and `git` (`install`, `print-dir`, `status`, `exec`); on public installs, allows everyday `jj describe`/`jj new`/reads while refusing protected-line moves, oplog rewrites, pushes, Git ref moves, chained `-C`, and ambient `GIT_DIR`/`GIT_WORK_TREE` |
| `kuku scan` | Run pre-publish secret and leak checks across up to five switchable external scanner adapters (`--detect`, `--init-config`, presets, default-on human review) |
| `kuku verify-release` | Offline verification of `SHA256SUMS.sig.json` (`Ed25519-signed; post-quantum (ML-DSA) hybrid planned`) and every file listed in `SHA256SUMS` |
| `kuku doctor` / `kuku status` | Inspect a profile and its tip with `--profile`. Use `doctor --cargo-root DIR` separately to measure Rust |
| `kuku next` | [Inspect saved queues, replay trials and compare unsigned build evidence](#kuku-next--offline-queue-experiments) offline |
| `kuku workset` | Group exact commits, compose them onto `main` or a Bough, and promote the result through the landing checks (`list`, `create`, `collect`, `drop`, `replace`, `compose`, `show`, `promote`, `close`, `reconcile`); `kuku branch` is the old name. See [Worksets](#worksets) |
| `kuku receipt` | Export a local receipt as a path-free JSON file and verify it offline (`export`, `verify`). See [Portable Receipts](#portable-receipts) |
| `kuku check-user` | Not available yet: audit a dedicated Linux check account and print systemd units (`audit`, `render-units`). No kuku command runs checks as that account yet, so the setting is refused. See [Dedicated check user](#dedicated-check-user-not-available-yet) |
| `kuku help` | Show command and subcommand usage or look up exit codes with `kuku help exits` |

For deterministic landing checks with committed or explicitly pinned inputs,
`kuku init --green-reuse` enables exact content-key green reuse. A reused result
references the original green receipt by digest; admission of the new landing
still runs. See [settings](examples/settings.md#exact-green-reuse) for the key,
configuration and mutable-input limits. The advice-only `check` command remains
fresh and never substitutes for landing evidence.

## Install

### Verify the release before you run it

Put every file attached to the release in a new private directory. The
verifier reads every listed file, including the binaries for other systems.
Run the following commands from that directory.

Set `KUKU_VERIFIER` to the absolute path of a **trusted** copy of Kuku with
`verify-release`. For a first install, build that verifier from a source
checkout you trust, as the next section shows. Keep it separate from the
download. Set `KUKU_PUBLIC_KEY` to the publisher's Ed25519 public key. It has
been the same since 0.2.0:

```text
key ID      fe0b369d651dd064
public key  f5f464ce893ab1ea54fbb709104a97dce2eda770eeec41bb331eb13d6120da40
```

Take it from this page or the [release notes](RELEASE_NOTES.md), not from the
download: a key or a tag read from the downloaded signature would let the
download choose its own identity. Set `KUKU_RELEASE_TAG` to the exact tag you
want to install, such as `v0.4.0`.

This example is for a fresh install. If you already have a binary or a
BUILDINFO companion in the destination, it stops so you can keep the pair
together for rollback.

```sh
(
  set -eu
  : "${KUKU_VERIFIER:?set the path to your trusted verifier}"
  case "$KUKU_VERIFIER" in /*) ;; *) exit 1 ;; esac
  : "${KUKU_PUBLIC_KEY:?set the trusted publisher public key}"
  : "${KUKU_RELEASE_TAG:?set the expected release tag}"
  "$KUKU_VERIFIER" verify-release --dir "$PWD" \
    --pubkey "$KUKU_PUBLIC_KEY" --tag "$KUKU_RELEASE_TAG"
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) file=kuku-linux-amd64 ;;
    Linux-aarch64|Linux-arm64) file=kuku-linux-arm64 ;;
    Darwin-arm64) file=kuku-darwin-arm64 ;;
    Darwin-x86_64) file=kuku-darwin-amd64 ;;
    *) echo 'No matching binary' >&2; exit 1 ;;
  esac
  if command -v sha256sum >/dev/null; then
    sum=$(sha256sum < "$file")
  else
    sum=$(shasum -a 256 < "$file")
  fi
  grep -Fqx "${sum%% *}  $file" SHA256SUMS
  dest="$HOME/.local/bin/kuku"
  for existing in "$dest" "$dest.BUILDINFO.json"; do
    if [ -e "$existing" ] || [ -L "$existing" ]; then
      echo "Keep the existing installation safe: $existing" >&2
      exit 1
    fi
  done
  mkdir -p "${dest%/*}"
  install -m 755 "$file" "$dest"
  cmp "$file" "$dest"
  "$dest" version
)
```

After success, run `export PATH="$HOME/.local/bin:$PATH"` and check
`command -v kuku`. Unrelated PyPI and npm packages also provide this command.
For a packaged 0.4.0 binary, `kuku version` prints `kuku 0.4.0`, the public
source commit and the binary SHA-256. Check the digest against the signed
list. A binary-only install has no adjacent `kuku.BUILDINFO.json`.
A supplied landing receipt reference identifies a record. Checking that
record requires the original evidence.

### Build a local verifier from trusted source

From the root of a trusted public source tree, with Go 1.27.1 or newer
already available, build a development copy in a fresh directory. This
works on Linux and macOS. The source carries its one dependency,
golang.org/x/sys/unix (used only on macOS), in `vendor/`, so the build
needs no network.

```sh
verifier_dir=$(mktemp -d)
GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0 \
  go build -trimpath -buildvcs=false -mod=vendor -o "$verifier_dir/kuku" ./cmd/kuku
export KUKU_VERIFIER="$verifier_dir/kuku"
"$KUKU_VERIFIER" version
```

A local build reports `development build`. Its version number alone does
not identify a published binary. You can also use this local copy directly.

### Reproduce the published 0.4.0 binaries

Use the **0.4.0 public source** in an unmodified checkout on Linux x86_64.
Later development sources produce different bytes. Set `GO_RELEASE` to the
absolute Go 1.27.4 executable and `KUKU_PUBLIC_COMMIT` to the full 40-character
commit ID of the public release tag from your trusted record. The commands
check the checkout, then build all four binaries offline.

```sh
(
  set -eu
  : "${GO_RELEASE:?set the path to Go 1.27.4}"
  : "${KUKU_PUBLIC_COMMIT:?set the expected public source commit}"
  public_source_commit=$(git rev-parse --verify HEAD)
  test "$public_source_commit" = "$KUKU_PUBLIC_COMMIT"
  status=$(git status --porcelain)
  test -z "$status"
  test "$(GOTOOLCHAIN=local "$GO_RELEASE" version)" = 'go version go1.27.4 linux/amd64'
  work=$(mktemp -d)
  mkdir "$work/cache" "$work/modcache" "$work/gopath" "$work/dist"
  for target in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
    env -i PATH=/usr/bin:/bin HOME=/ LC_ALL=C TZ=UTC \
      GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOFLAGS= \
      CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0 \
      GOOS="${target%-*}" GOARCH="${target#*-}" \
      GOCACHE="$work/cache" GOMODCACHE="$work/modcache" GOPATH="$work/gopath" \
      "$GO_RELEASE" build -trimpath -buildvcs=false -mod=vendor \
      -ldflags "-s -w -X main.version=0.4.0 -X main.buildChannel=release -X main.publicSourceCommit=$public_source_commit" \
      -o "$work/dist/kuku-$target" ./cmd/kuku
  done
  cd "$work/dist"
  sha256sum kuku-*
)
```

Compare the four digests with the authenticated `SHA256SUMS`. A cross-build
checks compilation only. Running a binary needs its own system.
The one dependency is in `vendor/`. These binaries omit
symbols and DWARF data. `go version -m` still shows build settings.
Omit `-s -w` for debugging and expect a different digest.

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
# `main` must exist before `kuku init`. If it does not, put it on your last finished change:
#   jj bookmark create main -r @-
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
to `@-` against `main`; uses `.kuku/policy.json` on `main` when present,
`--policy FILE@SHA256` for bootstrap, or the consented local profile created by
`kuku init` when `main` has no `.kuku/policy.json`):

```sh
kuku check
```

Example output:

```text
kuku check: GREEN (advice only)
commit: <40-hex candidate commit>
base:   <40-hex main commit>
policy: local-profile
profile: <profile path>@<sha256>
CHECKS_PASSED: "all selected checks passed in private clean copies; advice only"
isolation: none (same uid)
tools: measured executable and direct interpreter bytes; runtime libraries and dynamically loaded code are not pinned. CHECK_IDENTITY <40-hex candidate tree>@<sha256>
local-check: CHECK_PASSED rc=0 duration=12ms
No line was moved. This report is not a qualification receipt.
```

`check` exits `0` when green, `1` when red, `4` when unable to check, and `64`
on invalid usage (add `--json` for machine output). Policy precedence is:
1. Committed `.kuku/policy.json` on the base always governs (`policy: base`);
   `--policy` is refused if the base already has one.
2. Explicit `--policy FILE@SHA256` governs when the base has no policy
   (`policy: explicit-bootstrap`).
3. An inferred project setup or explicit `--profile` uses the consented local
   profile's check command (`policy: local-profile`), matching `kuku land`'s
   frozen `PATH`, Go-offline environment defaults, tool/interpreter pins,
   isolation boundary, output cap, and 24-hour timeout. Before 0.4.0 this case
   stopped with exit `4` (`POLICY_ON_LINE`). A script that read exit `4` as "no
   policy yet" now gets `0` (green) or `1` (red), and `4` only when a check
   cannot be completed (for example `OUTPUT_LIMIT` or `TOOL_PIN_MISMATCH`).

Passing all three of `--git-dir`, `--base` and `--commit` without `--profile`
never loads local settings. If any of them is left out, `check` fills it in
from the project and loads its local settings. A `check_user` setting makes
`check` and `land` refuse; see
[Dedicated check user](#dedicated-check-user-not-available-yet).
A passing `check` is advice only and never replaces `kuku land`.
Outside a configured project (or to override defaults), supply full lowercase
40-character commit IDs explicitly with `--git-dir`, `--base`, and `--commit` as
shown in [Explicit Setup And Acceptance](#explicit-setup-and-acceptance) below
(which also includes a minimal `.kuku/policy.json`).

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

Project diagnostics with `doctor` and `status` require the explicit profile. `status`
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

## Portable Receipts

`kuku land`, `kuku rollback`, `kuku qualify` and a trunk `kuku workset promote`
print the receipt they wrote as `Receipt: FILE@SHA256`. `kuku receipt export`
turns a local land, rollback or qualify receipt, a Bough land record, or a Bough
fold receipt (`<receipt-root>/trunk-generation-native-<sha256>.terminal.json`;
the `record=` that `kuku bough fold` prints is refused) into a JSON file with
no local paths: an in-toto Statement v1 carrying
`kuku.portable-receipt.v1`. It names the candidate commit and tree, the line,
the operation and the checks run, and, when the source recorded them, the
policy that governed and the tool pins. A Bough fold receipt records neither
(`policy_status: not_recorded`, empty `tool_pins`).
`kuku receipt verify` checks that file offline, without the repository. Both
are opt-in.

```sh
kuku receipt export --terminal "$receipt" --out land.portable.json
kuku receipt verify --file land.portable.json \
  --candidate "$candidate" --line main --expected-state LANDED
```

`$receipt` is the printed `FILE@SHA256`, without the single quotes kuku may
print around it; a wrong digest refuses. A failed
expectation or an edited file exits `1` with a named code.

- Version 1 is unsigned and claims no SLSA level. Its digest catches careless
  edits. It does not prove who made the file.
- Local receipts live in
  `<kuku-home>/.local/state/kukunochi/<project-key>/receipts` as
  `*.terminal.json`; `kuku help receipt` lists every kind.
- `policy_source` says which policy governed. When it is `committed`,
  `policy_sha256` is the digest of the committed `.kuku/policy.json` and the
  checks carry their committed names, so `--policy-sha256` takes the digest a
  reader can compute from the repository. When it is `local-profile`, the
  digest is of your local profile file, or for a Bough land of the profile's
  `qualification` section, and only you can reproduce it.
- No receipt kuku writes records omitted checks, so `--forbid-omitted` always
  fails. Only a Bough fold receipt records members; on any other receipt
  `--require-member` fails.
- `--out` overwrites an existing file without asking.

## Kuku Next · offline queue experiments

Use `kuku next` to investigate a queue copy or compare build evidence. These
commands read explicit local inputs and print to standard output. They leave
refs, rooms, checks, approvals and receipts alone. The example uses invented
IDs. It needs no repository, account, service or profile.

```sh
kuku next example > queue.json
kuku next explain --input queue.json
kuku next stack --input queue.json
kuku next simulate --input queue.json --widths 1,2,4
kuku next isolate --input queue.json --json > request.json
```

Start with the formatter failure. Preview depends on the formatter, while the
manual can proceed independently. The parser and formatter touch overlapping
lines. In the simulation, compare how long the manual waits and how much
speculative work is discarded. Change the formatter's state to GREEN and its
failed requirement to SATISFIED in a copy called `revised.json`. Run
`kuku next stack --input revised.json --before queue.json` to see which evidence
changed. Editing an example never qualifies real work.

### Saved queue and requirements

```sh
kuku next explain --queue "$QUEUE_COPY"
kuku next explain --queue "$QUEUE_COPY" --last 10
kuku next explain --queue "$QUEUE_COPY" --train "$TICKET" --plan "$PLAN" --qualification "$RESULT" --json
kuku next capture --queue "$QUEUE_COPY" --last 2 --plans "$PLANS" --qualifications "$RESULTS" > observed.json
```

These inputs come from a compatible native train producer. The public CLI
consumes copies and can produce sample snapshots. It cannot create the native
queue from a snapshot. For a first run, use the example above.

Point the shell variables at absolute paths in a private, offline copy. Keep
the native ownership and modes. A typical layout looks like this.

```text
queue/                         0700   QUEUE_COPY
  .queue.lock                  0600   retained with the copy
  train-<ticket>-00000001.json 0444   single-link revision
  train-<ticket>-00000002.json 0444
plans/                         0700   PLANS
  <plan-sha256>.json           0444   PLAN selects one file
results/                       0700   RESULTS
  <qualification-sha256>.json  0444   RESULT selects one file
```

Keep the entire copy intact, including its lock. Both commands check the
supplied queue before selecting whole tickets. Use `--last N` for up to N
tickets with the highest sequence numbers or `--train ID` for one exact
32-digit lowercase hexadecimal ticket. Omit both to request the whole copy.
The report limit is 512 tickets for `explain` and 64 for `capture`. A selector
does not raise the 4,096-revision limit on the supplied queue.

A selected view records the supplied and selected counts and sequence
bounds. Historical holds outside the selection appear in `outside_holds`
and still block work. Other findings describe the selected tickets only.
The selection cannot establish that the rest of the queue is ready.
If a capture needs an earlier ticket, increase `--last` to include the full
predecessor chain. Use `explain` to inspect a ticket on its own.

A plan selects a unique latest revision by digest. Its `saved_checks` fields describe that train's expected
trunk, physical base, operation and profile. A supplied qualification must
also match the plan, candidate, tree, train scope, caller, room and policy.
The report compares required checks with recorded results and output
digests. It does not open the original outputs. A recorded RED alone
identifies no failed check. A recorded failure with output evidence takes
priority even in a deliberate RED run. A GREEN item with no applicable
requirements still needs review. A historical HOLD remains visible even
after a LANDED revision. Resolve the original effect with its operator.

`capture` requires contiguous supplied sequence numbers, each beginning
with revision 1 in QUALIFYING. The supplied range may start above sequence
1. Neither end proves the absence of omitted rows. All trains must share
the repository, physical base, profile and toolchain. Each snapshot `id` is
the 32-hex ticket. The 40-hex `head` is the composed candidate.
`depends_on` names predecessor tickets when the plans and qualifications
agree. The first plan supplies the snapshot operation. Use `explain` on
individual plans for their own operations. A saved match cannot prove
freshness or authorize reuse.

Paths are omitted by default. Add `--include-paths` only for local use.
A shared path without hunk evidence remains uncertain. If capture refuses a
mixed or incomplete range, inspect the original revisions with `explain`.

### Editing and comparing snapshots

The output of `example` is a complete `kuku.next.snapshot.v1` document. Keep
ordered items, exact lowercase hexadecimal hashes, a 40-digit base, a 128-digit
operation and 64-digit profile and toolchain digests. Each item requires an
ID, head, tree, plan digest, positive revision, state and millisecond cost.
Optional evidence includes qualification and history digests. Use GREEN,
RED, HOLD, STALE, CANCELLED or UNAVAILABLE. Requirement states are SATISFIED,
FAILED, MISSING, CONFLICT and NOT_APPLICABLE. A check digest describes the
check. An evidence digest names the recorded output. `output_truncated`
flags a bounded record. Capture retains `queue_sequence` and the ordered
`queue_states`. Requeueing keeps an earlier RED, represents an earlier
REFUSED as UNAVAILABLE and marks a displaced GREEN as STALE. It cannot
clear an earlier HOLD. Capture may also report
`execution_mode` (fresh or reused), `source_qualification_sha256` for reuse,
`reported_duration_ms` and `deliberate_red`. A reused result carries its
origin's reported interval. Capture leaves its modeling `cost_ms` at zero
and does not validate the origin. For any zero cost, supply a positive
estimate in a separate copy before simulating or requesting trials.

### Forecasting a stack

`parents` records observed ancestry. `depends_on` declares prerequisites.
Both refer to IDs in the input. A missing ID stops the preview. Stack shows
cycles and out-of-order links without reordering the supplied items.

- `descendants` follows parent links only.
- `dependents` follows requirements only.
- `affected` also includes mixed chains. If B descends from A and C requires
  B, moving A can affect C even though C declares no direct dependency on A.

File contacts never create graph edges. Use one change per inclusive edit
range in a common coordinate system. Omit both bounds for unknown ranges.
Kinds are edit, add, delete, binary, touch and rename. A rename needs a
relative `from` path as well as `path`. The preview checks both ends.

Read `pairs` in the JSON report for the path evidence and contact counts
of every pair. CONTACT covers shared and file-versus-descendant paths.
An observed intersection of edit ranges counts as OVERLAP even when other
changes are uncertain. Whole-path operations and missing ranges alone give
UNCERTAIN. Only fully separated, known edit ranges give DISJOINT.
NO_SHARED_PATH means the supplied lists have no matching paths.
MISSING_CHANGES means at least one list is unavailable.

**Semantic compatibility remains UNKNOWN in all three cases.** A change
to a source file can break a digest assertion in a release test on another
path. The preview flags common policy and release inputs but cannot discover
every such connection. Run the checks for the proposed composition.

Compare operations as well as tips to see when a base moved away and
returned. A repeated tip under a different operation signals a change of
context. The movement report distinguishes changes to queue observations
and execution evidence from edits to cost estimates.

### Recording a failure investigation

`isolate` replays a transcript and prints at most one next request. Start
with the original recorded composition result. Splitting requires a failure
that repeats on the same tree. Carry forward the complete transcript, append
one result per request, and pass it back with `--trials trials.json`. Use the
exact `report.next.trial_sha256`, full composed tree and a fresh SHA-256 of
each result record. Replace the placeholders below before use.

```json
{
  "schema": "kuku.next.trials.v1",
  "results": [
    {
      "trial_sha256": "<64 hex from next request>",
      "tree": "<40 hex of composed tree>",
      "outcome": "FAIL",
      "cost_ms": 9000,
      "evidence_sha256": "<64 hex of the result record>"
    }
  ]
}
```

```sh
kuku next isolate --input queue.json --trials trials.json --max-trials 16 --budget-ms 600000
```

The trial ID binds the snapshot, preceding results, parent, purpose, ordered
members and estimate. Run each experiment separately in a disposable copy
against the same base, checks and tools. Enforce elapsed time externally.
For a single original item the first result must match its snapshot tree.
For a multi-item root the caller declares the composed tree.

The defaults are 16 trials and 600000 ms. The limits are 128 trials and
86400000 ms. Each trial keeps both kinds of prerequisites in queue order.
The planner chooses its strategy from the snapshot size.

- Through four items, `CLOSED_SPLITS` probes small groups. Shared
  prerequisites can appear on both sides. If adding prerequisites restores
  the entire group and the first part failed, the planner follows that
  failure. Even an independent item in the suffix can go untested.
- From five through 64 items, `CLOSED_PREFIX` narrows one observed failure.
  A passing prefix moves the lower bound up. A failed prefix must fail
  again on the same tree before it moves the upper bound down. Up to six
  such probes find adjacent endpoints or a failing first item. The planner
  then tries the last item of the failing prefix with just its prerequisites
  if that gives a smaller group. If that group fails twice, its prerequisites
  alone must pass when present. A failure there leaves the investigation
  inconclusive. The count fits 16 trials including repeats. Time can still
  run out. Earlier failures and unrelated branches can go untested.

Keep earlier logs intact when changing planner versions. If a requested
trial differs, start a separate transcript. A change of tree or conflicting
outcome for the same members stops replay. HOLD, UNAVAILABLE, UNSTABLE,
CANCELLED or an exhausted budget also stop further requests. The report
retains the actual cost and sets `budget_overrun` even when the last result
has a more specific stop reason.

Only `OBSERVED_PATTERNS` returns findings after the planned replay finishes.
If a strict subset failed anywhere in that replay, the larger group cannot
claim all tested subsets passed. Independently supported findings remain.
`ANY_FAIL` counts any reported failure. Two failures can have different
causes. A pass covers only the observed members. The planner cannot establish
monotonicity, minimality, a unique cause or the original train's disposition.

### Reading the simulation

Every item arrives at time zero. The width caps running workers and
outstanding prefixes. One simulated writer consumes results in queue order.
Each retry costs the same and repeats the supplied outcome, even under a
changed policy. Any HOLD freezes the line before dispatch. RED and CANCELLED
discard speculative successors. STALE, UNAVAILABLE or an unmet requirement
on GREEN stops the writer. The `cost_only_greens` array names GREEN
inputs with no requirements or only NOT_APPLICABLE labels. Their success
is a modeling assumption. They still lack applicable evidence in `explain`.
Invalidated running work consumes a worker through completion. LANDED in
this report is a simulated admission.

The serial reference runs even when width one is absent. Compare the supplied
history with two stress cases, a base moving away and back under another
operation, and a policy change. P50 and P95 use nearest rank from arrival to
modeled admission. Inspect worker cost, waste, retries and divergence from
serial decisions.

Each `delta_from_serial` subtracts width 1 for the same scenario, including
when you omit that width from the output. Negative elapsed time means an
earlier finish. Positive worker time means more compute. For example, a
run taking 85 ms instead of 95 ms and using 100 worker-ms instead of 95
reports elapsed −10 and worker +5. Percentile deltas are null without
usable greens. A decision discrepancy withholds that run's delta. These
are simulated durations. Record the source of each input cost separately.

The text view summarizes runs. With `--json` the detailed
ledger is limited to 32,768 attempts across all requested runs. Use fewer
widths or `--json --summary` to retain counts without attempt lists. The
model gives no real throughput guarantee or recommendation to enable
parallel landing.

### Comparing unsigned build evidence

Keep one recipe per build. For example, archive the exact build script and
a stable inventory of tool bytes with the builder's records. Hash the same
files when verifying. This example covers a native Go build with CGO off.

```sh
go version -m ./kuku
tools=$(go env GOTOOLDIR)
(
  set -eu
  for tool in go compile asm link; do
    file="$tools/$tool"
    if [ "$tool" = go ]; then file=$(command -v go); fi
    sum=$(sha256sum < "$file")
    printf '%s  %s\n' "${sum%% *}" "$tool"
  done
) > tools.sha256
sha256sum tools.sha256 build.sh
```

Copy the binary's GOOS/GOARCH into `platform`. Use the hash of `tools.sha256`
as `toolchain_sha256` and the hash of `build.sh` as `build_definition_sha256`.
The inventory includes names and order. Use the same order for each build.
Reading through standard input keeps absolute host paths out of the list.
Record target settings, flags and additional inputs in the build definition. Choose a public
builder label and a unique invocation label for each execution. Never put
private identifiers in these files. The recipe declares these values. The
CLI cannot infer them from the artifact or prove who ran the build.

```json
{
  "artifact_name": "kuku",
  "platform": "linux/amd64",
  "toolchain_sha256": "<64 lowercase hex>",
  "build_definition_sha256": "<64 lowercase hex>",
  "builder": "local-rebuild",
  "invocation": "build-1",
  "evidence": ["https://example.org/builds/1"]
}
```

```sh
kuku next attest --artifact ./kuku --manifest SOURCE_MANIFEST.json --recipe recipe.json > build.json
kuku next verify --statement build.json --artifact ./kuku --manifest SOURCE_MANIFEST.json --recipe recipe.json
kuku next compare --left build.json --right rebuild.json --json
```

Attest emits one unsigned in-toto Statement v1. This reader accepts a
closed Kukunochi profile with a single SHA-256 subject and predicate type
`https://github.com/prismyard/kukunochi/attestations/build/v1`. It rejects
unrecognized fields. Use a short public label such as `kuku` for
`artifact_name`. It cannot contain a slash, even when the artifact is
`dist/kuku`. Labels start with an ASCII letter or digit and allow letters,
digits and `._+-` up to 128 characters total. Builder and invocation can
also be plain HTTPS URLs. Each of up to 32 distinct evidence references is
a plain HTTPS URL or `sha256:` followed by 64 lowercase hex digits. Omit
credentials, query strings, fragments and percent escapes. No URL is fetched.

Use the original `kuku.source-export.v2` source manifest or its package form
with `release_files`. Keep the exact bytes, including whitespace and any
release rows. Recreate the statement when packaging changes the manifest.
The reader checks declared paths, mappings and digests with required entries
for the command, module and notices. Source and build inputs belong in the
source inventory. Use release rows for companions such as notes. The reader
validates the records before streaming the artifact. It cannot establish
inventory completeness, payload contents or license compliance.

Verify each statement against its own artifact, manifest and expected
recipe. Compare reads statements alone. `same_artifact_digest` checks
the subject digest. `same_build_inputs` compares only the platform, source
commit, exact manifest digest, toolchain digest and build definition digest.
The subject name, builder, invocation and ordered evidence references also
contribute to `match`. Reordering references changes the claim. Two builds
with identical binaries and inputs can differ solely by invocation and
still return exit 1. A match leaves identity, custody, source reproduction
and signatures unverified. Use the ordinary release verification process
for distribution.

### Limits and automation

Example and capture emit snapshots. Attest emits a bare statement. For other
commands, `--json` emits a `kuku.next.report.v1` envelope with `authority`
set to false. Exit 0 means the report was produced or verification matched.
Compare exits 1 on differences even if the binary digests match. Refused
inputs and verification mismatches exit 1. Unknown or repeated options exit 64.
Syntax errors precede JSON output. A refused JSON observation has a
`refusal` field in place of `report`. A detected output write failure exits
4. Discard any partial output. An unequal comparison returns a full report.
Read each report's findings before acting.

Options with values accept `--flag value` and `--flag=value`. Boolean flags
such as `--json` stand alone. Inputs must be regular files. Snapshots are bounded to 2 MiB, 64 items and
512 changes with at most 64 per item. Stack lists at most 2,048 contacts per
category and counts omissions. Queue reports accept 512 trains and 4,096
revisions. Trials accept at most 128 records, 256 KiB and a budget of one day.
Simulation widths are distinct integers from 1 through 64. The artifact cap
is 512 MiB, the manifest cap 16 MiB and each statement or recipe cap 64 KiB.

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

### Retire attached leaves with a Bough

Attach only the disposable workspaces that should close with this generation.
Use the `bough.formation_sha256` returned by `bough create --json`. Keep the
original profile and the full formation digest. Opening a leaf with
`--attach-bough` selects that Bough's completed head and excludes `--revision`.

```sh
kuku leaf open notes --purpose "docs review" --attach-bough docs --profile "$profile" --json
# After folding, use the current tip shared by main and the Bough.
kuku bough retire docs --expected "$bough_tip" --cascade "$formation_sha256" --profile "$profile" --json
```

The local OFF profile must support process observation. Each generation admits
up to 256 attachments, including retired ones. An ordinary leaf on the same
commit remains independent. Unfinished work, an active holder or uncertain
custody stops retirement. Preserve the leaf, resolve the reported condition
and check the generation and tip again. A cascade closes leaves individually.
A later hold can leave earlier leaves retired. If interrupted before the Bough
intent, repeat the same pinned command. It checks existing headstones before
continuing. After reservation use the exact retained recovery record as above.
Rolling back content does not recreate a retired workspace.

Current Bough ceilings and limits:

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
  `qualify` or `rollback`). `kuku workset promote` (old name `kuku branch promote`) verifies primary-line Bough
  scope while holding the repository lock before recording promotion intent,
  refusing with `BOUGH_SCOPE_UNVERIFIED` if a live Bough owns any touched path
  or custody is held. `kuku workset reconcile` reconciles recorded promotion
  outcomes.

## Worksets

A workset groups exact commits that should land together. `kuku workset`
copies them onto the current tip and promotes the result through the same
checks as `kuku land`. Nothing happens unless you run it. `kuku branch` is the
old name and still works.

```sh
kuku workset create feat/ab --purpose 'add a and b'
kuku workset collect feat/ab "$commit_a" "$commit_b"
main_tip=$(jj log --no-graph -r 'bookmarks(exact:"main")' -T commit_id)
kuku workset compose feat/ab --expected "$main_tip" --preview
kuku workset promote feat/ab --expected "$main_tip" --compose
kuku workset list
kuku workset close feat/ab
```

- Inside a `kuku init` project the commands find the profile themselves, so
  `--profile FILE@SHA256` is optional.
- `collect`, `compose` and `promote` take full 40-character commit IDs, not jj
  names.
- `compose` applies the members on top of `--expected` as one straight chain of
  copies, ordered by ancestry. Its `SURVIVAL` report says whether each member's
  changes reached the candidate. Members that change the same file differently
  refuse with `BRANCH_COMPOSE_CONFLICT`; `drop` or `replace` one and compose
  again.
- `--preview` composes, reports and removes its temporary commits. It runs no
  checks. The jj operation log still records the temporary commits.
- `promote` checks and lands the candidate. With `--compose` it composes first.
  With neither `--compose` nor `--commit` it reuses the saved composition if
  nothing changed (`CANDIDATE_SOURCE=reused`); otherwise it refuses and says why.
- What lands is the copies, with new commit IDs. Each copy's message gains a
  `Kuku-Compose: NAME NONCE` trailer. Your original commits stay as they are.
- Each collected member gets a `branch-member/...` bookmark. It shows in
  `jj log` and as a Git branch, so `git push --all` would publish it. `close`
  removes these bookmarks. `close` refuses an unpromoted workset with members
  unless you pass `--force`, which also removes its unused composed commits. A
  closed workset refuses changes, and its name cannot be used again.
- A trunk `promote` prints `Receipt: FILE@SHA256`, like `kuku land`, and its
  `--json` output carries it as `receipt`. Until you close the workset,
  `record.delegate.terminal_path` in `kuku workset show NAME --json` also names
  the receipt file.
- Names may use letters, digits, `/`, `.`, `-` and `_`, up to 128 characters.
  Each part between `/` starts with a letter or digit.
- Result codes and JSON still say `BRANCH_*` and `kuku.branch-result.v1`.
- Worksets have been run only on Linux, with jj 0.45.1.

To land a workset on a Bough instead of `main`, create it with `--bough NAME`
(or `--destination bough/NAME`). The destination cannot change later. `compose`
and `promote` then take the Bough's tip as `--expected`. The members are
squashed into one commit on that tip and land through normal Bough custody,
which prints `BOUGH_RECEIPT=FILE@SHA256`. `--check` is refused there, because
the wall's checks apply. `create` does not check that the Bough exists;
`promote` refuses with `BOUGH_UNKNOWN`.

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
  included yet.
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

**Provider settings**

The public build supports local operation. Settings profiles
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
| `RUSTUP_AUTO_INSTALL` | `0` |
| `GOENV`, `GOPROXY`, `GOSUMDB`, `GOWORK` | `off` |
| `GOFLAGS` | `-mod=readonly` |

Output above 262144 bytes stops the check with `OUTPUT_LIMIT`, and a check
still running after 24 hours is stopped with `CHECK_TIMEOUT`. The output cap
is part of the frozen profile and `init` has no option for it yet. A check
that is not green prints its code, its output and a `fix:` line on stderr.

In `local-profile` mode (when the base has no `.kuku/policy.json` and no
`--policy` is passed), `kuku check` matches the environment above—frozen `PATH`,
tool and interpreter pins, all five Go-offline variables, output cap, isolation
boundary, and 24-hour timeout—so `kuku land --compare-check`
reports `CHECK_INPUT_MATCH` on the same tree. By contrast, when running a
committed `.kuku/policy.json` or explicit `--policy FILE@SHA256`, `kuku check`
applies that policy's `env` and `limits` (1 MiB output cap and 300 s timeout by
default, and of the Go variables above sets only `GOTOOLCHAIN=local`; with
`--profile` it also uses the frozen `PATH` and tool pins). Under a plain
`go test` on a Go module with dependencies, `land` (and `local-profile` `check`)
have no module cache in the empty `HOME` and no proxy to fill one. Vendored
dependencies are used only when the check asks for them with `-mod=vendor`,
because `GOFLAGS=-mod=readonly` makes Go ignore `vendor/`; otherwise the check
has to fetch them itself, as the wrapper below does.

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

### Dedicated check user (not available yet)

On Linux, `kuku check-user audit --user NAME` checks, read-only, whether an
account is fit to run checks: a UID and GID apart from yours, no supplementary
groups, a nologin shell, a private `0700` home and its own sockets. It prints
`PASS` or `FAIL` with fixes. `kuku check-user render-units` prints systemd units
and install steps and writes nothing. The install steps need root.

In 0.4.0 no kuku command runs a check as that account, so kuku refuses the
setting rather than ignore it. `kuku init` refuses `--check-user NAME` and a
`[check_user]` table in `kuku.toml`. If the local profile, the base's committed
`.kuku/policy.json` or the candidate's names a `check_user`, `kuku check`,
`kuku land`, `kuku qualify`, `kuku rollback`, `kuku workset promote` and Bough
checks refuse with `CHECK_USER_UNAVAILABLE`. Two gaps remain: the trust prompt
of `kuku check` and `kuku land` accepts a `kuku.toml` with `[check_user]`, and
answering `yes` writes a profile that names it (every command then refuses
until you remove it and run `kuku init` again); and after `main` was moved
outside kuku, a recovery `kuku rollback` follows the last tip kuku landed, so a
`check_user` only in the moved tip does not stop it. The rendered units start
`RUNNER serve-check-user`, which kuku does not provide.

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

When the base has a committed `.kuku/policy.json`, `check` uses it from the
exact base commit and returns advice only. When the base has none and `--policy`
is omitted, an inferred project setup or explicit `--profile` falls back to the
consented local profile (`policy: local-profile`). Explicit `--git-dir`,
`--base`, and `--commit` without `--profile` never load local settings. The
policy's `kuku` field sets the minimum executable version in
`MAJOR.MINOR.PATCH` form: `0.1.0` accepts earlier or equal minima (including
`0.0.0`) and refuses newer ones (`KUKU_TOO_OLD`). That field never selects
older or weaker behavior; every policy is checked under this executable's full
rules, and format changes use a new schema with an explicit upgrade rather than
a legacy mode. For committed `.kuku/policy.json` or explicit `--policy` runs,
`check`'s host tool names resolve through PATH and its defaults differ from
`land`; see [The Landing Check Environment](#the-landing-check-environment).
`land` and `rollback` always use every mandatory check in the pinned settings
generation; `--check` adds checks and cannot replace them.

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

## Kukunochi on macOS

- **What has been run:** the 30-step end-to-end run (`version`, `init`,
  `check`, `land`) passes on an Apple M4 with macOS 26.7, for both builds. The
  `amd64` build ran there under translation. It has not been run on an Intel
  Mac. With the 0.4.0 binaries it passes there again, for both builds.
  Worksets and receipts have been run only on Linux. `kuku bough`, `kuku stones`,
  `kuku shim`, `kuku workset` and `kuku receipt` have not been tried on macOS
  yet. `kuku check-user audit` works only on Linux.
- **Git:** `/usr/bin/git` on macOS is a launcher that cannot run as a private
  copy. Pass the real Git, at the path printed by `xcrun -f git`.
- **Isolation:** `off` and `env` work. `unshare` and `bwrap` need Linux
  namespaces, so they refuse. `env` is weaker than on Linux: it runs a
  hash-verified private copy of the tool, which another process of the same
  user could still rewrite.
- **Not notarized:** the binaries carry no Apple Developer ID. macOS may block
  a file downloaded with a browser. [Verify the release](#verify-the-release-before-you-run-it)
  first. If the signature holds, remove the mark from the installed file with
  `xattr -d com.apple.quarantine "$HOME/.local/bin/kuku"`.

## Boundaries

- Kukunochi runs on Linux and macOS. Some guarantees are weaker on macOS;
  [Kukunochi on macOS](#kukunochi-on-macos) names them.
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
  `(repository, line)`). Multi-machine Stones providers, multi-machine Boughs, remote check execution, signed
  installation adapters, projected multi-bookmark sub-line creation, and
  service activation are not shipped yet.
- In guard settings profiles, `stones` may be omitted or set to `off`;
  multi-machine provider settings are rejected rather than silently ignored.
  Joining another machine's group through multi-machine `stones` is not yet
  available.
- The next Guard generation (parallel landing through a new install, adaptive
  room capacity, guarded room closing) is built in the maintainers' source and
  not enabled yet; see the Release Notes.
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
this projection; no go-toml code is included. The macOS build uses
golang.org/x/sys (BSD-3-Clause), carried in `vendor/golang.org/x/sys` with
its `LICENSE` and `PATENTS` files; Linux builds do not compile it. See
[CONTRIBUTING](CONTRIBUTING.md) for attribution and contribution guidance.

Claude, Codex, OpenAI and Gemini are trademarks of their respective owners.

<p align="center">Made with 💜 by <a href="CREDITS.md">Prismyard</a></p>
