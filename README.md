<div align="center">

# kukunochi · 久久能智

**What lands on trunk lasts.** 🌳

A fail-closed local CI/CD gate for colocated Jujutsu/Git repositories.<br>
Like a protected branch, with the required checks running on your own machine.

![source 0.6.0](https://img.shields.io/badge/source-0.6.0-c23a2c?labelColor=1c2220)
![license Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-2e5c4f?labelColor=1c2220)
![linux amd64 and arm64](https://img.shields.io/badge/linux-amd64_%C2%B7_arm64-2e5c4f?labelColor=1c2220)
![macOS arm64 and amd64](https://img.shields.io/badge/macOS-arm64_%C2%B7_amd64-2e5c4f?labelColor=1c2220)
![jj 0.45.1 qualified](https://img.shields.io/badge/jj-0.45.1_qualified-2e5c4f?labelColor=1c2220)

**[Install](#install)** &nbsp;·&nbsp; **[Set up and land](#set-up-and-land)** &nbsp;·&nbsp; **[Try it in a throwaway folder](SETUP.md#explicit-setup-and-acceptance)** &nbsp;·&nbsp; **[Release notes](RELEASE_NOTES.md)** &nbsp;·&nbsp; **[AI at the keyboard](#if-an-ai-is-at-the-keyboard)**

<sub>Kukunochi (久久能智) is the tree kami named in the Kojiki; the command is <code>kuku</code>. Made by the Prismyard family: see <a href="CREDITS.md">CREDITS</a>.</sub>

</div>

Kuku tests a finished commit in a clean copy, then moves your local `main`
and its Git branch to that exact commit if the required checks pass. Your
unfinished work stays in place. To undo a landing, `kuku rollback` checks
and lands a new commit that restores the earlier tree.

**Local by default.** Kuku leaves pushing to your usual Git or JJ workflow.
Use your host's branch protection to control who can update a shared branch.
For checks on one designated bare Git host over SSH, see [Stones](STONES.md).
This release does not include [multi-machine Stones](TRUST_ROOT.md#multi-machine-stones-is-not-shipped).

**New in 0.6.0.** Use [`kuku train`](#local-jj-trains-and-recovery) to land
two commits in order. For a single landing, `kuku land --wait` waits for
the primary lock. On Linux you can also [rescue one file](#rescue-one-file-on-linux).
Run `kuku version` to check your CLI and read the
[upgrade notes](RELEASE_NOTES.md#upgrading-from-050-to-060) before mixing versions.

**Using Git without JJ?** [Keep a separate local bare branch](#plain-git-with-a-separate-local-bare-repository)
with `kuku local-git`. The JJ setup below applies to the colocated workflow.

**Before you start** — Use Linux or macOS, [Jujutsu (jj) 0.45.1](https://github.com/jj-vcs/jj#installation)
and [Git](https://git-scm.com/downloads). Kuku lands on your protected primary
line (`main` by default, or another bookmark via `kuku init --line NAME`) in a
colocated JJ/Git repository with a complete local object store. The local
bookmark and its `@git` counterpart must point to the same commit. On macOS,
use the Git binary reported by `xcrun -f git`.

- **Quick start (5 minutes)** — [Quick install](#quick-install-5-minutes) from
  the release checksums, then [set up your project](#set-up-and-land).
- **Verify signatures offline** — [Verify the release](#verify-the-release-before-you-run-it)
  with a trusted verifier or [build from trusted source](#build-a-local-verifier-from-trusted-source),
  then [try a disposable project](SETUP.md#explicit-setup-and-acceptance).
  Already installed? See [Upgrade or uninstall](#upgrade-or-uninstall).

## Contents

| Goal | Guide |
| --- | --- |
| Get started | [Quick install](#quick-install-5-minutes) · [Verified install](#verify-the-release-before-you-run-it) · [Set up and land](#set-up-and-land) · [Disposable walkthrough](SETUP.md#explicit-setup-and-acceptance) |
| Fix setup | [Bookmarks and check tools](#if-setup-stops) · [Private home & check env](SETUP.md#a-home-for-kuku) · [macOS](MACOS.md) · [Upgrade or uninstall](#upgrade-or-uninstall) |
| Understand a landing | [The idea & terms](#the-idea) · [Commands](#how-it-fits-together) · [Choosing a commit](SETUP.md#land-the-parent-not-your-working-copy) |
| Check the evidence | [Check environment](SETUP.md#the-landing-check-environment) · [What is pinned](#what-is-pinned) · [Portable receipts](#portable-receipts) · [Reproducing binaries](REPRODUCING.md) |
| Organize work | [Boughs](#boughs-local-sub-lines) · [Worksets](WORKSETS.md) · [Offline queue experiments](NEXT.md) |
| Set boundaries | [Stones over SSH](#stones-a-designated-bare-git-ssh-host) · [AI at the keyboard](#if-an-ai-is-at-the-keyboard) · [Agent Skill](skills/kuku/SKILL.md) · [Limits](#boundaries) |

> [!NOTE]
> **0.5.0:** With check isolation on, local `kuku land`, `kuku qualify` and `kuku rollback` no longer refuse after green checks, and they report the boundary their checks ran in (see [Boundaries](#boundaries)). Receipts record omitted checks, so `kuku receipt verify --forbid-omitted` can pass, and `kuku bough fold` prints its receipt. [Worksets](WORKSETS.md) accept jj names in a project with a local profile and offer an opt-in `--json=workset` result. Inside a trusted `kuku init` project, `kuku status` and `kuku doctor` work without `--profile`. The trust prompt refuses a `kuku.toml` with `[check_user]`.
>
> **0.4.0:** New and opt-in: [worksets](WORKSETS.md) and [portable receipts](#portable-receipts).
> See the [release notes](RELEASE_NOTES.md) for earlier versions and upgrade guidance.

## The Idea

The names come from a tree. Every term used across `kuku` is defined here:

| Term | Meaning |
| --- | --- |
| **Trunk (primary line)** | The one protected line of history everyone builds on (`main` by default, or another bookmark selected with `kuku init --line NAME`, such as `master` or `trunk`). `kuku` moves it only to a commit that passed every required check as those exact bytes. |
| **Leaf** | Your own working copy (`@`) and unfinished commits. `kuku` never rewrites them; it checks and lands only the finished commit (`@-`) you ask it to land. |
| **Bough** | A smaller local protected line scoped to specific paths (for example `docs/`). Work lands on the Bough under the same rule, then folds cleanly back into the primary line. |
| **Room** | A private clean copy of the committed candidate tree where `kuku` runs your check command, isolated from your working copy's uncommitted edits. |
| **Train** | A queued landing batch (serial or parallel) used in multi-actor setups. Public releases currently keep landings serial; multi-actor trains are planned for a later release. |
| **Stones** | An explicit 1:1 bare-Git SSH host that runs checks and updates a remote protected line (`kuku stones submit`/`receive`). Multi-machine Stones groups are not shipped yet. |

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
| `kuku train` | [Land one or two local JJ commits in order](#local-jj-trains-and-recovery) |
| `kuku settle` | [Record a proven outcome for an uncertain local move](#local-jj-trains-and-recovery) |
| `kuku land` | Run mandatory checks in a clean copy and advance `main` (or `--bough NAME`) via compare-and-swap |
| `kuku bough` | Manage local content-scoped Boughs (`wall new`, `create`, `list`, `show`, `fold`, `retire`, `recover`) |
| `kuku stones` | Submit to, query, reconcile, or receive on a designated 1:1 bare-Git SSH host (`submit`, `query`, `reconcile`, `receive`) |
| `kuku rollback --to REV` | Check and land a new descendant restoring an earlier green tree |
| `kuku shim` | Install or inspect the opt-in `PATH` shim for `jj` and `git` (`install`, `print-dir`, `status`, `exec`); on public installs, allows everyday `jj describe`/`jj new`/reads while refusing protected-line moves, oplog rewrites, pushes, Git ref moves, chained `-C`, and ambient `GIT_DIR`/`GIT_WORK_TREE` |
| `kuku scan` | Run pre-publish secret and leak checks across up to five switchable external scanner adapters (`--detect`, `--init-config`, presets, default-on human review) |
| `kuku verify-release` | Offline verification of `SHA256SUMS.sig.json` (Ed25519) and every file listed in `SHA256SUMS`. With `--second-key` it also requires `SHA256SUMS.hybrid.sig.json`, a second signature made with Ed25519 and ML-DSA together |
| `kuku doctor` / `kuku status` | Inspect a trusted project and its tip, optionally selecting `--profile`. Use `doctor --cargo-root DIR` separately to measure Rust |
| `kuku next` | [Inspect saved queues, replay trials and compare unsigned build evidence](NEXT.md) offline |
| `kuku workset` | Group exact commits, compose them onto `main` or a Bough, and promote the result through the landing checks (`list`, `create`, `collect`, `drop`, `replace`, `compose`, `show`, `promote`, `close`, `reconcile`); `kuku branch` is the old name. See [Worksets](#worksets) |
| `kuku receipt` | Export a local receipt as a path-free JSON file, sign it with a key of your own, and verify it offline (`export`, `verify`, `keygen`, `sign`). See [Portable Receipts](#portable-receipts) |
| `kuku check-user` | Not available yet: audit a dedicated Linux check account and print systemd units (`audit`, `render-units`). No kuku command runs checks as that account yet, so the setting is refused. See [Dedicated check user](SETUP.md#dedicated-check-user-not-available-yet) |
| `kuku local-git` | [Check and advance a separate local bare Git branch](#plain-git-with-a-separate-local-bare-repository) |
| `kuku rescue` | [Save one file outside the default checkout](#rescue-one-file-on-linux) with an explicit local JJ profile on Linux |
| `kuku help` | Show command and subcommand usage or look up exit codes with `kuku help exits` |

For deterministic landing checks with committed or explicitly pinned inputs,
`kuku init --green-reuse` enables exact content-key green reuse. A reused result
references the original green receipt by digest; admission of the new landing
still runs. See [settings](examples/settings.md#exact-green-reuse) for the key,
configuration and mutable-input limits. The advice-only `check` command remains
fresh and never substitutes for landing evidence.

## Install

The download examples target `v0.6.0`. First check the
[releases page](https://github.com/Prismyard/kukunochi/releases) for that
exact tag, its binaries, `SHA256SUMS` and `SHA256SUMS.sig.json`. If those
assets are unavailable, you can [build a local copy from trusted source](#build-a-local-verifier-from-trusted-source).

### Quick install (5 minutes)

Prerequisites: [Jujutsu (`jj`) 0.45.1](https://github.com/jj-vcs/jj#installation),
[Git](https://git-scm.com/downloads), and `curl` with `sha256sum` (Linux) or
`shasum` (macOS). Pick the binary for your OS/architecture (`kuku-linux-amd64`,
`kuku-linux-arm64`, `kuku-darwin-arm64`, or `kuku-darwin-amd64`), verify its
SHA-256 against `SHA256SUMS`, and install to `~/.local/bin/kuku`:

```bash
(
  set -euo pipefail
  TAG=v0.6.0
  FILE=kuku-linux-amd64   # or kuku-linux-arm64, kuku-darwin-arm64, kuku-darwin-amd64
  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT
  curl -fsSL -o "$TMP/SHA256SUMS" "https://github.com/Prismyard/kukunochi/releases/download/$TAG/SHA256SUMS" \
    && curl -fsSL -o "$TMP/$FILE" "https://github.com/Prismyard/kukunochi/releases/download/$TAG/$FILE" \
    && (
      cd "$TMP"
      if command -v sha256sum >/dev/null 2>&1; then
        grep -E "^[0-9a-f]{64}  ${FILE}$" SHA256SUMS | sha256sum -c -
      else
        grep -E "^[0-9a-f]{64}  ${FILE}$" SHA256SUMS | shasum -a 256 -c -
      fi
    ) \
    && install -d -m 755 "$HOME/.local/bin" \
    && install -m 755 "$TMP/$FILE" "$HOME/.local/bin/kuku" \
    && "$HOME/.local/bin/kuku" version
)
```

Ensure `$HOME/.local/bin` is on your `PATH`. This path verifies release
checksums over TLS. For offline Ed25519 signature verification against the
pinned publisher key, follow the full verification path below.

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
want to install, such as `v0.6.0`.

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
For a packaged 0.6.0 binary, `kuku version` prints `kuku 0.6.0`, the public
source commit and the binary SHA-256. Check the digest against the signed
list. A binary-only install has no adjacent `kuku.BUILDINFO.json`.
A supplied landing receipt reference identifies a record. Checking that
record requires the original evidence.

### Build a local verifier from trusted source

From the root of a trusted public source tree, with Go 1.27.1 or newer
already available, build a development copy in a fresh directory. This
works on Linux and macOS. Both builds use `golang.org/x/sys/unix`.
The source includes it in `vendor/`, so the build needs no network.

```sh
verifier_dir=$(mktemp -d)
GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0 \
  go build -trimpath -buildvcs=false -mod=vendor -o "$verifier_dir/kuku" ./cmd/kuku
export KUKU_VERIFIER="$verifier_dir/kuku"
"$KUKU_VERIFIER" version
```

A local build reports `development build`. Its version number alone does
not identify a published binary. You can also use this local copy directly.

To try that build without installing it, run the following in the same
shell, then follow [the disposable walkthrough](SETUP.md#explicit-setup-and-acceptance).
Use a directory outside any existing repository.

```sh
export PATH="$verifier_dir:$PATH"
command -v kuku
cd "$verifier_dir"
```

### Upgrade or uninstall

For the manual install above, check `command -v kuku` and `kuku version`
first. Finish any active operations. Read the target [release notes](RELEASE_NOTES.md)
for changes to receipts, stored state and JSON consumers.

1. Verify the new files in a fresh directory. Keep a trusted verifier
   available outside the installation you are replacing.
2. Move the old `$HOME/.local/bin/kuku` and its adjacent
   `kuku.BUILDINFO.json`, if present, into a new private backup directory
   together. For an uninstall, stop here. If you enabled `kuku shim`,
   remove its directory from your shell's `PATH` too.
3. Run the [verified install](#verify-the-release-before-you-run-it) above.
   Check the installed path and digest, then run `kuku doctor` in your project.
   To return to the older executable, move the new installation aside and
   restore the saved pair together. This leaves project data at its current
   version.

Keep `kuku.toml`, private profiles, trust records, stores and receipt
evidence. Other projects or later verification may still need them.

### Reproducing published binaries

To independently rebuild the published binaries offline from a clean release
checkout and compare digests against `SHA256SUMS`, see
[REPRODUCING.md](REPRODUCING.md).

For a reusable offline job with Go 1.27.4, see the [CI rebuild recipe](ci/README.md).
Run `sh ci/rebuild.sh` from the source tree. The script needs no hosted CI service.

New project setup also requires a Git executable. Landing requires Jujutsu
with a colocated, complete local Git object store and equal primary / `@git`
bookmarks (`main` by default, or `--line NAME`). Only JJ 0.45.1 is formally
qualified by this release; JJ 0.47.1 passed an informal end-to-end run, while
other versions have not been qualified.

## Set Up And Land

For Git without JJ, skip colocation and follow [Plain Git](#plain-git-with-a-separate-local-bare-repository).

First, configure your everyday JJ commit identity once per user, and in an
existing Git project without JJ, colocate it (`jj git init --colocate .`). Inside
a colocated Jujutsu/Git project whose `main` and `main@git` bookmarks already
agree, tell your everyday JJ to treat `main` as immutable once per repository
so `main` appears immutable after `kuku land`:

```sh
jj config set --user user.name "Your Name"
jj config set --user user.email "you@example.com"
# If starting from a plain Git repo: jj git init --colocate .
# Check main before setup. See "If setup stops" if it is absent or differs.
jj --ignore-working-copy bookmark list --all-remotes main
git rev-parse --verify refs/heads/main
jj config set --repo 'revset-aliases."trunk()"' 'bookmarks(exact:"main")'
```

Next, initialize Kukunochi in a terminal:

```sh
case "$(uname -s)" in
  Darwin) profile=$(kuku init --git "$(xcrun -f git)") ;;
  *)      profile=$(kuku init) ;;
esac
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
profile=$(kuku init --allow-boughs-held --check 'go test ./...')
```

The script above requires only `main`. With default `kuku init`, exit 0 means
setup completed, and exit 2 means the main line is usable while [Boughs](#boughs-local-sub-lines)
are on hold. Both print the profile reference. Use `--allow-boughs-held` in
main-only scripts to accept that partial result with exit 0. It still runs
the Bough checks and reports the hold on stderr and as `PUBLIC_BOUGHS_HELD`
in JSON. Treat every other nonzero exit as a stop. On macOS, add
`--git "$(xcrun -f git)"` to the scripted command too.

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
[A Home For Kuku](SETUP.md#a-home-for-kuku) before selecting an explicit `--home`.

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
[Dedicated check user](SETUP.md#dedicated-check-user-not-available-yet).
A passing `check` is advice only and never replaces `kuku land`.
Outside a configured project (or to override defaults), supply full lowercase
40-character commit IDs explicitly with `--git-dir`, `--base`, and `--commit` as
shown in [Explicit Setup And Acceptance](SETUP.md#explicit-setup-and-acceptance)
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

Inside a trusted `kuku init` project, you can omit `--profile` for `doctor`
and `status`. They read the existing trust and never prompt for it or change
it. Outside a project, omitting it exits `1` with `PROJECT_CONFIG_REFUSED`.
Use the explicit form above outside a project and with 0.4.0. `status` also prints a full-ID land command. `qualify` checks the current protected tip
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

### If setup stops

**Missing or different bookmarks.** From the colocated root, inspect the JJ
bookmarks and the actual Git branch without snapshotting your working copy.

```sh
jj --ignore-working-copy bookmark list --all-remotes main
git rev-parse --verify refs/heads/main
```

If `main` is absent in both systems, choose a finished commit from
`jj --ignore-working-copy log` and run `jj bookmark create main -r <commit-id>`
there, replacing the placeholder with its full ID. The create command can
snapshot the working copy, so review pending changes first. If only one side has a
tip, preserve it and check for changes made in Git or a linked workspace.
If both JJ tips exist and differ, list commits reachable from only one tip.

```sh
jj --ignore-working-copy log -r '(main@git..main) | (main..main@git)'
```

Review those commits with the people who made them before moving either
bookmark. Avoid forcing a move or exporting all bookmarks. Repeat the two
checks above and retry `kuku init` when `main`, `main@git` and the Git branch
agree.

**A launcher uses `#!/usr/bin/env`.** For a committed script, select its
interpreter directly and pass its repository-relative path. For an installed
launcher such as npm, commit a small `scripts/land-check.sh` in your project.

```sh
#!/bin/sh
exec npm test
```

```sh
kuku init --check-tool /bin/sh --check-arg ./scripts/land-check.sh
```

Make sure Node, npm and the project dependencies are available in the
[clean check environment](SETUP.md#the-landing-check-environment). Kuku pins the
shell. You control the tools it calls. For Cargo, use the concrete installed
binary reported by `rustup which cargo` with its matching compiler on the
check path. A rustup dispatcher can select a different toolchain. For Go
with a committed `vendor/` tree, use `--check 'go test -mod=vendor ./...'`.

**No Bough store.** `BOUGH_NOT_INITIALIZED` means no Bough operation
started. Read the setup diagnostic and use `kuku init` to check readiness.
Save `kuku bough recover` for an interrupted operation. Check the
[Bough prerequisites](#boughs-local-sub-lines) before trying again.

<details>
<summary>Check a Rust installation or compare checks across machines</summary>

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

</details>

## Plain Git with a separate local bare repository

Use `kuku local-git` to keep working in an ordinary Git checkout without
initializing JJ. Choose a **separate local bare repository** for the branch
Kuku may advance. Both repositories must contain the approved starting
commit. The bare branch must point to it. The bare repository must have
no configured remotes. A bare clone may still have an `origin` remote.
Kuku leaves your checked-out branch and working files alone. This path
uses neither SSH nor trains.

1. From the checkout, run `kuku help local-git` for the setup JSON. Use
   complete SHA-1 repositories with file-based refs and a Git executable
   that supports `rev-parse --show-ref-format`. Give Git and each check an
   absolute executable path outside both repositories and the private
   state directory. **Checks run as your user.** Review what they execute,
   including any candidate code they may run.
2. Create a fresh private state directory containing empty `journal`,
   `receipts` and `stage` directories, all mode `0700`. Keep the setup file
   (`0600` in a separate `0700` directory) outside that state and both
   repositories. Use its absolute path and SHA-256 as `FILE@SHA256`.
3. Run `kuku local-git review --setup FILE@SHA256`. Check the settings,
   Git executable and generation against your intended policy before using
   the returned `git_sha256` and `generation` values with
   `kuku local-git init --setup FILE@SHA256 --git-sha256 HEX --generation HEX`.
   This records a marker in the bare repository. Keep the returned JSON
   fields `path` and `sha256` together as `path@sha256` for `--profile`.
   Never accept a profile supplied by the candidate.

Use `kuku local-git status --profile FILE@SHA256` to inspect the bare tip.
For a direct child, supply full lowercase commit IDs and your local actor
label. Here `$profile` is the retained reference, `$base` the expected tip
and `$child` the commit to check.

```sh
kuku local-git check --profile "$profile" --actor reviewer --expected "$base" --candidate "$child"
```

`check` may import objects but leaves the ref in place. To advance it,
use `land` with the same arguments. To undo a change, prepare a new direct
child with the tree of an earlier approved commit and use `rollback` with
`--restore GOOD` as well. Keep the request ID. For a successful landing,
save the exact output of `kuku local-git receipt --profile FILE@SHA256 --request ID`
in a fresh file (`0600` in a `0700` directory). `kuku help local-git verify`
lists the inputs for checking that unsigned receipt against the local journal.

If output is lost or the result is uncertain, inspect `status` before
another move. `reconcile` handles a specific unresolved request. It cannot
issue a landing receipt. Use `--abandon` only at the expected tip. Git
alone cannot prove that a ref never moved away and back.

## Rescue one file on Linux

Use the local JJ profile from your existing `kuku init` setup with Stones
off. Set `$jj_profile` to its saved `FILE@SHA256` reference. If `$profile`
still holds the result of [JJ setup](#set-up-and-land), use
`jj_profile="$profile"`. The profile must pin JJ and Git by digest.
Keep this reference and each capture pin private.

The JJ primary and physical Git ref must agree. The default JJ working
copy commit must still be an empty child of the primary, with the full
sparse pattern (`.`). Capture the file before running a JJ command that
would snapshot your edit. Capture, verification and copy-out also require
clear local receipts and no unresolved train records. If these conditions
fail, preserve a private copy outside the repository before doing anything
that might change the checkout. Rescue cannot settle a move.

Specify one present regular file relative to the default checkout.
Kuku can save up to 64 MiB outside the checkout. It refuses links and
ignored paths. Capture leaves the default checkout unchanged.

```sh
kuku rescue capture notes.txt --profile "$jj_profile"
```

Keep the 64-digit hexadecimal pin printed after `RESCUE_CAPTURED`. With
that value in `$pin`, verify the saved bytes and choose a fresh export name.

```sh
kuku rescue verify "$pin" --profile "$jj_profile" &&
  kuku rescue copy-out "$pin" --name saved --profile "$jj_profile"
```

The private copy is `rescue/export-saved/files/notes.txt` under the
state directory named by `roots.state` in the profile JSON. Its mode
is `0600` even for an executable. No repair grant is needed.
You can stop here. If you continue, choose between a new leaf and repair.
Opening a leaf advances the JJ operation. A later repair using the old
capture cannot prove that the original operation is still current.

- **Work in a new leaf.** Kuku checks the path and content of the saved
  draft and requires an unchanged export and a fresh leaf name. This
  step needs no repair grant. **JJ may keep these bytes permanently.**
  Only if you accept that retention, run

  ```sh
  kuku rescue open-leaf "$pin" --from-export saved --name recovered \
    --accept-jj-retention "$pin" --profile "$jj_profile"
  ```

- **Repair the default checkout.** Close processes using it and work
  outside all repositories. Both `request` and `repair` require the committed
  `.kuku/rescue-owner.json` to match the owner record already trusted by
  your account. `request` prints a custody digest for the
  issuer. It grants no permission. `repair` needs an independently signed,
  time-limited permission trusted by both the committed project and the
  local account. For `--grant`, use the SHA-256 of the issuer's
  `grant.json`. The custody digest cannot authorize repair. Repeat
  the capture pin with `--confirm`.
  Kuku restores the committed file or removes the captured extra file.
  A changed or missing original or incomplete evidence about processes
  using the checkout blocks repair. See `kuku help rescue repair`.
- **Check or erase.** `history` reports recorded leaf and repair outcomes.
  Captures have no automatic expiry. To remove only the capture, use
  `kuku rescue erase PIN --confirm PIN --profile FILE@SHA256`. Copies,
  leaves and history remain. Erasure cannot guarantee a secure wipe.

Run `kuku help rescue` for the exact forms. Pass `--profile FILE@SHA256`
last, before optional `--json`. Both `capture` and `request` require text
output. On `RESCUE_RECHECK_REQUIRED`, keep the pin and inspect the saved
state before any further action. The operation may have taken effect.
On macOS, valid rescue requests return `RESCUE_UNSUPPORTED` with exit 4.

## Local JJ trains and recovery

For a single landing, `kuku land --wait` waits up to 30 seconds for the
primary lock. Choose a different limit with `--wait=2m` (maximum five
minutes). A hold on earlier receipts still stops the operation.

Use `kuku train` for one or two exact commits on a local JJ primary. It
checks and lands one commit at a time. Use a profile with pinned Git and
a local, file-based primary reflog of at most 8 MiB. In this example,
`$profile` is your `FILE@SHA256` profile reference. `$base` is the current
primary commit. `$first` is its direct child and `$second` is a direct
child of `$first`. Supply full 40-character lowercase commit IDs.

```shell
kuku train "$first" "$second" --expected "$base" --key docs-01 --profile "$profile"
```

Save the `ticket ID` line printed to standard error before the request
is queued. The JSON result also identifies the ticket as `ticket_id`.
Each request key identifies one request.
Start with a letter or digit and use up to 128 ASCII letters, digits,
periods, underscores or hyphens. If two siblings have disjoint changes,
`--copy-second-onto "$first"` explicitly allows a detached copy of the
second commit onto the first. The first landing stands if the second
step fails.

If the command stops or a reply is lost, inspect the existing ticket.
Set `$ticket` to its `ticket_id`. Keep the original receipts.

```shell
kuku train status --ticket "$ticket" --profile "$profile"
kuku train export --ticket "$ticket" --profile "$profile"
```

Status is read-only. A zero exit means Kuku read the ticket. Check
`state` and each step before treating a move as complete. Export prints
unsigned JSON. A printed ID alone does not prove the request was queued.
If status cannot find the ticket, keep the original evidence and
investigate before another move.

After the original process has stopped, set `$head` to the
`head_sha256` from status and run
`kuku train recover --ticket "$ticket" --head "$head" --profile "$profile"`.
Recovery records an outcome only when the evidence proves it. Read each
step even if recovery exits successfully. An uncertain move or copy
remains held. Never resubmit it to discover the outcome.

For an ordinary local landing, inspect both original receipt files first.
`kuku settle` requires an `UNKNOWN_AFTER_MUTATION_ATTEMPT` terminal with
an observation of the move. Use a local profile that pins JJ and Git
by digest, with Stones off. The retained primary reflog must be continuous
and end with the exact move to a unique destination. Keep the reflog intact.
Supply the exact transaction ID (`kuku-local-ref-` followed by 32 lowercase
hex digits) and both original SHA-256 digests. This command cannot settle
a train ticket or a partial projection of the default checkout.

```shell
kuku settle --profile "$profile" --transaction "$transaction" \
  --intent-sha "$intent_sha" --terminal-sha "$terminal_sha"
```

A successful settlement links a `REOBSERVED` record and keeps the
original terminal intact. It never repeats the move. A `0.5.0` reader
still sees the original hold. Upgrade readers before relying on settlement.

## Portable Receipts

`kuku land`, `kuku rollback`, `kuku qualify`, a trunk `kuku workset promote`
and `kuku bough fold` print the receipt they wrote as `Receipt: FILE@SHA256`.
With `--json`, `land`, `rollback` and `qualify` carry it unquoted as
`receipt`, and `kuku bough fold` as `Receipt`. `kuku receipt export`
turns a local land, rollback or qualify receipt, a Bough land record, or a Bough
fold receipt (`<receipt-root>/trunk-generation-native-<sha256>.terminal.json`;
the `record=` that `kuku bough fold` prints is refused) into a JSON file with
no local paths: an in-toto Statement v1 carrying
`kuku.portable-receipt.v1`. It names the candidate commit and tree, the line,
the operation and the checks run, and, when the source recorded them, the
policy that governed and the tool pins. For a Bough fold receipt, export
recovers both from the project's Bough store, which must be next to the
receipt root. `--state-dir` can name another directory for the Bough anchor
file only. Without the store, the exported fold receipt has empty `tool_pins` and
reports both `policy_status` and `omissions_status` as `not_recorded`.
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

- An unsigned receipt claims no SLSA level. Its digest catches careless
  edits. It does not prove who made the file.
- A signed receipt adds one claim: the holder of the named key vouches for
  these exact bytes. Nothing more: not that the checks ran honestly, not who
  the holder is, and no SLSA level. The signature is a separate file,
  `FILE.sig.json`, made with Ed25519 and ML-DSA together. The receipt itself
  is unchanged and still says `signature_method: none`: the signature is
  beside the receipt, not inside it. Unsigned receipts stay readable.
- `kuku receipt keygen` makes the key, sealed under a passphrase you give on
  standard input; `kuku help receipt keygen` lists the suites.
  `kuku receipt export --sign --key FILE --passphrase-stdin` signs at export,
  and `kuku receipt sign` signs an exported file later. With `--pubkey`,
  `kuku receipt verify` requires the signature under that key and does not
  fall back to the unsigned result. Give the fingerprint to your reader by a
  route they trust, not inside the receipt. The fingerprint is the SHA-256 of
  the one-line public key file, the final line feed included, so `sha256sum`
  prints it.
- A check runs as you and can copy the sealed key file, so the passphrase is
  what protects the key. For more separation, keep the key on another machine
  and sign the exported receipt there.
- Local receipts live in
  `<kuku-home>/.local/state/kukunochi/<project-key>/receipts` as
  `*.terminal.json`; `kuku help receipt` lists every kind.
- `policy_source` says which policy governed. When it is `committed`,
  `policy_sha256` is the digest of the committed `.kuku/policy.json` and the
  checks carry their committed names, so `--policy-sha256` takes the digest a
  reader can compute from the repository. When it is `local-profile`, the
  digest is of your local profile file, and only you can reproduce it. For a
  Bough land, 0.4.0 used the digest of the profile's `qualification` section,
  so a `--policy-sha256` expectation pinned to that value no longer matches.
- Receipts written by kuku record omitted checks (`omissions_status: recorded`),
  naming any configured check that was skipped by scope, not selected, or reused
  from an earlier green run. `--forbid-omitted` passes when every configured
  check ran freshly, and fails when any check was left out or on older receipts
  that did not record omissions (`not_recorded`). Only a Bough fold receipt
  records members; on any other receipt `--require-member` fails.
- `--out` never replaces an existing file, directory or symbolic link, even
  one created while export runs. Export exits `1` with
  `PORTABLE_RECEIPT_OUT_EXISTS` and leaves it unchanged; choose a fresh path.
  The receipt is written in full under a temporary name in the same
  directory and then linked into place, so that directory must support hard
  links.
- With --sign, reserve two new names in that directory, the receipt and
  its adjacent FILE.sig.json. An existing entry at either name stops
  export before signing. The receipt is published first. If a competing
  writer takes the second name, export reports PORTABLE_RECEIPT_WRITE_FAILED
  and leaves the receipt in place. See [signed receipt recovery](TRUST_ROOT.md).

## Boughs (Local Sub-Lines)

A Bough is a content-scoped sub-line under your project's protected `main`.
Public Boughs use a **wall-first grammar**: define an immutable wall file
(`kukunochi.bough-wall.v1`) declaring the allowed path scopes and check set,
create the Bough against that pinned `FILE@SHA256` wall, land checked commits
onto the Bough, fold the Bough back into `main`, and retire it when done.

**Bough checks require Linux and bubblewrap.** Install the `bubblewrap`
package so that `/usr/bin/bwrap` is available. Kuku runs these checks
offline in a private writable copy. This boundary is fixed for Boughs,
even if your main line uses another isolation mode. See [the launcher
requirements](#boundaries).

These commands require completed Bough setup. If the walkthrough reported
`PUBLIC_BOUGHS_HELD`, read [the setup guidance](#if-setup-stops) first.
The commands below continue the walk in
[Explicit Setup And Acceptance](SETUP.md#explicit-setup-and-acceptance): the same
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

Keep service binaries, logs, state and temporary files outside registered
workspaces. A fold checks the caller and default workspace before it reserves
the operation. If the check reports an unexpected file, pause its writer and
move the output elsewhere. A disappearing untracked file can trigger one
fresh comparison. That comparison never repeats a move.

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

A workset groups exact commits that should land together through the same
checks as `kuku land` (`kuku workset create`, `collect`, `compose`, `promote`,
`close`; `kuku branch` remains an alias). Worksets support both the primary
line and Boughs, accept JJ names in local-profile projects, and offer opt-in
`--json=workset` output alongside `--json`.

See [WORKSETS.md](WORKSETS.md) for the complete command flow, survival reports,
Bough destinations, and JSON compatibility table.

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

## Advanced Setup, Private Home, and Check Environment

For the full disposable noninteractive walkthrough, why `kuku` lands `@-`
instead of `@`, why `kuku` keeps its own private `--home` directory, the exact
hermetic environment passed to landing checks (including Go offline flags and
wrapper scripts), and the current dedicated check-user refusal posture, see
[SETUP.md](SETUP.md).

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
that alias; see [A Home For Kuku](SETUP.md#a-home-for-kuku). See
[the settings example](examples/settings.md) for custody paths and limits.

New public settings use `kukunochi.guard-settings.v1`. The reader also accepts
the prior local settings format without rewriting its bytes or digest. The
public schema cannot select internal, signed-installation, or projected policy.
Earlier `0.2.0`–`0.5.0` documentation stated that pre-existing compatibility
identifiers would never be renamed; **that no-rename promise is retracted
starting in `0.6.0`** for the fold/leaf schemas, leaf ownership, and CLI
`--json` diagnostic codes listed below (while retained internal compatibility
identifiers not yet migrated stay intact until later transitions). Retained
record identifiers are compatibility contracts whose exact bytes participate in
hash bindings and retained-evidence validation, so `0.6.0` never silently
rewrites or normalizes existing files on disk. Instead, `0.6.0` switches
portable CLI `--json` refusal and diff codes to neutral names immediately and
delivers **readers before writers** for the renamed fold and leaf surfaces:
`0.6.0` readers accept legacy or `kuku.*` identifiers and `"house"` /
`"project"` leaf ownership as documented below while default on-disk writers
keep legacy defaults in `0.6.0`. See [RELEASE_NOTES.md](RELEASE_NOTES.md) for
the `0.5 ↔ 0.6` compatibility matrix.

<!-- kuku:compat-mapping:begin -->
### 0.6.0 Schema And Diagnostic Code Transition Mapping

Kuku `0.6.0` reads matching legacy or `kuku.*` records and preserves their
original bytes. Default writers still use legacy schema IDs and `"house"`
ownership. The portable CLI already emits the neutral `JJ_*` and
`CONFIG_SOURCE_DIFF_V1` codes in `--json` output.

| Surface | Legacy (`0.5.x`) | Target (`kuku.*` / neutral) | Status in `0.6.0` |
| --- | --- | --- | --- |
| Fold generation intent (v5) | `bifrost.trunk-generation-intent.v5` | `kuku.fold-generation-intent.v1` | Dual-read exact pair; writers still default to legacy (caller override supported) |
| Fold generation terminal (v5) | `bifrost.trunk-generation-receipt.v5` | `kuku.fold-generation-receipt.v1` | Dual-read exact pair; writers still default to legacy (caller override supported) |
| Leaf workspace card | `bifrost.jj-workspace-card.v1` | `kuku.leaf-card.v1` | Dual-read (`AdmitCard` & card readers accept either ID); writers still default to legacy (caller override supported) |
| Leaf workspace creation op | `bifrost.jj-workspace-creation-op.v1` | `kuku.leaf-creation.v1` | Dual-read (pool creation-op reader requires card/creation-op pair match; non-pool readers keep opaque bytes); writers still default to legacy (caller override supported) |
| Leaf workspace hold | `bifrost.jj-workspace-hold.v1` | `kuku.leaf-hold.v1` | Presence-only on disk in `0.6.0` (any `.hold` file holds closed); writers enforce matched triple on caller override (or derive from card in pool/manual holds) and default to legacy |
| Leaf owner / release authority | `"house"` | `"project"` | Reader admits both (creation & pool validation enforce `"house"`/`"house"` or `"project"`/`"project"`); writers default to `"house"` (caller override supported) |
| JSON refusal: config source | `BIFROST_JJ_CONFIG_SOURCE_REFUSED` | `JJ_CONFIG_SOURCE_REFUSED` | Switched in `0.6.0` portable CLI (legacy prefix removed) |
| JSON refusal: protection eval | `BIFROST_JJ_PROTECTION_EVAL_REFUSED` | `JJ_PROTECTION_EVAL_REFUSED` | Switched in `0.6.0` portable CLI (legacy prefix removed) |
| JSON diff line: config source | `BIFROST_CONFIG_SOURCE_DIFF_V1` | `CONFIG_SOURCE_DIFF_V1` | Switched in `0.6.0` portable CLI (`bifrost.config-source-diff.v1` payload schema retained for `0.6.0`) |
<!-- kuku:compat-mapping:end -->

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
`land`; see [The Landing Check Environment](SETUP.md#the-landing-check-environment).
`land` and `rollback` always use every mandatory check in the pinned settings
generation; `--check` adds checks and cannot replace them.

## If An AI Is At The Keyboard

You are welcome to land here. The same rules hold for you as for anyone.
For coding agents that load skills, drop [skills/kuku/SKILL.md](skills/kuku/SKILL.md)
into your agent's skill directory for the full `--json` and exit-code contract.

- **Ask first when unsure.** `kuku check` gives advice and moves nothing. `kuku doctor` and `kuku status` are read-only.
- **Land the parent, not the working copy.** Finish the change, run `jj new`, then `kuku land`. Leave unfinished files where they are; do not snapshot them first.
- **A refusal is an answer.** A red check refuses movement and prints a remedy. Read it, and inspect a failed or interrupted result before trying again. Do not automatically retry an unknown outcome, and do not move the primary line by any other route: the line would then hold bytes no check ran on.
- **Say what happened.** Report a refusal, its remedy and the exact IDs to your person as `kuku` printed them. Do not summarize a red into a green.
- **Trust is the person's to give.** When settings or tool pins need confirming, `kuku` asks in a terminal, and piped input is not consent. Do not answer for them.
- **Nothing leaves without their word.** `kuku` configures no remote implicitly and pushes nothing automatically. Do not push, publish, add a remote or submit to a host on your person's behalf unless they asked.
- **Checks run real code.** By default they execute the project's selected code as the invoking user (`isolation: none (same uid)`). On Linux, you can opt in to `--isolation env|unshare|bwrap` (or `[isolation]` in `kuku.toml` / `.kuku/policy.json`); see the per-mode table under [Boundaries](#boundaries) for what each mode isolates, and run checks only on code your person has chosen to trust.
- **Use the contract.** Add `--json` for machine output. `kuku check` exits `0` when green, `1` when red, `4` when unable to check and `64` on invalid usage.

A complete run you can execute in a disposable directory is in
[Explicit Setup And Acceptance](SETUP.md#explicit-setup-and-acceptance).

## Kukunochi on macOS

On macOS, pass the path from `xcrun -f git` as `--git`. The available
isolation modes are `off` and `env`. See [MACOS.md](MACOS.md) for the
versions tested on Apple Silicon, quarantine notes and platform limits.

## Boundaries

- Kukunochi runs on Linux and macOS. Some guarantees are weaker on macOS;
  [MACOS.md](MACOS.md) names them.
- The public source tree omits `*_test.go` files, so `go test` has no
  project tests to run here. See [Verifying 0.6.0](RELEASE_NOTES.md#verifying-060)
  for binary checks and a disposable local trial.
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
  - If the requested boundary is unavailable, the check refuses. `kuku check`
    prints the selected boundary on its `isolation:` line. Since 0.5.0,
    local `kuku land`, `kuku qualify` and `kuku rollback` report the boundary
    used for fresh checks in the same words. Look for `isolation:` on stdout
    after a success or on stderr after a refusal. With `--json`, read the
    optional `isolation` field in `kuku.local-land-result.v1`.
  - A refusal before the check stage omits the field and line. If no launch
    can be confirmed during the check stage, the report says
    `no check launch confirmed`. A cache hit says `not run (reused checks)`.
    A boundary describes how a check ran. Read the check result separately
    to see whether it passed.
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
- This release keeps landings serial. It leaves workspace limits and cleanup
  to the operator. See the [release notes](RELEASE_NOTES.md) for planned changes.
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
this projection. No go-toml code is included. Linux and macOS builds use
golang.org/x/sys (BSD-3-Clause), carried in `vendor/golang.org/x/sys` with
its `LICENSE` and `PATENTS` files. See
[CONTRIBUTING](CONTRIBUTING.md) for attribution and contribution guidance.

Claude, Codex, OpenAI and Gemini are trademarks of their respective owners.

<p align="center">Made with 💜 by <a href="CREDITS.md">Prismyard</a></p>
