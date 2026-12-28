# Kukunochi 0.6.0

These notes cover the 0.6.0 source. Check the
[releases page](https://github.com/Prismyard/kukunochi/releases) for the
`v0.6.0` tag and signed checksums before downloading binaries.

## Local Git and single-file rescue

- [Plain Git](README.md#plain-git-with-a-separate-local-bare-repository)
  now has an explicit `kuku local-git` workflow. It checks one direct child
  at a time and advances a separate local bare branch. The checkout stays
  in place. Receipts are unsigned and require the local journal to verify.
- [Single-file rescue](README.md#rescue-one-file-on-linux) lets Linux
  users with a local JJ profile capture, verify and copy out one file.
  Opening a leaf requires consent to JJ retention. Repair requires a
  separate signed permission. A capture alone changes no checkout.

## Local landing and recovery

- `kuku init --line NAME` selects the protected primary bookmark for a
  colocated JJ/Git project. The default remains `main`.
- If an untracked entry disappears between listing and inspection during
  a Bough workspace check, Kuku repeats the full comparison once against
  the same commit. A tracked mismatch, a second disappearance or a
  persistent extra entry still stops the check. Even an empty, unignored
  directory counts as an extra entry. The check never replays a move
  or clears an earlier hold.
- [Local JJ trains](README.md#local-jj-trains-and-recovery) accept up to
  two exact commits and process them in order. Keep the ticket to inspect
  or recover an interrupted attempt.
- `kuku land --wait` waits for the primary lock. `kuku settle` can link a
  proven local outcome to the original receipts without replaying the move.

## Portable receipts

`kuku receipt export --out FILE` requires a fresh path. If another writer
creates that path during export, Kuku leaves the entry intact. With `--sign`,
reserve a second path for `FILE.sig.json`. If the receipt was written but
the signature could not be saved, treat the receipt as unsigned. See
[Portable receipts](README.md#portable-receipts) for verification steps.

## Verifying 0.6.0

1. For a binary install, [verify the signed checksum list](README.md#verify-the-release-before-you-run-it)
   with a trusted verifier, publisher key and the exact `v0.6.0` tag.
2. To compare builds, use the [offline CI recipe](ci/README.md) with
   Go 1.27.4 on Linux amd64 and the trusted public commit. It builds for
   Linux and macOS on amd64 and arm64. A cross-build checks compilation only.
3. Try the CLI on your own system with the
   [disposable project walkthrough](SETUP.md#explicit-setup-and-acceptance).

## Upgrading from `0.5.0` to `0.6.0`

- **Retraction of the `0.2.0` no-rename promise:** Earlier `0.2.0`–`0.5.0`
  documentation promised not to rename pre-existing internal schema and
  diagnostic identifiers. **That statement is retracted in `0.6.0`** for the
  fold/leaf schemas, leaf ownership, and portable CLI `--json` diagnostic codes
  mapped below (remaining internal compatibility identifiers stay pinned until
  later transitions). Existing retained records still keep their original bytes
  and hashes (never rewritten on read), while `0.6.0` ships **readers before
  writers**. Upgrade every reader before choosing the newer stored formats.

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

### `0.5 ↔ 0.6` Compatibility Matrix

| Pair | Can Alternate? | Behavior |
| --- | --- | --- |
| `0.5.0` writer and `0.6.0` reader | Yes | The reader accepts matching legacy records and preserves their bytes. |
| Default `0.6.0` fold and leaf writers and `0.5.0` readers | Yes for the stored legacy formats | These writers keep the legacy IDs and `"house"` ownership by default. |
| `0.6.0` settlement and `0.5.0` reader | No | The older client sees the original uncertain terminal and keeps the repository held. Upgrade to `0.6.0` to read the settlement. |
| Explicit `kuku.*` fold or leaf formats and `0.5.0` reader | No | Upgrade all readers before using the new identifiers or `"project"` ownership. |
| JSON consumers on `0.6.0` portable CLI | Breaking for legacy prefix parsers | Match `JJ_CONFIG_SOURCE_REFUSED`, `JJ_PROTECTION_EVAL_REFUSED`, and `CONFIG_SOURCE_DIFF_V1` (the legacy prefix is removed in `0.6.0`). |

# Kukunochi 0.5.0

## Changes since 0.4.0

- Fixed: with check isolation (`--isolation env`, `unshare` or `bwrap`, or
  `[isolation]` in `kuku.toml` or `.kuku/policy.json`), a green check now
  hands back its output digest. In 0.4.0 it did not, so local `kuku land`,
  `kuku qualify` and `kuku rollback` refused after green checks with "local
  check 1 is missing, changed, or not green" and moved nothing. The default
  (`isolation: none`) was not affected.
- New: local `kuku land`, `kuku qualify` and `kuku rollback` report the
  boundary their fresh checks ran in, in the same words as `kuku check`. The
  `isolation:` line goes to stdout after a success and to stderr after a
  refusal. With `--json` it is the `isolation` field of
  `kuku.local-land-result.v1`. Reused checks report
  `not run (reused checks)`, and a launch that cannot be confirmed reports
  `no check launch confirmed`. A refusal before the check stage reports no
  boundary.
- New: receipts record omitted checks. Local land, qualify and rollback
  receipts, Bough land records and Bough fold receipts carry
  `omissions_status: recorded` and name each configured check that did not
  run freshly, with its reason: `skipped by scope`, `not selected` or
  `reused green`. `kuku receipt export` carries the list, so
  `kuku receipt verify --forbid-omitted` passes when every configured check
  ran freshly. It still fails when any check was left out, and on receipts
  written by 0.4.0 (`not_recorded`).
- `kuku bough fold` prints its receipt as `Receipt: FILE@SHA256`, and its
  JSON carries it as `Receipt`. `kuku receipt export --terminal` takes that
  value. Exporting a fold receipt now recovers the fold's checks, the local
  profile digest, the tool pins and the omitted checks from the project's
  Bough store, with `policy_source: local-profile`. The store must be next
  to the receipt root, where kuku keeps it. `--state-dir` can name another
  directory for the Bough anchor file only. Without the store, a fold
  receipt still exports `policy_status: not_recorded` and
  `omissions_status: not_recorded`.
- Changed: in an exported Bough land receipt, `policy_sha256` is now the
  digest of the local profile file, as for land, rollback and qualify.
  0.4.0 used the digest of the profile's `qualification` section, so a
  `--policy-sha256` expectation pinned to that value now fails.
- The `--json` output of `kuku land`, `kuku qualify` and `kuku rollback` has
  a `receipt` field with the `FILE@SHA256` unquoted. Their text `Receipt:`
  line drops its quotes when the path holds only shell-safe characters. A
  trunk `kuku workset promote` still prints it in single quotes. New JSON
  keys in this release: `isolation` and `receipt` in
  `kuku.local-land-result.v1`, `Receipt` in the `kuku bough fold` result and
  `note` in `kuku check`. A decoder that rejects unknown keys will fail on
  them.
- New and opt-in: `--json=workset` on any `kuku workset` or `kuku branch`
  action prints `kuku.workset-result.v1` with `WORKSET_*` codes, plus
  `branch_schema` and `branch_code`. `--json` and `--json=branch` keep
  `kuku.branch-result.v1`. Both stay available through the full 0.5 series.
  Text from the `workset` spelling adds the new code in parentheses, for
  example `BRANCH_OPEN feat/ab (WORKSET_OPEN)`, and refusals read
  `BRANCH_REFUSED: (WORKSET_REFUSED) ...`. The `branch` spelling prints as
  before. See
  [Workset result compatibility](WORKSETS.md#workset-result-compatibility).
- Changed: a successful `kuku workset drop` reports `BRANCH_DROPPED` (or
  `WORKSET_DROPPED`), also with plain `--json`. 0.4.0 reported the state that
  remained, `BRANCH_OPEN` or `BRANCH_COLLECTED`.
- In a project with a local profile, worksets accept jj names such as `@-`
  or `main` for `collect`, `compose --expected` and `promote --expected` and
  `--commit`. Each command resolves all names once against one jj operation
  and prints each on stderr as `kuku: resolved "NAME" = ID`. Signed profiles
  still need full 40-character IDs, and `promote` still requires the current
  tip.
- `kuku workset show NAME` prints `PURPOSE=`, `MEMBERS=` and one
  `MEMBER[n]=` line per member, in `--index` order. When `--expected` is not
  the current trunk tip, `kuku workset compose` prints a warning on stderr
  and composes on the commit you gave. A stale Bough tip still refuses.
  `compose --preview` reports
  `PREVIEW=true (workset unchanged, preview recorded in the jj operation log)`.
- Changed: missing workset inputs are usage errors (exit 64), found before
  any profile lookup: `create` without `--purpose`, `collect` with no
  commits, `compose` or `promote` without `--expected`, `reconcile` without
  `--record`, an empty `--commit`, `--bough` or `--destination`, and an
  option that would take the next flag as its value, such as
  `--bough --json`. 0.4.0 used `--json` as the Bough name there. Workset
  refusals now give a specific `fix:`: the name rules, `replace` or `drop` in
  the same workset and then `compose --preview` after a conflict, and `list`
  or `create` for a missing workset.
- Changed: inside a trusted `kuku init` project, `kuku status` and
  `kuku doctor` work without `--profile`. They read the existing trust and
  never prompt for it or write it. 0.4.0 exited 64 with `invalid --profile`.
  Outside a project they exit 1 with `PROJECT_CONFIG_REFUSED`.
- New: `kuku check` returns RED with `CANDIDATE_CONFLICTED` (exit 1) before
  it runs any check when the candidate has unresolved jj conflicts. When the
  candidate is the base commit, it prints a `note:` line, and its JSON has
  `note`. For a local profile, its `OUTPUT_LIMIT` and `CHECK_TIMEOUT`
  remedies match those of `kuku land`.
- Fixed: the trust prompt of `kuku check` and `kuku land`, and guarded
  `kuku jj` and `kuku git`, refuse a `kuku.toml` with `[check_user]` before
  they prompt or write a profile. `kuku check` exits 4, `kuku land` exits 1
  with `REFUSED_BEFORE_MUTATION`, and `kuku jj` and `kuku git` exit 1. This
  closes the first of the two gaps named in 0.4.0. When the setting is
  refused, the `isolation:` line of `kuku check` reads `none (same uid)`.
  0.4.0 showed the check user there, though no check ran as that account.
  When the selected profile names a `check_user`, `CHECK_USER_UNAVAILABLE`
  now says to remove it from the profile, or to remove `[check_user]` from
  `kuku.toml` and run `kuku init` again.
- Not available yet: a dedicated check user. The second gap remains: after
  `main` was moved outside kuku, a recovery `kuku rollback` follows the last
  tip kuku landed, so a `check_user` only in the moved tip does not stop it.
  When the moved tip's `.kuku/policy.json` sets a `check_user`, the rollback
  now prints one `ROLLBACK_UNACCEPTED_TIP_POLICY` line on stderr. It does not
  block the rollback. See
  [Dedicated check user](SETUP.md#dedicated-check-user-not-available-yet).
- Security: `kuku scan` opens its policy file, `SHA256SUMS`, scanner reports
  and the files the built-in scanner reads without following symlinks. It
  reads a file only if it is the same file it checked. The built-in scanner
  skips a file that changed in between and reports no finding for it, as it
  already did for unreadable files.
- Changed: `kuku receipt export --out` and `kuku scan --out` no longer
  replace an existing file, directory or symbolic link, including one that
  appears while kuku writes. They exit 1 with `PORTABLE_RECEIPT_OUT_EXISTS`
  or `RELEASE_SCAN_REPORT_EXISTS` and leave it unchanged, as
  `kuku scan --init-config` already does with `RELEASE_SCAN_CONFIG_EXISTS`.
  `kuku scan` checks the path before it starts any scanner. The output is
  written in full under a temporary name and then linked into place, so the
  `--out` directory must support hard links. Choose a fresh path for each
  run. Before, `--out` replaced an existing file.
- Fixed: kuku releases the receipt-store lock explicitly when no child
  process borrowed it. Before, a process started at the same moment could
  hold the lock briefly, so a following step could find it held. This was
  seen in tests.
- `kuku` with no arguments lists every command. Nested help for each workset
  action and for `receipt export` and `receipt verify` now says more than the
  usage line. `kuku help` with an unknown topic or an extra word exits 64 and
  names it. 0.4.0 printed `unknown command: help`.
- The exported source is in gofmt form. Each Go file now ends with one
  newline; 0.4.0 added a second, so every exported file failed `gofmt -l`.
- A local build that carries no release version prints
  `kuku development build`. 0.4.0 printed `kuku 0.1.0` and then
  `development build`.
  Release binaries print their version as before.
- `kuku help receipt` no longer says that local receipts leave omissions
  unrecorded.
- Worksets and receipts have been run on Linux with jj 0.45.1 only. The
  0.5.0 binaries have not been run on macOS yet.

### Upgrading from 0.4.0

Do not switch a project back and forth between 0.4.0 and 0.5.0. Move it
forward once:

- If `kuku init` saves a usable main profile but Bough setup is on hold,
  it now exits 2 instead of 1. Scripts that only need the main line can
  use `kuku init --allow-boughs-held` to accept this outcome with exit 0.
  Boughs stay on hold.
- Before you install 0.5.0, finish or recover every Bough land with 0.4.0.
  If 0.4.0 stopped a Bough land after it recorded its checks, 0.5.0 cannot
  recover it. It refuses with "qualification omitted-check record differs
  from complete selection".
- Once 0.5.0 has landed in a project, do not go back to 0.4.0 there. Every
  receipt 0.5.0 writes has an `omissions_status` key. 0.4.0 refuses a
  receipt with a key it does not know, so it can refuse in that project.
- If you pinned `--policy-sha256` for an exported Bough land receipt, pin it
  again. 0.5.0 puts the digest of the whole local profile file there. 0.4.0
  put the digest of the profile's `qualification` section, so the old pin no
  longer matches.

The release files, `SHA256SUMS` and `SHA256SUMS.sig.json` (Ed25519, the same
publisher key `fe0b369d651dd064`) are attached to the `v0.5.0` release.

## What The Release Contains

This payload is exported from the exact source commit recorded in
`SOURCE_MANIFEST.json`. It is a release-only projection of the portable
`cmd/kuku` runtime dependency closure and the `internal/roomarchive` packages,
not a development checkout of its originating repository. Go files are
re-printed in gofmt form with module import paths rewritten and comments
removed (a few platform files keep their `//go:build` line), and three of them
are narrowed to the shipped `stones = off` setting; each entry under `files` in
`SOURCE_MANIFEST.json` names the `transform` applied to that file.
Source-owned installation adapters are excluded, and `*_test.go` test files
are omitted from the exported source tree.

Included commands: `init`, `check`, `land`, `rollback`, `qualify`, `status`,
`doctor`, `config`, `workset` (also spelled `branch`), `leaf`, `bough`,
`receipt`, `check-user` (account audit and unit preview only; no check runs
as a dedicated account yet), `stones`, `next`, `jj`, `git`, `shim`, `scan`,
`verify-release`, `version`, and `help`.

No background services, implicit remote configuration, or automatic publication
are included.

## Kukunochi 0.4.0 Release Notes

### Changes since 0.3.1

- New and opt-in: worksets. `kuku workset` is the new name for
  `kuku branch`, which still works. A workset groups exact commits, copies
  them onto the expected tip and promotes the result through the same checks
  as `kuku land`. Nothing happens unless you run it. Actions: `create`,
  `collect`, `list`, `show`, `drop`, `replace`, `compose` (with `--preview`),
  `promote`, `close` (`--force` for an unpromoted workset with members) and
  `reconcile`.
  `promote` takes `--compose`, or reuses an unchanged composed candidate, and
  no longer needs `--commit`. Inside a `kuku init` project `--profile` is
  optional. See [Worksets](README.md#worksets).
- What a workset lands is copies of your commits, with new IDs and a
  `Kuku-Compose:` trailer in each message. Your own commits and bookmarks stay
  untouched: compose, drop, replace and close never abandon a commit that you
  built on or named. `compose` reports per member whether its changes reached
  the candidate (`SURVIVAL`) and refuses conflicting members with
  `BRANCH_COMPOSE_CONFLICT`. `--preview` composes, reports and cleans up; it
  runs no checks. `collect`, `compose` and `promote` take full 40-character
  commit IDs, not jj names.
- Workset names may use letters, digits, `/`, `.`, `-` and `_`, up to 128
  characters (for example `feat/cd`). A closed name cannot be used again.
  Each collected member gets a `branch-member/...` bookmark that shows in
  `jj log` and as a Git branch, so `git push --all` would publish it; `close`
  removes these bookmarks.
- A workset can land on a Bough instead of `main`: create it with
  `--bough NAME` or `--destination bough/NAME`. The members are squashed into
  one commit on the Bough's tip and land through normal Bough custody, which
  prints `BOUGH_RECEIPT=FILE@SHA256`.
- New and opt-in: portable receipts. `kuku receipt export` turns a local land,
  rollback or qualify receipt, a Bough land record, or a Bough fold receipt
  (`receipts/trunk-generation-native-*.terminal.json`; the `record=` that
  `kuku bough fold` prints is refused) into a JSON file with no local paths (`kuku.portable-receipt.v1` in an in-toto
  Statement v1). `kuku receipt verify` checks it offline and can require a
  candidate, tree, line, operation, policy digest or terminal state. Version 1
  is unsigned and claims no SLSA level: its digest catches careless edits, it
  does not prove who made the file. See
  [Portable Receipts](README.md#portable-receipts).
- A portable receipt says which policy governed: `policy_source` is
  `committed` (then `policy_sha256` is the committed `.kuku/policy.json`'s
  digest and the checks carry their committed names) or `local-profile`
  (then it is a digest of your local profile: of the profile file for land,
  rollback and qualify, of its `qualification` section for a Bough land). A receipt that did not record a
  platform, its members or its policy says so (`not_recorded`), and an
  expectation about it fails closed instead of matching.
- Changed: in a project set up with `kuku init` whose base has no committed
  `.kuku/policy.json`, `kuku check` now runs the check from the local profile
  that `kuku init` created, with the same environment and timeout as
  `kuku land`, so `kuku land --compare-check` reports `CHECK_INPUT_MATCH` for
  the same tree. Before, it stopped with exit 4 (`POLICY_ON_LINE`). It now exits 0
  (green) or 1 (red), and 4 only when a check cannot be completed (for
  example `OUTPUT_LIMIT` or `TOOL_PIN_MISMATCH`). If a script reads exit 4
  as "no policy yet", update it. A candidate that adds a
  `.kuku/policy.json` is RED with `POLICY_AMENDMENT_REQUIRED`, even if its
  checks repeat the profile's; `COMMITTED_CHECKS_DIFFER` is added when a
  committed check runs a command the profile does not. If a committed check
  needs a tool the profile does not pin, the result is UNAVAILABLE (exit 4,
  `TOOL_PIN_MISMATCH`). It is still advice only.
- `kuku qualify` and a trunk `kuku workset promote` print their receipt as
  `Receipt: FILE@SHA256`, like `kuku land`; the JSON of a promotion carries it
  as `receipt`. `kuku help receipt` names where every kind of receipt lives.
- Not available yet: a dedicated check user. No kuku command runs checks as
  another account yet, so kuku refuses the setting instead of ignoring it.
  `kuku init` refuses `--check-user` and a `[check_user]` table in
  `kuku.toml`. `kuku check`, `kuku land`, `kuku qualify`, `kuku rollback`,
  `kuku workset promote` and Bough checks refuse with `CHECK_USER_UNAVAILABLE`
  when the local profile, the base's committed `.kuku/policy.json` or the
  candidate's names one. Two gaps: answering `yes` at the trust prompt of
  `kuku check` or `kuku land` for a `kuku.toml` with `[check_user]` writes a
  profile that names it (every command then refuses), and after `main` was
  moved outside kuku, a recovery `kuku rollback` follows the last tip kuku
  landed, so a `check_user` only in the moved tip does not stop it.
  `kuku check-user audit --user NAME` (Linux only) and
  `kuku check-user render-units` help prepare an account; they change
  nothing. See
  [Dedicated check user](SETUP.md#dedicated-check-user-not-available-yet).
- `kuku init` lists `kuku check`, `kuku status --profile ...` and `kuku land`
  as next steps. `kuku help exits` covers the new commands.
- The end-to-end run (`kuku init`, `check`, `land`) passes with the 0.4.0
  binaries on Linux (`amd64`, `arm64`) and on an Apple M4 (both builds, `amd64`
  under translation). Worksets and receipts have been run on Linux with
  jj 0.45.1 only.

The release files, `SHA256SUMS` and `SHA256SUMS.sig.json` (Ed25519, the same
publisher key `fe0b369d651dd064`) are attached to the `v0.4.0` release.

## Kukunochi 0.3.1 Release Notes

### Changes since 0.3.0

- Kukunochi runs on macOS. The release carries `kuku-darwin-arm64` and
  `kuku-darwin-amd64` beside the Linux binaries. The end-to-end run passes on
  an Apple M4 with macOS 26.7, for both builds (`amd64` under translation). No
  Intel Mac has run it. See
  [Kukunochi on macOS](README.md#kukunochi-on-macos) for what has not been
  tried there and which guarantees are weaker.
- The source tree carries its first dependency, golang.org/x/sys v0.44.0
  (BSD-3-Clause), in `vendor/`. Only macOS builds compile it. Its license and
  patent files ship beside the binaries.
- Fixed: `kuku scan` could not read Kingfisher's report and counted it as
  clean. It also lost the rule and file of Titus findings, and repeated
  findings from an earlier Titus scan. If you scanned with either through
  kuku 0.2.0 or 0.3.0, scan again. A report kuku cannot read now stops the
  scan. Checked with Betterleaks 1.10.1, Kingfisher 2.20.0 and Titus 1.3.1.
- Builds use `-mod=vendor` and still need no network.
- After a landing, `kuku land` and `kuku rollback` print the receipt as
  FILE@SHA256.
- Optional human-review landing gate (`review.required_for` in
  `.kuku/policy.json`, off by default for agents) is enforced on `kuku land`
  and `kuku land --bough`; pass `--review-approval <ref>` when required (the
  approval text is recorded and not verified).
- The install commands in the [README](README.md#install) work on both
  systems.

The release files, `SHA256SUMS` and `SHA256SUMS.sig.json` (Ed25519, the same
publisher key `fe0b369d651dd064`) are attached to the `v0.3.1` release.

## Kukunochi 0.3.0 Release Notes

### Changes since 0.2.0

- Local landing requires the committed check list. Keep additional checks
  local and configure all checks required by the project.
- Setup rejects rustup dispatchers in place of concrete tools. Checks
  disable automatic Rust toolchain installation.
- Compare the inputs behind two green results with `--compare-check`.
  A matching identity never substitutes for a landing receipt.
- Storage failures have their own remedies. Use `kuku doctor` to inspect
  temporary storage, then retry the same candidate after resolving the issue.
- Check the signed checksum list with a trusted verifier and an expected
  tag before installing a download. The [install guide](README.md#install)
  includes a first-install path from trusted source.
- Publisher tooling now applies an explicit `--scan-config` even when a
  report exists. A changed outcome requires a new scan and review.
  Contradictory scanner outcomes stop signing. Listed files and build
  identity are checked before the detached signature is written and again
  afterwards.
- The publisher can pin a landed generation pair for packaging and derive
  change subjects from the corresponding records. The binary reports the
  supplied receipt reference without claiming to have verified the records.
- `kuku next attest`, `kuku next verify` and `kuku next compare` handle unsigned build statements
  offline. Verify each statement against its own artifact, manifest and
  recipe before comparing. A matching statement alone cannot authenticate
  a publisher or establish a provenance level.

0.3.0 ships the changes above on top of 0.2.0. Its binaries, `SHA256SUMS`
and `SHA256SUMS.sig.json` (Ed25519, the same publisher key
`fe0b369d651dd064`) are attached to the `v0.3.0` release. The 0.2.0 notes
below still describe the rest of the tool.

## Kukunochi 0.2.0 Release Notes

## 0.2.0 Highlights

Items planned after `0.1.0` arrive here under `0.2.0` or remain deferred
(the published `0.1.0` tag is never re-cut). Summary of what ships in `kuku`
for `0.2.0`:

- **Pre-publish secret and leak checks (`kuku scan`):** A fixed set of five
  switchable external scanner adapters (`kingfisher`, `betterleaks`, `titus`
  with custom word templates, `gitleaks`, and external user-installed
  `trufflehog` — never vendored) plus an opt-in built-in pattern scanner
  (`builtin`, off by default), non-expert presets (`recommended`, `strict`,
  `offline`), and `kuku scan --detect` / `--init-config`.
  - **Secret-safe reports:** Zero characters of any detected secret are kept in
    reports, stdout, or stderr (type, length class, and file/line location
    only). Finding fingerprints use a per-report ephemeral random-key
    HMAC-SHA256 (key never written to disk; not plain SHA-256), and failing
    scanner stderr is reduced to exit code plus line and byte counts rather
    than copied raw.
  - **Defaults and limits:** `"human_review": true` is on by default and
    toggleable off (`"human_review": false` or `--human-review=false`).
    `"api_verify": false` is off by default; when off, `kuku` passes disable
    flags to `kingfisher` (`--no-validate`) and `trufflehog`
    (`--no-verification`), while `titus`, `gitleaks`, and `betterleaks` run
    with their own defaults and operator-supplied `extra_args` pass through
    unchanged. The `offline` preset refuses `"api_verify": true` in policy
    config (it does not add a network sandbox). The five external adapters are
    unit-tested against stub scripts in the source repository, not live
    upstream scanner binaries.
- **Opt-in Linux check isolation (`--isolation`, `[isolation]`):**
  - `off` (default): runs as the invoking user (`isolation: none (same uid)`).
  - `env`: clean environment plus kernel-sealed `memfd` execution for the
    check's own executable and its direct `#!` interpreter; always uses the
    host network; no namespaces or seccomp.
  - `unshare`: `user`, `ipc`, and `uts` namespaces (plus `net` unless
    `network=inherit`; `off` and `strict` take the same code path) plus sealed
    `memfd` execution; no `pid`/`mnt` namespace and no seccomp.
  - `bwrap`: `user`, `pid`, `ipc`, `uts`, and `mnt` namespaces, optional `net`
    isolation, seccomp filtering, kernel read-only bind mounts when `ro_tree`
    is set in config, and sealed `memfd` execution. Public installs verify
    that `/usr/bin/bwrap` and its parent directories up to `/` are root-owned
    and not group- or world-writable (`launcher=root-owned-nonwritable`), while
    pinned mode verifies an exact SHA-256 (`launcher=pinned-sha256`).
  - Sealed `memfd` execution closes the same-UID swap window only for the
    check's own executable and direct `#!` interpreter in `env`, `unshare`, and
    `bwrap` (not in `off`, and not for shared libraries, script arguments like
    `sh check.sh`, sourced files, or child processes; `#!/usr/bin/env ...` is
    refused with `INTERPRETER_UNPINNED`). `ro_tree` is off by default, is set
    in config (not by CLI flag), and in `env`/`unshare` clears write bits
    (which a same-UID check can restore). Exact green-reuse keys include the
    chosen isolation settings, and a `kuku check` flag cannot weaken the committed
    policy's isolation. If a requested boundary cannot be set up, `kuku check` refuses
    rather than falling back; its `isolation:` line names the selected boundary
    (`kuku land` prints no `isolation:` line). The `arm64` seccomp filter
    bytecode is built and unit-checked on the build host and has not yet been
    run on `arm64` hardware.
- **Opt-in `PATH` shim (`kuku shim`) and direct-command guards:**
  `kuku shim install`, `print-dir`, `status`, and `exec` intercept `jj` and
  `git` inside configured projects while passing through cleanly outside them
  (never editing shell startup files). On public profiles, the shim
  allows everyday leaf commands (`jj describe`, `jj new`, `jj status`,
  `jj diff`, `jj log`) so the README landing lines work literally, while
  refusing protected-bookmark moves (`main`, `bough/*`), operation-log
  rewrites, direct pushes, Git direct-ref mutations, chained relative `-C`
  targets, and ambient `GIT_DIR`/`GIT_WORK_TREE` targeting a configured
  project. Setting `direct_mode = "routed"` restricts the shim to the same
  read-only forms enforced by explicit `kuku jj` and `kuku git`.
- **Verified `kuku branch promote` scope admission:** `kuku branch promote`
  checks primary-line Bough scope while holding the repository lock before
  recording promotion intent, refusing with `BOUGH_SCOPE_UNVERIFIED` when a
  live Bough owns touched paths or custody is held.
- **Offline Ed25519 release verification (`kuku verify-release`):** Verifies
  detached `SHA256SUMS.sig.json` (`kuku.release-signature.v1`, carrying
  `format_version`, `suite_id`, and reserved `secondary_signatures` for a
  future second signature verified together with Ed25519) and every file digest
  listed in `SHA256SUMS`. Releases are **Ed25519-signed; post-quantum (ML-DSA)
  hybrid planned**.
  - **0.2.0 publisher signing key (`kuku.sig-suite.ed25519.v1`):**
    - `key_id`: `fe0b369d651dd064`
    - `public_key_hex`: `f5f464ce893ab1ea54fbb709104a97dce2eda770eeec41bb331eb13d6120da40`
    - Take this key from these notes or the README, never from a download.
- **Provenance and scope honesty:** The `0.1.0` binaries were reproduced
  byte-identical on two of the publisher's own hosts (cross-built for `arm64`);
  no provenance level under any named standard is claimed until independent
  repeated-build verification completes. Multi-machine Stones (`nats`),
  multi-machine Boughs, and projected multi-line bookmark creation remain
  outside the public export.

## The Publisher's Own Tools (Not In The Export)

`kuku-release` is the publisher's own release tool in the originating
repository and is **not** shipped in the public export. Readers receive
`kuku scan` (a pre-publish check) and `kuku verify-release`; the publisher's
signing gate and packaging checks run inside `kuku-release`:

- **`kuku-release scan` & fail-closed `kuku-release sign`:** Before signing
  `SHA256SUMS`, `kuku-release sign` requires a verified `SCAN_REPORT.json` (or
  `--scan-config`) and, when `"human_review": true`, an exact
  `--review-ack <report_sha256>`. Opting out requires explicit
  `--no-scan --reason "<text>"`, which records the reason inside the signed
  `SHA256SUMS.sig.json` metadata.
- **`kuku-release package`:** Checks compiled binaries via `debug/buildinfo`
  for `-trimpath`, `CGO_ENABLED=0`, absence of embedded VCS stamps, and
  baseline ISA (`GOAMD64=v1` / `GOARM64=v8.0` when present), and writes
  `BUILDINFO.json` and `SHA256SUMS`.
- **`kuku-release` export gate:** Checks `func init` and top-level package
  variable initializers in exported Go files (outside three hash-pinned Linux
  isolation/bootstrap files audited directly by SHA-256) and refuses
  package-level shadowing of seven Go builtins (`byte`, `error`, `false`,
  `make`, `new`, `nil`, `true`).
- **`kuku-release notes`:** Builds neutral landing ledgers from durable
  `*.terminal.json` receipts and fails loudly if any terminal receipt is
  unreadable or malformed rather than silently omitting it.

## The Road

Kukunochi grew out of a private landing guard. In September 2026 that guard
was a shell script that gated what could reach the main line of its
maintainers' own repository. The dated steps since then, by commit date:

- **12 October.** Go code first appeared in the guard's source directory.
- **15 October.** A package for sub-lines (Boughs) first appeared there,
  validating how one is formed.
- **2 November.** A commit first named Kukunochi, describing the guard as a
  tool. The first portable command arrived the same day: an advice-only
  `check` with a committed policy, run in a clean copy.
- **5 November.** The portable local core was separated out, and the exact
  release export first appeared.
- **1 December.** Public Boughs gained their lifecycle and recovery.
- **4 December.** The Stones trust root was written down as a document.

The guard's Go source has more than 500 commits, and it holds more than 3,700
test functions in about 600 test files. The tests stay in the originating
repository; [How to Verify](#how-to-verify) says what they establish for you.

**Now.** Kukunochi ships local protected-line landing with checked forward
rollback, local Boughs, worksets, portable receipts checked offline, explicit
1:1 submission to a designated bare-Git host (Stones A), opt-in Linux check
isolation, opt-in `PATH` shims, pre-publish secret/leak checks (`kuku scan`),
and offline Ed25519 release verification (`kuku verify-release`), which can
also require a second signature made with Ed25519 and ML-DSA together.
[Known Limits](#known-limits) names the edges.

**Next.** Planned beyond this release: a dedicated check user, multi-machine
Stones in the four slices named under [Changed](#changed), multi-machine
Boughs, projected multi-line bookmark creation, a release that carries the
second (Ed25519 and ML-DSA) signature, and an independent repeated-build
provenance check.

**Built, not enabled.** The next Guard generation, adaptive room capacity and
guarded room closing exist in the maintainers' source and are switched off in
the public release; [Changed](#changed) puts them in plain words.

## Added

- **Local repository setup and portable configuration:** `kuku init` validates a
  dedicated JJ home, retains exact JJ and check executable bytes
  (`local-byte-pin-v1`), freezes an immutable repository-bound settings
  generation (`kukunochi.guard-settings.v1` with reserved local allocator path
  `kuku-allocator`), and writes portable `kuku.toml` (`schema = "kuku.project.v1"`)
  plus `kuku config export` / `kuku config import`. Both interactive prompts and
  non-interactive scriptable flags (`--check`, `--check-tool`, `--check-arg`,
  `--home`, `--jj`, `--git`) are supported.
- **Protected-line landing, qualification, and forward rollback:** `kuku land`,
  `kuku qualify`, and `kuku rollback` run mandatory checks in fresh committed
  clean copies under an isolated empty temporary `HOME`, compare-and-swap
  (`--expected`), durable generation receipts, physical repository identity
  verification, and an invoking-project fence. Process-local JJ revset scoping
  on non-projecting mutations keeps original workspaces and dirty files
  untouched, and does not write persistent global JJ configuration.
- **Local content-scoped Boughs (`kuku bough`, `kuku check --bough`, `kuku land --bough`):**
  wall-first local sub-lines (`wall new`, `create`, `list`, `show`, `fold`,
  `retire`, `recover`) on local `stones = off` profiles (`kukunochi.bough-wall.v1`),
  capped at `256` live Boughs per project (`MaxLive = 256`). Fold composition
  refuses FUSE mounts observed via `/proc/self/mountinfo`. Concurrent lands on
  different Boughs serialize via a conservative project-wide recheck that reports
  when nothing was reserved or landed so the exact land command can be retried.
- **Designated-host Stones A (`kuku stones`):** explicit 1:1 bare-Git OpenSSH
  submission, query, host reception, and local reconciliation
  (`kuku stones submit`, `query`, `reconcile`, `receive`; defaults to `off`,
  exit `4`). One `kuku stones receive` OS account serves exactly one
  `(repository, line)` via its fixed `~/.config/kuku/stones-host.json` with no
  paths or config accepted on the wire; serving two simultaneous lines requires
  two independently provisioned accounts. Linear fast-forward SHA-1 candidates
  only (merge commits, SHA-256 repos, and JJ/Guard stores are refused). Exit
  codes: `0` `LANDED`, `1` `REFUSED`, `2` `BLOCKED`, `3` `RECONCILED`, `4`
  unavailable/`UNCERTAIN`, `64` usage.
- **Stones trust root and custody document ([TRUST_ROOT.md](TRUST_ROOT.md)):**
  who may enroll a node, the key and identity roles, where keys and state live
  on disk, replacement and revocation, and the stated non-proofs. It ships as
  a document: no `kuku` command in 0.2.0 enrolls a node or contacts a peer.
  Since 0.5.0 that page covers only what ships; this draft is kept unchanged
  in `TRUST_ROOT.md` at tag `v0.4.0`. The peer-discovery code that landed
  beside it in the originating repository is not part of this export; the
  deferred multi-machine slices use it first.
- **Advice-only pre-check (`kuku check`):** evaluates committed trees against
  committed `.kuku/policy.json` (or bootstrap `--policy FILE@SHA256`) using the
  caller's `PATH`, defaulting to `@-` against `main` in initialized projects.
  Exit codes are `0` (green), `1` (red), `4` (unable to check or operational
  report failure), and `64` (invalid usage).
- **Opt-in exact content-key green reuse (`kuku init --green-reuse`):** lets
  deterministic checks reuse a prior verified green receipt by digest when the
  complete tracked tree, policy, ordered check inputs, and measured toolchain
  match. Reused checks label the original receipt digest and still run fresh
  protected-line admission; no history scan is performed, existing profiles stay
  fresh by default, and `kuku check` remains strictly fresh and non-authoritative.
- **Work grouping, clean workspace retirement, and guide rails:** `kuku branch`
  manages explicit neutral purpose groups promoted onto the primary line through
  `kuku land` (with `kuku branch reconcile` for recorded promotion outcomes),
  `kuku leaf` manages profile-bound workspace retirement (qualified on Linux),
  and direct-command rails (`kuku jj`, `kuku git`, `--override REASON`) plus
  the opt-in `PATH` shim (`kuku shim`) default `jj_guards` on with `init` (and
  can disable guard switches via `--no-jj-guards`; on public profiles, explicit
  `kuku jj` and `kuku git` remain restricted to verified read-only forms
  regardless of `--no-jj-guards`).
- **Binary and payload metadata inspection:** `kuku version` reports the
  version (`0.2.0` for packaged `0.2.0` builds; `0.1.0` default in unlinked
  source builds), optional link-time release channel (`buildChannel=release`)
  and `publicSourceCommit` (decoupled from private originating commits), running
  binary SHA-256, and optional companion `<binary>.BUILDINFO.json` /
  `--buildinfo FILE@SHA256` verification status.

## Changed

- **Portable closure cleanup:** Unused archive, shim-handoff, helper-session,
  and fixed-allocator APIs are excluded from the portable runtime closure.
  Public diagnostics and remedies name `kuku` and concrete repository actions,
  and temporary check directories use `kuku` names.
- **Relative toolchain selectors and format continuity:** Project-relative
  supported Cargo configuration works without private repository paths, while
  source-side adapters keep their existing selector. Prior local settings
  remain readable with their original hashes; historical pre-`0.6.0` internal
  receipt/contract compatibility identifiers stayed unchanged in `0.2.0` rather
  than being silently rewritten or normalized (**superseded in `0.6.0`** — see
  the `0.6.0` Transition Mapping and Compatibility Matrix above).
- **Scope boundaries for 0.2.0:** Local Boughs (`stones = off`) and explicit
  1:1 designated-host Stones A (`kuku stones submit`/`receive`) are included.
  Multi-machine Stones providers, multi-machine Boughs, projected multi-line bookmark creation, remote
  check execution, signed installation adapters, and service activation are
  excluded or deferred outside this export.
- **Deferred beyond 0.2.0:** multi-machine Stones arrives in four
  slices, named here so that nothing above is read as implying them: (1) the
  offline core (record codec, authority custody ledger and state machines);
  (2) transport over a tailnet, with device enrollment; (3) multi-line
  submission, two-parent Bough fold bundles and peer object fetch; (4) the
  composition of these with the guard, portable Bough formation adoption, and
  an acceptance proof on two physical hosts. Until a slice ships, 0.2.0 does
  none of what it names.
- **Built, not enabled in 0.2.0:** 0.2.0 ships the verified current Guard;
  Guard3, dynamic capacity, and RoomClose are not enabled. In plain words: the
  next Guard generation (an install that lets independent landings proceed in
  parallel), a room capacity that adapts to the machine instead of a fixed
  cap, and the guarded closing of finished rooms exist in the maintainers'
  source and are switched off. Nothing in this release enables them or
  describes them as available.
- **Public attribution and licensing:** Ships under Apache 2.0 (`LICENSE`,
  `NOTICE`, `CONTRIBUTING.md`, `CREDITS.md`). `THIRD_PARTY_NOTICES.md` retains
  the go-toml MIT notice as provenance for excluded test inputs; no go-toml
  code is included.

## Fixed

- **Configured `kuku check` defaults and refusal exit code:** Inferring `@-`
  and `main` from an initialized project now fails closed with exit `4`
  (`CHECK_INFERENCE_REFUSED`) rather than conflating setup/resolution failures
  with exit `1` (red check failure).
- **Diagnostics and provenance honesty:** Setup records explicit
  `upstream_verification: not-performed` alongside `local-byte-pin-v1` rather
  than inventing package signatures, and standalone non-interactive
  script-argument checks are preserved cleanly without unsafe symlink or `env`
  indirection.

## Security

- **Execution trust boundary:** By default, checks run selected project code as
  the current OS user without a sandbox (`isolation: none (same uid)`). On Linux,
  opt-in `[isolation]` / `--isolation env|unshare|bwrap` adds per-mode
  containment as detailed in [README](README.md#boundaries) (with `bwrap`
  verifying a root-owned, non-writable `/usr/bin/bwrap` in public installs and
  an exact SHA-256 in pinned mode; `arm64` seccomp bytecode is unit-checked on
  the build host and not yet run on `arm64` hardware). Read [README](README.md)
  before initialization or mutation, and inspect uncertain outcomes instead of
  retrying them.
- **Portable TOML privacy:** Arguments containing `=` stay local (`check_args_private = true`)
  and are omitted from `kuku.toml`, but free-form shell strings or paths are
  not exhaustively scanned—inspect exported `kuku.toml` files before sharing.
- **Reporting:** Report security issues following
  [SECURITY.md](SECURITY.md).

## Known Limits

- Legacy receipt roots need a unique operation-ancestry order within the proof
  budget. A missing operation can be restored; intact over-budget history or
  incomparable anchors have no in-product recovery. Preserve those HOLDs.
- `qualify` runs the full check set plus applicable path-class checks, not
  necessarily just the checks a normal land of the same diff would select.
- Public Boughs are local-only (`stones = off`), capped at `256` live Boughs
  (`MaxLive = 256`), refuse FUSE mounts during fold composition, and serialize
  concurrent lands across different Boughs via a conservative pre-reservation
  recheck refusal (safe to retry when the refusal reports nothing was reserved
  or landed). `--bough` is not supported on `qualify` or `rollback`. A Bough
  fold that finds the project's generation lock held by another kuku process
  waits for it for up to two minutes before it refuses; the refusal reports
  that nothing was published, and the fold can be run again once the other
  process finishes.
- `kuku branch promote` verifies primary-line Bough scope while holding the
  repository lock before recording promotion intent; candidates that
  touch a live Bough's owned scope or encounter held public Bough custody are
  refused with `BOUGH_SCOPE_UNVERIFIED` (exit `1`) before any promotion intent
  is written.
- Stones A (`kuku stones`) requires one independently provisioned host OS
  account per `(repository, line)`, accepts linear fast-forward SHA-1
  candidates only, is supported only on a bare Git repository, and cannot
  carry 2-parent Bough fold commits. Multi-machine Stones joining and
  synchronization (`nats`) are not shipped.
- Physical repository replacement or re-creation selects a fresh identity
  namespace. It does not migrate or resolve the old namespace's receipts or
  HOLDs. Inspect and retain the old custody before deliberately initializing a
  replacement, even when its pathname and Git data are unchanged.
- A changed execution-home identity, owner, group, or frozen mode can prevent
  both admission and re-init. There is no home migration command. A blanket
  `chmod 700` is not a repair for a profile frozen with a different mode.
- A first `init` interrupted after profile freeze but before the current-profile
  note is saved can leave a held setup without a baseline note to restore.
  Preserve the frozen profile and partial state for explicit recovery; no
  automatic recovery for that interval is provided.
- Execution-home discovery is scoped to the invoking client's `HOME`. A new
  client `HOME` can select a separate history. Continue using the same client
  `HOME` or an explicit existing `--profile`; isolated walkthrough client homes
  are not automatically discovered from an everyday shell.
- Any argument containing `=` marks the complete check argv private, including
  ordinary flags such as `-count=1`. A teammate must explicitly supply that
  complete command on a new machine. Embedded paths or secrets in arbitrary
  shell text are not comprehensively detected: inspect exported TOML yourself.
- A retained executable runner has a different `$0` and containing directory.
  It is not a relocated bundle. Scripts that locate the project using `$0`
  must instead use the staged working directory, or be passed as a committed
  relative script argument to a measured interpreter. Checks can still read
  mutable external data; neither form promises hermetic execution.
- Plain re-init of an `env`-wrapped retained runner can retain its old copy
  rather than adopt edited source. Supply the complete original `--check-tool`
  and `--check-arg` sequence explicitly when renewing it, and inspect the
  preview. An identical explicit `env`-wrapped re-init can still report a
  private-argv change because the retained executable path differs from its
  source path.
- Legacy pre-retention `env`-wrapped runners may still name an old workspace
  until explicitly rebound; unsafe standalone script paths in native local
  profiles are refused, not silently migrated. Re-init's generated diagnostic
  command may name a retained copy and can re-enable optional JJ guards. Do not
  accept its TOML rewrite blindly: supply the original portable selector and
  guard choice.
- The missing-TOML remedy cannot discover a custom legacy execution home. Prefer
  the existing exact `--profile` or restore the committed TOML from `main`
  before initializing another history.
- Configuration trust lives under the invoking user's real `HOME`
  (`$HOME/.local/state/kukunochi/config-trust`), outside the repository and
  outside `--home`, so repository status and VCS watches do not observe that
  per-user trust store.
- Initialization requires a usable Git executable even when Jujutsu is already
  installed.
- The publisher's export gate inspects `func init` and top-level package
  variable initializers in exported Go files (outside three hash-pinned Linux
  isolation/bootstrap files audited directly by SHA-256), refusing unreviewed
  init-time calls and package-level shadowing of seven Go builtins (`byte`,
  `error`, `false`, `make`, `new`, `nil`, `true`) before producing output.

## How to Verify

This export omits `*_test.go` test suites by design (`go test` is not run inside
the exported tarball). Release verification follows six distinct
layers—distinguishing what a source export establishes on its own from
optional packaging checks and release-time acceptance runs:

1. **Pre-export test qualification:** In the originating repository, Go tests
   qualify the exact pre-export source commit named in `SOURCE_MANIFEST.json`.
2. **Source manifest binding:** Exporting writes `SOURCE_MANIFEST.json`,
   binding the originating source commit and file hashes to the exported source
   tree hashes. Every exported file matches its recorded digest in
   `SOURCE_MANIFEST.json`.
3. **Binary checksums (`SHA256SUMS`) and `BUILDINFO.json`:** Packaged releases
   include `SHA256SUMS` (and `BUILDINFO.json` when packaged via
   `kuku-release package`; the `0.1.0` and `0.2.0` releases shipped no
   `BUILDINFO.json` companion). Run `sha256sum -c SHA256SUMS`
   inside the extracted payload to verify the listed binaries (an enclosing
   archive itself requires its own separately supplied digest). After
   installing, `kuku version` prints `kuku` and the release version, such as
   `kuku 0.5.0` (release binaries are built with
   `-X main.version=<version> -X main.buildChannel=release` and
   `-X main.publicSourceCommit=<tag-commit>`; a local build without them prints
   `kuku development build`), `public-source <commit>`,
   `binary-sha256` (matching `SHA256SUMS`), and companion `BUILDINFO`
   verification status (`not present` when no companion
   `<binary>.BUILDINFO.json` sits beside it, or `buildinfo unavailable (...)`
   in a folder writable by group or others); it exits `0`.
4. **Reproducible double-build comparison (optional `--compare`):**
   `kuku-release package`, the publisher's packaging tool, is not part of this
   export and does not compile binaries itself; when a caller
   supplies a second separately built tree via `--compare`, it verifies byte
   equality between matching compiled Linux `amd64` or `arm64` binaries. See
   [Install](README.md#install) for the exact offline build recipe.
   Cross-compilation and byte comparison establish build reproducibility, not
   publisher identity or target hardware runtime acceptance.
   The `0.1.0` binaries were reproduced byte-identical on two of the publisher's
   own hosts (cross-built for `arm64`). Two builds by the same publisher show
   that the build is reproducible. They are not an independent check: that
   takes someone outside the publisher who rebuilds from the public source and
   publishes the result. None has been published yet.
   If two builds disagree before a release is published, the release waits
   until the difference is explained. A mismatch found after publication is
   handled as a security report: see [SECURITY.md](SECURITY.md).
5. **Runtime acceptance walkthroughs (`amd64` and `arm64`):** The
   [Explicit Setup And Acceptance](SETUP.md#explicit-setup-and-acceptance)
   procedure exercises `kuku init`, `kuku check`, `kuku land`, stale
   `--expected` refusal, and checked forward `kuku rollback` in a clean
   environment without mutating dirty working-copy files. Do not infer
   completed `amd64` or `arm64` fresh-hand walks from a source export alone;
   confirm the current release's runtime walk records separately.
6. **Publisher release signature and disclosure:** A plain SHA-256 checksum
   verifies byte consistency with the payload, not publisher identity
   (`checksum != release signature`). Releases are **Ed25519-signed**.
   `kuku verify-release --second-key` can also require a second signature
   file, `SHA256SUMS.hybrid.sig.json`, made with Ed25519 and ML-DSA together.
   No release has been published with that file, and no second key has been
   announced. The publisher signing key, the same
   since 0.2.0, is `key_id` `fe0b369d651dd064` (`suite_id`
   `kuku.sig-suite.ed25519.v1`, `public_key_hex`
   `f5f464ce893ab1ea54fbb709104a97dce2eda770eeec41bb331eb13d6120da40`).
   Take this key from these notes or the README, never from a download: a key
   read from the downloaded signature would let the download choose its own
   identity. Verify both the detached `SHA256SUMS.sig.json` signature and every
   file checksum offline with the exact tag you expect, such as `v0.5.0`:
   `kuku verify-release --dir . --pubkey f5f464ce893ab1ea54fbb709104a97dce2eda770eeec41bb331eb13d6120da40 --tag v0.5.0`.
   See [SECURITY.md](SECURITY.md) before evaluating untrusted repositories.
