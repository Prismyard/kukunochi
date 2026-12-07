# Kukunochi 0.1.0 Release Notes

This payload is exported from the exact source commit recorded in
`SOURCE_MANIFEST.json`. It is a release-only projection of the portable
`cmd/kuku` runtime dependency closure and the `internal/roomarchive` packages,
not a development checkout of its originating repository. Go files are
re-printed with module import paths rewritten and comments removed (a few
platform files keep their `//go:build` line), and three of them are narrowed
to the shipped `stones = off` setting; each entry under `files` in
`SOURCE_MANIFEST.json` names the `transform` applied to that file.
Source-owned installation adapters are excluded, and `*_test.go` test files
are omitted from the exported source tree.

Included commands: `init`, `check`, `land`, `bough`, `stones`, `qualify`,
`rollback`, `branch`, `leaf`, `config`, `doctor`, `status`, `jj`, `git`, and
`version`.

No background services, implicit remote configuration, or automatic publication
are included.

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

**Now.** 0.1.0 ships local protected-line landing with checked forward
rollback, local Boughs, and explicit 1:1 submission to a designated bare-Git
host (Stones A). [Known Limits](#known-limits) names the edges.

**Next.** Planned for 0.1.x: multi-machine Stones in the four slices named
under [Changed](#changed), multi-machine Boughs, projected multi-line bookmark
creation, and an independent repeated-build provenance check.

**Built, not enabled.** The next Guard generation, adaptive room capacity and
guarded room closing exist in the maintainers' source and are switched off in
0.1.0; [Changed](#changed) puts them in plain words.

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
  a document: no `kuku` command in 0.1.0 enrolls a node or contacts a peer.
  The peer-discovery code that landed beside it in the originating repository
  is not part of this export; the multi-machine slices coming in 0.1.x use it
  first.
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
  and optional direct-command rails (`kuku jj`, `kuku git`, `--override REASON`)
  default on with `init --jj-guards` and can be omitted via `--no-jj-guards`.
- **Binary and payload metadata inspection:** `kuku version` reports the
  version (`0.1.0`), optional link-time release channel (`buildChannel=release`)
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
  remain readable with their original hashes, and internal hash-bound
  `bifrost.*` receipt/contract identifiers stay stable rather than being
  silently rewritten or normalized.
- **Scope boundaries for 0.1.0:** Local Boughs (`stones = off`) and explicit
  1:1 designated-host Stones A (`kuku stones submit`/`receive`) are included.
  Multi-machine Stones providers (`nats` canonical, `loom`, `auto`; `git`
  legacy), multi-machine Boughs, projected multi-line bookmark creation, remote
  check execution, signed installation adapters, and service activation are
  excluded or deferred outside this export.
- **Coming in 0.1.x, not in 0.1.0:** multi-machine Stones arrives in four
  slices, named here so that nothing above is read as implying them: (1) the
  offline core (record codec, authority custody ledger and state machines);
  (2) transport over a tailnet, with device enrollment; (3) multi-line
  submission, two-parent Bough fold bundles and peer object fetch; (4) the
  composition of these with the guard, portable Bough formation adoption, and
  an acceptance proof on two physical hosts. Until a slice ships, 0.1.0 does
  none of what it names.
- **Built, not enabled in 0.1.0:** 0.1.0 ships the verified current Guard;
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

- **Execution trust boundary:** Checks run selected project code as the current
  OS user without a sandbox. Use an external container or VM boundary for
  untrusted inputs, read the [README](README.md) before initialization or
  mutation, and inspect uncertain outcomes instead of retrying them.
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
- `kuku branch promote` is refused in this release (`BOUGH_SCOPE_UNVERIFIED`,
  exit `1`), although `kuku help` lists it. Land a group's commits with
  `kuku land`.
- Stones A (`kuku stones`) requires one independently provisioned host OS
  account per `(repository, line)`, accepts linear fast-forward SHA-1
  candidates only, is supported only on a bare Git repository, and cannot
  carry 2-parent Bough fold commits. Multi-machine Stones joining and
  synchronization (`nats`) are not shipped in v0.1.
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
- The publisher's export gate refuses an unreviewed `func init` in an exported
  file. It does not refuse package-level variable initializers, which also
  run before `main`. When you audit this source, read those initializers
  yourself.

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
3. **Binary checksums (`SHA256SUMS`):** Packaged releases include `SHA256SUMS`.
   The 0.1.0 packages ship no `BUILDINFO.json` and no `<binary>.BUILDINFO.json`
   companion, so `kuku version` prints the three `not present` lines named
   below. Run `sha256sum -c SHA256SUMS`
   inside the extracted payload to verify the listed binaries (an enclosing
   archive itself requires its own separately supplied digest). After
   installing, `kuku version` prints `kuku 0.1.0`, `public-source <commit>`
   (for release binaries built with `-X main.buildChannel=release` and
   `-X main.publicSourceCommit=<tag-commit>`), `binary-sha256` (matching
   `SHA256SUMS`), and `BUILDINFO` consistency (or three expected `not present`
   lines when no companion `<binary>.BUILDINFO.json` sits beside it; in a
   folder writable by group or others the first reads
   `buildinfo unavailable (...)` instead); it exits `0`.
4. **Reproducible double-build comparison (optional `--compare`):**
   `kuku-release package`, the publisher's packaging tool, is not part of this
   export and does not compile binaries itself; when a caller
   supplies a second separately built tree via `--compare`, it verifies byte
   equality between matching compiled Linux `amd64` or `arm64` binaries. See
   [Install](README.md#install) for the exact offline build recipe.
   Cross-compilation and byte comparison establish build reproducibility, not
   publisher identity or target hardware runtime acceptance.
   The 0.1.0 binaries rest on the pre-export test qualification above and on
   this reproducible-build recipe. An independent repeated-build provenance
   check has not been completed for 0.1.0; it is planned for 0.1.x.
5. **Runtime acceptance walkthroughs (`amd64` and `arm64`):** The
   [Explicit Setup And Acceptance](README.md#explicit-setup-and-acceptance)
   procedure exercises `kuku init`, `kuku check`, `kuku land`, stale
   `--expected` refusal, and checked forward `kuku rollback` in a clean
   environment without mutating dirty working-copy files. Do not infer
   completed `amd64` or `arm64` fresh-hand walks from a source export alone;
   confirm the current release's runtime walk records separately.
6. **Publisher signature and disclosure:** A SHA-256 checksum verifies byte
   consistency with the payload, not publisher identity (`checksum != signature`),
   unless a separate publisher signature accompanies the release tag. See
   [SECURITY.md](SECURITY.md) before evaluating untrusted repositories.
