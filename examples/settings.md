# A Usable Local Main Profile

Settings contain physical repository identity and local executable digests.
A copied example with invented inode numbers or hashes would not be usable.
Generate a real immutable profile for the repository instead:

```sh
profile=$(kuku init --repo "$(pwd -P)" --home /absolute/kuku-home \
  --jj "$(realpath "$(command -v jj)")" \
  --check-tool "$(realpath "$(command -v sh)")" --check-arg check.sh)
kuku land --profile "$profile" --expected FULL_BASE_ID FULL_CANDIDATE_ID --json
```

`/absolute/kuku-home` is a directory kept for kuku, not your everyday home: it
holds a JJ user config with only `user.name` and `user.email`. `init` and
every landing refuse a home whose JJ config contains anything else. The
[README](../README.md#a-home-for-kuku) explains how to prepare it, and why the
candidate should be the parent of your working copy rather than the commit
your working copy is on.

The repository must be colocated JJ/Git with equal, existing `main` and
`main@git`. `check.sh` is read from the candidate's private committed copy; it
must be committed there. To require Go tests instead, select the resolved Go
executable with `--check-arg test --check-arg ./...`. Its child tool availability
is part of your local environment; this does not provision a toolchain.

Use `--json` on `init` to receive `profile_reference`, the exact profile file
and digest, and the retained JJ / check executable pins. The default output is
only the usable `FILE@SHA256` reference. Every profile generation is immutable.
No global JJ configuration, installed command shim, or service is activated.
Setup writes portable `kuku.toml` in the workspace, stages atomic publication
inside its `.jj/kuku-project-publication`, and keeps private trust and the
execution-home anchor under the invoking user's
`$HOME/.local/state/kukunochi/config-trust`. That trust location is independent
of the dedicated `--home` and is not a portable settings export.

The generated configuration selects:

- Protected bookmark `main`, local landing, no original workspace projection.
- One mandatory full check set, with the explicit executable and ordered args.
- Local-only qualification, concurrency one, and a 262144-byte output cap.
  Landing checks run with a private empty `HOME` and a fixed environment; see
  [the landing check environment](../README.md#the-landing-check-environment).
- Separate repository-namespaced custody under the chosen home directory:
  `.local/state/kukunochi`, `.local/share/kukunochi`, and `.local/lib/kukunochi`.
- Locally retained JJ bytes, `local-byte-pin-v1` provenance, and an explicit
  `upstream_verification: not-performed` record. No signed package is invented.
- Schema `kukunochi.guard-settings.v1`, with the reserved local allocator path
  named `kuku-allocator`. Older local settings retain their exact prior format
  and digest when read; there is no implicit migration or authority widening.
- Multi-machine coordination (`stones`) off in the settings profile. No remote
  nodes, transport grants, or installation activation. (Explicit 1:1 bare-Git
  SSH submission uses separate `kuku stones` client/host configs; see the
  [README](../README.md#stones-a-designated-bare-git-ssh-host).)

Keep those private custody directories, not just the printed reference.
Deleting them loses the retained tool or transaction evidence. A receipt hold
must be inspected before configuration is changed or another mutation is tried.
Running `init` again does not clear a hold or repair an uncertain mutation.

The private execution-home anchor is part of that history. A lost binding may
be recovered with `kuku init --home` naming the same anchored physical home;
restore missing profiles, retained tools and receipts from backup first. A
different home is refused, not an implicit history reset. There is no automatic
home-move command. Preserve the old custody and arrange an explicitly reviewed
migration rather than deleting the anchor or copying only one profile file.

## Deferred Predecessor Coverage

This is a design option, not implemented wire format or a recovery command.
Unorderable legacy roots currently remain HOLD. The proposed mechanism was:

> Optional PreviousHeads []string (sorted completed head transaction IDs, omitted
> for legacy/single-predecessor cases), alongside existing PreviousTransaction
> as selected policy-base head. Publication under receipt lock binds exact
> retained head coverage; generic validation rejects missing references,
> forks/cycles and malformed coverage. This collapses covered legacy roots to
> one causal head, so later commands need no ancient-op ordering. If legacy op
> ancestry is unavailable, ONLY explicit qualify may recover, and it must
> classify the UNION of diffs from EVERY possible retained head candidate to
> the current tip, then run full configured policy/checks. Ordinary land/rollback
> never arbitrarily pick a base. That is stricter than any single possible last
> tip and never uses wallclock or unchecked cache. Missing candidate commits
> still require restoration, not invented evidence. The Rust pair reader would
> validate field shape only and state it cannot prove coverage/base lineage;
> Go root validation owns that proof.

It is deferred until a real migration need justifies another receipt-contract
extension. Do not infer coverage from the mere presence of a linked chain.

## Exact Green Reuse

For deterministic checks whose inputs are committed or explicitly pinned, add
`--green-reuse` to `init`. The immutable profile then selects
`qualification.qualification.green_reuse = "exact-content-v1"`. Omitting it
retains fresh execution and the previous profile encoding.

Reuse is a direct content-key lookup, not a search through earlier runs. The
key binds the complete tracked tree, policy, ordered check inputs, configured
isolation settings, and measured toolchain identity. A hit still validates its
original green receipt and performs fresh protected-line admission. Reused
checks carry an explicit `reuse` reference to that receipt by digest; their
retained execution metadata describes the original run, not a new one. A
different tree, policy, isolation boundary, argument or measured tool does not
match. Missing or corrupt referenced evidence never establishes green.

This opt-in is not proof that an arbitrary command is deterministic. Do not use
it for checks depending on unpinned network services, changing external files or
other mutable inputs not represented in the key. Native qualification executes
fresh when its exact pre-run node, environment or toolchain cannot be measured;
an allowlist alone is not an observation of a remote machine.

## Optional Direct-Command Guide Rails

Standard `jj` and `git` remain untouched. New `init` defaults the direct-command
switches on; `init --no-jj-guards` explicitly disables them. `init --jj-guards`
selects all
direct-command switches in a single immutable `jj_guards` object; `--git FILE`
also retains an explicitly selected Git executable. This creates settings, not
PATH entries, shell functions or activation. Use the explicit entry points:

```sh
kuku jj --profile /absolute/settings.json@SHA256 -- --no-pager --ignore-working-copy log
kuku git --profile /absolute/settings.json@SHA256 -- --no-pager status
```

With a profile from a successful `kuku init`, these entry points pass read
forms only:

- JJ: `--version`; or `--no-pager` and `--ignore-working-copy`, then `root`,
  `status`, `log` (optionally `--no-graph`, `--reversed`), `show` or `diff`
  with exactly one of `--git`, `--summary`, `--stat`, or `bookmark list`
  (optionally `--all-remotes`, `--tracked`, `--conflicted`, `--no-graph`).
- Git: `--version`; or `--no-pager`, then `status` (optionally `--short`,
  `-s`, `--branch`, `-b`, `--porcelain`, `--long`, `-z`, `--ignored`),
  `show-branch`, `remote` (optionally `-v` or `--verbose`),
  `config --get NAME`, or `worktree list` (optionally `--porcelain`, `-z`,
  `-v`, `--verbose`). `-C` with the profile's repository path may come just
  before or just after `--no-pager`.

Every other form refuses with `BOUGH_SCOPE_UNVERIFIED`, whatever the switches
below say and with or without `--override`: a direct command holds no claim on
the protected line, so it may look but not move. When you opt in to the `PATH`
shim (`kuku shim install` and prepending `kuku shim print-dir` to `PATH`) on a
public profile, everyday `jj` commands in the repository (`jj describe`,
`jj new`, `jj status`, `jj diff`, `jj log`) are checked against the enabled
command guards without enabling `default_room_snapshot` by default, while
protected-bookmark moves, operation-log rewrites, direct pushes, Git direct-ref
mutations, chained `-C` targets, and ambient `GIT_DIR`/`GIT_WORK_TREE` targeting
a configured project are refused. Setting `direct_mode = "routed"` in `kuku.toml`
(or `kuku init --direct-mode routed`) routes the shim strictly through the same
read-only gate as `kuku jj`/`kuku git`. The rest of this page describes mutating
forms, opaque commands and what the override can waive; none of that is reached
by explicit `kuku jj`/`kuku git` on a public profile, where those forms refuse
first with `BOUGH_SCOPE_UNVERIFIED`.

Outside the unmigrated House adapter, inspection and the child share one
closed environment: PATH is the profile's execution path, HOME is its frozen
`config_home`, LC_ALL=C and TZ=UTC. Caller HOME, XDG, JJ_CONFIG and GIT_CONFIG
overrides are not inherited. Git also reads identity/configuration from this
HOME, not the caller's `~/.gitconfig`. Missing or replaced home directories,
or changes to their owner, group or mode, refuse before launch. Directory
contents are not pinned by this custody check. Legacy profiles require explicit
migration with `kuku init`. All-OFF settings do not remove these checks.

The unmigrated `policy: "house"` adapter is the sole compatibility exception:
only an empty `config_home` with absent `config_home_identity` and the complete
installed tool/evidence/protected-name/publication adapter preserves its prior
calling-shell environment. A partial tuple, invalid nonempty home, or missing
adapter refuses. A valid nonempty home uses the closed environment above.
House-home migration is separate; no frozen-HOME claim is made for the legacy
House adapter.

Each boolean is independent. Omission of the entire object means all OFF and
preserves older settings bytes. Disabled switches are reported as `not inspected
(OFF)`; no adjacent switch is silently enabled. An enabled guard is not a claim
that every conceivable tool syntax is understood: unproved relevant mutation
forms refuse with their named condition and fix.

Retained Git has basename `git` beneath its digest directory, so Git does not
interpret the executable's filename as an implicit subcommand. Both discovery
and execution verify the retained executable bytes; neither falls back to PATH.

| Switch | Enabled Behavior |
| --- | --- |
| `oplog_rewrite` | Refuse blind undo/redo and operation-history recovery mutations. |
| `own_op_revert` | Refuse with `OWN_OP_REVERT_UNPROVEN`; no automatic safe-undo exception is claimed. |
| `protected_bookmarks` | Protect configured primary (`main`) and reserved sub-line (`bough`, `bough/*`) bookmark names and their observed rewrite ancestry. |
| `push` | Refuse direct publication (`PUSH_REFUSED`). |
| `default_room_snapshot` | Refuse commands that snapshot the configured default checkout. |
| `alias_and_ambient_config` | Inspect explicit built-ins, overrides and persistent JJ configuration through the existing closed config-source reader. |
| `foreign_workspace_cwd` | Warn about caller-relative paths; do not refuse. |
| `rewrite_with_descendants` | Refuse foreign/shared or unproved descendant effects; names/authors do not establish ownership. |
| `abandon_unlanded_evidence` | Retain receipt and landing carriers, including squash sources; unavailable evidence coverage refuses. |
| `git_direct_refs` | Refuse protected or unproved direct Git reference movement. |
| `git_history_rewrite` | Refuse rebase, hard reset and amend in the configured default checkout. |
| `push_remote_allowlist` | Require one explicit remote named in `allowed_remotes`; empty means no allowed destination. |
| `commit_message_neutral` | Advisory warning for coordination identifiers, never a refusal. |

The optional `git` member is `{ "path": "/absolute/retained/git", "sha256":
"FULL_SHA256" }`. There is no Git PATH fallback. `allowed_remotes` contains
literal remote names, not URLs or patterns; it does not pin a remote's URL or
grant permission to publish. With `push` ON, an allowlisted remote alone does
not make a direct push permitted.

The portable evidence census validates retained local receipt pairs.
Unknown/malformed evidence is a hold, not permission to discard it.

These are cooperative, sampled guide rails, not authorization or serialization.
Workspace origin and a shared UNIX UID do not authenticate ownership of an
operation's effects. Recovery refusals name the exact read commands, the manual
owner-by-owner repair route and ledger recording. The configured raw executable
remains the visible emergency path. It bypasses these checks. Config/alias
inspection OFF is still reported as not inspected, but it does not exempt opaque
commands from another enabled effect guard's scope proof: those commands refuse
with `COMMAND_ALIAS_UNPROVEN`. All-OFF and advisory-only settings still delegate
without effect inspection. Graph insertion, parallelization, bulk fetch and
unparsed publication/ref-write forms also refuse under the relevant guard.
Concurrent writers can
act after the final observation; no expected-head CAS is invented.

Land/fold reference protection never consults these optional switches and cannot
be turned off by them.

## Recorded Single-Command Override

An explicit override can waive one optional rail refusal for a fully classified
command. It never waives protected-line checks or makes unknown effects safe:

```sh
kuku jj --profile /absolute/settings.json@SHA256 \
  --override "inspect this checkout despite its snapshot rail" -- \
  --no-pager status
```

With a profile from a successful `kuku init`, the override does not widen the
read forms above. The command shown would snapshot the checkout and is refused
with `BOUGH_SCOPE_UNVERIFIED`; a read form other than `--version` given with
`--override` runs and records its reason.

The reason is nonempty UTF-8, at most 1024 bytes. `--override` belongs to `kuku`,
not the forwarded argv. The selected executable, tool arguments, cwd and
interactive streams are forwarded unchanged. Inspection and the child share
the direct-command environment and home-custody rules above, including the
explicit legacy House exception. The closed environment does not inherit
TERM, EDITOR, PAGER or SSH_AUTH_SOCK even though the streams remain unchanged.
Home custody refusal is `CONFIG_HOME_REFUSED`; missing home reports
`CONFIG_HOME_REQUIRED` with an explicit `init` migration. This includes
`--version`. Missing House hooks refuse `HOUSE_DIRECT_ADAPTER_UNAVAILABLE`
without portable evidence fallback; retained-tool drift refuses
`TOOL_CUSTODY_REFUSED`. Each diagnostic names its own remedy.
An all-OFF profile still
records this explicit mode and still applies its mandatory protected-line proof.
The OFF labels continue to describe the optional switches, not that proof.

Evidence-carrier and unavailable-evidence refusals cannot be waived, even when
another optional rail refusal is encountered first. Retain or bury the carrier;
the hatch never makes that refusal a successful abandonment. Publication is
also outside the waiver set.

Eligibility is closed and deliberately smaller than the ordinary route. Both
tools require an explicit `--no-pager`. JJ supports simple reads, fresh changes,
literal bookmark operations and parsed describe/edit/abandon/rebase/squash
forms; insertion, operation recovery, aliases and opaque executors refuse.
Arbitrary templates and external diff formatting are outside the hatch.
Descriptions and squash must not launch an editor. Git supports status/version,
parsed remote/config/worktree/show-branch reads, literal branch operations,
noninteractive unsigned commits without path/filter processing, and soft reset.
It refuses external formatters, signing, hooks, fsmonitor, trace/storage
redirection, remote transports and unsupported command variants. The ordinary
non-override route retains its separately configured, wider command support.

Unrelated repositories refuse rather than borrowing the selected profile's
operation. A Git-only worktree sharing the selected Git store records its
actual Git directory, common directory and worktree, with
`jj_op: "not_applicable"`. Applicable JJ operations are sampled on the actual
target only, after configuration admission. These observations are not a lock
or an expected-head compare-and-swap.

Before launch, `kuku` publishes an immutable intent beneath the existing private
state root's `command-overrides` directory. It binds the exact argv array,
executable/profile digests, physical cwd, reason, actual target and operation,
waived rail, time, declared JJ/Git actor (otherwise the local account), and
separate UNIX UID. Attribution is always `self_declared`, never authentication.
Arguments must be valid UTF-8 with no NUL, at most 256 arguments, 65536 bytes
each and 256 KiB in total. Encoded records have a 2 MiB ceiling.

A failed intent publication prevents launch. A joined immutable outcome records
the child's exit/signal and actual after-observation, or explicitly states that
observation is unavailable. Command output is not retained. A controller crash
or failed outcome publication leaves an unmatched intent; nothing automatically
replays it. Outcome publication or output-delivery failure returns `4` and, when
stderr is writable, names the retained intent and observed child result.
A refusal after intent publication but before launch prints
`OVERRIDE_PRELAUNCH_REFUSED`, records `not_started`, and returns `4`; the
unlaunched command is never replayed. Otherwise the child's exit is preserved,
including `128 + signal`.

These records are separate from generation receipts. They create no signing
chain, replay worker, settings migration, PATH entry, installation activation,
privilege or permission to publish.

A foreign JJ `-R` does not change alias dispatch: JJ loads aliases from the
caller's repository, and an alias can redirect `-R` back into the selected
store. Enabled effect inspection therefore still refuses unknown words from a
guarded caller. Explicit built-ins targeting a genuinely unrelated store remain
not inspected by that selected profile. All-OFF forwarding still applies the
environment and home-custody rules above.
