# Kuku Next · offline queue experiments

Use `kuku next` to investigate a queue copy or compare build evidence. These
commands read explicit local inputs and print to standard output. They leave
refs, working copies, checks, approvals and receipts alone. The example uses invented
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

[Saved queues](#saved-queue-and-requirements) · [Editing snapshots](#editing-and-comparing-snapshots) ·
[Stacks](#forecasting-a-stack) · [Failure investigations](#recording-a-failure-investigation) ·
[Simulation](#reading-the-simulation) · [Build evidence](#comparing-unsigned-build-evidence) ·
[Limits](#limits-and-automation)

## Saved queue and requirements

A **train** is a queued landing request identified by a ticket. Each revision
records a new state of that request. A **room** is a workspace associated
with the request. You can inspect these records from a saved copy.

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

## Editing and comparing snapshots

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

## Forecasting a stack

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

## Recording a failure investigation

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

## Reading the simulation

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

## Comparing unsigned build evidence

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

## Limits and automation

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

[Back to the Kukunochi guide](README.md)
