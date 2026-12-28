# Worksets

A workset groups exact commits that should land together. `kuku workset`
copies them onto the current tip and promotes the result through the same
checks as `kuku land`. Nothing happens unless you run it. `kuku branch` is the
old name and still works.

```sh
kuku workset create feat/ab --purpose 'add a and b'
kuku workset collect feat/ab "$commit_a" "$commit_b"
kuku workset show feat/ab
main_tip=$(jj log --no-graph -r 'bookmarks(exact:"main")' -T commit_id)
kuku workset compose feat/ab --expected "$main_tip" --preview
kuku workset promote feat/ab --expected "$main_tip" --compose
kuku workset list
kuku workset close feat/ab
```

- Inside a `kuku init` project the commands find the profile themselves, so
  `--profile FILE@SHA256` is optional.
- `show` prints the purpose (`PURPOSE=`) and the full member IDs (`MEMBERS=`,
  then one `MEMBER[n]=` line each) in `--index` order. On 0.4.0, use
  `show feat/ab --json` for those details.
- In a project with a local profile, `collect`, `compose --expected` and both
  revision flags on `promote` accept jj names such as `@-` or your primary line
  (for example `main`). Try `kuku workset compose feat/ab --expected main --preview`.
  Each command resolves all names once against the same jj operation and prints
  the IDs on stderr. Use the same full ID across commands to keep the preview
  base fixed, as above. Signed profiles and 0.4.0 require full IDs.
- If the trunk tip has moved, `compose` prints a warning on stderr and composes
  on the supplied base. `promote` still requires the current tip. A stale Bough
  base refuses at compose.
- `compose` applies the members on top of `--expected` as one straight chain of
  copies, ordered by ancestry. Its `SURVIVAL` report says whether each member's
  changes reached the candidate. Members that change the same file differently
  refuse with `BRANCH_COMPOSE_CONFLICT`; `drop` or `replace` one and compose
  again.
- `--preview` composes and reports. It runs no checks and leaves the workset
  record unchanged. It removes the temporary commits that nothing else
  references and reports any it keeps. The jj operation log still records the
  preview.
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
- Omit both destination flags to choose trunk. An empty `--bough` or
  `--destination` is a usage error (exit `64`). Use `--option=VALUE` when a
  value starts with a dash, for example `--actor=-test`.
- Worksets have been run only on Linux, with jj 0.45.1.

To land a workset on a Bough instead of the primary line, create it with
`--bough NAME` (or `--destination bough/NAME`). The destination cannot change
later. `compose` and `promote` then take the Bough's tip as `--expected`. The
members are squashed into one commit on that tip and land through normal Bough
custody, which prints `BOUGH_RECEIPT=FILE@SHA256`. `--check` is refused there,
because the wall's checks apply. `create` does not check that the Bough exists;
`promote` refuses with `BOUGH_UNKNOWN`.

## Workset result compatibility

0.4.0 emits only the original result. Since 0.5.0, kuku also offers the
workset names. Try a read-only command to choose your format before running a
command that changes anything:

```sh
kuku workset show feat/ab --json=workset
```

Both `kuku workset` and `kuku branch` execute the operation once and print
one JSON object. The table shows the fields for an open workset.

| Option | `schema` | `code` | Compatibility fields |
| --- | --- | --- | --- |
| `--json` or `--json=branch` | `kuku.branch-result.v1` | `BRANCH_OPEN` | Original fields only |
| `--json=workset` | `kuku.workset-result.v1` | `WORKSET_OPEN` | `branch_schema` = `kuku.branch-result.v1`, `branch_code` = `BRANCH_OPEN` |

Existing scripts can keep `--json`, including decoders that reject unknown
fields. For new scripts, select `--json=workset` and read `schema` and `code`.
Treat `branch_schema` and `branch_code` as optional aliases. In 0.6.0, `kuku branch` and
`kuku workset` both accept the original and workset JSON formats.

The prefix changes only for `BRANCH_*` outcomes. A shared refusal such as
`BOUGH_SCOPE_UNVERIFIED` keeps its name. Read the reported state and exit
code separately. For example, a successful reconciliation can establish that a
prior promotion was refused. Changing the output format leaves records, member
bookmarks, receipts and nested delegate results intact. Never repeat a
promotion to change how its result is printed.

Text mode keeps the original `branch` display. Where a status code is shown,
`workset` also prints its new name in parentheses.

See [README.md](README.md) for the main overview.
