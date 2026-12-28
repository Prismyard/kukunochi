---
name: kuku
description: Use Kukunochi (kuku) safely as a fail-closed local CI/CD gate for colocated Jujutsu/Git repositories. Activate whenever checking, landing, rolling back, managing Boughs, worksets, or exporting/verifying receipts in a kuku-guarded repository.
---

# Kukunochi (`kuku`) Agent Skill

## Core Invariant

**Never mutate a protected line directly.** Work in your own working-copy Leaf (`@`), finish the commit, step off it onto a fresh child commit, and let `kuku` check and advance the protected primary line (or Bough) atomically by compare-and-swap.

```sh
jj describe -m "Describe the change cleanly"
jj new
kuku check --json
kuku land --json
```

## Non-Negotiable Safety Rails

1. **Land the parent (`@-`), never `@`.** Always run `jj new` after `jj describe` before running `kuku check` or `kuku land`. Leave unfinished drafts in `@`; do not snapshot them into the candidate.
2. **Never bypass `kuku` or `kuku shim`.** Do not run raw `jj bookmark set <primary>`, `jj op restore`, `jj undo`, `git push`, `git reset`, or `git update-ref` to move a protected line.
3. **Never answer trust prompts for a human.** If `kuku` refuses with `PROJECT_CONFIG_UNTRUSTED` or asks for terminal consent on `kuku.toml` or tool pins, stop and surface the exact message and `fix:` line to the user.
4. **Never blindly retry an unknown mutation outcome.** If `kuku land`, `kuku rollback`, `kuku bough`, or `kuku workset promote` reports an unknown/held outcome, stop, preserve the named intent/receipt files, and report the exact IDs and `fix:` line to the user.
5. **Surface refusals verbatim.** Always report the exact refusal code, error text, `fix:` remedy, and commit/receipt IDs. Never summarize a red result as green.
6. **Nothing leaves the machine without explicit user approval.** Never push, publish, add a remote, or run `kuku stones submit` unless explicitly asked.

## Machine-Readable Output & Exit Codes

Pass `--json` for structured machine output on `check`, `land`, `rollback`, `qualify`, `init`, `status`, `doctor`, `bough`, `workset` (`--json=workset`), `receipt`, `scan`, and `stones`.

| Command | Exit `0` | Exit `1` | Exit `2` | Exit `3` | Exit `4` | Exit `64` |
| --- | --- | --- | --- | --- | --- | --- |
| `kuku check` | Green (advice only) | Red / refused | — | — | Check unavailable | Invalid usage |
| `kuku land` / `rollback` | Landed cleanly | Refused before mutation, unavailable, or check red | — | — | Report write failure | Invalid usage |
| `kuku init` | Ready | Refused (`INIT_REFUSED`) | Primary ready; Boughs held (use `--allow-boughs-held` only if appropriate) | — | I/O failure | Invalid usage |
| `kuku stones` | Completed | Refused | Blocked | Reconciled | Unavailable | Invalid usage |

Key JSON schemas:
- `kuku land --json` / `kuku rollback --json`: `kuku.local-land-result.v1` (includes `state`, `candidate`, `expected`, optional `isolation`, and `receipt`).
- `kuku init --json`: `kuku.init-result.v1` (includes `profile_reference`, `code`, `error`, `fix`).
- `kuku workset ... --json=workset`: `kuku.workset-result.v1`.
- `kuku receipt export --json`: `kuku.portable-receipt-export.v1`.

## Standard Workflows

### 1. Inspect Repository Health (Read-Only)
```sh
kuku status --json
kuku doctor --json
```

### 2. Advisory Check Before Landing
```sh
kuku check --json
```
Optional isolation on Linux (`off`, `env`, `unshare`, `bwrap`):
```sh
kuku check --isolation bwrap --json
```

### 3. Atomic Land onto Primary Line (`main` or `--line NAME`)
```sh
jj describe -m "Short neutral technical summary"
jj new
kuku land --json
```
To pass an explicit tip or compare against a prior `kuku check` identity:
```sh
kuku land --expected <40-hex-tip> --compare-check <tree>@<sha256> --json
```

### 4. Forward Rollback (Never History Rewrite)
```sh
kuku rollback --to <40-hex-good-commit> --json
```

### 5. Scoped Local Boughs (Linux, Stones Off)
```sh
# 1. Create a wall in a private 0700 directory outside the repository
kuku bough wall new docs --scope docs --check full --output "$WALL_DIR/docs.wall.json" --json
# 2. Create the Bough from the primary line
kuku bough create docs --wall "$WALL_REF" --expected-main <40-hex-tip> --json
# 3. Check and land a finished commit onto the Bough
kuku check --bough docs --json
kuku land --bough docs --expected <40-hex-bough-tip> --json
# 4. Fold the Bough back into the primary line and retire it
kuku bough fold docs --expected <40-hex-bough-tip> --expected-main <40-hex-tip> --json
kuku bough retire docs --expected <40-hex-new-tip> --json
```

### 6. Pre-Share Secret Scan & Portable Receipts
```sh
kuku scan --json
kuku receipt export --terminal <receipt-file>@<sha256> --out <out.json> --json
kuku receipt verify --file <out.json> --forbid-omitted --json
```

## When Refused

Every `kuku` refusal prints a `fix:` line. Read the `fix:` line first:
- **`PROJECT_CONFIG_REFUSED` / `CONFIG_REFUSED`:** Ensure you are inside the configured Jujutsu repository with a trusted `kuku.toml` (or pass `--profile FILE@SHA256`).
- **Stale expected tip:** Re-read the current tip with `kuku status --json`, rebase your change cleanly if needed, re-check, and retry.
- **Check red (`rc != 0`):** Fix the failing test/check in a new Leaf commit, run `kuku check --json`, then land.
- **Unknown outcome / held state:** Stop immediately and hand the exact stderr and receipt/intent path to the user.
