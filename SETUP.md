# Explicit Setup, Private Home, and Check Environment

This reference covers noninteractive setup in a disposable folder, why Kuku
uses a dedicated private home directory, and the exact environment in which
landing checks run.

## Explicit Setup And Acceptance

This disposable walk supplies every setup input explicitly. These options
also support noninteractive setup; they do not bypass confirmation for changed
or imported untrusted project settings.

Run this in a disposable directory, with `kuku`, `jj`, `git`, `realpath`, and
a POSIX shell available. If your everyday JJ does not yet have `user.name` and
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

case "$(uname -s)" in
  Darwin) git_tool=$(xcrun -f git) ;;
  *)      git_tool=$(command -v git) ;;
esac
# This walk uses only main. Pass --line NAME for another primary line such as master or trunk.
profile=$(HOME="$walk/kuku-client-home" kuku init --allow-boughs-held --repo "$walk/repo" --home "$walk/kuku-home" \
  --jj "$(realpath "$(command -v jj)")" \
  --git "$(realpath "$git_tool")" \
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

For an existing Git repository, first run `jj git init --colocate .`. Its
primary line (`main` by default, or `--line NAME`) must already exist and
agree with the colocated Git bookmark before `init`. Explicit `--base` and
`--commit` inputs to `kuku check` require full lowercase 40-character commit
IDs (in a configured project, omitted inputs default to `@-` against the
configured primary line). `land`, `rollback` and `qualify` also accept JJ
names, resolve them once in the caller's workspace, show the full IDs and keep
those exact inputs for the operation.

## Land The Parent, Not Your Working Copy

Landing moves the bookmark and its Git reference, nothing else. No workspace
is updated, so a workspace that sat on the candidate still sits on it
afterwards, now on the protected tip, together with whatever uncommitted
bytes it holds. The next ordinary `jj` command snapshots those bytes. If your
own `jj` does not treat the primary line as immutable, that snapshot rewrites
the commit and the bookmark follows it: the protected line then holds bytes
no check ran on, while the landing receipt still names the commit that was
checked. This was reproduced with JJ 0.45.1.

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
  your primary line as immutable. Set the same alias yourself once per
  repository (replace `main` with your `--line` name if different):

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
boundary, and 24-hour timeout—so `kuku land --compare-check` reports
`CHECK_INPUT_MATCH` on the same tree. By contrast, when running a committed
`.kuku/policy.json` or explicit `--policy FILE@SHA256`, `kuku check` applies
that policy's `env` and `limits` (1 MiB output cap and 300 s timeout by
default, and of the Go variables above sets only `GOTOOLCHAIN=local`; with
`--profile` it also uses the frozen `PATH` and tool pins). Under a plain
`go test` on a Go module with dependencies, `land` (and `local-profile`
`check`) have no module cache in the empty `HOME` and no proxy to fill one.
Vendored dependencies are used only when the check asks for them with
`-mod=vendor`, because `GOFLAGS=-mod=readonly` makes Go ignore `vendor/`;
otherwise the check has to fetch them itself, as the wrapper below does.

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

`--check-tool /usr/bin/env` is accepted only as a way to set variables: follow
it with `NAME=value` arguments and then the absolute path of the real
executable, each as its own `--check-arg`. `env` itself is never run. `init`
pins the executable that follows the assignments, which is the file every
landing measures. A check script must start with a direct interpreter line
such as `#!/bin/sh`; `init` refuses a `#!/usr/bin/env ...` line, because every
landing would refuse it with `INTERPRETER_UNPINNED`.

### Dedicated check user (not available yet)

On Linux, `kuku check-user audit --user NAME` checks, read-only, whether an
account is fit to run checks: a UID and GID apart from yours, no supplementary
groups, a nologin shell, a private `0700` home and its own sockets. It prints
`PASS` or `FAIL` with fixes. `kuku check-user render-units` prints systemd
units and install steps and writes nothing. The install steps need root.

No kuku command runs a check as that account yet, so kuku refuses the setting
rather than ignore it. `kuku init` refuses `--check-user NAME` and a
`[check_user]` table in `kuku.toml`. Since 0.5.0, the trust prompt of
`kuku check` and `kuku land`, and guarded `kuku jj` and `kuku git`, also refuse
a `kuku.toml` with `[check_user]` before they prompt or write a profile. If the
local profile, the base's committed `.kuku/policy.json` or the candidate's
names a `check_user`, `kuku check`, `kuku land`, `kuku qualify`,
`kuku rollback`, `kuku workset promote` and Bough checks refuse with
`CHECK_USER_UNAVAILABLE`. A profile that 0.4.0 wrote from such a `kuku.toml`
still makes these commands refuse until you remove `[check_user]` and run
`kuku init` again. One gap remains: after the primary line was moved outside
kuku, a recovery `kuku rollback` follows the last tip kuku landed, so a
`check_user` only in the moved tip does not stop it. When the moved tip's
`.kuku/policy.json` sets a `check_user`, the rollback prints one
`ROLLBACK_UNACCEPTED_TIP_POLICY` line on stderr. It does not block the
rollback. The rendered units start `RUNNER serve-check-user`, which kuku does
not provide.

See [README.md](README.md) for the main overview.
