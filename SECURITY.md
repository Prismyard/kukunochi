# Security Policy

## Reporting A Vulnerability Privately

Do not open a public issue, pull request, or discussion to report a suspected
security vulnerability.

Instead, use **GitHub's private vulnerability reporting** on the public
repository (`Security` -> `Advisories` -> `Report a vulnerability`). No direct
email address is required or published for this release.

Please include enough detail to reproduce the issue: affected version or commit,
command invoked, relevant configuration with secrets removed, and observed
behavior.

## Scope

In scope:

- the `kuku` binary and its command handling;
- the documented installation steps;
- the exported release bundle (payload integrity, tool pinning, and private
  custody boundaries); and
- a published binary that does not match a rebuild from the same public source
  with the documented recipe.

Out of scope:

- your own repositories, branch history, or committed files; and
- third-party tools or check commands you configure and run through Kukunochi
  (configured checks run as your user by default with `isolation: none (same uid)`;
  opt-in Linux `--isolation env|unshare|bwrap` and its exact per-mode limits
  are documented in [README.md](README.md#boundaries)).

## How Reports Are Handled

Reports are triaged privately. A report is published as a security advisory
only if it is confirmed as a real vulnerability, and only after a fix is
available. A report that is not confirmed is not published.

## Response Expectations

Reports are reviewed as maintainers are available. This project
makes no guaranteed acknowledgement window, remediation timeline, or SLA.
