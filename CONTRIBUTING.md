# Contributing

Thank you for looking at Kukunochi.

**Issues are open.** Bug reports, questions and requests are welcome. If you
would like to contribute code, say so in an issue: requests to contribute are
welcome too.

**Please discuss a code contribution in an issue first.** Kukunochi is maintained by a small
team that is also carrying other current projects. At present we
cannot give outside code the review it deserves, so a pull request opened now
will be closed with a pointer to this note. That is not a judgement of the
change.

**Code contributions will open later.** Before they do, we will publish the
contributor sign-off policy (a DCO or a CLA). None applies today, and this file
establishes no sign-off requirement.

## Signing a change

Every author signs commits with their own name and address (within Prismyard,
an `@prismyard.dev` or `@prismyard.org` address). Add a `Co-Authored-By:`
trailer only when another contributor materially co-authored the change. Do not
add model-lab no-reply co-author trailers or private session links, and keep
commit messages focused on what changed and why in terms of the tool.

Please report a suspected security vulnerability privately, as
[SECURITY.md](SECURITY.md) describes, and not in an issue.

The project license is [Apache 2.0](LICENSE). The only third-party code in
this tree is golang.org/x/sys (BSD-3-Clause), carried in
`vendor/golang.org/x/sys` with its `LICENSE` and `PATENTS` files and compiled
into Linux and macOS builds. Nothing else is needed to build.
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) retains the MIT license and
copyright notice of go-toml v2, for test inputs copied from that project; the
tests that use them are not part of this public projection.
