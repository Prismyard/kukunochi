# Offline CI Rebuild

Run `sh ci/rebuild.sh` from a trusted public source checkout. This entrypoint
works in a CI shell job or a local shell; it does not enable a hosted workflow.
It installs nothing, downloads nothing and uses the vendored dependency.

Prepare a Linux amd64 worker with Git, a POSIX shell, `grep`, `mktemp`,
`sha256sum` and an already installed **Go 1.27.4 linux/amd64** SDK. The
[0.6.0 build recipe](../REPRODUCING.md) requires this exact SDK. Local
development builds can use the lower minimum in `go.mod`. The script refuses
a different version or host. Verify the SDK separately through your normal
toolchain supply process.

Configure these job variables from the release record you trust:

```sh
export GO_RELEASE=/opt/go1.27.4/bin/go
export KUKU_PUBLIC_COMMIT=FULL_40_CHARACTER_PUBLIC_COMMIT
export KUKU_VERSION=0.6.0
export KUKU_REBUILD_OUTPUT=/absolute/fresh/rebuild-output
sh ci/rebuild.sh
```

Use the actual version and full lowercase public Git commit for the release
being rebuilt. The values above are inputs, not a discovered latest release.
The source checkout must be clean and at that exact commit. The output parent
must exist; the output directory must be absent, canonical and outside the
checkout. A clean exported public source tree must already have been committed
by its publisher before this checkout-based recipe can be used.
`TMPDIR`, when set, must be an absolute path to an existing temporary directory.

The four binaries are `dist/kuku-{linux-amd64,linux-arm64,darwin-amd64,darwin-arm64}`.
Each build uses a cleared environment, fresh private caches, one worker,
`GOTOOLCHAIN=local`, disabled module networking, vendoring, `-trimpath`,
`-buildvcs=false`, and the release's existing stripped-binary metadata flags.
The output also contains the selected commit, version, Go version and a
four-binary `SHA256SUMS`. Retain that output as the job's artifact using your
existing CI artifact mechanism. A cross-build proves compilation only, not
execution on that target.

Compare those binary bytes or digests with the release artifacts only after
authenticating their checksum list with a trusted verifier and key. A matching
local run is repeatability evidence, not an independent-rebuilder claim. The
publisher's `kuku-release package --compare` can separately retain its typed,
checksummed `REBUILD_COMPARISON.json`; this public recipe neither signs nor
packages a release and does not manufacture that record.

Any failed check or build exits nonzero, with no automatic retry. A failed
build may leave partial output for diagnosis; do not treat it as a release or
reuse its output path for a later job. The private temporary cache is cleaned
up on exit. No Git references or source files are changed.
