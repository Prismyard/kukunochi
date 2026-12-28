# Kukunochi on macOS

- **0.6.0 coverage.** The [offline recipe](ci/README.md) cross-compiles
  both macOS targets. The earlier runtime checks below cover older versions.
  Single-file rescue requires Linux.
- **What has been run:** the 30-step end-to-end run (`version`, `init`,
  `check`, `land`) passes on an Apple M4 with macOS 26.7, for both builds. The
  `amd64` build ran there under translation. It has not been run on an Intel
  Mac. It passed there again with the 0.4.0 binaries, for both builds. The
  0.5.0 binaries have not been run on macOS yet. Worksets and receipts have
  been run only on Linux. `kuku bough`, `kuku stones`, `kuku shim`,
  `kuku workset` and `kuku receipt` have not been tried on macOS yet.
  `kuku check-user audit` works only on Linux.
- **Git:** `/usr/bin/git` on macOS is a launcher that cannot run as a private
  copy. Pass the real Git, at the path printed by `xcrun -f git`.
- **Isolation:** `off` and `env` work. `unshare` and `bwrap` need Linux
  namespaces, so they refuse. `env` is weaker than on Linux: it runs a
  hash-verified private copy of the tool, which another process of the same
  user could still rewrite.
- **Not notarized:** the binaries carry no Apple Developer ID. macOS may block
  a file downloaded with a browser. [Verify the release](README.md#verify-the-release-before-you-run-it)
  first. If the signature holds, remove the quarantine mark from the installed
  file with:

  ```sh
  xattr -d com.apple.quarantine "$HOME/.local/bin/kuku"
  ```

See [README.md](README.md) for installation and setup.
