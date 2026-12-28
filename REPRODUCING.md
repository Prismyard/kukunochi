# Reproducing 0.6.0 Binaries

For `v0.6.0`, use a clean checkout of the **0.6.0 public source** on Linux
`x86_64`. Run the [offline CI recipe](ci/README.md) or follow the equivalent
manual steps below. Set `GO_RELEASE` to the absolute path of the Go 1.27.4
executable and `KUKU_PUBLIC_COMMIT` to the full 40-character commit ID of
the public release tag from your trusted record. The commands below verify
the checkout and build all four binaries offline.

```sh
(
  set -eu
  : "${GO_RELEASE:?set the path to Go 1.27.4}"
  : "${KUKU_PUBLIC_COMMIT:?set the expected public source commit}"
  public_source_commit=$(git rev-parse --verify HEAD)
  test "$public_source_commit" = "$KUKU_PUBLIC_COMMIT"
  status=$(git status --porcelain)
  test -z "$status"
  test "$(GOTOOLCHAIN=local "$GO_RELEASE" version)" = 'go version go1.27.4 linux/amd64'
  work=$(mktemp -d)
  work=$(cd "$work" && pwd -P)
  mkdir "$work/home" "$work/tmp" "$work/cache" "$work/modcache" "$work/gopath" "$work/dist"
  for target in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
    env -i PATH=/usr/bin:/bin HOME="$work/home" TMPDIR="$work/tmp" LC_ALL=C TZ=UTC \
      GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOFLAGS= \
      CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0 GOMAXPROCS=1 \
      GOOS="${target%-*}" GOARCH="${target#*-}" \
      GOCACHE="$work/cache" GOMODCACHE="$work/modcache" GOPATH="$work/gopath" \
      "$GO_RELEASE" build -p=1 -trimpath -buildvcs=false -mod=vendor \
      -ldflags "-s -w -X main.version=0.6.0 -X main.buildChannel=release -X main.publicSourceCommit=$public_source_commit" \
      -o "$work/dist/kuku-$target" ./cmd/kuku
  done
  cd "$work/dist"
  sha256sum kuku-*
)
```

Compare the four digests with the authenticated `SHA256SUMS`. A cross-build
checks compilation only; running a binary requires its target OS and
architecture. Linux and macOS builds both use `golang.org/x/sys/unix`,
the single third-party dependency in `vendor/`. These binaries strip symbols
and DWARF data (`-s -w`); `go version -m` still shows build settings. Omit
`-s -w` for local debugging and expect a different digest.

See [README.md](README.md#install) for installation and signature verification.
