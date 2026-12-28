#!/bin/sh
set -eu
umask 077

refuse() {
  printf 'KUKU_CI_REBUILD_REFUSED: %s\n' "$1" >&2
  exit 1
}

test "$#" -eq 0 || refuse 'configure the job with the documented environment variables'
: "${GO_RELEASE:?set an absolute path to the installed Go 1.27.4 executable}"
: "${KUKU_PUBLIC_COMMIT:?set the trusted full public source commit}"
: "${KUKU_VERSION:?set the exact release version}"
: "${KUKU_REBUILD_OUTPUT:?set a fresh absolute output directory outside the checkout}"

case "$GO_RELEASE" in /*) ;; *) refuse 'GO_RELEASE must be absolute' ;; esac
case "$KUKU_PUBLIC_COMMIT" in ''|*[!0-9a-f]*) refuse 'public commit must be 40 lowercase hex digits' ;; esac
test "${#KUKU_PUBLIC_COMMIT}" -eq 40 || refuse 'public commit must be 40 lowercase hex digits'
case "$KUKU_VERSION" in ''|*[!0-9.]*) refuse 'version must have three numeric components' ;; esac
printf '%s\n' "$KUKU_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || refuse 'version must have three numeric components'
case "$KUKU_REBUILD_OUTPUT" in /*) ;; *) refuse 'output directory must be absolute' ;; esac

source_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
test "$(git -C "$source_root" rev-parse --show-toplevel)" = "$source_root" || refuse 'recipe must be in the public checkout root'
public_commit=$(git -C "$source_root" rev-parse --verify HEAD)
test "$public_commit" = "$KUKU_PUBLIC_COMMIT" || refuse 'checkout differs from the trusted public commit'
test -z "$(git -C "$source_root" status --porcelain)" || refuse 'checkout must be clean'
go_version=$(env -i PATH=/usr/bin:/bin GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$GO_RELEASE" version)
test "$go_version" = 'go version go1.27.4 linux/amd64' || refuse 'exact Go 1.27.4 linux/amd64 SDK required'

output_parent=$(CDPATH= cd -- "$(dirname -- "$KUKU_REBUILD_OUTPUT")" && pwd -P)
output_name=$(basename -- "$KUKU_REBUILD_OUTPUT")
case "$output_name" in ''|.|..) refuse 'output directory must have a fresh name' ;; esac
test "$output_parent/$output_name" = "$KUKU_REBUILD_OUTPUT" || refuse 'output directory must be canonical'
case "$KUKU_REBUILD_OUTPUT" in "$source_root"|"$source_root"/*) refuse 'output directory must be outside the checkout' ;; esac
test ! -e "$KUKU_REBUILD_OUTPUT" && test ! -L "$KUKU_REBUILD_OUTPUT" || refuse 'output directory already exists'

temp_parent=${TMPDIR:-/tmp}
case "$temp_parent" in /*) ;; *) refuse 'TMPDIR must be absolute' ;; esac
work=$(mktemp -d "$temp_parent/kuku-ci-rebuild.XXXXXX")
work=$(CDPATH= cd -- "$work" && pwd -P)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/home" "$work/tmp" "$work/cache" "$work/modcache" "$work/gopath"
mkdir "$KUKU_REBUILD_OUTPUT" "$KUKU_REBUILD_OUTPUT/dist"
cd "$source_root"
for target in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
  env -i PATH=/usr/bin:/bin HOME="$work/home" TMPDIR="$work/tmp" LC_ALL=C TZ=UTC \
    GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOFLAGS= \
    CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0 GOMAXPROCS=1 \
    GOOS="${target%-*}" GOARCH="${target#*-}" \
    GOCACHE="$work/cache" GOMODCACHE="$work/modcache" GOPATH="$work/gopath" \
    "$GO_RELEASE" build -p=1 -trimpath -buildvcs=false -mod=vendor \
    -ldflags "-s -w -X main.version=$KUKU_VERSION -X main.buildChannel=release -X main.publicSourceCommit=$public_commit" \
    -o "$KUKU_REBUILD_OUTPUT/dist/kuku-$target" ./cmd/kuku
done
printf '%s\n' "$public_commit" > "$KUKU_REBUILD_OUTPUT/PUBLIC_SOURCE_COMMIT"
printf '%s\n' "$KUKU_VERSION" > "$KUKU_REBUILD_OUTPUT/RELEASE_VERSION"
printf '%s\n' "$go_version" > "$KUKU_REBUILD_OUTPUT/GO_VERSION"
cd "$KUKU_REBUILD_OUTPUT"
sha256sum dist/kuku-linux-amd64 dist/kuku-linux-arm64 dist/kuku-darwin-amd64 dist/kuku-darwin-arm64 > SHA256SUMS
printf 'REBUILT_SOURCE=%s\nREBUILD_OUTPUT=%s\n' "$public_commit" "$KUKU_REBUILD_OUTPUT"
