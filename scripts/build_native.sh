#!/usr/bin/env bash
# Builds camoureq's Go transport into camoureq/_transport/lib/ for this machine, where the binding and
# the wheel look for it. The wheel build runs it (hatch_build.py); run it by hand after changing
# native/. cgo needs a C compiler for the target, so every platform is built on its own runner.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
os="$(go env GOOS)"
arch="$(go env GOARCH)"
case "$os" in
  linux) ext=so ;;
  darwin) ext=dylib ;;
  *) echo "camoureq's transport is built for linux and darwin, not $os" >&2; exit 1 ;;
esac

out="$root/camoureq/_transport/lib/libcamoureq-$os-$arch.$ext"
mkdir -p "$(dirname "$out")"
cd "$root/native"
# No commit is stamped into the library: a checkout and the sdist, which has no repository, build the
# same file, and the build does not depend on git accepting the checkout's owner.
CGO_ENABLED=1 go build -buildmode=c-shared -trimpath -buildvcs=false -ldflags="-s -w" -o "$out" ./clib
# The header cgo writes beside the library is for C callers; the binding loads symbols by name.
rm -f "${out%.*}.h"
echo "$out"
