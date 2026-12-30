#!/usr/bin/env bash
# Writes native/THIRD_PARTY_LICENSES: the licence of every Go module linked into camoureq's transport,
# which the wheel carries with the compiled library. Run it after changing native/go.mod.
set -euo pipefail

cd "$(dirname "$0")/../native"
out=THIRD_PARTY_LICENSES
# The Go Authors' BSD licence, which golang.org/x/net carries word for word. Debian's Go has no copy in
# GOROOT, so it is read from there.
go_licence="$(go list -m -f '{{.Dir}}' golang.org/x/net)/LICENSE"
banner() { printf '\n%s\n%s\n%s\n\n' "================================================================================" "$1" "================================================================================"; }
{
  echo "Licences of the Go code compiled into camoureq's transport library."
  banner "Go standard library and runtime $(go env GOVERSION)"
  cat "$go_licence"
  go list -deps -f '{{if not .Standard}}{{with .Module}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./clib \
    | sort -u | grep -v '^github.com/CamouBrowser/camoureq/native ' | while read -r path version dir; do
      licence="$(find "$dir" -maxdepth 1 -iname 'licen[cs]e*' -o -maxdepth 1 -iname 'copying*' | sort | head -1)"
      banner "$path $version"
      if [ -n "$licence" ]; then
        cat "$licence"
      elif [ "$path" = github.com/sardanioss/http ]; then
        # The fork ships no licence file; it is Go's net/http, under the Go Authors' licence.
        cat "$go_licence"
      else
        echo "no licence file found for $path" >&2
        exit 1
      fi
    done
} > "$out"
echo "native/$out"
