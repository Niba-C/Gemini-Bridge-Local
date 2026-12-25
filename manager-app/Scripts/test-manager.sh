#!/bin/bash
set -euo pipefail
umask 077
[[ "$(/usr/bin/uname -s)" == "Darwin" ]]
root="$(cd "$(dirname "$0")/.." && pwd -P)"
tmp="$(/usr/bin/mktemp -d /tmp/gb-manager-tests.XXXXXX)"
trap '/bin/rm -rf "$tmp"' EXIT

/usr/bin/xcrun swiftc -target arm64-apple-macosx14.0 -module-cache-path "$tmp" \
  -parse-as-library \
  "$root/Sources/ManagerCore.swift" \
  "$root/Tests/ManagerCoreTests.swift" \
  -o "$tmp/ManagerCoreTests"

"$tmp/ManagerCoreTests"
