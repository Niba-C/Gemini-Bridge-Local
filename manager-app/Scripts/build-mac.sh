#!/bin/bash
set -euo pipefail
if [[ $# -ne 1 ]]; then
  echo '用法：/bin/bash Scripts/build-mac.sh "/输出路径/Gemini Bridge Manager.app"' >&2
  exit 64
fi
[[ "$(/usr/bin/uname -s)" == "Darwin" ]]
[[ "$(/usr/bin/uname -m)" == "arm64" ]] || { echo "仅支持 Apple Silicon (arm64)。" >&2; exit 64; }
root="$(cd "$(dirname "$0")/.." && pwd -P)"
app="$1"
[[ "$app" == *.app && "$app" != "/" && "$app" != ".app" ]] || {
  echo "输出路径必须是以 .app 结尾的应用包路径。" >&2; exit 64;
}

cache="$(/usr/bin/mktemp -d /tmp/gb-manager-modules.XXXXXX)"
trap '/bin/rm -rf "$cache"' EXIT

umask 022
if [[ -e "$app" || -L "$app" ]]; then
  echo "请选择新的输出路径，已有的应用不会被覆盖。" >&2
  exit 1
fi
/bin/mkdir -p -m 755 "$app/Contents/MacOS"
/bin/cp "$root/Info.plist" "$app/Contents/Info.plist"
/bin/chmod 644 "$app/Contents/Info.plist"
/bin/mkdir -p -m 755 "$app/Contents/Resources"
/bin/cp "$root/Resources/AppIcon.icns" "$app/Contents/Resources/AppIcon.icns"
/bin/chmod 644 "$app/Contents/Resources/AppIcon.icns"

# Keep the linker's LC_UUID. A signed binary without it can be rejected by dyld.
/usr/bin/xcrun swiftc -target arm64-apple-macosx14.0 -module-cache-path "$cache" \
  -parse-as-library -O \
  -framework SwiftUI -framework AppKit -framework UniformTypeIdentifiers \
  "$root/Sources/ManagerCore.swift" \
  "$root/Sources/BridgeCLI.swift" \
  "$root/Sources/BridgeStore.swift" \
  "$root/Sources/ApprovalView.swift" \
  "$root/Sources/MenuBarView.swift" \
  "$root/Sources/OverviewView.swift" \
  "$root/Sources/DaemonAndDCCView.swift" \
  "$root/Sources/WorkspacesView.swift" \
  "$root/Sources/ModulesView.swift" \
  "$root/Sources/RemoteHostsView.swift" \
  "$root/Sources/DiagnosticsView.swift" \
  "$root/Sources/SnapshotsView.swift" \
  "$root/Sources/GeminiBridgeManagerApp.swift" \
  -o "$app/Contents/MacOS/GeminiBridgeManager"

/bin/chmod 755 "$app" "$app/Contents" "$app/Contents/MacOS" "$app/Contents/MacOS/GeminiBridgeManager"
/usr/bin/codesign --force --sign - "$app"
/usr/bin/codesign --verify --strict "$app"
/usr/bin/xcrun dwarfdump --uuid "$app/Contents/MacOS/GeminiBridgeManager" | /usr/bin/grep -E '^UUID: [0-9A-Fa-f-]{36} \(arm64\)'
printf '构建并签名通过：%s\n' "$app"
