#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../Sources"
command -v xcodegen >/dev/null || { echo "Install XcodeGen with brew install xcodegen" >&2; exit 1; }
xcodegen generate --spec project.yml

# XcodeGen preserves existing workspace settings, but does not create these on first use.
settings=KCSSH.xcodeproj/project.xcworkspace/xcshareddata/WorkspaceSettings.xcsettings
mkdir -p "$(dirname "$settings")"
if [[ ! -e "$settings" ]]; then
    plutil -create xml1 "$settings"
fi
for platform in macOS iOS; do
    plutil -replace "${platform}PackagesShouldBuildARM64e" -bool true "$settings"
done
