#!/bin/bash
set -euo pipefail

usage() {
    echo "Usage: $0 [all|mac|ios] [--unsigned|--archive-only]"
    echo "Build Release archives. By default also create a Mac ZIP and a development IPA."
}

platform=all
case ${1:-} in
    mac|ios|all) platform=$1; shift ;;
    -h|--help) usage; exit 0 ;;
esac
if (( $# > 1 )); then usage >&2; exit 2; fi
case ${1:-} in
    "") mode=signed ;;
    --unsigned) mode=unsigned ;;
    --archive-only) mode=archive ;;
    *) usage >&2; exit 2 ;;
esac

cd "$(dirname "$0")/.."
root=$PWD
derived="$root/.noindex/DerivedData"
if [[ $(git worktree list --porcelain 2>/dev/null | grep -c '^worktree ' || true) -gt 1 ]]; then
    name=$(basename "$root")
    derived="$derived/${name//[^a-zA-Z0-9._-]/_}"
fi
output="$root/.noindex/artifacts/build"
logs="$root/.noindex/logs"
mkdir -p "$logs"
Scripts/generate_project.sh

archive() {
    local scheme=$1 destination=$2 directory=$3
    local -a flags=(-skipPackageUpdates)
    if [[ $mode == unsigned ]]; then
        flags+=(CODE_SIGNING_ALLOWED=NO)
        directory="$directory/unsigned"
    fi
    mkdir -p "$directory"
    local path="$directory/$scheme.xcarchive"
    echo "Archiving $scheme → $path"
    # Xcode 27's new SwiftPM builder omits x86_64 when arm64e is enabled.
    IDEEnableNewPackagePIFBuilder=NO xcodebuild -project Sources/KCSSH.xcodeproj \
        -scheme "$scheme" -configuration Release -destination "generic/platform=$destination" \
        -derivedDataPath "$derived" -archivePath "$path" \
        "${flags[@]}" archive 2>&1 | tee "$logs/$scheme-archive.log"

    local app="$path/Products/Applications" version service
    if [[ $scheme == KCSSHMac ]]; then
        app="$app/KCSSH.app"
        version=$(plutil -extract CFBundleVersion raw "$app/Contents/Info.plist")
        for service in SecretAgentInputParser SecretAgentHostsfileReader SecretiveCertificateParser SecretiveUpdater; do
            local info="$app/Contents/XPCServices/$service.xpc/Contents/Info.plist"
            [[ $(plutil -extract CFBundleVersion raw "$info") == "$version" ]] || {
                echo "Missing $service or mismatched build number" >&2
                exit 1
            }
        done
        if [[ $mode != unsigned ]]; then
            python3 Scripts/verify_keychain_groups.py "$app"
        fi
        if [[ $mode == signed ]]; then
            ditto -c -k --keepParent "$app" "$directory/KCSSH.zip"
            echo "ZIP: $directory/KCSSH.zip"
        fi
    else
        app="$app/KCSSHiOS.app"
        version=$(plutil -extract CFBundleVersion raw "$app/Info.plist")
        if [[ $mode == signed ]]; then
            mkdir -p "$root/.noindex/tmp/export"
            TMPDIR="$root/.noindex/tmp/export/" xcodebuild -exportArchive -archivePath "$path" -exportPath "$directory/export" \
                -exportOptionsPlist Sources/Config/ExportOptions-iOS.plist 2>&1 | tee "$logs/$scheme-export.log"
            local ipa="$directory/export/KCSSHiOS.ipa"
            test -s "$ipa"
            echo "IPA: $ipa"
        fi
    fi
    echo "$scheme build $version: $path"
}

if [[ $platform != ios ]]; then archive KCSSHMac macOS "$output/mac"; fi
if [[ $platform != mac ]]; then archive KCSSHiOS iOS "$output/ios"; fi
