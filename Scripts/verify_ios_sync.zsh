#!/bin/zsh -f
# Development-only, independent of the production Agent and its Keychain group.
set -euo pipefail
umask 077
root=${0:A:h:h}
cd "$root"
derived="$root/.noindex/DerivedData"
work="$root/.noindex/tmp/sync-check"
logs="$root/.noindex/logs"
mkdir -p "$work" "$logs"
phone="$derived/Build/Products/Debug-iphoneos/SyncCheck.app"
mac="$derived/Build/Products/Debug/SyncCheck.app"
runner="$mac/Contents/MacOS/SyncCheck"
action=${1:-run}

buildVerifier() {
    local target=$1 destination=$2
    if ! xcodebuild -project Sources/SyncCheck.xcodeproj -scheme SyncCheck -configuration Debug \
        -derivedDataPath "$derived" -destination "$destination" build > "$logs/sync-$target.log" 2>&1; then
        tail -25 "$logs/sync-$target.log" >&2
        return 1
    fi
}

validateBuilds() {
    codesign --verify --strict --deep "$mac"
    codesign --verify --strict --deep "$phone"
    local macGroup=$(/usr/libexec/PlistBuddy -c 'Print :SyncCheckGroup' "$mac/Contents/Info.plist")
    local phoneGroup=$(/usr/libexec/PlistBuddy -c 'Print :SyncCheckGroup' "$phone/Info.plist")
    [[ "$macGroup" == "$phoneGroup" && "$macGroup" == *".SyncCheck" ]] || {
        print -u2 '两个开发签名的验证访问组不匹配'
        return 1
    }
}

case "$action" in
    build|install|test)
        buildVerifier mac 'platform=macOS'
        buildVerifier ios 'generic/platform=iOS'
        validateBuilds
        [[ "$action" != build ]] || exit 0
        ;;
    local)
        buildVerifier mac 'platform=macOS'
        exec "$runner" --local-check "$(uuidgen)"
        ;;
    run|status|clean|resume) validateBuilds ;;
    *) print -u2 "Usage: $0 build|install|test|run|local|status|resume|clean [UUID]"; exit 2 ;;
esac

# Never silently select the first attached device.
targetName=${KCSSH_DEVICE_NAME:-IPM16}
targetID=${KCSSH_DEVICE_UDID:-}
device=''
for candidate in ${(f)"$(idevice_id -l)"}; do
    [[ -z "$targetID" || "$candidate" == "$targetID" ]] || continue
    name=$(ideviceinfo -u "$candidate" -k DeviceName) || continue
    [[ -n "$targetID" || "$name" == "$targetName" ]] || continue
    [[ -z "$device" ]] || { print -u2 '有多台同名设备，请用 KCSSH_DEVICE_UDID 指定唯一设备'; exit 2; }
    device=$candidate
    deviceName=$name
done
if [[ -z "$device" ]]; then
    [[ -z "$targetID" ]] || targetName='指定的 iPhone'
    print -u2 "未找到目标设备，请用 USB 连接并解锁 $targetName"
    exit 2
fi
print -r -- "USB 设备 · $deviceName"
work="$work/$device"
mkdir -p "$work/Documents"
bundle=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$phone/Info.plist")
[[ "$bundle" == *.SyncCheck ]] || exit 2
usb() {
    ios-deploy --id "$device" --no-wifi --timeout 15 --bundle_id "$bundle" "$@"
}

if [[ "$action" == install || "$action" == test ]]; then
    ios-deploy --id "$device" --no-wifi --timeout 30 --bundle "$phone" > "$logs/sync-usb-install.log" 2>&1 || {
        tail -10 "$logs/sync-usb-install.log" >&2
        exit 1
    }
fi
if ! usb --exists > "$logs/sync-usb-exists.log" 2>&1 || ! grep -qx true "$logs/sync-usb-exists.log"; then
    print -u2 "无法确认 $deviceName 已安装 KCSSH Sync，请检查 USB 连接或运行 $0 test"
    exit 2
fi
[[ "$action" != install ]] || exit 0

# ios-deploy mirrors the Documents subdirectory. Never reuse a cached status.
readPhone() {
    : > "$work/Documents/SyncCheck.status"
    usb --download=/Documents/SyncCheck.status --to "$work" > "$logs/sync-usb-read.log" 2>&1
    cat "$work/Documents/SyncCheck.status"
}
if [[ "$action" == status ]]; then
    readPhone
    exit 0
fi

command=--sync-run
case "$action" in
    resume|clean)
        [[ -n "${2:-}" || -s "$work/run" ]] || { print -u2 "$deviceName 没有已保存的轮次，请指定 UUID"; exit 2; }
        runID=${2:-$(cat "$work/run")}
        [[ "$runID" =~ '^[A-Fa-f0-9]{8}(-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}$' ]] || exit 2
        runID=${(U)runID}
        if [[ "$action" == clean ]]; then command=--sync-clean; fi
        ;;
    *)
        runID=$(uuidgen)
        print -r -- "$runID" > "$work/run"
        ;;
esac
print "验证轮次 $runID"
if [[ "$action" != resume ]]; then
    printf '%s %s\n' "$command" "$runID" > "$work/SyncCheck.request"
    usb --upload "$work/SyncCheck.request" --to /Documents/SyncCheck.request
fi
if ! xcrun devicectl device process launch --device "$device" --timeout 10 "$bundle" > "$logs/sync-launch.log" 2>&1; then
    print "请点开 $deviceName 上的 KCSSH Sync 并保持前台。"
fi

for i in {1..40}; do
    reply=$(readPhone)
    if [[ "$command" == --sync-clean ]]; then
        if [[ "$reply" == "$runID CLEANED" ]]; then
            print -r -- "$reply"
            exec "$runner" --sync-clean "$runID"
        fi
        if [[ "$reply" == "$runID CLEAN_FAILED "* ]]; then print -u2 "$reply"; exit 1; fi
    elif [[ "$reply" == "$runID FAIL "* || "$reply" == "$runID DONE" || "$reply" == "$runID CLEANED" ]]; then
        print -u2 "本轮已结束，请用 run 新建轮次 · $reply"
        exit 1
    elif [[ "$reply" == "$runID START" || "$reply" == "$runID RUN "* ]]; then
        print -r -- "$deviceName · $reply" | tee "$logs/sync-device.log"
        if ! "$runner" --sync-run "$runID" | tee -a "$logs/sync-device.log"; then
            reply=$(readPhone) || reply=''
            print -r -- "$deviceName 最近回执 · ${reply:-未收到}" | tee -a "$logs/sync-device.log" >&2
            exit 1
        fi
        for attempt in {1..5}; do
            reply=$(readPhone)
            if [[ "$reply" == "$runID DONE" ]]; then
                print -r -- "$deviceName · $reply" | tee -a "$logs/sync-device.log"
                exit 0
            fi
            [[ "$reply" != "$runID FAIL "* ]] || break
            sleep 1
        done
        print -r -- "未确认手机端清理结果 · $reply" | tee -a "$logs/sync-device.log" >&2
        exit 1
    fi
    sleep 2
done
print -u2 "未收到设备回执。打开 KCSSH Sync 后运行 $0 resume；清理请运行 $0 clean $runID"
exit 2
