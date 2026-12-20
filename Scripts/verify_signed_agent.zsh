#!/bin/zsh -f
# Run the actual system tool directly so its parent is the signed shell.
set -eu -o pipefail
umask 077
root=${0:A:h:h}
derived=${1:-"$root/.noindex/DerivedData"}
app="$derived/Build/Products/Debug/KCSSH Agent.app"
binary="$app/Contents/MacOS/KCSSH Agent"
if ! LC_ALL=C /usr/bin/grep -qaF -- --signed-checks "$binary" "$binary.debug.dylib" 2>/dev/null; then
    print -u2 'Build the SecretAgent Debug scheme with KCSSH_SIGNED_CHECKS first.'
    exit 1
fi
/usr/bin/codesign --verify --strict --deep "$app"
/bin/mkdir -p "$root/.noindex/tmp"
export GOPATH="$root/.noindex/Go" GOCACHE="$root/.noindex/Go/build"
export GOMODCACHE="$GOPATH/pkg/mod" GOTMPDIR="$root/.noindex/tmp" GOTOOLCHAIN=local
work=$(/usr/bin/mktemp -d "$root/.noindex/tmp/signed-check.XXXXXXXX")
trap '/bin/rm -f "$work/test.pub" "$work/fixture.sig" "$work/output" "$work/fixture_host" "$work/fixture_host.pub" "$work/known_hosts" "$work/peer" "$work/answer" "$work"/burst-*(N); /bin/rmdir "$work"' EXIT

(cd "$root/Scripts/sshfixture" && go build -mod=readonly -trimpath -o "$work/peer" .)
/usr/bin/ssh-keygen -q -t ed25519 -N '' -C kcssh-fixture -f "$work/fixture_host"
read -r keytype hostkey comment < "$work/fixture_host.pub"
print -r -- "kcssh.invalid $keytype $hostkey" > "$work/known_hosts"

function check_login {
    local sock="$1" key="$2"
    [[ "$sock" == /*/check-*.sock && -S "$sock" &&
       ( "$key" == 'ecdsa-sha2-nistp384 '* || "$key" == 'ssh-ed25519 '* ) ]] || return 1
    print -r -- "$key" > "$work/test.pub" || return 1
    (
        cd "$work" || exit 1
        /usr/bin/env -i "HOME=$work" PATH=/usr/bin:/bin SHELL=/bin/sh SSH_ASKPASS_REQUIRE=never \
            /usr/bin/ssh -F /dev/null -T -o BatchMode=yes -o IdentitiesOnly=yes -o "IdentityAgent=$sock" \
            -o ProxyCommand=./peer -o PreferredAuthentications=publickey -o StrictHostKeyChecking=yes \
            -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile=./known_hosts -o ConnectTimeout=10 \
            -i ./test.pub fixture@kcssh.invalid check </dev/null >answer 2>output
    ) || return 1
    /usr/bin/grep -qxF kcssh-verified "$work/answer"
}

function check_fixture {
    local sock="$1" key="$2" fingerprint="$3" fixture="$4"
    [[ "$sock" == /*/check-*.sock && -S "$sock" &&
       "$key" == 'ecdsa-sha2-nistp384 '* && "$fingerprint" == SHA256:* ]] || return 1
    print -r -- "$key" > "$work/test.pub" || return 1
    local -a client
    client=(/usr/bin/env -i "HOME=$work" PATH=/usr/bin:/bin "SSH_AUTH_SOCK=$sock"
            SSH_ASKPASS_REQUIRE=never /usr/bin/ssh-keygen -Y)
    local message="KCSSHAgent signed integration fixture$fixture"
    print -rn -- "$message" | "$client[@]" sign -n kcssh-integration -f "$work/test.pub" \
        > "$work/fixture.sig" 2> "$work/output" || return 1
    print -rn -- "$message" | "$client[@]" check-novalidate -n kcssh-integration -s "$work/fixture.sig" \
        > "$work/output" 2>&1 || return 1
    /usr/bin/grep -qF -- "$fingerprint" "$work/output"
}

function check_burst {
    local sock="$1" key="$2" fingerprint="$3" n pid
    local -a children client
    [[ "$sock" == /*/check-*.sock && -S "$sock" && "$key" == 'ecdsa-sha2-nistp384 '* ]] || return 1
    print -r -- "$key" > "$work/test.pub" || return 1
    client=(/usr/bin/env -i "HOME=$work" PATH=/usr/bin:/bin "SSH_AUTH_SOCK=$sock"
            SSH_ASKPASS_REQUIRE=never /usr/bin/ssh-keygen -Y)
    for n in {1..10}; do
        print -rn -- "KCSSHAgent signed integration burst$n" > "$work/burst-$n"
        "$client[@]" sign -n kcssh-integration -f "$work/test.pub" < "$work/burst-$n" \
            > "$work/burst-$n.sig" 2>"$work/burst-$n.log" &
        children+=($!)
    done
    local result=0
    for pid in "$children[@]"; do wait "$pid" || result=1; done
    (( result == 0 )) || return 1
    for n in {1..10}; do
        "$client[@]" check-novalidate -n kcssh-integration -s "$work/burst-$n.sig" \
            < "$work/burst-$n" > "$work/output" 2>&1 || return 1
        /usr/bin/grep -qF -- "$fingerprint" "$work/output" || return 1
    done
}

integer checked=0 logins=0 failed=0 cleaned=0 denied=0
integer expected=22 expected_denied=0
if [[ "${2:-}" == --expect-restricted ]]; then expected=2; fi
if [[ "${KCSSH_TEST_TOUCH_ID:-}" == 1 ]]; then
    [[ "${2:-}" != --expect-restricted && "${KCSSH_TEST_STORAGE:-keychain}" == keychain ]] || exit 1
    expected=11
    expected_denied=1
fi
"$binary" --signed-checks "$hostkey" "${KCSSH_TEST_STORAGE:-keychain}" | while IFS=$'\t' read -r event sock key fingerprint fixture; do
    if [[ "$event" == VIEW && ( "$sock" == [0-9] || "$sock" == 1[0-9] || "$sock" == 2[0-2] ) ]]; then
        /bin/mkdir -p "$root/.noindex/artifacts/mac-ui"
        print -rn -- "$key" | /usr/bin/base64 -D > "$root/.noindex/artifacts/mac-ui/view-$sock.png"
    elif [[ "$event" == BURST ]]; then
        if check_burst "$sock" "$key" "$fingerprint"; then
            (( checked += 10 ))
        else
            print -u2 'FAIL concurrent OpenSSH verification'
            failed=1
        fi
    elif [[ "$event" == LOGIN ]]; then
        if check_login "$sock" "$key"; then
            (( ++logins ))
        else
            print -u2 'FAIL system ssh login'
            failed=1
        fi
    elif [[ "$event" == DENY && "$expected_denied" == 1 ]]; then
        if check_fixture "$sock" "$key" "$fingerprint" "$fixture" || [[ -s "$work/fixture.sig" ]]; then
            print -u2 'FAIL signature received when cancellation was expected'
            failed=1
        else
            (( ++denied ))
        fi
    elif [[ "$event" == READY ]]; then
        if check_fixture "$sock" "$key" "$fingerprint" "$fixture"; then
            (( ++checked ))
        else
            print -u2 'FAIL system ssh-keygen round trip'
            failed=1
        fi
    else
        print -r -- "$event"
        if [[ "$event" == 'PASS temporary items removed' ]]; then cleaned=1; fi
    fi
done
if (( checked != expected || denied != expected_denied || logins != 6 || failed || !cleaned )); then
    print -u2 "Expected $expected verified signatures and successful cleanup, got $checked signatures and $logins of 6 logins."
    exit 1
fi
print "PASS system ssh completed $logins logins over private pipes"
print "PASS system ssh-keygen verified $checked P-384 signatures and fingerprints"
