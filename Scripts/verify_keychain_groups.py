"""Check the effective macOS Keychain groups in a signed KCSSH.app."""

from pathlib import Path
import argparse
import plistlib
import subprocess


def check_application(app):
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    entitlements = plistlib.loads(subprocess.check_output(
        ["codesign", "-d", "--entitlements", "-", "--xml", str(app)]
    ))
    bundle = info["CFBundleIdentifier"]
    own = entitlements["com.apple.application-identifier"]
    if not bundle.endswith(".SecretAgent") or not own.endswith("." + bundle):
        raise SystemExit("The unified app must retain the vault's signed application identifier")
    client = own.removesuffix(".SecretAgent") + ".Host"
    if info.get("KCSSHClientGroup") != client:
        raise SystemExit("The legacy server Keychain group is incorrect")
    groups = set(entitlements.get("keychain-access-groups", []))
    if not {own, client}.issubset(groups):
        raise SystemExit("Missing vault or server Keychain group")
    if not entitlements.get("com.apple.security.app-sandbox") or not entitlements.get("com.apple.security.network.client"):
        raise SystemExit("Expected a sandboxed SSH client")
    if list((app / "Contents").rglob("*.app")):
        raise SystemExit("Unexpected nested application")
    for service in ("SecretAgentInputParser", "SecretiveCertificateParser", "SecretAgentHostsfileReader"):
        if not (app / "Contents/XPCServices" / (service + ".xpc")).is_dir():
            raise SystemExit(f"Missing {service} service")
    print("PASS single signed KCSSH.app, sandbox, SSH client, XPC services and both Keychain groups")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    app = parser.parse_args().app
    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(app)], check=True)
    check_application(app)


if __name__ == "__main__":
    main()
