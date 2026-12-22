"""Check KCSSH catalogs and, optionally, the resources inside a built KCSSH.app."""

import argparse
from collections import Counter
import json
from pathlib import Path
import plistlib
import re
import subprocess
import sys

SOURCES = Path(__file__).resolve().parents[1] / "Sources"
REQUIRED = {"en", "de", "es", "fr", "it", "ja", "ko", "pt-BR", "ru", "zh-Hans", "zh-Hant"}
PARTIAL = {"ca", "el", "fi", "pl"}
FORMAT = re.compile(r"%(?:\d+\$)?(?:\(\w+\))?(?:lld|d|@|%)")
LITERALS = ("~/.ssh/config", "~/.gitallowedsigners", ".pub", "1024", "12")


def check_catalog(path, bundles, *, bundle_name=None):
    entries = json.loads(path.read_text())["strings"]
    errors = []
    expected = {}
    names = {"CFBundleName": bundle_name, "CFBundleDisplayName": "KCSSH"} if bundle_name else {}
    # Xcode may record the extracted English value even for a non-translatable
    # name. Other locales inherit the product name from the built Info.plist.
    for key, name in names.items():
        entry = entries.get(key, {})
        if entry.get("shouldTranslate") is not False:
            errors.append(f"{path} {key} must be marked non-translatable")
        for language, translation in entry.get("localizations", {}).items():
            if translation.get("stringUnit", {}).get("value") != name:
                errors.append(f"{path} {language} {key} must be {name}")
    for key, entry in entries.items():
        if key in names:
            continue
        if entry.get("shouldTranslate") is False and not entry.get("localizations"):
            continue
        values = entry.get("localizations", {})
        source = values.get("en", {}).get("stringUnit", {}).get("value", "")
        for language in sorted(REQUIRED | PARTIAL):
            unit = values.get(language, {}).get("stringUnit", {})
            value = unit.get("value", "")
            prefix = f"{path.name} {language} {key}"
            if entry.get("shouldTranslate") is False and value != source:
                errors.append(f"{prefix} changed a technical literal")
            if not value.strip() or value == key:
                errors.append(f"{prefix} missing value")
            if unit.get("state") != "translated" and not (
                language in PARTIAL and unit.get("state") == "new" and value == source
            ):
                errors.append(f"{prefix} incomplete translation")
            if Counter(FORMAT.findall(source)) != Counter(FORMAT.findall(value)) or source.count("%") != value.count("%"):
                errors.append(f"{prefix} format arguments differ from English")
            for literal in LITERALS:
                if literal in source and literal not in value:
                    errors.append(f"{prefix} missing {literal}")
            # Xcode removes argument names when compiling a string catalog.
            expected.setdefault(language, {})[key] = re.sub(r"(%(?:\d+\$)?)\(\w+\)", r"\1", value)

    for bundle in bundles:
        if names:
            plist = bundle / "Contents/Info.plist"
            info = plistlib.loads(plist.read_bytes())
            for key, name in names.items():
                if info.get(key) != name:
                    errors.append(f"{plist} {key} must be {name}")
        for language, strings in expected.items():
            table = bundle / "Contents/Resources" / f"{language}.lproj" / f"{path.stem}.strings"
            if not table.is_file():
                errors.append(f"Missing {table}")
                continue
            compiled = json.loads(subprocess.check_output(["plutil", "-convert", "json", "-o", "-", str(table)]))
            for key, name in names.items():
                if key in compiled and compiled[key] != name:
                    errors.append(f"{table} {key} must be {name}")
            for key, value in strings.items():
                if compiled.get(key) != value:
                    errors.append(f"{table} does not match {key}")
    print(f"{path.name}  {len(expected['en'])} keys, {len(REQUIRED)} complete languages, "
          f"{len(PARTIAL)} partial languages, {len(bundles)} built bundles checked")
    return errors


def check_strings_directory(directory, bundles):
    errors = []
    languages = sorted(REQUIRED | PARTIAL)
    en_path = directory / "en.lproj/Localizable.strings"
    en = json.loads(subprocess.check_output(["plutil", "-convert", "json", "-o", "-", str(en_path)]))
    for language in languages:
        path = directory / f"{language}.lproj/Localizable.strings"
        if not path.is_file():
            errors.append(f"Missing {path}")
            continue
        values = json.loads(subprocess.check_output(["plutil", "-convert", "json", "-o", "-", str(path)]))
        if set(values.keys()) != set(en.keys()):
            errors.append(f"{path} keys differ from en.lproj")
        for key, source in en.items():
            value = values.get(key, "")
            prefix = f"SSHClient {language} {key}"
            if not value.strip():
                errors.append(f"{prefix} missing value")
            if Counter(FORMAT.findall(source)) != Counter(FORMAT.findall(value)) or source.count("%") != value.count("%"):
                errors.append(f"{prefix} format arguments differ from English")
        for bundle in bundles:
            table = bundle / "Contents/Resources" / f"{language}.lproj/Localizable.strings"
            if not table.is_file():
                errors.append(f"Missing {table}")
                continue
            compiled = json.loads(subprocess.check_output(["plutil", "-convert", "json", "-o", "-", str(table)]))
            if compiled != values:
                errors.append(f"{table} does not match source strings")
    print(f"SSHClient Localizable.strings  {len(en)} keys, {len(REQUIRED)} complete languages, "
          f"{len(PARTIAL)} partial languages, {len(bundles)} built bundles checked")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, nargs="?")
    app = parser.parse_args().app
    apps, packages, ssh_bundles = [], [], []
    if app:
        apps = [app]
        packages = [app / "Contents/Resources" / f"SecretivePackages_{name}.bundle"
                    for name in ("SecretKit", "SecretAgentKit", "VaultKit",
                                 "SecureEnclaveSecretKit")]
        ssh_bundles = [app / "Contents/Resources/SecretivePackages_SSHClient.bundle"]
    errors = check_catalog(SOURCES / "Packages/Resources/Localizable.xcstrings", apps + packages)
    errors += check_catalog(SOURCES / "Secretive/InfoPlist.xcstrings", apps, bundle_name="KCSSH")
    errors += check_catalog(SOURCES / "KCSSHiOS/InfoPlist.xcstrings", [], bundle_name="KCSSHiOS")
    errors += check_strings_directory(SOURCES / "Packages/Sources/SSHClient/Resources", ssh_bundles)
    for error in errors:
        print(error, file=sys.stderr)
    return bool(errors)


if __name__ == "__main__":
    sys.exit(main())
