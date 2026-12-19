"""Check KCSSH catalogs and, optionally, the resources inside a built KCSSH.app."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys

SOURCES = Path(__file__).resolve().parents[1] / "Sources"
REQUIRED = {"en", "de", "es", "fr", "it", "ja", "ko", "pt-BR", "ru", "zh-Hans", "zh-Hant"}
PARTIAL = {"ca", "el", "fi", "pl"}
FORMAT = re.compile(r"%(?:\d+\$)?(?:\(\w+\))?(?:lld|d|@|%)")
LITERALS = ("~/.ssh/config", "~/.gitallowedsigners", ".pub", "1024", "12")


def check_catalog(path, bundles):
    entries = json.loads(path.read_text())["strings"]
    errors = []
    expected = {}
    for key, entry in entries.items():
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
        for language, strings in expected.items():
            table = bundle / "Contents/Resources" / f"{language}.lproj" / f"{path.stem}.strings"
            if not table.is_file():
                errors.append(f"Missing {table}")
                continue
            compiled = json.loads(subprocess.check_output(["plutil", "-convert", "json", "-o", "-", str(table)]))
            for key, value in strings.items():
                if compiled.get(key) != value:
                    errors.append(f"{table} does not match {key}")
    print(f"{path.name}  {len(expected['en'])} keys, {len(REQUIRED)} complete languages, "
          f"{len(PARTIAL)} partial languages, {len(bundles)} built bundles checked")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, nargs="?")
    app = parser.parse_args().app
    apps, packages = [], []
    if app:
        agent = app / "Contents/Library/LoginItems/KCSSH Agent.app"
        apps = [app, agent]
        packages = [agent / "Contents/Resources" / f"SecretivePackages_{name}.bundle"
                    for name in ("SecretKit", "SecretAgentKit", "VaultKit",
                                 "SecureEnclaveSecretKit", "SmartCardSecretKit")]
    errors = check_catalog(SOURCES / "Packages/Resources/Localizable.xcstrings", apps + packages)
    errors += check_catalog(SOURCES / "Secretive/InfoPlist.xcstrings", apps)
    for error in errors:
        print(error, file=sys.stderr)
    return bool(errors)


if __name__ == "__main__":
    sys.exit(main())
