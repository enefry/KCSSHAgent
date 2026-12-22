#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .noindex
/usr/bin/python3 - <<'PY'
import datetime
import fcntl
from pathlib import Path
import re

config = Path(".noindex/BuildNumber.xcconfig")
with config.with_suffix(".lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    today = datetime.date.today().strftime("%Y%m%d")
    count = 1
    if config.exists():
        match = re.fullmatch(r"KCSSH_BUILD_NUMBER = ([0-9]{8})([0-9]{2})\n?", config.read_text())
        if not match:
            raise SystemExit(f"error: Invalid build number in {config}")
        date, counter = match.groups()
        if date > today:
            raise SystemExit(f"error: Last build date {date} is in the future")
        if date == today:
            count = int(counter) + 1
    if count > 99:
        raise SystemExit(f"error: Daily build limit reached for {today}")
    number = f"{today}{count:02}"
    temp = config.with_suffix(".tmp")
    temp.write_text(f"KCSSH_BUILD_NUMBER = {number}\n")
    temp.replace(config)
    print(number)
PY
