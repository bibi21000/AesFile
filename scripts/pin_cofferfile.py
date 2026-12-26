#!/usr/bin/env python3
"""Set the minimum version of cofferfile in pyproject.toml from PyPI.

Usage: pin_cofferfile.py [VERSION]
Without VERSION, the latest release published on PyPI is used.
"""
import json
import re
import sys
from pathlib import Path
from urllib.request import urlopen

URL = "https://pypi.org/pypi/cofferfile/json"
# Matches "cofferfile>=X" (not the "cofferfile.cryptor" entry point),
# keeping what follows, such as ",<3".
PATTERN = re.compile(r"""(["']cofferfile\s*>=\s*)([0-9][0-9A-Za-z.]*)([^"']*["'])""")


def main():
    wanted = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        with urlopen(URL, timeout=30) as response:
            data = json.load(response)
    except (OSError, ValueError) as exc:
        sys.exit(f"ERROR: can not read {URL}: {exc}")

    version = wanted or data["info"]["version"]
    files = data["releases"].get(version, [])
    if not any(not f.get("yanked") for f in files):
        sys.exit(f"ERROR: cofferfile {version} is not available on PyPI")

    path = Path("pyproject.toml")
    text = path.read_bytes().decode("utf-8")
    matches = list(PATTERN.finditer(text))
    if len(matches) != 1:
        sys.exit(f"ERROR: expected one 'cofferfile>=' dependency, found {len(matches)}")
    match = matches[0]

    upper = re.search(r"<\s*([0-9]+)(?![.0-9])", match.group(3))
    if upper and int(version.split(".")[0]) >= int(upper.group(1)):
        sys.exit(f"ERROR: cofferfile {version} is excluded by '<{upper.group(1)}': "
                 "check compatibility and change this bound by hand")

    if match.group(2) == version:
        print(f"cofferfile>={version}: already up to date")
        return
    text = text[:match.start(2)] + version + text[match.end(2):]
    path.write_bytes(text.encode("utf-8"))
    print(f"cofferfile: >={match.group(2)} -> >={version}")


if __name__ == "__main__":
    main()
