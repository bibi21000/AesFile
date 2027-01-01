"""Lowest supported versions, read from pyproject.toml (used by the test_min job of CircleCI).

    python .circleci/min_requirements.py constraints [extra ...]   # "name==lowest" lines
    python .circleci/min_requirements.py check [extra ...]         # installed == lowest ?

The dependencies considered are ``[project] dependencies`` plus the given extras of
``[project.optional-dependencies]`` (not ``test``, ``build``...: the tools are not pinned).
The lowest version is the one of the ``>=`` (or ``==`` / ``~=``) specifier; a requirement
without lower bound, or whose environment marker is false here, is skipped.
The lowest Python is the one of ``requires-python``.
"""
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

try:
    import tomllib
except ImportError:  # Python < 3.11
    import tomli as tomllib

PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"


def lower_bound(specifier):
    for spec in specifier:
        if spec.operator in (">=", "==", "~="):
            return spec.version
    return None


def load():
    project = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]
    return project


def minimums(project, extras):
    requirements = list(project.get("dependencies", []))
    optional = project.get("optional-dependencies", {})
    for extra in extras:
        if extra not in optional:
            sys.exit(f"No extra {extra!r} in {PYPROJECT.name}")
        requirements += optional[extra]
    pins = {}
    for line in requirements:
        req = Requirement(line)
        if req.marker is not None and not req.marker.evaluate():
            continue
        low = lower_bound(req.specifier)
        if low is None:
            print(f"# no lower bound for {req.name}: not pinned", file=sys.stderr)
            continue
        pins[canonicalize_name(req.name)] = low
    return pins


def main(argv):
    if not argv or argv[0] not in ("constraints", "check"):
        sys.exit(__doc__)
    project = load()
    pins = minimums(project, argv[1:])
    if argv[0] == "constraints":
        for name, low in sorted(pins.items()):
            print(f"{name}=={low}")
        return
    failures = []
    for name, low in sorted(pins.items()):
        try:
            found = version(name)
        except PackageNotFoundError:
            found = None
        print(f"{name}: lowest {low}, installed {found}")
        # "1.16" and "1.16.0" are the same version
        if found is None or Version(found) != Version(low):
            failures.append(f"{name}: {found} installed, {low} expected")
    wanted = lower_bound(SpecifierSet(project.get("requires-python", "")))
    if wanted:
        current = "%d.%d" % sys.version_info[:2]
        print(f"python: lowest {wanted}, running {current}")
        if current != ".".join(wanted.split(".")[:2]):
            failures.append(f"python {current} is not the lowest supported ({wanted})")
    if failures:
        sys.exit("A lower bound is not the one tested:\n  " + "\n  ".join(failures))


main(sys.argv[1:])
