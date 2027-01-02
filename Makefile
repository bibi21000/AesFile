#!/usr/bin/make -f
-include makefile.local

ifndef PYTHON
PYTHON:=python3
endif
VERSION := $(shell grep -m 1 '^version' pyproject.toml | tr -s ' ' | tr -d '"' | tr -d "'" | cut -d' ' -f3)

.PHONY: venv tests build checkpypi guard-manual-upload testpypi pypi doc ruff bandit release release-check pin-cofferfile

venv:
	${PYTHON} -m venv venv
	./venv/bin/pip install -e ../CofferFile
	./venv/bin/pip install -e ../CofferFile/cofferfile-tests
	./venv/bin/pip install -e .
	./venv/bin/pip install -e .[test]
	./venv/bin/pip install -e .[zstd]
	./venv/bin/pip install -e .[build]
	./venv/bin/pip install -e .[doc]

# Set the minimum version of cofferfile in pyproject.toml from PyPI:
#   make pin-cofferfile                              latest release
#   make pin-cofferfile COFFERFILE_VERSION=2.0.2     given release
pin-cofferfile:
	${PYTHON} scripts/pin_cofferfile.py ${COFFERFILE_VERSION}

# Source archive: `make src.zip`
COMMONSFILES = AUDITS.md CHANGELOG.md pyproject.toml README.md SECURITY.md tests UPGRADING.md LICENSE

src.zip:
	rm -f $@
	zip -r $@ aesfile ${COMMONSFILES} -x '*__pycache__*'

build:
	rm -rf dist
	./venv/bin/python3 -m build

checkpypi:
	./venv/bin/python3 -m twine check dist/*

# Manual uploads (twine) carry NO provenance attestation: PyPI then flags the release
# with "Loss of provenance" on the project page, and the attestations can not be added
# afterwards (a file of PyPI is immutable). Releases are published by the GitHub
# workflow with Trusted Publishing (`make release`), so these two targets are refused
# unless you really want it: `make pypi MANUAL_UPLOAD=1`.
guard-manual-upload:
	@test -n "$(MANUAL_UPLOAD)" || { \
		echo "ERROR: a manual upload has no provenance attestation (PyPI will show 'Loss of provenance')."; \
		echo "       Publish with 'make release' (tag push -> .github/workflows/python-publish.yml)."; \
		echo "       If the workflow is broken, fix it rather than bypass it; to upload by hand anyway:"; \
		echo "       make $(MAKECMDGOALS) MANUAL_UPLOAD=1"; \
		exit 1; }

testpypi: guard-manual-upload checkpypi
	./venv/bin/python3 -m twine upload --repository testpypi --verbose dist/*

pypi: guard-manual-upload checkpypi
	./venv/bin/python3 -m twine upload --repository pypi --verbose dist/*

doc:
	./venv/bin/pdoc --output-directory docs aesfile/zstd.py aesfile/tar.py aesfile/__init__.py

ruff:
	./venv/bin/ruff check aesfile/

bandit:
	./venv/bin/bandit -r aesfile

tests:
	./venv/bin/pytest  --random-order -n auto --ignore=tests/test_benchmark.py tests/

# Release: `make release`
#
# The publication itself is done by .github/workflows/python-publish.yml, which runs
# when a tag vX.Y.Z is pushed: build, TestPyPI, PyPI, then the GitHub release (with
# the distributions attached). So this target only checks that everything is ready,
# regenerates the documentation, and pushes the commit and the tag. Do NOT create
# the release by hand (`gh release create`): the workflow would fail at the end.
#
#   make release-check   run all the checks, change nothing
#   make release         checks, doc, commit, tag, push (asks for confirmation)
#   make release YES=1   same, without the question
#
# RELEASE_CHECKS lists the targets run by the checks (the slow one is `tests`):
#   make release-check RELEASE_CHECKS="ruff bandit"
RELEASE_CHECKS ?= ruff bandit tests build checkpypi

release-check: pin-cofferfile
	@echo "== Release v${VERSION}"
	@test -n "${VERSION}" || { echo "ERROR: no version found in pyproject.toml"; exit 1; }
	@test "$$(git rev-parse --abbrev-ref HEAD)" = "main" \
		|| { echo "ERROR: not on the main branch"; exit 1; }
	-@test -z "$$(git status --porcelain)" \
		|| { echo "ERROR: the working tree is not clean:"; git status --short; exit 1; }
	@git fetch --quiet origin main --tags
	@test "$$(git rev-parse HEAD)" = "$$(git rev-parse origin/main)" \
		|| { echo "ERROR: main is not the same as origin/main (pull or push first)"; exit 1; }
	@! git rev-parse -q --verify "refs/tags/v${VERSION}" >/dev/null \
		|| { echo "ERROR: the tag v${VERSION} already exists (bump the version in pyproject.toml)"; exit 1; }
	@grep -q '^## \[${VERSION}\]' CHANGELOG.md \
		|| { echo "ERROR: no '## [${VERSION}]' section in CHANGELOG.md"; exit 1; }
	@awk '/^## \[Unreleased\]/{f=1;next} /^## \[/{f=0} f && NF{n++} END{exit n>0}' CHANGELOG.md \
		|| { echo "ERROR: [Unreleased] of CHANGELOG.md is not empty: move it to [${VERSION}]"; exit 1; }
	@! curl -fsS -o /dev/null "https://pypi.org/pypi/aesfile/${VERSION}/json" 2>/dev/null \
		|| { echo "ERROR: aesfile ${VERSION} is already on PyPI"; exit 1; }
	$(MAKE) $(RELEASE_CHECKS)
	@echo "== Ready to release v${VERSION}"

release: release-check
	@if [ -z "$(YES)" ]; then \
		printf "Release v${VERSION}? The tag will be pushed and the package published on PyPI (not reversible). [y/N] "; \
		read answer; [ "$$answer" = "y" ] || { echo "Aborted."; exit 1; }; \
	fi
	$(MAKE) doc
	git add -A docs/
	git diff --cached --quiet -- docs/ || git commit -m "Update doc" -- docs/
	git tag -a "v${VERSION}" -m "Release ${VERSION}"
	git push --atomic origin main "v${VERSION}"
	@echo "== v${VERSION} pushed: follow the publication in the Actions tab of the repository"
