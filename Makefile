#!/usr/bin/make -f
-include makefile.local

ifndef PYTHON
PYTHON:=python3
endif
VERSION := $(shell grep -m 1 version pyproject.toml | tr -s ' ' | tr -d '"' | tr -d "'" | cut -d' ' -f3)

.PHONY: venv tests

venv:
	${PYTHON} -m venv venv
	./venv/bin/pip install -e ../CofferFile
	./venv/bin/pip install -e .
	./venv/bin/pip install -e .[test]
	./venv/bin/pip install -e .[zstd]
	./venv/bin/pip install -e .[build]
	./venv/bin/pip install -e .[doc]

build:
	rm -rf dist
	./venv/bin/python3 -m build

testpypi:
	./venv/bin/python3 -m twine upload --repository testpypi --verbose dist/*

doc:
	./venv/bin/pdoc --output-directory docs aesfile/zstd.py aesfile/tar.py aesfile/__init__.py

pypi:
	./venv/bin/python3 -m twine upload --repository pypi --verbose dist/*

ruff:
	./venv/bin/ruff check aesfile/

bandit:
	./venv/bin/bandit -r aesfile

tests:
	./venv/bin/pytest  --random-order -n auto --ignore=tests/test_benchmark.py tests/

release:
	-make doc && git commit -m "Update doc" docs/
	-git push
	gh release create v${VERSION}
