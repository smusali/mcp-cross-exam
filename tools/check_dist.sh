#!/bin/sh
set -eu
uv build
uv run twine check --strict dist/*
uv run python tools/check_wheel.py

# Exercise the published sources and dependency floors without the checkout's lockfile.
sdist_dir=$(mktemp -d)
trap 'rm -rf "$sdist_dir"' EXIT
tar -xzf dist/*.tar.gz -C "$sdist_dir" --strip-components=1
(
    cd "$sdist_dir"
    uv run --python 3.11 --resolution lowest-direct --group dev python -m pytest -q
)

uv venv --python 3.13 /tmp/wheel-venv
uv pip install --python /tmp/wheel-venv/bin/python dist/*.whl
/tmp/wheel-venv/bin/mcp-cross-exam --help
/tmp/wheel-venv/bin/python -m mcp_cross_exam --help
