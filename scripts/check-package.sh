#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
unset PYTHONPATH UV_NO_SYNC SKIP_TESTCONTAINERS
case "${1:-}" in
  ''|--fixtures) uv lock --check ;;
  *) echo 'Usage: bash scripts/check-package.sh [--fixtures]' >&2; exit 2 ;;
esac
if (( $# > 1 )); then echo 'Unexpected arguments' >&2; exit 2; fi
uv sync --frozen --python 3.13 --no-build --no-install-project
uv pip install --no-deps --editable .
.venv/bin/python scripts/verify_preparation_environment.py "$PWD"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
test_paths=(tests)
uv run --frozen --no-sync pytest "${test_paths[@]}" --junitxml="$scratch/source.xml"
.venv/bin/python -m pytest -q tests_tools
uv build --out-dir "$scratch/dist"
uv run --frozen --no-sync python scripts/verify_wheel.py "$scratch/dist"
uv export --frozen --no-emit-project --format requirements-txt --output-file "$scratch/requirements.txt" >/dev/null
uv venv --python 3.13 "$scratch/venv"
uv pip sync --no-build --python "$scratch/venv/bin/python" "$scratch/requirements.txt"
uv pip install --no-build --python "$scratch/venv/bin/python" --no-deps "$scratch"/dist/*.whl
cp -R tests uv.lock "$scratch/"
(cd "$scratch" && "$scratch/venv/bin/python" -I -m pytest -c /dev/null -o asyncio_mode=auto -o asyncio_default_fixture_loop_scope=function "${test_paths[@]}" --junitxml="$scratch/wheel.xml")
# Rebuild from the sdist; a checkout must not supply omitted package files.
uv run --frozen --no-sync python - "$scratch" <<'PY'
import pathlib, sys, tarfile
root = pathlib.Path(sys.argv[1])
with tarfile.open(next((root / 'dist').glob('*.tar.gz'))) as archive:
    archive.extractall(root / 'sdist', filter='data')
PY
uv build --wheel "$scratch"/sdist/* --out-dir "$scratch/rebuilt"
uv run --frozen --no-sync python scripts/verify_wheel.py "$scratch/rebuilt"
uv pip install --no-build --no-config --python "$scratch/venv/bin/python" --no-deps --reinstall "$scratch"/rebuilt/*.whl
(cd "$scratch" && "$scratch/venv/bin/python" -I -m pytest -c /dev/null -o asyncio_mode=auto -o asyncio_default_fixture_loop_scope=function "${test_paths[@]}" --junitxml="$scratch/sdist.xml")

python3 scripts/verify-test-results.py "$scratch/source.xml" "$scratch/wheel.xml" "$scratch/sdist.xml"

# Record the version and whole-wheel digest of the tested build.
tested_wheels=("$scratch"/dist/*.whl)
[[ ${#tested_wheels[@]} -eq 1 ]]
python3 scripts/inspect_tested_wheel.py < "${tested_wheels[0]}" > "$scratch/wheel-evidence.json"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    printf '### Tested wheel\n\n```json\n'
    cat "$scratch/wheel-evidence.json"
    printf '```\n\n'
  } | tee -a "$GITHUB_STEP_SUMMARY"
fi

# Retain the exact validated bytes for the release channel; never rebuild them.
if [[ -n "${RELEASE_ARTIFACT_DIR:-}" ]]; then
  mkdir -p "$RELEASE_ARTIFACT_DIR"
  cp "$scratch/dist"/* "$RELEASE_ARTIFACT_DIR/"
fi

if [[ -n "${PREPARATION_EVIDENCE_DIR:-}" ]]; then
  mkdir -p "$PREPARATION_EVIDENCE_DIR"
  cp "$scratch/wheel-evidence.json" "$scratch/source.xml" "$scratch/wheel.xml" "$scratch/sdist.xml" "$PREPARATION_EVIDENCE_DIR/"
fi

if [[ -n "${TEST_EVIDENCE_DIR:-}" ]]; then
  mkdir -p "$TEST_EVIDENCE_DIR"
  cp "$scratch/source.xml" "$TEST_EVIDENCE_DIR/api-keys-source.xml"
  cp "$scratch/wheel.xml" "$TEST_EVIDENCE_DIR/api-keys-wheel.xml"
  cp "$scratch/sdist.xml" "$TEST_EVIDENCE_DIR/api-keys-sdist.xml"
fi
