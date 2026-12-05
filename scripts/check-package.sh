#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
unset PYTHONPATH UV_NO_SYNC SKIP_TESTCONTAINERS
sync_options=()
run_options=()
export_options=()
fixture_wheels=()
case "${1:-}" in
  '') uv lock --check ;;
  --fixtures)
    fixture_paths=$(python3 scripts/verify_dependency_fixtures.py "$PWD")
    mapfile -t fixture_wheels <<< "$fixture_paths"
    run_options=(--no-sync)
    sync_options+=(--no-install-package auth-service)
    export_options+=(--no-emit-package auth-service)
    sync_options+=(--no-install-package controlplane-api)
    export_options+=(--no-emit-package controlplane-api)
    sync_options+=(--no-install-package controlplane-core)
    export_options+=(--no-emit-package controlplane-core)
    sync_options+=(--no-install-package controlplane-db)
    export_options+=(--no-emit-package controlplane-db)
    sync_options+=(--no-install-package controlplane-events)
    export_options+=(--no-emit-package controlplane-events)
    sync_options+=(--no-install-package controlplane-identity)
    export_options+=(--no-emit-package controlplane-identity)
    sync_options+=(--no-install-package controlplane-tenancy)
    export_options+=(--no-emit-package controlplane-tenancy)
    sync_options+=(--no-install-package operator-ban-store)
    export_options+=(--no-emit-package operator-ban-store)
    ;;
  *) echo 'Usage: bash scripts/check-package.sh [--fixtures]' >&2; exit 2 ;;
esac
if (( $# > 1 )); then echo 'Unexpected arguments' >&2; exit 2; fi
uv sync --frozen --python 3.13 "${sync_options[@]}"  # NOSONAR: installs this checkout editable; every dependency comes from uv.lock
if (( ${#fixture_wheels[@]} )); then
  uv pip install --no-build --no-config --python .venv/bin/python --no-deps --reinstall "${fixture_wheels[@]}"
fi
.venv/bin/python scripts/verify_preparation_environment.py "$PWD"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
test_paths=(tests)
if [[ "${API_KEYS_NIGHTLY:-0}" == 1 ]]; then test_paths+=(integration); fi
uv run --frozen "${run_options[@]}" pytest "${test_paths[@]}" --junitxml="$scratch/source.xml"
.venv/bin/python -m pytest -q tests_tools
uv build --out-dir "$scratch/dist"
uv run --frozen "${run_options[@]}" python scripts/verify_wheel.py "$scratch/dist"
uv export --frozen "${export_options[@]}" --no-emit-project --format requirements-txt --output-file "$scratch/requirements.txt" >/dev/null
uv venv --python 3.13 "$scratch/venv"
uv pip sync --python "$scratch/venv/bin/python" "$scratch/requirements.txt"
if (( ${#fixture_wheels[@]} )); then
  uv pip install --no-build --no-config --python "$scratch/venv/bin/python" --no-deps "${fixture_wheels[@]}" "$scratch"/dist/*.whl
else
uv pip uninstall --python "$scratch/venv/bin/python" auth-service controlplane-core controlplane-api controlplane-tenancy controlplane-identity controlplane-db controlplane-events operator-ban-store
uv pip install --python "$scratch/venv/bin/python" --constraint "$scratch/requirements.txt" "$scratch"/dist/*.whl
fi
cp -R tests integration uv.lock "$scratch/"
mkdir -p "$scratch/scripts/runtime"
cp scripts/runtime/db_schema.py "$scratch/scripts/runtime/"
(cd "$scratch" && "$scratch/venv/bin/python" -I -m pytest -c /dev/null -o asyncio_mode=auto -o asyncio_default_fixture_loop_scope=function "${test_paths[@]}" --junitxml="$scratch/wheel.xml")
# Rebuild from the sdist; a checkout must not supply omitted package files.
uv run --frozen "${run_options[@]}" python - "$scratch" <<'PY'
import pathlib, sys, tarfile
root = pathlib.Path(sys.argv[1])
with tarfile.open(next((root / 'dist').glob('*.tar.gz'))) as archive:
    archive.extractall(root / 'sdist', filter='data')
PY
uv build --wheel "$scratch"/sdist/* --out-dir "$scratch/rebuilt"
uv run --frozen "${run_options[@]}" python scripts/verify_wheel.py "$scratch/rebuilt"
uv pip install --no-build --no-config --python "$scratch/venv/bin/python" --no-deps --reinstall "$scratch"/rebuilt/*.whl
(cd "$scratch" && "$scratch/venv/bin/python" -I -m pytest -c /dev/null -o asyncio_mode=auto -o asyncio_default_fixture_loop_scope=function "${test_paths[@]}" --junitxml="$scratch/sdist.xml")

python3 scripts/verify-test-results.py "$scratch/source.xml" "$scratch/wheel.xml" "$scratch/sdist.xml"

# Provide the candidate declaration from the same wheel that passed package checks.
python3 scripts/export_release_contract.py "$scratch"/dist/*.whl \
  --output "$scratch/release-candidate" --release-candidate
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  for file in release.json contract.json; do
    {
      printf '### Release candidate %s\n\n```json\n' "$file"
      cat "$scratch/release-candidate/$file"
      printf '```\n\n'
    } | tee -a "$GITHUB_STEP_SUMMARY"
  done
fi

# Retain the exact validated bytes for the release channel; never rebuild them.
if [[ -n "${RELEASE_ARTIFACT_DIR:-}" ]]; then
  mkdir -p "$RELEASE_ARTIFACT_DIR"
  cp "$scratch/dist"/* "$RELEASE_ARTIFACT_DIR/"
fi

if [[ -n "${PREPARATION_EVIDENCE_DIR:-}" ]]; then
  python3 scripts/export_release_contract.py "$scratch"/dist/*.whl --output "$PREPARATION_EVIDENCE_DIR"
  cp "$scratch/source.xml" "$scratch/wheel.xml" "$scratch/sdist.xml" "$PREPARATION_EVIDENCE_DIR/"
fi

if [[ -n "${TEST_EVIDENCE_DIR:-}" ]]; then
  mkdir -p "$TEST_EVIDENCE_DIR"
  cp "$scratch/source.xml" "$TEST_EVIDENCE_DIR/api-keys-source.xml"
  cp "$scratch/wheel.xml" "$TEST_EVIDENCE_DIR/api-keys-wheel.xml"
  cp "$scratch/sdist.xml" "$TEST_EVIDENCE_DIR/api-keys-sdist.xml"
fi
