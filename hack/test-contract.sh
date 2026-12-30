#!/usr/bin/env bash
# Contract checks: route/OpenAPI golden tests, openapi-diff vs the base branch,
# and schemathesis property tests when CORE_BASE_URL points at a running Core.
set -euo pipefail
cd "$(dirname "$0")/.."

SPEC="${OPENAPI_SPEC:-api/openapi.yaml}"
BASE_REF="${OPENAPI_BASE_REF:-origin/main}"
CORE_BASE_URL="${CORE_BASE_URL:-}"
REQUIRE="${REQUIRE_CONTRACT_TOOLS:-}"
if [ -z "$REQUIRE" ] && [ "${CI:-}" = "true" ]; then REQUIRE=1; fi

notice() { echo "NOTICE: $*"; }
fail() { echo "ERROR: $*" >&2; exit 1; }

echo "==> route/OpenAPI conformance tests"
go test ./internal/core -run 'TestRoutesConformToOpenAPI|TestOpenAPIPathsAllRegistered|TestOpenAPISpecStrictParse' -count=1

echo "==> openapi-diff (breaking changes vs ${BASE_REF})"
if command -v oasdiff >/dev/null 2>&1; then
  base_file=""
  if [ -n "${OPENAPI_BASE_FILE:-}" ] && [ -f "${OPENAPI_BASE_FILE}" ]; then
    base_file="${OPENAPI_BASE_FILE}"
  elif git show "${BASE_REF}:${SPEC}" >/dev/null 2>&1; then
    base_file="$(mktemp "${TMPDIR:-/tmp}/weftplane-core-openapi-base.XXXXXX")"
    trap 'rm -f "$base_file"' EXIT
    git show "${BASE_REF}:${SPEC}" >"$base_file"
  fi
  if [ -n "$base_file" ]; then
    oasdiff breaking "$base_file" "$SPEC" --fail-on ERR --color never
  elif [ -n "$REQUIRE" ]; then
    fail "base spec ${BASE_REF}:${SPEC} is unavailable; fetch main or set OPENAPI_BASE_REF/OPENAPI_BASE_FILE"
  else
    notice "base spec ${BASE_REF}:${SPEC} unavailable — skipping openapi-diff"
  fi
else
  if [ -n "$REQUIRE" ]; then fail "oasdiff is not installed"; fi
  notice "oasdiff not installed — skipping breaking-change diff"
fi

if [ -n "$CORE_BASE_URL" ]; then
  if ! command -v schemathesis >/dev/null 2>&1; then
    if [ -n "$REQUIRE" ]; then fail "CORE_BASE_URL is set but schemathesis is not installed"; fi
    notice "schemathesis not installed — skipping API property tests"
  else
    st_config="${SCHEMATHESIS_CONFIG:-schemathesis.toml}"
    args=(--config-file "$st_config" run "$SPEC"
      --url "$CORE_BASE_URL"
      --checks all
      --phases examples,coverage,fuzzing
      --max-examples "${SCHEMATHESIS_MAX_EXAMPLES:-10}"
      --workers "${SCHEMATHESIS_WORKERS:-2}"
      --request-timeout "${SCHEMATHESIS_REQUEST_TIMEOUT:-10}"
      --seed 1
      --warnings off
      --no-color)
    if [ -n "${CORE_TOKEN:-}" ]; then
      args+=(-H "Authorization: Bearer ${CORE_TOKEN}")
    fi
    echo "==> schemathesis against ${CORE_BASE_URL}"
    schemathesis "${args[@]}"
  fi
else
  notice "CORE_BASE_URL unset — skipping schemathesis (point it at a running Core to run property tests)"
fi
