#!/bin/sh
# SecureScope GitHub Action entrypoint.
#
# Runs the scanner against the workspace, writes a SARIF report, sets step
# outputs + a job summary (handled natively by the CLI when GITHUB_OUTPUT /
# GITHUB_STEP_SUMMARY are present), and exits non-zero when the severity gate
# trips so the workflow fails.
set -eu

REPO="${SECURESCOPE_REPOSITORY:-.}"
FAIL_ON="${SECURESCOPE_FAIL_ON:-high}"
SARIF="${SECURESCOPE_SARIF_FILE:-securescope.sarif}"

# GitHub mounts the repository at /github/workspace and runs us there.
if [ "${REPO}" = "." ] && [ -n "${GITHUB_WORKSPACE:-}" ]; then
  REPO="${GITHUB_WORKSPACE}"
fi

set -- scan "${REPO}" --fail-on "${FAIL_ON}" --format table --output "${SARIF}"

if [ -n "${SECURESCOPE_BRANCH:-}" ]; then
  set -- "$@" --branch "${SECURESCOPE_BRANCH}"
fi

if [ "${SECURESCOPE_OFFLINE_INPUT:-false}" = "true" ]; then
  set -- "$@" --offline
fi

# Always advertise the SARIF path as an output, even if the gate fails.
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "sarif-file=${SARIF}" >> "${GITHUB_OUTPUT}"
fi

echo "Running: securescope $*"
exec securescope "$@"
