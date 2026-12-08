#!/usr/bin/env bash
# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/).
# Copyright 2026-Present Datadog, Inc.

# Gets a GitHub Actions OIDC token for macos-signing-service and writes it,
# masked, as the `token` step output. Needs `id-token: write`.
#
# Usage: get-github-oidc-token.sh
#
# The request token is only sent through stdin, and errors never print it
# or the response. No DPoP.
set +x
set -euo pipefail

if [ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] || [ -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ] || [ -z "${GITHUB_OUTPUT:-}" ]; then
  echo "::error::ID token request variables are not set: does the job have id-token: write?" >&2
  exit 1
fi
if ! [[ "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" =~ ^[!-~]+$ ]]; then
  echo "::error::ACTIONS_ID_TOKEN_REQUEST_TOKEN is not a valid header value" >&2
  exit 1
fi
if ! response="$(printf 'Authorization: Bearer %s\n' "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" |
  curl --proto '=https' --tlsv1.2 -sf --max-time 30 -H @- \
    "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=macos-signing-service" 2>/dev/null)"; then
  echo "::error::ID token request failed" >&2
  exit 1
fi
token="$(jq -r '.value // empty' <<<"$response" 2>/dev/null)" || token=""
# A single JWT: no newline can inject workflow commands or outputs.
if ! [[ "$token" =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]]; then
  echo "::error::ID token response does not contain a JWT" >&2
  exit 1
fi
echo "::add-mask::$token"
echo "token=$token" >>"$GITHUB_OUTPUT"
