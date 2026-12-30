#!/usr/bin/env bash
# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/).
# Copyright 2026-Present Datadog, Inc.

# Writes an unsigned, executable shell script for manually testing
# macos-code-signer against a deployed macos-signing-service. Same artifact
# as the E2E tests use. Signing it needs macOS: the signature is stored in
# extended attributes.
set -euo pipefail

usage() {
  cat <<EOF
Usage: $0 --output <path>

Options:
  --output <path>   Where to write the unsigned script (required).

Sign the result with:
  macos-code-signer --service-url <url> --cert-id <application-cert-id> \\
    sign --output <path>-signed <path>
EOF
}

output=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --output)
      output="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "$output" ]]; then
  usage >&2
  exit 1
fi

mkdir -p "$(dirname "$output")"
printf '#!/bin/sh\necho hello\n' > "$output"
chmod +x "$output"

echo "wrote unsigned script to $output"
