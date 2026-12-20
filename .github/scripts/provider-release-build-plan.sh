#!/usr/bin/env bash
# Copyright Mondoo, Inc. 2024, 2026
# SPDX-License-Identifier: BUSL-1.1

# Validate release resource limits and put the longest builds first. Arguments
# and outputs are JSON/key=value so an empty selection stays an empty matrix.
set -euo pipefail

provider_parallel=${PROVIDER_PARALLEL:-4}
arch_parallel=${ARCH_PARALLEL:-1}
compression_level=${COMPRESSION_LEVEL:-6}

bounded_integer() {
  local name="$1" value="$2" maximum="$3"
  if ! [[ "$value" =~ ^[1-9][0-9]?$ ]] || [ "$value" -gt "$maximum" ]; then
    echo "::error::$name must be an integer from 1 to $maximum (got '$value')" >&2
    exit 1
  fi
}
bounded_integer PROVIDER_PARALLEL "$provider_parallel" 16
bounded_integer ARCH_PARALLEL "$arch_parallel" 4
if ! [[ "$compression_level" =~ ^[0-9]$ ]]; then
  echo "::error::COMPRESSION_LEVEL must be an integer from 0 to 9" >&2
  exit 1
fi

build_list=${1:?expected a JSON array of provider names}
if ! jq -e 'type == "array" and all(.[]; type == "string" and test("^[a-zA-Z0-9_-]*$"))' \
  <<< "$build_list" >/dev/null; then
  echo "::error::expected a JSON array of provider names" >&2
  exit 1
fi

# Measured: Build Provider step seconds in the full 2026-12-12 release,
# https://github.com/mondoohq/mql/actions/runs/49027177752. These weights only
# affect scheduling, never the build/publish selection. Refresh after material
# changes to the build or runner image. Unknown providers get a conservative
# two-minute estimate, with alphabetical ties for a deterministic plan.
build_list=$(jq -c '
  {ms365:1742, aws:1718, alicloud:1145, gcp:1000, azure:704,
   cloudflare:551, os:490, datadog:475, oci:453, stackit:359,
   openai:350, claude:325, k8s:294, auth0:263, okta:257, ibm:253,
   snowflake:248, elasticsearch:247, helm:219, vsphere:196} as $seconds
  | map(select(length > 0 and . != "core" and . != "iac"))
  | unique | sort_by(-($seconds[.] // 120), .)
' <<< "$build_list")

printf 'build_list=%s\nprovider_parallel=%s\narch_parallel=%s\ncompression_level=%s\n' \
  "$build_list" "$provider_parallel" "$arch_parallel" "$compression_level"
