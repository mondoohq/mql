#!/usr/bin/env bats
# Copyright Mondoo, Inc. 2024, 2026
# SPDX-License-Identifier: BUSL-1.1

setup() {
  SCRIPT="$BATS_TEST_DIRNAME/../provider-release-build-plan.sh"
}

# Synthetic: deliberately unordered selection, including unknown providers;
# only the ordering weights in the script come from a measured release.
@test "schedules long builds first without losing unfamiliar providers" {
  run bash "$SCRIPT" '["zeta","os","aws","gcp","alpha","ms365"]'
  [ "$status" -eq 0 ]
  [[ "$output" == *'build_list=["ms365","aws","gcp","os","alpha","zeta"]'* ]]
  [[ "$output" == *'provider_parallel=4'* ]]
  [[ "$output" == *'arch_parallel=1'* ]]
  [[ "$output" == *'compression_level=6'* ]]
}

# Synthetic: builtin providers, an empty token and duplicates can appear in
# build_all or an empty shell selection; none is a separately shipped binary.
@test "normalizes the matrix and never schedules builtin providers" {
  run bash "$SCRIPT" '["core","iac","aws","","aws","os"]'
  [ "$status" -eq 0 ]
  [[ "$output" == *'build_list=["aws","os"]'* ]]
  run bash "$SCRIPT" '[""]'
  [ "$status" -eq 0 ]
  [[ "$output" == *'build_list=[]'* ]]
}

# Synthetic: explicitly configured limits and invalid operator inputs.
@test "accepts bounded concurrency and compression overrides" {
  PROVIDER_PARALLEL=8 ARCH_PARALLEL=2 COMPRESSION_LEVEL=9 run bash "$SCRIPT" '["os"]'
  [ "$status" -eq 0 ]
  [[ "$output" == *'provider_parallel=8'* ]]
  [[ "$output" == *'arch_parallel=2'* ]]
  [[ "$output" == *'compression_level=9'* ]]
}

@test "rejects zero excessive fractional and shell-shaped limits" {
  for limit in 0 17 1.5 '4;true'; do
    PROVIDER_PARALLEL="$limit" run bash "$SCRIPT" '[]'
    [ "$status" -ne 0 ]
    [[ "$output" == *'PROVIDER_PARALLEL must be an integer'* ]]
  done
  ARCH_PARALLEL=5 run bash "$SCRIPT" '[]'
  [ "$status" -ne 0 ]
  COMPRESSION_LEVEL='6 -T0' run bash "$SCRIPT" '[]'
  [ "$status" -ne 0 ]
}

# Synthetic: malformed planner output must fail before a release can start.
@test "rejects malformed or unsafe provider names" {
  for list in 'not json' '{}' '["aws gcp"]' '["../os"]' '[42]'; do
    run bash "$SCRIPT" "$list"
    [ "$status" -ne 0 ]
  done
}
