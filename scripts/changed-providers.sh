#!/usr/bin/env bash
# Copyright Mondoo, Inc. 2024, 2026
# SPDX-License-Identifier: BUSL-1.1
#
# BASE_SHA selects the comparison ref (defaults to the merge base with
# origin/main). DIFF_MODE=direct compares push endpoints; the default
# merge-base mode selects changes introduced by a PR. Missing history fails
# closed to all providers. all=false with providers= means none are affected.
set -euo pipefail
exec python3 "$(dirname "$0")/changed_providers.py"
