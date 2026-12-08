#!/usr/bin/env bash
# Copyright Mondoo, Inc. 2024, 2026
# SPDX-License-Identifier: BUSL-1.1
#
# Fast checks to run before pushing: the static CI checks that fail most
# often, limited to what changed since the merge base with origin/main.
# It runs no tests and builds no provider binaries.
#
#   gofmt              changed .go files (generated *.pb.go, *.lr.go excluded)
#   typos              changed files, honoring _typos.toml excludes
#   copyright headers  copywrite when installed, otherwise new/changed .go, .lr, .proto
#   protolint          changed .proto files, when protolint is installed
#   go.mod             `go mod tidy -diff` on the root module (what the go-mod job checks)
#   generated files    SKIP_COMPILE=yes make providers/build/<p> for each changed provider,
#                      then make providers/platforms
#   gcp permissions    every manifest entry is in the validated list of permissions_test.go
#   ADR file names     new docs/adr files are ADR-YYYYMMDDHHMM-*.md or draft-*.md
#
# Usage: make precheck   (or scripts/precheck.sh)
#   PRECHECK_BASE=<ref>        compare against <ref> instead of origin/main
#   PRECHECK_SKIP_GENERATE=1   don't regenerate changed providers

# No -e: every check runs and records its result through fail(), so one
# report lists all problems; the exit status comes from $failed at the end.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

base_ref="${PRECHECK_BASE:-origin/main}"
if ! base=$(git merge-base HEAD "$base_ref" 2>/dev/null); then
  echo "precheck: no merge base with $base_ref (run: git fetch origin main)"
  exit 2
fi

# Committed, staged, unstaged and untracked changes; deleted files are dropped.
changed=$({
  git diff --name-only --no-renames --diff-filter=d "$base"
  git ls-files --others --exclude-standard
} | sort -u)

if [ -z "$changed" ]; then
  echo "precheck: nothing changed since $base_ref"
  exit 0
fi

failed=0
fail() { echo "  FAIL: $*"; failed=1; }
skip() { echo "  skip: $*"; }
section() { echo "--> $*"; }
matching() { printf '%s\n' "$changed" | grep -E "$1" || true; }

# --- gofmt -------------------------------------------------------------------
go_files=$(matching '\.go$' | grep -vE '\.(pb|lr)\.go$' | grep -v '/testdata/' || true)
if [ -n "$go_files" ]; then
  section gofmt
  unformatted=$(printf '%s\n' "$go_files" | tr '\n' '\0' | xargs -0 gofmt -l)
  if [ -n "$unformatted" ]; then
    fail "not gofmt-formatted, run: gofmt -w $(echo "$unformatted" | tr '\n' ' ')"
  fi
fi

# --- typos -------------------------------------------------------------------
section typos
if command -v typos >/dev/null 2>&1; then
  if ! printf '%s\n' "$changed" | tr '\n' '\0' | xargs -0 typos --force-exclude; then
    fail "typos: fix the word, or add a real SDK spelling to _typos.toml with a comment"
  fi
else
  skip "typos not installed (brew install typos-cli)"
fi

# --- copyright headers -------------------------------------------------------
section "copyright headers"
if command -v copywrite >/dev/null 2>&1; then
  if ! copywrite headers --plan >/dev/null 2>&1; then
    fail "copywrite: run 'copywrite headers --plan' to see the files, 'copywrite headers' to fix them"
  fi
else
  year=$(date +%Y)
  # copywrite reads any "Copyright <holder> <years>" text in a file as a header
  # to update, this script included, so the expected line is assembled here.
  holder="Mondoo, Inc."
  want="Copyright $holder 2024, $year"
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    if ! head -n 5 "$f" | grep -qF "$want"; then
      fail "$f: first lines need '// $want' and the SPDX line"
    fi
  done <<<"$(matching '\.(go|lr|proto)$' | grep -vE '\.pb\.go$|/testdata/' || true)"
  skip "copywrite not installed (make prep/tools); checked .go, .lr and .proto headers only"
fi

# --- protolint ---------------------------------------------------------------
proto_files=$(matching '\.proto$')
if [ -n "$proto_files" ]; then
  section protolint
  if command -v protolint >/dev/null 2>&1; then
    # shellcheck disable=SC2086
    protolint lint $proto_files || fail "protolint"
  else
    skip "protolint not installed (make prep/tools/protolint)"
  fi
fi

# --- root go.mod -------------------------------------------------------------
# The go-mod CI job runs `go mod tidy` at the root and diffs go.mod only.
# A .go file belongs to the root module unless a closer go.mod exists.
module_of() {
  local d
  d=$(dirname "$1")
  while [ "$d" != "." ]; do
    [ -f "$d/go.mod" ] && { echo "$d"; return; }
    d=$(dirname "$d")
  done
  echo "."
}
root_touched=0
while IFS= read -r f; do
  [ -n "$f" ] || continue
  case "$f" in
  go.mod | go.sum) root_touched=1 ;;
  *.go) [ "$(module_of "$f")" = "." ] && root_touched=1 ;;
  esac
  [ "$root_touched" = 1 ] && break
done <<<"$changed"
if [ "$root_touched" = 1 ]; then
  section "go.mod (root module)"
  if tidy=$(go mod tidy -diff 2>&1); then
    :
  elif printf '%s\n' "$tidy" | grep -q '^--- current/go.mod'; then
    fail "root go.mod is not tidy, run: go mod tidy (and commit go.mod)"
  elif ! printf '%s\n' "$tidy" | grep -q '^--- current/go.sum'; then
    fail "go mod tidy -diff: $(printf '%s\n' "$tidy" | head -n 3)"
  fi
fi

# --- generated files ---------------------------------------------------------
providers=$(matching '^providers/[^/]+/' | cut -d/ -f2 | sort -u | while read -r p; do
  [ -f "providers/$p/resources/$p.lr" ] && echo "$p"
done)
# Untracked files count: codegen can create files (a new permissions manifest).
# The pathspec limits the scan to one provider directory.
snapshot() {
  git status --porcelain --no-renames --untracked-files=all -- "$1" | cut -c4- | while IFS= read -r f; do
    [ -f "$f" ] && echo "$(git hash-object "$f") $f"
  done | sort
}
if [ -n "$providers" ]; then
  section "generated files ($(printf '%s\n' "$providers" | tr '\n' ' ' | sed 's/ $//'))"
  if [ "${PRECHECK_SKIP_GENERATE:-}" = 1 ]; then
    skip "PRECHECK_SKIP_GENERATE=1"
  else
    log=$(mktemp)
    for p in $providers; do
      before=$(snapshot "providers/$p")
      if ! SKIP_COMPILE=yes make "providers/build/$p" >"$log" 2>&1; then
        tail -n 20 "$log"
        fail "SKIP_COMPILE=yes make providers/build/$p failed"
        continue
      fi
      after=$(snapshot "providers/$p")
      # A file whose hash differs between the snapshots was rewritten by the
      # generator, in either direction: newly changed, or reset to HEAD.
      regenerated=$(comm -3 <(echo "$before") <(echo "$after") | awk 'NF { print $2 }' | sort -u)
      if [ -n "$regenerated" ]; then
        fail "rewritten by codegen, review and commit: $(echo "$regenerated" | tr '\n' ' ')"
      fi
    done
    # The platform lists of all providers are collected into one file.
    before=$(snapshot platforms/platforms.json)
    if ! make providers/platforms >"$log" 2>&1; then
      tail -n 20 "$log"
      fail "make providers/platforms failed"
    elif [ "$before" != "$(snapshot platforms/platforms.json)" ]; then
      fail "rewritten by codegen, review and commit: platforms/platforms.json"
    fi
    rm -f "$log"
  fi
fi

# --- gcp validated permissions -----------------------------------------------
manifest=providers/gcp/resources/gcp.permissions.json
if printf '%s\n' "$providers" | grep -qx gcp && [ -f "$manifest" ]; then
  section "gcp validated permissions"
  if command -v jq >/dev/null 2>&1; then
    missing=$(jq -r '.permissions[], .org_level_permissions[]' "$manifest" | while IFS= read -r perm; do
      grep -q "\"$perm\"" providers/gcp/resources/permissions_test.go || echo "$perm"
    done)
    if [ -n "$missing" ]; then
      fail "not in validatedGCPPermissions (permissions_test.go); validate first, see that file's header: $(echo "$missing" | tr '\n' ' ')"
    fi
  else
    skip "jq not installed"
  fi
fi

# --- ADR file names ----------------------------------------------------------
new_adrs=$({
  git diff --name-only --diff-filter=A "$base" -- docs/adr
  git ls-files --others --exclude-standard -- docs/adr
} | sort -u)
if [ -n "$new_adrs" ]; then
  section "ADR file names"
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    adr_name=$(basename "$f")
    if ! echo "$adr_name" | grep -qE '^(ADR-[0-9]{12}-[a-z0-9-]+|draft-[a-z0-9-]+)\.md$'; then
      fail "$f: name new ADRs ADR-\$(date -u +%Y%m%d%H%M)-short-title.md (see docs/adr/README.md)"
    fi
  done <<<"$new_adrs"
fi

if [ "$failed" = 1 ]; then
  echo "precheck: FAILED"
  exit 1
fi
echo "precheck: clean"
