#!/usr/bin/env bats
# Copyright Mondoo, Inc. 2024, 2026
# SPDX-License-Identifier: BUSL-1.1

# Synthetic: minimal provider and tool stubs exercise packaging without cloud
# credentials, real signing, downloading SDKs, or publishing an artifact.
setup() {
  SCRIPT="$BATS_TEST_DIRNAME/../../../scripts/provider_bundler.sh"
  REPO="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$REPO/providers/example/config" "$REPO/providers/example/gen" \
    "$REPO/providers/example/resources" "$REPO/scripts/winres" "$REPO/tools"
  cd "$REPO"
  git init -q
  printf 'Version: "1.2.3",\n' > providers/example/config/config.go
  printf '{}\n' > scripts/winres/provider.json.tmpl
  export TOOL_LOG="$REPO/tool.log"
  export PATH="$REPO/tools:$PATH"
  export TSIGN_AZURE_ENDPOINT=example TSIGN_ACCESS_TOKEN=example
  export TSIGN_ACCOUNT_NAME=example TSIGN_CERT_PROFILE_NAME=example

  cat > tools/go <<'STUB'
#!/usr/bin/env bash
set -e
if [ "$1" = run ]; then
  if [ "$2" = gen/main.go ]; then
    mkdir -p dist
    printf '{}\n' > dist/example.json
  else
    printf 'WINRES\n' >> "$TOOL_LOG"
    touch rsrc_windows_amd64.syso rsrc_windows_arm64.syso
  fi
elif [ "$1" = build ]; then
  printf 'BUILD %s/%s\n' "$GOOS" "$GOARCH" >> "$TOOL_LOG"
  if [ "${FAIL_ARCH:-}" = "$GOOS/$GOARCH" ]; then exit 1; fi
  while [ "$1" != -o ]; do shift; done
  printf 'binary\n' > "$2"
fi
STUB
  cat > lr <<'STUB'
#!/usr/bin/env bash
if [ "$1" = go ]; then
  printf '{}\n' > dist/example.resources.json
fi
STUB
  cat > tools/jsign <<'STUB'
#!/usr/bin/env bash
printf 'SIGN\n' >> "$TOOL_LOG"
STUB
  cat > tools/tar <<'STUB'
#!/usr/bin/env bash
printf 'TAR %s\n' "$*" >> "$TOOL_LOG"
touch "$2"
STUB
  chmod +x tools/* lr
}

@test "default compression packages all targets and preserves signing" {
  run bash "$SCRIPT" example
  [ "$status" -eq 0 ]
  [ "$(grep -c '^BUILD ' "$TOOL_LOG")" -eq 10 ]
  [ "$(grep -c '^SIGN' "$TOOL_LOG")" -eq 2 ]
  [ "$(grep -c '^WINRES' "$TOOL_LOG")" -eq 1 ]
  [ "$(grep -c -- '--use-compress-program=xz -6v' "$TOOL_LOG")" -eq 10 ]
  [ "$(wc -l < dist/example_1.2.3_SHA256SUMS)" -eq 12 ]
  [ ! -e providers/example/rsrc_windows_amd64.syso ]
  [ ! -e providers/example/rsrc_windows_arm64.syso ]
}

@test "without cosign the archives have no signature" {
  run bash "$SCRIPT" example
  [ "$status" -eq 0 ]
  ! grep -q 'example.sigstore.json' "$TOOL_LOG"
}

@test "cosign signs the checksums of every archive" {
  cat > tools/cosign <<'STUB'
#!/usr/bin/env bash
printf 'COSIGN\n' >> "$TOOL_LOG"
while [ "$1" != --bundle ]; do shift; done
printf '{}' > "$2"
# the checksums have to match the files that go into the archive
cd "$(dirname "$3")" && cp ../example.json ../example.resources.json . && shasum -a 256 -c "$3"
STUB
  chmod +x tools/cosign
  COSIGN="$REPO/tools/cosign" run bash "$SCRIPT" example
  [ "$status" -eq 0 ]
  [ "$(grep -c '^COSIGN' "$TOOL_LOG")" -eq 10 ]
  [ "$(grep -c ' example example.sha256 example.sigstore.json ' "$TOOL_LOG")" -eq 8 ]
  [ "$(grep -c '^TAR .* example.exe example.sha256 example.sigstore.json ' "$TOOL_LOG")" -eq 2 ]
}

@test "a failed signature fails the build" {
  COSIGN=false run bash "$SCRIPT" example
  [ "$status" -ne 0 ]
  [ ! -e dist/example_1.2.3_SHA256SUMS ]
}

@test "compression override reaches every archive" {
  PROVIDER_XZ_LEVEL=9 run bash "$SCRIPT" example
  [ "$status" -eq 0 ]
  [ "$(grep -c -- '--use-compress-program=xz -9v' "$TOOL_LOG")" -eq 10 ]
}

@test "invalid resource limits fail before deleting the previous build" {
  mkdir -p providers/example/dist
  touch providers/example/dist/previous
  MAX_PARALLEL=0 run bash "$SCRIPT" example
  [ "$status" -ne 0 ]
  [ -f providers/example/dist/previous ]
  PROVIDER_XZ_LEVEL='6 -T0' run bash "$SCRIPT" example
  [ "$status" -ne 0 ]
  [ -f providers/example/dist/previous ]
}

@test "a failed architecture prevents a successful bundle result" {
  FAIL_ARCH=windows/amd64 MAX_PARALLEL=2 run bash "$SCRIPT" example
  [ "$status" -ne 0 ]
  [[ "$output" == *'One or more architecture builds failed.'* ]]
  [ ! -e dist/example_1.2.3_SHA256SUMS ]
  [ ! -e providers/example/rsrc_windows_amd64.syso ]
}
