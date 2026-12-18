// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"strings"
	"time"

	"helm.sh/helm/v3/pkg/strvals"
	"sigs.k8s.io/yaml"
)

// MergeValues applies the -f/--set family of overrides in the same order and
// with the same semantics as helm's values.Options.MergeValues: values files
// in order, then --set-json, --set, --set-string and --set-file. Values files
// are decoded with sigs.k8s.io/yaml, as helm does, so every map key is a
// string and every number is a float64. It is reimplemented here (rather
// than calling pkg/cli/values) to avoid pulling in helm's getter stack, which
// brings the kube client with it.
func MergeValues(ro RenderOptions) (map[string]any, error) {
	base := map[string]any{}

	for _, f := range ro.ValueFiles {
		data, err := readValueFile(f)
		if err != nil {
			return nil, fmt.Errorf("failed to read values file %q: %w", RedactLocation(f), err)
		}
		current := map[string]any{}
		if err := yaml.Unmarshal(data, &current); err != nil {
			return nil, fmt.Errorf("failed to parse values file %q: %w", RedactLocation(f), err)
		}
		base = mergeMaps(base, current)
	}
	for _, v := range ro.JSONValues {
		if err := strvals.ParseJSON(v, base); err != nil {
			return nil, fmt.Errorf("failed to parse --set-json %q: %w", v, err)
		}
	}
	for _, v := range ro.Values {
		if err := strvals.ParseInto(v, base); err != nil {
			return nil, fmt.Errorf("failed to parse --set %q: %w", v, err)
		}
	}
	for _, v := range ro.StringValues {
		if err := strvals.ParseIntoString(v, base); err != nil {
			return nil, fmt.Errorf("failed to parse --set-string %q: %w", v, err)
		}
	}
	for _, v := range ro.FileValues {
		reader := func(rs []rune) (any, error) {
			data, err := readValueFile(string(rs))
			return string(data), err
		}
		if err := strvals.ParseIntoFile(v, base, reader); err != nil {
			return nil, fmt.Errorf("failed to parse --set-file %q: %w", v, err)
		}
	}
	return base, nil
}

// valueFileHTTPClient bounds remote values-file fetches so a slow server
// can't hang the connection indefinitely.
var valueFileHTTPClient = &http.Client{Timeout: 30 * time.Second}

// maxValueFileSize caps a remote values/file override (10 MiB) so an
// oversized response can't exhaust memory. It is a var only so tests can
// lower it.
var maxValueFileSize int64 = 10 << 20

// readValueFile reads a values/file override from a local path or an
// http(s) URL.
func readValueFile(ref string) ([]byte, error) {
	if !strings.HasPrefix(ref, "http://") && !strings.HasPrefix(ref, "https://") {
		return os.ReadFile(ref)
	}
	resp, err := valueFileHTTPClient.Get(ref) //nolint:gosec // user-supplied values URL, same trust model as helm -f
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	// Read one byte past the cap: io.LimitReader alone stops at the cap
	// without an error, which would silently truncate the file.
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxValueFileSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxValueFileSize {
		return nil, fmt.Errorf("response exceeds the maximum allowed size of %d bytes", maxValueFileSize)
	}
	return data, nil
}

// mergeMaps deep-merges src into a copy of dst, mirroring helm's
// values.mergeMaps: maps recurse, scalars and slices from src win.
func mergeMaps(dst, src map[string]any) map[string]any {
	out := make(map[string]any, len(dst))
	maps.Copy(out, dst)
	for k, v := range src {
		if vMap, ok := v.(map[string]any); ok {
			if existing, ok := out[k].(map[string]any); ok {
				out[k] = mergeMaps(existing, vMap)
				continue
			}
		}
		out[k] = v
	}
	return out
}
