// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMergeMaps(t *testing.T) {
	dst := map[string]any{
		"a": 1,
		"nested": map[string]any{
			"keep":     "yes",
			"override": "old",
		},
	}
	src := map[string]any{
		"b": 2,
		"nested": map[string]any{
			"override": "new",
		},
	}
	out := mergeMaps(dst, src)

	assert.Equal(t, 1, out["a"])
	assert.Equal(t, 2, out["b"])
	nested := out["nested"].(map[string]any)
	assert.Equal(t, "yes", nested["keep"], "untouched nested keys survive")
	assert.Equal(t, "new", nested["override"], "src wins on conflict")
	// dst must not be mutated.
	assert.Equal(t, "old", dst["nested"].(map[string]any)["override"])
}

func writeValuesFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

func TestMergeValues(t *testing.T) {
	// Synthetic: a values file with a numeric mapping key; no target showed this.
	// helm decodes values files with sigs.k8s.io/yaml, which turns every key
	// into a string and every number into a float64.
	t.Run("values file decodes as helm does", func(t *testing.T) {
		f := writeValuesFile(t, "tcp:\n  8080: x\nreplicas: 3\n")
		got, err := MergeValues(RenderOptions{ValueFiles: []string{f}})
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"8080": "x"}, got["tcp"])
		assert.Equal(t, float64(3), got["replicas"])
	})

	// Synthetic: --set and --set-json assign the same key; no target showed
	// this. helm applies --set-json before --set, so --set wins.
	t.Run("--set beats --set-json", func(t *testing.T) {
		got, err := MergeValues(RenderOptions{
			JSONValues: []string{`image={"tag":"json"}`},
			Values:     []string{"image.tag=set"},
		})
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"tag": "set"}, got["image"])
	})

	// Synthetic: later sources override earlier ones in helm's order; no target
	// showed this.
	t.Run("files then set-json then set then set-string then set-file", func(t *testing.T) {
		f := writeValuesFile(t, "a: file\nb: file\nc: file\nd: file\n")
		content := writeValuesFile(t, "from-file")
		got, err := MergeValues(RenderOptions{
			ValueFiles:   []string{f},
			JSONValues:   []string{`b="json"`, `c="json"`, `d="json"`},
			Values:       []string{"c=set", "d=set"},
			StringValues: []string{"d=1"},
			FileValues:   []string{"e=" + content},
		})
		require.NoError(t, err)
		assert.Equal(t, "file", got["a"])
		assert.Equal(t, "json", got["b"])
		assert.Equal(t, "set", got["c"])
		assert.Equal(t, "1", got["d"])
		assert.Equal(t, "from-file", got["e"])
	})

	// Synthetic: input errors; no target showed this.
	t.Run("missing values file errors", func(t *testing.T) {
		_, err := MergeValues(RenderOptions{ValueFiles: []string{filepath.Join(t.TempDir(), "nope.yaml")}})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nope.yaml")
	})
	t.Run("malformed --set errors", func(t *testing.T) {
		_, err := MergeValues(RenderOptions{Values: []string{"a[=1"}})
		require.Error(t, err)
	})
}

// Synthetic: a remote values file over the size cap; no target showed this.
func TestReadValueFileRejectsOversizedResponse(t *testing.T) {
	old := maxValueFileSize
	maxValueFileSize = 8
	t.Cleanup(func() { maxValueFileSize = old })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exact.yaml":
			_, _ = w.Write([]byte(strings.Repeat("a", 8)))
		default:
			_, _ = w.Write([]byte(strings.Repeat("a", 9)))
		}
	}))
	defer srv.Close()

	data, err := readValueFile(srv.URL + "/exact.yaml")
	require.NoError(t, err)
	assert.Len(t, data, 8)

	_, err = readValueFile(srv.URL + "/big.yaml")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "maximum allowed size")
}
