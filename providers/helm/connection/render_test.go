// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestEncodeDecodeStringList(t *testing.T) {
	in := []string{"a=1", "b=2", "c,with,commas"}
	enc := EncodeStringList(in)
	assert.NotEmpty(t, enc)
	assert.Equal(t, in, decodeStringList(enc))

	assert.Empty(t, EncodeStringList(nil))
	assert.Nil(t, decodeStringList(""))
	assert.Nil(t, decodeStringList("not json"))
}

func TestParseRenderOptions(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		ro := parseRenderOptions(map[string]string{})
		assert.Equal(t, "default", ro.Namespace, "namespace defaults to default")
		assert.False(t, ro.IsUpgrade)
		assert.Empty(t, ro.ValueFiles)
	})

	t.Run("populated", func(t *testing.T) {
		ro := parseRenderOptions(map[string]string{
			OptionValues:      EncodeStringList([]string{"prod.yaml"}),
			OptionSet:         EncodeStringList([]string{"replicas=5"}),
			OptionAPIVersions: EncodeStringList([]string{"batch/v1", "policy/v1"}),
			OptionNamespace:   "team-a",
			OptionReleaseName: "rel",
			OptionKubeVersion: "1.29.0",
			OptionIsUpgrade:   "true",
		})
		assert.Equal(t, []string{"prod.yaml"}, ro.ValueFiles)
		assert.Equal(t, []string{"replicas=5"}, ro.Values)
		assert.Equal(t, []string{"batch/v1", "policy/v1"}, ro.APIVersions)
		assert.Equal(t, "team-a", ro.Namespace)
		assert.Equal(t, "rel", ro.ReleaseName)
		assert.Equal(t, "1.29.0", ro.KubeVersion)
		assert.True(t, ro.IsUpgrade)
	})
}

func TestSetKeys(t *testing.T) {
	tests := []struct {
		name string
		ro   RenderOptions
		want []string
	}{
		{name: "none", ro: RenderOptions{}, want: []string{}},
		{
			name: "comma-separated --set with a list value",
			ro:   RenderOptions{Values: []string{"image.tag=1.2.3,hosts={a.example.com,b.example.com}"}},
			want: []string{"hosts", "image.tag"},
		},
		{
			name: "every override flag, order kept, duplicates once",
			ro: RenderOptions{
				Values:       []string{"b=1", "a=2"},
				StringValues: []string{"b=override"},
				JSONValues:   []string{`resources={"limits":{"cpu":"1"}}`},
				FileValues:   []string{"config.script=/does/not/exist.sh"},
			},
			want: []string{"b", "a", "resources.limits.cpu", "config.script"},
		},
		{
			name: "escaped dot stays escaped",
			ro:   RenderOptions{Values: []string{`podAnnotations.example\.com/team=x`}},
			want: []string{`podAnnotations.example\.com/team`},
		},
		{
			name: "path stops at a list index",
			ro:   RenderOptions{Values: []string{"servers[0].port=80"}},
			want: []string{"servers"},
		},
		{
			name: "null value keeps its key",
			ro:   RenderOptions{Values: []string{"ingress.tls=null"}},
			want: []string{"ingress.tls"},
		},
		{
			name: "malformed override is skipped",
			ro:   RenderOptions{Values: []string{"a[=1", "ok=1"}},
			want: []string{"ok"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.ro.SetKeys())
		})
	}
}

func TestRedactLocation(t *testing.T) {
	tests := map[string]string{
		"values/prod.yaml":                                  "values/prod.yaml",
		"/abs/path/v.yaml":                                  "/abs/path/v.yaml",
		"C:\\vals\\v.yaml":                                  "C:\\vals\\v.yaml",
		"https://example.com/v.yaml":                        "https://example.com/v.yaml",
		"https://user:pw@example.com/v.yaml?X-Sig=abc#frag": "https://example.com/v.yaml",
		"oci://ghcr.io/acme/charts/redis":                   "oci://ghcr.io/acme/charts/redis",
		// An unparsable URL (bad escape) still loses its credentials.
		"https://user:p%zz@example.com/v.yaml?t=1": "https://example.com/v.yaml",
	}
	for in, want := range tests {
		assert.Equal(t, want, RedactLocation(in), in)
	}
}
