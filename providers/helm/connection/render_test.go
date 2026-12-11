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
	tests := []struct {
		in, want string
		secrets  []string // substrings that must not survive
	}{
		{in: "values/prod.yaml", want: "values/prod.yaml"},
		{in: "/abs/path/v.yaml", want: "/abs/path/v.yaml"},
		{in: `C:\vals\v.yaml`, want: `C:\vals\v.yaml`},
		{in: "charts/@scope/v.yaml", want: "charts/@scope/v.yaml"},
		{in: "https://example.com/v.yaml", want: "https://example.com/v.yaml"},
		{in: "https://example.com:8443/a/b.yaml", want: "https://example.com:8443/a/b.yaml"},
		{in: "oci://ghcr.io/acme/charts/redis", want: "oci://ghcr.io/acme/charts/redis"},
		{
			in:   "oci://ghcr.io/acme/redis@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			want: "oci://ghcr.io/acme/redis@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		{
			in:      "https://user:pw@example.com/v.yaml?X-Sig=abc#frag",
			want:    "https://example.com/v.yaml",
			secrets: []string{"user", "pw", "X-Sig", "abc", "frag"},
		},
		{
			// A '/' in the password: url.Parse puts "user:pa" in Host.
			in:      "https://user:pa/ss@host/x",
			want:    "https://host/x",
			secrets: []string{"user", "pa/ss", "ss@"},
		},
		{
			// An unescaped '@' in the password.
			in:      "https://user:p@ss@host",
			want:    "https://host",
			secrets: []string{"user", "p@ss", "ss@"},
		},
		{
			in:      "https://user:p@ss/w@rd@host/charts?token=t0k",
			want:    "https://host/charts",
			secrets: []string{"user", "p@ss", "w@rd", "t0k"},
		},
		{
			// A bad percent escape makes url.Parse fail.
			in:      "https://user:p%zz@example.com/v.yaml?t=1",
			want:    "https://example.com/v.yaml",
			secrets: []string{"user", "p%zz"},
		},
		{
			// '@' in the query: a '?' ahead of the last '@' is ambiguous.
			in:      "https://example.com/v.yaml?u=user:secret@x",
			want:    "https://<redacted>",
			secrets: []string{"secret"},
		},
		{
			// '#' in the password.
			in:      "https://user:pa#ss@host",
			want:    "https://<redacted>",
			secrets: []string{"user", "pa#ss", "pa"},
		},
		{
			// '?' in the password.
			in:      "https://user:pa?ss@host/x",
			want:    "https://<redacted>",
			secrets: []string{"user", "pa?ss", "pa"},
		},
		{
			in:      "https://u:p#x@host/a?b=c",
			want:    "https://<redacted>",
			secrets: []string{"u:p", "p#x", "b=c"},
		},
		{
			in:      "oci://u:p?x@ghcr.io/a/b@sha256:0123456789abcdef0123456789abcdef",
			want:    "oci://<redacted>",
			secrets: []string{"u:p", "p?x"},
		},
		{
			in:      "https://user:secret@",
			want:    "https://<redacted>",
			secrets: []string{"user", "secret"},
		},
		{
			in:      "https://user:secret@/path",
			want:    "https://<redacted>",
			secrets: []string{"user", "secret"},
		},
		{
			in:      "ht tp://user:secret@host",
			want:    "<redacted>",
			secrets: []string{"user", "secret"},
		},
		{
			in:      "://user:secret@host",
			want:    "<redacted>",
			secrets: []string{"user", "secret"},
		},
		{
			// Credentials ahead of a digest-pinned OCI reference: the
			// digest exception does not apply, the whole location goes.
			in:      "oci://user:pa/ss@ghcr.io/acme/redis@sha256:0123456789abcdef0123456789abcdef",
			want:    "oci://<redacted>",
			secrets: []string{"user", "pa/ss"},
		},
		{
			// A digest-looking suffix with no repository path is not a
			// digest pin; the '@' is user info.
			in:      "oci://user:secret@sha256:0123456789abcdef0123456789abcdef",
			want:    "oci://sha256:0123456789abcdef0123456789abcdef",
			secrets: []string{"user", "secret"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			got := RedactLocation(tc.in)
			assert.Equal(t, tc.want, got)
			for _, s := range tc.secrets {
				assert.NotContains(t, got, s)
			}
		})
	}
}
