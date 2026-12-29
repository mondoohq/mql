// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: no target showed these. Names keep the case they are written
// in; a section without a recorded name falls back to lowercase.
func TestNameCase(t *testing.T) {
	n := NameCaseOf(map[string]any{
		"entryPoints": map[string]any{"webSecure": map[string]any{"address": ":443"}},
		"http":        map[string]any{"routers": map[string]any{"shopRouter": map[string]any{}}},
	})
	assert.Equal(t, "webSecure", n.Name("entrypoints", "websecure"))
	assert.Equal(t, "shopRouter", n.Name("http.routers", "shoprouter"))
	assert.Equal(t, "other", n.Name("http.routers", "other"))

	d := NameCaseOfDotted(FlagNames([]string{"--entryPoints.webSecure.address=:443", "--log.level", "DEBUG", "notaflag"}))
	assert.Equal(t, "webSecure", d.Name("entrypoints", "websecure"))
	assert.Equal(t, "level", d.Name("log", "level"))
}

// Synthetic: duration forms Traefik accepts for timeouts.
func TestParseSeconds(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int64
		ok   bool
	}{
		{"60", 60, true},
		{"5m", 300, true},
		{"1h30m", 5400, true},
		{"0", 0, true},
		{"1.5s", 1, true},
		{"500ms", 1, true},
		{"0s", 0, true},
		{"-500ms", 0, true},
		{"soon", 0, false},
	} {
		got, ok := ParseSeconds(tc.in)
		assert.Equal(t, tc.ok, ok, tc.in)
		assert.Equal(t, tc.want, got, tc.in)
	}
}

// Synthetic: no target showed these values; the option names are those of
// Traefik's providers and middlewares that carry credentials.
func TestSettingsRedaction(t *testing.T) {
	k := Keys{
		"providers.consul.token":                          "s3cr3t",
		"providers.ecs.secretaccesskey":                   "AKIA-secret",
		"providers.http.endpoint":                         "https://config.example.com",
		"providers.http.headers.x-api-key":                "abc",
		"providers.rest.insecure":                         "true",
		"http.middlewares.a.basicauth.users":              "alice:$2y$05$abcdefghijklmnopqrstuv,bob:plaintext",
		"http.middlewares.d.digestauth.users[0]":          "carol:realm:0123456789abcdef",
		"http.middlewares.f.forwardauth.tls.key":          "-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----",
		"http.middlewares.r.ratelimit.average":            "0100",
		"http.middlewares.r.ratelimit.burst":              "50",
		"http.middlewares.r.ratelimit.sourcecriterion[0]": "x",
	}
	assert.Equal(t, map[string]any{
		"token":           Redacted,
		"secretaccesskey": Redacted,
	}, mergeMaps(k.Settings("providers.consul", nil), k.Settings("providers.ecs", nil)))
	assert.Equal(t, map[string]any{
		"endpoint": "https://config.example.com",
		"headers":  map[string]any{"x-api-key": Redacted},
	}, k.Settings("providers.http", nil))
	assert.Equal(t, map[string]any{"insecure": true}, k.Settings("providers.rest", nil))

	assert.Equal(t, map[string]any{"users": "alice:$2y$05$" + Redacted + ",bob:" + Redacted},
		k.Settings("http.middlewares.a.basicauth", nil))
	assert.Equal(t, map[string]any{"users": []any{"carol:realm:" + Redacted}},
		k.Settings("http.middlewares.d.digestauth", nil))
	assert.Equal(t, map[string]any{"tls": map[string]any{"key": Redacted}},
		k.Settings("http.middlewares.f.forwardauth", nil))
	assert.Equal(t, map[string]any{"average": "0100", "burst": int64(50), "sourcecriterion": []any{"x"}},
		k.Settings("http.middlewares.r.ratelimit", nil), "a leading zero keeps the value a string")
}

func mergeMaps(a, b map[string]any) map[string]any {
	for k, v := range b {
		a[k] = v
	}
	return a
}

// Synthetic: list elements may arrive out of order and nested.
func TestSettingsLists(t *testing.T) {
	k := Keys{
		"x.servers[1].url": "b",
		"x.servers[0].url": "a",
		"x.bad[abc]":       "kept as a name",
	}
	assert.Equal(t, map[string]any{
		"servers":  []any{map[string]any{"url": "a"}, map[string]any{"url": "b"}},
		"bad[abc]": "kept as a name",
	}, k.Settings("x", nil))
}

// Synthetic: no target showed these; credentials in option names, headers
// and URLs as Traefik's documentation shows them.
func TestSettingsRedactionByPattern(t *testing.T) {
	k := Keys{
		"x.bearertoken": "t",
		"x.apikey":      "k",
		"x.keyfile":     "/etc/key.pem",
		"x.headers.customrequestheaders.authorization":              "Bearer abc",
		"x.headers.customrequestheaders.x-auth-token":               "abc",
		"x.headers.customrequestheaders.x-forwarded-proto":          "https",
		"x.headers.customresponseheaders.strict-transport-security": "max-age=63072000",
		"x.endpoint": "redis://app:hunter2@10.0.0.1:6379/0",
		"x.plain":    "https://user@example.com/x",
	}
	assert.Equal(t, map[string]any{
		"bearertoken": Redacted,
		"apikey":      Redacted,
		"keyfile":     "/etc/key.pem",
		"headers": map[string]any{
			"customrequestheaders": map[string]any{
				"authorization": Redacted, "x-auth-token": Redacted, "x-forwarded-proto": "https",
			},
			"customresponseheaders": map[string]any{"strict-transport-security": "max-age=63072000"},
		},
		"endpoint": "redis://app:" + Redacted + "@10.0.0.1:6379/0",
		"plain":    "https://user@example.com/x",
	}, k.Settings("x", nil))
}

func TestRedactURL(t *testing.T) {
	// Synthetic: endpoint forms of Traefik's KV and HTTP providers, and
	// passwords holding the characters a parser splits on.
	for _, tc := range []struct{ in, want string }{
		{"http://u:p@h:8500", "http://u:" + Redacted + "@h:8500"},
		{"10.0.0.1:2379", "10.0.0.1:2379"},
		{"h1:6379,h2:6379", "h1:6379,h2:6379"},
		{"user@example.com", "user@example.com"},
		{"https://user@example.com/x", "https://user@example.com/x"},
		{"https://h/path?next=a@b:c", "https://h/path?next=a@b:c"},
		{"u:p@10.0.0.1:6379", "u:" + Redacted + "@10.0.0.1:6379"},
		{"redis://u:pa/ss?#@x@h:6379", "redis://u:" + Redacted + "@h:6379"},
		{"redis://u:pa,ss@h", "redis://u:" + Redacted + "@h"},
		{"redis://u:p@ss,word@h", "redis://u:" + Redacted + "@h"},
		{"redis://u:a,b://c@h", "redis://u:" + Redacted + "@h"},
		{"redis://a:p@h1,redis://b:q@h2", "redis://a:" + Redacted + "@h2"},
		{"u:p@h1,redis://b:q@h2", "u:" + Redacted + "@h2"},
		{"u:p@h1,redis://b@h2", "u:" + Redacted + "@h2"},
		{"u:a://b@h", "u:" + Redacted + "@h"},
	} {
		got := RedactURL(tc.in)
		assert.Equal(t, tc.want, got, tc.in)
		for _, secret := range []string{":p@", "pa/ss", "pa,ss", "word", "u:a,", ":q@"} {
			if tc.want != tc.in {
				assert.NotContains(t, got, secret, tc.in)
			}
		}
	}
}
