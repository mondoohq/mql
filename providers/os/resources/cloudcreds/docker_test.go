// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cloudcreds

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: testdata/docker/config.json, hand-written in the layout
// `docker login` writes.
func TestParseDockerConfig(t *testing.T) {
	entries, err := ParseDockerConfig(readFixture(t, "docker/config.json"))
	require.NoError(t, err)
	requireNoSecret(t, entries...)

	m := byKey(entries)
	require.Len(t, m, 7)
	hub := "https://index.docker.io/v1/"
	assert.Equal(t, Entry{Kind: KindDockerConfig, Key: "registry/" + hub, Name: hub, Server: hub, HasSecret: true}, m["registry/"+hub])
	// no secret of its own: the credential store holds it
	assert.Equal(t, Entry{Kind: KindDockerConfig, Key: "registry/ghcr.io", Name: "ghcr.io", Server: "ghcr.io"}, m["registry/ghcr.io"])
	// an identity token, a plain password and a registry token are secrets
	assert.True(t, m["registry/registry.example.com"].HasSecret)
	assert.True(t, m["registry/basic.example.com"].HasSecret)
	assert.True(t, m["registry/token.example.com"].HasSecret)
	// registries of a credential helper
	assert.Equal(t, Entry{Kind: KindDockerConfig, Key: "registry/gcr.io", Name: "gcr.io", Server: "gcr.io"}, m["registry/gcr.io"])
	assert.False(t, m["registry/123456789012.dkr.ecr.us-west-2.amazonaws.com"].HasSecret)
}

// Synthetic: a registry in both auths and credHelpers is one entry, and
// the secret in the file counts.
func TestParseDockerConfigHelperAndAuth(t *testing.T) {
	entries, err := ParseDockerConfig(fx(`{"auths": {"r.io": {@json:auth@}}, "credsStore": "pass", "credHelpers": {"r.io": "h"}}`))
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, Entry{Kind: KindDockerConfig, Key: "registry/r.io", Name: "r.io", Server: "r.io", HasSecret: true}, entries[0])
}

// Synthetic: user information in a registry name is not kept, in the entry
// or in its key, and a name that is none keeps its place in the file. A
// credential helper's value is not kept either.
func TestParseDockerConfigNoSecretInIdentifiers(t *testing.T) {
	entries, err := ParseDockerConfig(fx(`{"auths": {"https://u:@secret@@r.io/v1/": {@json:auth@}, "r.io/a b": {}}, "credHelpers": {"h.io": "@secret@"}}`))
	require.NoError(t, err)
	requireNoSecret(t, entries...)
	require.Len(t, entries, 3)
	m := byKey(entries)
	assert.Equal(t, Entry{Kind: KindDockerConfig, Key: "registry/https://r.io/v1/", Name: "https://r.io/v1/", Server: "https://r.io/v1/", HasSecret: true}, m["registry/https://r.io/v1/"])
	assert.Equal(t, Entry{Kind: KindDockerConfig, Key: "registry/#2"}, m["registry/#2"])
}
