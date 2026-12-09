// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/okta/okta-sdk-golang/v6/okta"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
)

func TestIdentityProviderTrustKid(t *testing.T) {
	// The protocol dict is produced from the SDK's own protocol type, so the
	// path read here is the one the API serves, not one written by hand.
	// Synthetic: no Okta org was available; values are made up.
	protocolDict := func(t *testing.T, p any) any {
		t.Helper()
		raw, err := json.Marshal(p)
		require.NoError(t, err)
		d, err := convert.JsonToDict(json.RawMessage(raw))
		require.NoError(t, err)
		return d
	}

	t.Run("SAML2 identity provider names its trust key", func(t *testing.T) {
		kid := "your-key-id"
		p := okta.ProtocolSaml{
			Type: okta.PtrString("SAML2"),
			Credentials: &okta.SamlCredentials{
				Trust: &okta.SamlTrustCredentials{Kid: &kid},
			},
		}
		assert.Equal(t, kid, identityProviderTrustKid(protocolDict(t, p)))
	})

	t.Run("OIDC identity provider has no trust kid", func(t *testing.T) {
		p := map[string]any{
			"type":        "OIDC",
			"credentials": map[string]any{"client": map[string]any{"client_id": "abc"}},
		}
		assert.Empty(t, identityProviderTrustKid(protocolDict(t, p)))
	})

	t.Run("absent or malformed protocol", func(t *testing.T) {
		assert.Empty(t, identityProviderTrustKid(nil))
		assert.Empty(t, identityProviderTrustKid("SAML2"))
		assert.Empty(t, identityProviderTrustKid(map[string]any{"credentials": "x"}))
		assert.Empty(t, identityProviderTrustKid(map[string]any{"credentials": map[string]any{"trust": map[string]any{"kid": 5}}}))
	})
}

func TestIdentityProviderAdditionalTrustKids(t *testing.T) {
	// Synthetic: no Okta org was available; the shape comes from the SDK's
	// SamlTrustCredentials type.
	raw, err := json.Marshal(okta.ProtocolSaml{
		Credentials: &okta.SamlCredentials{
			Trust: &okta.SamlTrustCredentials{
				Kid:            okta.PtrString("current"),
				AdditionalKids: []string{"next", "previous"},
			},
		},
	})
	require.NoError(t, err)
	d, err := convert.JsonToDict(json.RawMessage(raw))
	require.NoError(t, err)

	assert.Equal(t, "current", identityProviderTrustKid(d))
	assert.Equal(t, []string{"next", "previous"}, identityProviderAdditionalTrustKids(d))
	assert.Empty(t, identityProviderAdditionalTrustKids(map[string]any{}))
}

func TestFindIdentityProviderKey(t *testing.T) {
	a := &mqlOktaIdentityProviderKey{Kid: plugin.TValue[string]{Data: "a"}}
	b := &mqlOktaIdentityProviderKey{Kid: plugin.TValue[string]{Data: "b"}}
	keys := []any{a, "not a key", b}

	assert.Same(t, b, findIdentityProviderKey(keys, "b"))
	assert.Nil(t, findIdentityProviderKey(keys, "c"))
	assert.Nil(t, findIdentityProviderKey(nil, "a"))
}
