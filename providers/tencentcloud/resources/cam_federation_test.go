// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cam "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cam/v20190116"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestSsoStatus(t *testing.T) {
	// Synthetic: the status codes the SDK comments list for
	// DescribeOIDCConfig (0 not set, 11 enabled, 2 disabled); no target
	// showed them.
	assert.Equal(t, true, ssoEnabled(u64p(11)).Value)
	assert.Equal(t, false, ssoEnabled(u64p(2)).Value)
	assert.Equal(t, false, ssoEnabled(u64p(0)).Value)
	assert.Nil(t, ssoEnabled(nil).Value, "an absent status is null, not disabled")

	assert.Equal(t, int64(0), ssoStatus(u64p(0)).Value)
	assert.Nil(t, ssoStatus(nil).Value, "an absent status is null, not 0 (not set)")
}

func TestKeyRotationEnabled(t *testing.T) {
	// Synthetic: AutoRotateKey values per the SDK comment (0 off, 1 on).
	assert.Equal(t, true, keyRotationEnabled(u64p(1)).Value)
	assert.Equal(t, false, keyRotationEnabled(u64p(0)).Value)
	// Synthetic: a value the SDK comment does not list, and an absent one.
	assert.Nil(t, keyRotationEnabled(u64p(7)).Value)
	assert.Nil(t, keyRotationEnabled(nil).Value)
}

func TestPresent(t *testing.T) {
	// Synthetic: no target showed these values.
	assert.True(t, present(strPtr("stored")))
	assert.False(t, present(strPtr("")))
	assert.False(t, present(strPtr("  \n")))
	assert.False(t, present(nil))
}

func TestUrlHostScheme(t *testing.T) {
	// Synthetic: no target showed these URLs.
	cases := []struct {
		raw          string
		host, scheme string
	}{
		{"https://token.actions.githubusercontent.com", "token.actions.githubusercontent.com", "https"},
		{"HTTPS://Login.Example.com:8443/tenant-1/v2.0?x=1", "login.example.com", "https"},
		{"http://someone:hidden@idp.example.com/path", "idp.example.com", "http"},
		{"  https://idp.example.com  ", "idp.example.com", "https"},
	}
	for _, c := range cases {
		host, scheme := urlHostScheme(&c.raw)
		require.NotNil(t, host, c.raw)
		require.NotNil(t, scheme, c.raw)
		assert.Equal(t, c.host, *host, c.raw)
		assert.Equal(t, c.scheme, *scheme, c.raw)
	}

	// Synthetic: values with no host to report.
	for _, bad := range []string{"", "idp.example.com", "/only/a/path", "https://", "://missing-scheme", "http://bad host/"} {
		host, scheme := urlHostScheme(&bad)
		assert.Nil(t, host, bad)
		assert.Nil(t, scheme, bad)
	}
	host, scheme := urlHostScheme(nil)
	assert.Nil(t, host)
	assert.Nil(t, scheme)
}

// Synthetic: a SAML metadata document reduced to the elements the SAML 2.0
// metadata schema requires around the entity ID; no target showed this.
const exampleSamlMetadata = `<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com/metadata">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`

func TestSamlEntityID(t *testing.T) {
	// Synthetic: the document as XML text.
	id := samlEntityID(strPtr(exampleSamlMetadata))
	require.NotNil(t, id)
	assert.Equal(t, "https://idp.example.com/metadata", *id)

	// Synthetic: the same document base64 encoded, the form CAM takes it in.
	encoded := base64.StdEncoding.EncodeToString([]byte(exampleSamlMetadata))
	id = samlEntityID(&encoded)
	require.NotNil(t, id)
	assert.Equal(t, "https://idp.example.com/metadata", *id)

	// Synthetic: an EntitiesDescriptor that wraps two entities; the first one
	// is reported.
	wrapped := `<EntitiesDescriptor><EntityDescriptor entityID="first"/><EntityDescriptor entityID="second"/></EntitiesDescriptor>`
	id = samlEntityID(&wrapped)
	require.NotNil(t, id)
	assert.Equal(t, "first", *id)

	// Synthetic: documents without an entity ID to report.
	notXML := base64.StdEncoding.EncodeToString([]byte("plain text"))
	for name, doc := range map[string]*string{
		"absent":             nil,
		"empty":              strPtr(""),
		"no attribute":       strPtr(`<EntityDescriptor><IDPSSODescriptor/></EntityDescriptor>`),
		"empty attribute":    strPtr(`<EntityDescriptor entityID=""/>`),
		"other root":         strPtr(`<Metadata entityID="https://idp.example.com/metadata"/>`),
		"broken before it":   strPtr(`<Wrapper><</EntityDescriptor entityID="x">`),
		"not xml":            strPtr("plain text"),
		"base64 of non-xml":  &notXML,
		"attribute on child": strPtr(`<EntityDescriptor><Child entityID="child"/></EntityDescriptor>`),
	} {
		assert.Nil(t, samlEntityID(doc), name)
	}
}

func TestFederatedProviderNames(t *testing.T) {
	// Synthetic: federated principals in the form the trust policy test
	// fixture of this provider uses (cam_trust_test.go); no target showed
	// them.
	principals := []string{
		"qcs::cam::uin/100000000001:saml-provider/corp",
		"qcs::cam::uin/100000000001:oidc-provider/github",
		"qcs::cam::uin/100000000001:oidc-provider/github",
		"qcs::cam::uin/200000000002:oidc-provider/other-account",
		"qcs::cam::uin/100000000001:oidc-provider/gitlab/ci",
		"qcs::cam::uin/100000000001:oidc-provider/",
		"qcs::cam::uin/100000000001:roleName/ops",
		"*",
	}
	assert.Equal(t, []string{"github", "gitlab/ci"}, federatedProviderNames(principals, "oidc", "100000000001"))
	assert.Equal(t, []string{"corp"}, federatedProviderNames(principals, "saml", "100000000001"))
	assert.Equal(t, []string{"other-account"}, federatedProviderNames(principals, "oidc", "200000000002"))
	assert.Equal(t, []string{}, federatedProviderNames(principals, "saml", "200000000002"))
	assert.Equal(t, []string{}, federatedProviderNames(nil, "oidc", "100000000001"))
}

func TestCamOidcProviderArgsAbsentValues(t *testing.T) {
	// Synthetic: an answer that carries none of the optional values.
	args := camOidcProviderArgs("bare", &cam.DescribeOIDCConfigResponseParams{})
	assert.Equal(t, "bare", args["name"].Value)
	assert.Nil(t, args["status"].Value)
	assert.Nil(t, args["enabled"].Value, "an unreported status is null, not disabled")
	assert.Nil(t, args["issuerUrlHost"].Value)
	assert.Nil(t, args["issuerUrlScheme"].Value)
	assert.Equal(t, []any{}, args["clientIds"].Value)
	assert.Equal(t, false, args["signingKeyPresent"].Value)
	assert.Nil(t, args["signingKeyRotationEnabled"].Value, "an unreported setting is null, not off")
}

func TestCamUserSsoArgsAbsentValues(t *testing.T) {
	// Synthetic: a configuration that was never set, status 0 without a
	// document.
	saml := camSamlUserSsoArgs(&cam.DescribeUserSAMLConfigResponseParams{Status: u64p(0), SAMLMetadata: strPtr("")})
	assert.Equal(t, int64(0), saml["status"].Value)
	assert.Equal(t, false, saml["enabled"].Value)
	assert.Equal(t, false, saml["metadataPresent"].Value)
	assert.Nil(t, saml["entityId"].Value)
	assert.Nil(t, saml["auxiliaryDomain"].Value)

	// Synthetic: an answer that carries none of the optional values.
	oidc := camOidcUserSsoArgs(&cam.DescribeUserOIDCConfigResponseParams{})
	assert.Nil(t, oidc["enabled"].Value)
	assert.Nil(t, oidc["issuerUrlHost"].Value)
	assert.Nil(t, oidc["authorizationEndpointScheme"].Value)
	assert.Nil(t, oidc["clientId"].Value)
	assert.Equal(t, []any{}, oidc["scopes"].Value)
	assert.Equal(t, false, oidc["signingKeyPresent"].Value)
	assert.Nil(t, oidc["signingKeyRotationEnabled"].Value)
}

func samlProviderNamed(name string) *mqlTencentcloudCamSamlProvider {
	p := &mqlTencentcloudCamSamlProvider{}
	p.Name = plugin.TValue[string]{Data: name, State: plugin.StateIsSet}
	return p
}

func TestPickSamlProviders(t *testing.T) {
	// Synthetic: no target showed these providers.
	corp, partner := samlProviderNamed("corp"), samlProviderNamed("partner")
	listed := []any{corp, partner, "not a provider"}
	assert.Equal(t, []any{partner, corp}, pickSamlProviders(listed, []string{"partner", "deleted", "corp"}))
	assert.Equal(t, []any{}, pickSamlProviders(listed, nil))
	assert.Equal(t, []any{}, pickSamlProviders(nil, []string{"corp"}))
}

func TestRoleTrustedProviders(t *testing.T) {
	// Synthetic: the mixed trust policy names one SAML provider of the
	// role's account and no OIDC provider.
	r := roleWithDocument(ownAccountArn, strPtr(mixedTrustPolicy))
	stmts, ok, err := r.trustPolicy()
	require.NoError(t, err)
	require.True(t, ok)
	names, err := r.trustedProviderNames(stmts, "saml")
	require.NoError(t, err)
	assert.Equal(t, []string{"corp"}, names)

	oidc, err := r.oidcProviders()
	require.NoError(t, err)
	assert.Equal(t, []any{}, oidc, "a trust policy that names no OIDC provider is an empty list, not null")
	assert.False(t, r.OidcProviders.IsNull())

	// Synthetic: a provider named in a deny statement is not trusted.
	denied := `{"version":"2.0","statement":[{"effect":"deny","action":"name/sts:AssumeRoleWithWebIdentity",
		"principal":{"federated":["qcs::cam::uin/100000000001:oidc-provider/github"]}}]}`
	r = roleWithDocument(ownAccountArn, &denied)
	oidc, err = r.oidcProviders()
	require.NoError(t, err)
	assert.Equal(t, []any{}, oidc)

	// Synthetic: a role whose account cannot be read from its arn.
	r = roleWithDocument("not-an-arn", strPtr(mixedTrustPolicy))
	_, err = r.samlProviders()
	assert.Error(t, err)

	// Synthetic: a role without a trust policy.
	r = roleWithDocument(ownAccountArn, nil)
	saml, err := r.samlProviders()
	require.NoError(t, err)
	assert.Nil(t, saml)
	assert.True(t, r.SamlProviders.IsNull(), "no trust policy is null, not an empty list")
	oidc, err = r.oidcProviders()
	require.NoError(t, err)
	assert.Nil(t, oidc)
	assert.True(t, r.OidcProviders.IsNull())
}
