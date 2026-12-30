// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	apiTokensPath = "/api/v1/api-tokens?limit=200"
	zonesPath     = "/api/v1/zones?limit=200"

	// The two tokens of the response example in Okta's API specification. The
	// second one has no network condition.
	documentedTokens = `{"id":"00Tabcdefg1234567890","name":"My API Token","userId":"00uabcdefg1234567890","tokenWindow":"P30D",
			"network":{"connection":"ANYWHERE"},"clientName":"Okta API","created":"2021-11-09T20:38:10.000Z",
			"expiresAt":"2021-12-11T20:38:10.000Z","lastUpdated":"2021-11-11T20:38:10.000Z"},
		{"id":"00T1234567890abcdefg","name":"Another API Token","userId":"00uabcdefg1234567890","tokenWindow":"PT5M",
			"clientName":"Okta API","created":"2021-11-09T20:38:10.000Z",
			"expiresAt":"2021-11-11T20:43:10.000Z","lastUpdated":"2021-11-11T20:38:10.000Z"}`

	// Synthetic: zone conditions built from the documented schema; the
	// specification has no example of one.
	zoneTokens = `{"id":"00Tinclude","name":"Office only","network":{"connection":"ZONE","include":["nzoOffice","nzoDeleted"]}},
		{"id":"00Texclude","name":"Not from lab","network":{"connection":"ZONE","exclude":["nzoLab"]}},
		{"id":"00Tkeyword","name":"Any zone","network":{"connection":"ZONE","include":["ALL_ZONES"]}}`

	testZones = `[{"id":"nzoOffice","name":"Office","type":"IP","status":"ACTIVE"},
		{"id":"nzoLab","name":"Lab","type":"IP","status":"ACTIVE"}]`
)

func listTestTokens(t *testing.T, s *oktaStandIn) map[string]*mqlOktaApiToken {
	t.Helper()
	list, err := (&mqlOkta{MqlRuntime: s.runtime(t)}).apiTokens()
	require.NoError(t, err)
	tokens := map[string]*mqlOktaApiToken{}
	for _, item := range list {
		token := item.(*mqlOktaApiToken)
		tokens[token.Name.Data] = token
	}
	return tokens
}

func networkNames(t *testing.T, list []any) []string {
	t.Helper()
	names := []string{}
	for _, n := range list {
		names = append(names, n.(*mqlOktaNetwork).Name.Data)
	}
	return names
}

func TestOktaApiTokenNetworkCondition(t *testing.T) {
	s := &oktaStandIn{bodies: map[string]string{
		apiTokensPath: "[" + documentedTokens + "," + zoneTokens + "]",
		zonesPath:     testZones,
	}}
	tokens := listTestTokens(t, s)
	require.Len(t, tokens, 5)

	anywhere := tokens["My API Token"]
	assert.Equal(t, "ANYWHERE", anywhere.NetworkConnection.Data)
	assert.False(t, anywhere.NetworkInclude.IsNull())
	assert.Empty(t, anywhere.NetworkInclude.Data)
	assert.Empty(t, anywhere.GetIncludedNetworks().Data)
	assert.False(t, anywhere.GetIncludedNetworks().IsNull())

	unreported := tokens["Another API Token"]
	assert.True(t, unreported.NetworkConnection.IsNull())
	assert.True(t, unreported.NetworkInclude.IsNull())
	assert.True(t, unreported.NetworkExclude.IsNull())
	assert.True(t, unreported.GetIncludedNetworks().IsNull())
	assert.True(t, unreported.GetExcludedNetworks().IsNull())

	assert.Equal(t, []string{apiTokensPath}, s.requests, "zones are read only for a token that names one")

	office := tokens["Office only"]
	assert.Equal(t, "ZONE", office.NetworkConnection.Data)
	assert.Equal(t, []any{"nzoOffice", "nzoDeleted"}, office.NetworkInclude.Data)
	require.NoError(t, office.GetIncludedNetworks().Error)
	assert.Equal(t, []string{"Office"}, networkNames(t, office.GetIncludedNetworks().Data))
	assert.Empty(t, office.GetExcludedNetworks().Data)

	lab := tokens["Not from lab"]
	assert.Equal(t, []string{"Lab"}, networkNames(t, lab.GetExcludedNetworks().Data))
	assert.Empty(t, lab.GetIncludedNetworks().Data)

	keyword := tokens["Any zone"]
	assert.Equal(t, []any{"ALL_ZONES"}, keyword.NetworkInclude.Data)
	assert.Empty(t, keyword.GetIncludedNetworks().Data)

	assert.Equal(t, []string{apiTokensPath, zonesPath}, s.requests, "the zones are listed once for all tokens")
}

func TestOktaApiTokenNetworksRefused(t *testing.T) {
	s := &oktaStandIn{status: http.StatusForbidden, bodies: map[string]string{
		apiTokensPath: "[" + zoneTokens + "]",
		zonesPath:     `{"errorCode":"E0000006","errorSummary":"You do not have permission to perform the requested action"}`,
	}}
	office := listTestTokens(t, s)["Office only"]
	err := office.GetIncludedNetworks().Error
	assert.True(t, isOktaRawFeatureUnavailable(nil, err), "zones that cannot be read are an error, not an empty list; got %v", err)
	assert.Equal(t, "ZONE", office.NetworkConnection.Data)
}

func TestOktaApiTokensRefused(t *testing.T) {
	s := &oktaStandIn{status: http.StatusForbidden, bodies: map[string]string{
		apiTokensPath: `{"errorCode":"E0000006","errorSummary":"You do not have permission to perform the requested action"}`,
	}}
	_, err := (&mqlOkta{MqlRuntime: s.runtime(t)}).apiTokens()
	assert.True(t, isOktaRawFeatureUnavailable(nil, err), "want the refusal, got %v", err)
}

// Synthetic: Okta does not send the token value in this list. If it did, no
// field may carry it.
func TestOktaApiTokenCarriesNoSecret(t *testing.T) {
	const secret = "00Synthetic-secret-value"
	s := &oktaStandIn{bodies: map[string]string{
		apiTokensPath: `[{"id":"00T1","name":"CI","token":"` + secret + `","network":{"connection":"ANYWHERE","token":"` + secret + `"}}]`,
	}}
	token := listTestTokens(t, s)["CI"]
	require.NotNil(t, token)
	for name, field := range getDataFields {
		if !strings.HasPrefix(name, "okta.api.token.") || strings.HasSuffix(name, ".user") {
			continue
		}
		assert.NotContains(t, field(token).String(), secret, name)
	}
}
