// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/sentry/connection"
)

func TestProjectDetailsResource(t *testing.T) {
	org := testOrganization(t)
	projects := org.GetProjects()
	require.NoError(t, projects.Error)
	p := projects.Data[0].(*mqlSentryProject)

	domains := p.GetAllowedDomains()
	require.NoError(t, domains.Error)
	assert.Equal(t, []any{"getsentry.com", "app.getsentry.com", "www.getsentry.com", "sentry.io"}, domains.Data)
	assert.Equal(t, []any{"sudo"}, p.GetSensitiveFields().Data)
	assert.False(t, p.GetDataScrubber().Data)
	assert.True(t, p.GetVerifyTlsSsl().Data)
	assert.True(t, p.GetSpikeProtection().Data)
	assert.Equal(t, int64(5), p.GetStoreCrashReports().Data)
	assert.Equal(t, []any{}, p.GetFilterBlockedIps().Data)
	header := p.GetSecurityTokenHeader()
	require.NoError(t, header.Error)
	assert.True(t, header.IsNull())

	filters := p.GetInboundFilters()
	require.NoError(t, filters.Error)
	require.Len(t, filters.Data, 5)
	legacy := filters.Data[2].(*mqlSentryProjectInboundFilter)
	assert.Equal(t, "legacy-browsers", legacy.Id.Data)
	assert.True(t, legacy.Active.Data)
	assert.Len(t, legacy.Subfilters.Data, 8)
}

func TestClientKeyResource(t *testing.T) {
	org := testOrganization(t)
	p := org.GetProjects().Data[0].(*mqlSentryProject)
	keys := p.GetClientKeys()
	require.NoError(t, keys.Error)
	require.Len(t, keys.Data, 2)

	k := keys.Data[0].(*mqlSentryProjectClientKey)
	assert.Equal(t, "Liked Pegasus", k.Name.Data)
	assert.Equal(t, int64(1000), k.RateLimitCount.Data)
	assert.Equal(t, int64(7200), k.RateLimitWindowSeconds.Data)
	assert.True(t, k.LoaderSessionReplayEnabled.Data)

	unlimited := keys.Data[1].(*mqlSentryProjectClientKey)
	assert.True(t, unlimited.RateLimitCount.IsNull())
	assert.True(t, unlimited.RateLimitWindowSeconds.IsNull())
}

func TestClientKeyArgsCarryNoSecret(t *testing.T) {
	// Synthetic: a client key record shaped like
	// https://docs.sentry.io/api/projects/list-a-projects-client-keys/, with
	// secretSentinel in every field that holds a secret. It goes through the
	// same decode and mapping as a listed key, so a decoded or mapped secret
	// field fails the test.
	body := `{"id":"abc","name":"k","label":"k","public":"abc","secret":"` + secretSentinel + `",
	  "projectId":1,"isActive":true,"rateLimit":null,
	  "dsn":{"secret":"` + secretSentinel + `"},
	  "browserSdkVersion":"latest","dateCreated":"2023-06-21T19:50:26.036254Z"}`
	var k connection.ClientKey
	require.NoError(t, json.Unmarshal([]byte(body), &k))

	args := clientKeyArgs("1", k)
	for name, v := range args {
		assert.NotContains(t, fmt.Sprintf("%v", v.Value), secretSentinel, name)
	}
	assert.Equal(t, "k", args["name"].Value)
	assert.Equal(t, llx.NilData, args["rateLimitCount"])
	assert.Equal(t, llx.NilData, args["loaderDebugEnabled"])
}
