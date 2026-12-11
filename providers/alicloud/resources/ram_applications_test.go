// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	imsclient "github.com/alibabacloud-go/ims-20190815/v4/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRamApplicationArgsDecode(t *testing.T) {
	t.Run("web application", func(t *testing.T) {
		// Synthetic: field names from the ims ListApplications reference; no
		// target showed this.
		body := `{"Applications":{"Application":[{"AppId":"472457090344041****","AppName":"myapp","DisplayName":"My App","AppType":"WebApp","AssignmentType":"OnDemand","NeedPrincipalConsent":true,"IsMultiTenant":false,"ProtocolVersion":"2.0","RedirectUris":{"RedirectUri":["https://www.example.com"," ",""]},"SecretRequired":true,"DelegatedScope":{"PredefinedScopes":{"PredefinedScope":[{"Name":"openid","Required":true},{"Name":"/acs/ccc"}]}},"AccessTokenValidity":3600,"RefreshTokenValidity":7776000,"CreateDate":"2020-10-23T08:06:57Z","UpdateDate":"2020-10-23T08:06:58Z"}]}}`
		var resp imsclient.ListApplicationsResponseBody
		require.NoError(t, json.Unmarshal([]byte(body), &resp))
		require.Len(t, resp.Applications.Application, 1)
		args := ramApplicationArgs(resp.Applications.Application[0])

		assert.Equal(t, "alicloud.ram.application/472457090344041****", args["__id"].Value)
		assert.Equal(t, "472457090344041****", args["appId"].Value)
		assert.Equal(t, "myapp", args["appName"].Value)
		assert.Equal(t, "My App", args["displayName"].Value)
		assert.Equal(t, "WebApp", args["appType"].Value)
		assert.Equal(t, "OnDemand", args["assignmentType"].Value)
		assert.Equal(t, true, args["needPrincipalConsent"].Value)
		assert.Equal(t, false, args["multiTenant"].Value)
		assert.Equal(t, "2.0", args["protocolVersion"].Value)
		assert.Equal(t, []any{"https://www.example.com"}, args["redirectUris"].Value)
		assert.Equal(t, true, args["secretRequired"].Value)
		assert.Equal(t, []any{"openid", "/acs/ccc"}, args["delegatedScopes"].Value)
		assert.Equal(t, int64(3600), args["accessTokenValidity"].Value)
		assert.Equal(t, int64(7776000), args["refreshTokenValidity"].Value)
		created, ok := args["createDate"].Value.(*time.Time)
		require.True(t, ok)
		assert.Equal(t, time.Date(2020, 10, 23, 8, 6, 57, 0, time.UTC), *created)
	})

	t.Run("absent optional values", func(t *testing.T) {
		// Synthetic: unreported switches read null, not false; no target
		// showed this.
		var resp imsclient.ListApplicationsResponseBody
		require.NoError(t, json.Unmarshal([]byte(`{"Applications":{"Application":[{"AppId":"app-1"}]}}`), &resp))
		args := ramApplicationArgs(resp.Applications.Application[0])
		assert.Nil(t, args["needPrincipalConsent"].Value)
		assert.Nil(t, args["secretRequired"].Value)
		assert.Nil(t, args["accessTokenValidity"].Value)
		assert.Nil(t, args["createDate"].Value)
		assert.Equal(t, []any{}, args["redirectUris"].Value)
		assert.Equal(t, []any{}, args["delegatedScopes"].Value)
	})
}

func TestRamNextTokenDone(t *testing.T) {
	// Synthetic: no target showed this.
	assert.True(t, ramNextTokenDone("", ""))
	assert.True(t, ramNextTokenDone("abc", ""))
	assert.False(t, ramNextTokenDone("", "abc"))
	assert.False(t, ramNextTokenDone("abc", "def"))
	// a token that repeats the one just sent would loop forever
	assert.True(t, ramNextTokenDone("abc", "abc"))
}

func TestRamUserNameFromPrincipal(t *testing.T) {
	// Synthetic: the documented <username>@<account-id>.onaliyun.com form; no
	// target showed this.
	assert.Equal(t, "alice", ramUserNameFromPrincipal("alice@123456789012****.onaliyun.com"))
	assert.Equal(t, "dev.ops-1", ramUserNameFromPrincipal("dev.ops-1@example.onaliyun.com"))
	assert.Equal(t, "bob", ramUserNameFromPrincipal(" bob "))
	assert.Equal(t, "", ramUserNameFromPrincipal(""))
}
