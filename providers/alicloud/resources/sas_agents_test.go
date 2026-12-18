// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"testing"

	sasclient "github.com/alibabacloud-go/sas-20181203/v12/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSasAgentInstanceArgs(t *testing.T) {
	// Synthetic: field names and example values from the ListUserClawInstance
	// reference; no target showed this.
	body := `{"Instances":[{"ApiKey":"fixture-apikey-must-not-leak","ApiKeyMasked":"****fake","ClawId":"claw-fixture-1","CreateTime":"1636962328000","Description":"demo","Model":"qwen-plus","Name":"Security Center SasClaw","RegionId":"cn-hangzhou","SpecLabel":"2C4G","Status":"RUNNING","Token":"fixture-token-must-not-leak","Url":"116.12.0.1:8000","WhiteIp":"0.0.0.0/0"}],"TotalCount":1}`
	var resp sasclient.ListUserClawInstanceResponseBody
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	require.Len(t, resp.Instances, 1)
	args := sasAgentInstanceArgs(resp.Instances[0])

	assert.Equal(t, "alicloud.sas.agentInstance/claw-fixture-1", args["__id"].Value)
	assert.Equal(t, "qwen-plus", args["model"].Value)
	assert.Equal(t, "RUNNING", args["status"].Value)
	assert.Equal(t, "116.12.0.1", args["urlHost"].Value)
	assert.Equal(t, int64(8000), args["urlPort"].Value)
	assert.Equal(t, "", args["urlScheme"].Value)
	assert.Equal(t, "0.0.0.0/0", args["allowedSourceCidr"].Value)
	assert.Equal(t, true, args["isPublic"].Value)
	require.NotNil(t, args["createdAt"].Value)

	// the API key and chat token must not reach any field
	for k, v := range args {
		s := fmt.Sprint(v.Value)
		assert.NotContains(t, s, "fixture-apikey-must-not-leak", k)
		assert.NotContains(t, s, "****fake", k)
		assert.NotContains(t, s, "fixture-token-must-not-leak", k)
	}
}

func TestSasAgentInstancePublic(t *testing.T) {
	// Synthetic: whitelist shapes; no target showed this.
	assert.Equal(t, new(true), sasAgentInstancePublic("RUNNING", "0.0.0.0/0"))
	assert.Equal(t, new(true), sasAgentInstancePublic("running", "10.0.0.0/8, 0.0.0.0/0"))
	assert.Equal(t, new(false), sasAgentInstancePublic("RUNNING", "1.2.3.4"))
	assert.Equal(t, new(false), sasAgentInstancePublic("RUNNING", "203.0.113.0/24"))
	assert.Equal(t, new(false), sasAgentInstancePublic("CREATING", "0.0.0.0/0"), "an instance that is not running is not reachable")
	assert.Nil(t, sasAgentInstancePublic("RUNNING", ""), "an empty whitelist is undocumented, so unknown")
}

func TestSplitAccessAddress(t *testing.T) {
	// Synthetic: the host:port form the API documents, plus URL shapes.
	for _, tc := range []struct {
		in, scheme, host string
		port             *int64
	}{
		{"116.12.0.1:8000", "", "116.12.0.1", new(int64(8000))},
		{"http://116.12.0.1:8000/chat", "http", "116.12.0.1", new(int64(8000))},
		{"https://user:pass@agent.example.com", "https", "agent.example.com", nil},
		{"[2001:db8::1]:8000", "", "2001:db8::1", new(int64(8000))},
		{"116.12.0.1", "", "116.12.0.1", nil},
		{"", "", "", nil},
	} {
		t.Run(tc.in, func(t *testing.T) {
			scheme, host, port := splitAccessAddress(tc.in)
			assert.Equal(t, tc.scheme, scheme)
			assert.Equal(t, tc.host, host)
			assert.Equal(t, tc.port, port)
		})
	}
}
