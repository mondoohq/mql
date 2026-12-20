// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// testConnection returns a connection whose clients talk to a fake API that
// answers each action with the given Response object.
func testConnection(t *testing.T, answers map[string]string, regions string) (*TencentcloudConnection, *int) {
	t.Helper()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		action := r.Header.Get("X-TC-Action")
		answer, ok := answers[action]
		if !ok {
			t.Errorf("unexpected action %s", action)
		}
		_, _ = io.WriteString(w, `{"Response":`+answer+`}`)
	}))
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Options: map[string]string{
			OptionSecretID:     "AKIDexample",
			OptionRegions:      regions,
			optionEndpoint:     strings.TrimPrefix(srv.URL, "http://"),
			optionInsecureHTTP: "true",
		},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "key")},
	}
	conn, err := NewTencentcloudConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	return conn, &calls
}

func TestIdentify(t *testing.T) {
	// Synthetic: from the GetUserAppId reference
	// (https://www.tencentcloud.com/document/api/598/32222): a CAM user
	// (Uin) of a root account (OwnerUin).
	conn, calls := testConnection(t, map[string]string{
		"GetUserAppId": `{"Uin":"100000000011","OwnerUin":"100000000001","AppId":1250000000,"RequestId":"r"}`,
	}, "")
	id, err := conn.Identify()
	require.NoError(t, err)
	assert.Equal(t, &Identity{OwnerUin: "100000000001", Uin: "100000000011", AppID: 1250000000}, id)

	_, err = conn.Identify()
	require.NoError(t, err)
	assert.Equal(t, 1, *calls, "the identity is read once per connection")
}

func TestIdentifyWithoutOwnerFails(t *testing.T) {
	// Synthetic: a response without OwnerUin; no target showed this.
	conn, _ := testConnection(t, map[string]string{
		"GetUserAppId": `{"Uin":"100000000011","RequestId":"r"}`,
	}, "")
	_, err := conn.Identify()
	assert.Error(t, err, "an account asset without an owner would get an empty asset id")
}

func TestRegions(t *testing.T) {
	// Synthetic: from the DescribeRegions reference
	// (https://www.tencentcloud.com/document/api/213/15708); one region is
	// not available to the account and one entry is null.
	answers := map[string]string{
		"DescribeRegions": `{"TotalCount":4,"RegionSet":[
			{"Region":"ap-guangzhou","RegionName":"South China(Guangzhou)","RegionState":"AVAILABLE"},
			{"Region":"ap-singapore","RegionName":"Southeast Asia(Singapore)","RegionState":"AVAILABLE"},
			{"Region":"ap-mumbai","RegionName":"South Asia(Mumbai)","RegionState":"UNAVAILABLE"},
			null],"RequestId":"r"}`,
	}
	conn, calls := testConnection(t, answers, "")
	regions, err := conn.Regions()
	require.NoError(t, err)
	assert.Equal(t, []string{"ap-guangzhou", "ap-singapore"}, regions)
	_, _ = conn.Regions()
	assert.Equal(t, 1, *calls, "the region list is read once per connection")

	filtered, _ := testConnection(t, answers, "ap-singapore,ap-mumbai")
	regions, err = filtered.Regions()
	require.NoError(t, err)
	assert.Equal(t, []string{"ap-singapore"}, regions, "a filtered region that is unavailable is not queried")
}

func TestCOSBucketClientsAreNotCached(t *testing.T) {
	// Synthetic: a bucket client is built per call and never kept on the
	// connection, so the client cache does not grow with the bucket count.
	conn, _ := testConnection(t, map[string]string{}, "")
	a, err := conn.COSBucket("logs-1250000000", "ap-guangzhou")
	require.NoError(t, err)
	b, err := conn.COSBucket("logs-1250000000", "ap-guangzhou")
	require.NoError(t, err)
	assert.NotSame(t, a, b)
	assert.Empty(t, conn.clients)
}

func TestCOSRequestsRetryGatewayErrors(t *testing.T) {
	// Synthetic: COS answers one 503, then the versioning document.
	calls := 0
	var auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		auth = append(auth, r.Header.Get("Authorization"))
		if calls == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`)
	}))
	t.Cleanup(srv.Close)
	conn, err := NewTencentcloudConnection(1, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{
			OptionSecretID:     "AKIDexample",
			optionEndpoint:     strings.TrimPrefix(srv.URL, "http://"),
			optionInsecureHTTP: "true",
		},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "key")},
	})
	require.NoError(t, err)
	conn.transport = newRetryTransportWith(time.Millisecond, 10*time.Millisecond)
	conn.cosHTTPClient = newCosHTTPClient(conn.cred, conn.transport)

	client, err := conn.COSBucket("logs-1250000000", "ap-guangzhou")
	require.NoError(t, err)
	v, _, err := client.Bucket.GetVersioning(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "Enabled", v.Status)
	assert.Equal(t, 2, calls)
	for _, a := range auth {
		assert.Contains(t, a, "q-ak=AKIDexample", "every attempt is signed")
	}
}
