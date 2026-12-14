// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	polardb "github.com/alibabacloud-go/polardb-20170801/v10/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func decodeAIDBAttribute(t *testing.T, body string) *polardb.DescribeAIDBClusterAttributeResponseBody {
	t.Helper()
	var resp polardb.DescribeAIDBClusterAttributeResponseBody
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	return &resp
}

func TestPolardbAiClusterArgs(t *testing.T) {
	t.Run("listing entry", func(t *testing.T) {
		// Synthetic: field names from the DescribeAIDBClusters reference; no target showed this.
		var resp polardb.DescribeAIDBClustersResponseBody
		require.NoError(t, json.Unmarshal([]byte(`{"Items":{"DBCluster":[{
			"DBClusterId":"pc-ai1","RegionId":"cn-beijing","ZoneId":"cn-beijing-i",
			"DBClusterDescription":"embeddings","DBClusterStatus":"Running","AiNodeType":"maas",
			"ModelType":"custom","RunType":"container","DBNodeClass":"polar.pg.g8.8xlarge.gu30",
			"PayType":"Postpaid","LockMode":"Unlock","Expired":false,
			"CreateTime":"2026-08-14T05:58:42Z","ExpireTime":"",
			"Tags":{"Tag":[{"Key":"env","Value":"prod"},{"Value":"no key"}]}}]}}`), &resp))
		args := polardbAiClusterArgs("cn-hangzhou", resp.Items.DBCluster[0])

		assert.Equal(t, "cn-beijing/pc-ai1", args["__id"].Value, "the cluster's own region wins over the iterated one")
		assert.Equal(t, "cn-beijing", args["regionId"].Value)
		assert.Equal(t, "Running", args["status"].Value)
		assert.Equal(t, "maas", args["aiNodeType"].Value)
		assert.Equal(t, "polar.pg.g8.8xlarge.gu30", args["nodeClass"].Value)
		assert.Equal(t, false, args["expired"].Value)
		assert.Equal(t, map[string]any{"env": "prod"}, args["tags"].Value)
		created, ok := args["createTime"].Value.(*time.Time)
		require.True(t, ok)
		assert.Equal(t, time.Date(2026, 8, 14, 5, 58, 42, 0, time.UTC), *created)
		assert.Nil(t, args["expireTime"].Value, "a postpaid cluster has no expiry")
	})

	t.Run("listing without region falls back to the iterated region", func(t *testing.T) {
		// Synthetic: no target showed this.
		args := polardbAiClusterArgs("cn-hangzhou", &polardb.DescribeAIDBClustersResponseBodyItemsDBCluster{DBClusterId: new("pc-ai2")})
		assert.Equal(t, "cn-hangzhou/pc-ai2", args["__id"].Value)
		assert.Nil(t, args["expired"].Value)
		assert.Equal(t, map[string]any{}, args["tags"].Value)
	})
}

func TestPolardbAIWhitelistGroups(t *testing.T) {
	t.Run("groups and flattened entries", func(t *testing.T) {
		// Synthetic: no target showed this.
		attr := decodeAIDBAttribute(t, `{"SecurityIPGroups":[
			{"DBInstanceIPArrayName":"default","DBInstanceIPArrayAttribute":"","SecurityIps":"127.0.0.1"},
			{"DBInstanceIPArrayName":"office","SecurityIps":"10.0.0.0/8, 192.168.1.1,"},
			{"DBInstanceIPArrayName":"empty"}]}`)
		dicts, entries := polardbAIWhitelistGroups(attr.SecurityIPGroups)

		assert.Equal(t, []any{"127.0.0.1", "10.0.0.0/8", "192.168.1.1"}, entries)
		require.Len(t, dicts, 3)
		assert.Equal(t, map[string]any{"name": "office", "attribute": "", "securityIps": []any{"10.0.0.0/8", "192.168.1.1"}}, dicts[1])
		assert.Equal(t, []any{}, dicts[2].(map[string]any)["securityIps"])
		assert.False(t, whitelistAllowsAllAddresses(whitelistEntries(entries)))
	})

	t.Run("0.0.0.0/0 in any group opens the service", func(t *testing.T) {
		// Synthetic: no target showed this.
		attr := decodeAIDBAttribute(t, `{"SecurityIPGroups":[
			{"DBInstanceIPArrayName":"default","SecurityIps":"127.0.0.1"},
			{"DBInstanceIPArrayName":"public","SecurityIps":"10.0.0.1,0.0.0.0/0"}]}`)
		_, entries := polardbAIWhitelistGroups(attr.SecurityIPGroups)
		assert.True(t, whitelistAllowsAllAddresses(whitelistEntries(entries)))
	})

	t.Run("nil and absent groups", func(t *testing.T) {
		// Synthetic: no target showed this.
		dicts, entries := polardbAIWhitelistGroups(nil)
		assert.Equal(t, []any{}, dicts)
		assert.Equal(t, []any{}, entries)
		dicts, entries = polardbAIWhitelistGroups([]*polardb.DescribeAIDBClusterAttributeResponseBodySecurityIPGroups{nil})
		assert.Equal(t, []any{}, dicts)
		assert.Equal(t, []any{}, entries)
	})
}

func TestPolardbAIContainerEnvKeys(t *testing.T) {
	t.Run("names only, merged across cluster and nodes", func(t *testing.T) {
		// Synthetic: no target showed this.
		attr := decodeAIDBAttribute(t, `{
			"ContainerEnv":{"HF_TOKEN":"hf_secretvalue","MODEL_PATH":"/models"},
			"DBNodes":[{"ContainerEnv":{"OPENAI_API_KEY":"sk-secretvalue","MODEL_PATH":"/models"}}, null],
			"Items":[{"ContainerEnv":{" CUDA_VISIBLE_DEVICES ":"0","":"x"}}]}`)
		keys := polardbAIContainerEnvKeys(attr)

		assert.Equal(t, []any{"CUDA_VISIBLE_DEVICES", "HF_TOKEN", "MODEL_PATH", "OPENAI_API_KEY"}, keys)
		for _, k := range keys {
			assert.False(t, strings.Contains(k.(string), "secretvalue"), "a value leaked into the key list")
		}
	})

	t.Run("absent env", func(t *testing.T) {
		// Synthetic: no target showed this.
		assert.Equal(t, []any{}, polardbAIContainerEnvKeys(decodeAIDBAttribute(t, `{}`)))
		assert.Equal(t, []any{}, polardbAIContainerEnvKeys(nil))
	})
}

func TestPolardbAIOssBucketName(t *testing.T) {
	// Synthetic: path shapes from the API reference examples; no target showed this.
	cases := []struct {
		name string
		body string
		want string
	}{
		{"named bucket wins", `{"CustomOssBucketName":"model-bucket","CustomOssPath":"/other/models"}`, "model-bucket"},
		{"custom path", `{"CustomOssPath":"/my-model-bucket/models/qwen3"}`, "my-model-bucket"},
		{"weight path", `{"OssPath":"/model-bucket/models/qwen3"}`, "model-bucket"},
		{"oss url", `{"OssPath":"oss://model-bucket/models"}`, "model-bucket"},
		{"bucket only", `{"OssPath":"model-bucket"}`, "model-bucket"},
		{"pfs weights", `{"Source":"pfs","PfsPath":"/weights/qwen3"}`, ""},
		{"root path", `{"OssPath":"/"}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, polardbAIOssBucketName(decodeAIDBAttribute(t, tc.body)))
		})
	}
	assert.Equal(t, "", polardbAIOssBucketName(nil))
}

func TestPolardbAIModelID(t *testing.T) {
	// Synthetic: ModelId is untyped in the SDK; no target showed this.
	assert.Equal(t, "", polardbAIModelID(nil))
	assert.Equal(t, "m-123", polardbAIModelID(" m-123 "))
	var attr polardb.DescribeAIDBClusterAttributeResponseBody
	require.NoError(t, json.Unmarshal([]byte(`{"ModelId":12345678901}`), &attr))
	assert.Equal(t, "12345678901", polardbAIModelID(attr.ModelId))
}

func TestPolardbAIEndpointsAndApis(t *testing.T) {
	// Synthetic: no target showed this.
	attr := decodeAIDBAttribute(t, `{
		"EndpointList":[{"NetInfoItems":[{"ConnectionString":"pc-x.rwlb.rds.aliyuncs.com","NetType":"Public","Port":"8000"},null]},null],
		"SupportedApis":[{"ApiName":"Completions","Path":"/v1/chat/completions","Protocol":"HTTP","GenerationMode":"stream"},null]}`)
	assert.Equal(t, []any{map[string]any{"connectionString": "pc-x.rwlb.rds.aliyuncs.com", "netType": "Public", "port": "8000"}},
		polardbAIEndpoints(attr.EndpointList))
	assert.Equal(t, []any{map[string]any{"apiName": "Completions", "path": "/v1/chat/completions", "protocol": "HTTP", "generationMode": "stream"}},
		polardbAISupportedApis(attr.SupportedApis))
	assert.Equal(t, []any{}, polardbAIEndpoints(nil))
}

func TestPolardbAIPagesDone(t *testing.T) {
	// Synthetic: no target showed this.
	total := int32(150)
	assert.False(t, polardbAIPagesDone(100, 100, &total))
	assert.True(t, polardbAIPagesDone(150, 50, &total))
	assert.True(t, polardbAIPagesDone(100, 100, new(int32(100))))
	assert.False(t, polardbAIPagesDone(100, 100, nil))
	assert.True(t, polardbAIPagesDone(0, 0, nil))
}
