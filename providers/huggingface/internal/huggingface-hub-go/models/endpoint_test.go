// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package models

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: an endpoint shaped after EndpointWithStatus in the Inference
// Endpoints OpenAPI document; no live account was checked.
func TestInferenceEndpointDecode(t *testing.T) {
	data := []byte(`{
		"name":"chat","type":"public",
		"provider":{"vendor":"aws","region":"us-east-1"},
		"compute":{"accelerator":"gpu","instanceType":"nvidia-a10g","instanceSize":"x1",
			"scaling":{"minReplica":0,"maxReplica":4}},
		"model":{"repository":"acme/llm","framework":"pytorch","revision":"abc123","image":{},
			"secrets":{"OPENAI_KEY":"sk-secret","HF_TOKEN":null}},
		"status":{"state":"running","url":"https://x.endpoints.huggingface.cloud",
			"createdAt":"2026-01-02T03:04:05Z","updatedAt":"2026-01-03T03:04:05Z",
			"lastUsedAt":"2026-01-04T03:04:05Z",
			"createdBy":{"id":"u1","name":"alice"},"updatedBy":{"id":"u2","name":"bob"},
			"message":"","readyReplica":1,"targetReplica":1}
	}`)

	var ep InferenceEndpoint
	require.NoError(t, json.Unmarshal(data, &ep))
	assert.Equal(t, "public", ep.Type)
	assert.Equal(t, "aws", ep.Provider.Vendor)
	assert.Equal(t, "us-east-1", ep.Provider.Region)
	assert.Equal(t, "nvidia-a10g", ep.Compute.InstanceType)
	require.NotNil(t, ep.Compute.Scaling.MinReplica)
	assert.Equal(t, int64(0), *ep.Compute.Scaling.MinReplica)
	require.NotNil(t, ep.Compute.Scaling.MaxReplica)
	assert.Equal(t, int64(4), *ep.Compute.Scaling.MaxReplica)
	require.NotNil(t, ep.Model.Revision)
	assert.Equal(t, "abc123", *ep.Model.Revision)
	require.NotNil(t, ep.Status.LastUsedAt)
	assert.Equal(t, "2026-01-04T03:04:05Z", *ep.Status.LastUsedAt)
	assert.Equal(t, "alice", ep.Status.CreatedBy.Name)
	assert.Equal(t, "bob", ep.Status.UpdatedBy.Name)

	// Only the secret names survive decoding, sorted; no value is kept.
	assert.Equal(t, SecretNames{"HF_TOKEN", "OPENAI_KEY"}, ep.Model.Secrets)
	raw, err := json.Marshal(ep)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "sk-secret")
}

// Synthetic: an endpoint missing every optional field; no live account showed
// this. Absent values must stay nil rather than decode to zero.
func TestInferenceEndpointDecodeAbsentFields(t *testing.T) {
	var ep InferenceEndpoint
	require.NoError(t, json.Unmarshal([]byte(`{"name":"bare","model":{"revision":null},"status":{"lastUsedAt":null}}`), &ep))
	assert.Nil(t, ep.Model.Revision)
	assert.Nil(t, ep.Model.Secrets)
	assert.Nil(t, ep.Status.LastUsedAt)
	assert.Nil(t, ep.Compute.Scaling.MinReplica)
	assert.Nil(t, ep.Compute.Scaling.MaxReplica)
}

// Synthetic: secrets maps in the shapes the spec allows; no live account was
// checked.
func TestSecretNamesUnmarshal(t *testing.T) {
	var s SecretNames
	require.NoError(t, json.Unmarshal([]byte(`null`), &s))
	assert.Nil(t, s)

	require.NoError(t, json.Unmarshal([]byte(`{}`), &s))
	assert.NotNil(t, s)
	assert.Empty(t, s)

	assert.Error(t, json.Unmarshal([]byte(`["A"]`), &s))
}

// Synthetic: a private endpoint running a custom container, shaped after
// EndpointWithStatus in the Inference Endpoints OpenAPI document
// (https://api.endpoints.huggingface.cloud/openapi.json, read 2026-12-03); no
// live account was checked. The registry password and the environment values
// must not survive decoding.
func TestInferenceEndpointDecodeDeploymentFields(t *testing.T) {
	data := []byte(`{
		"name":"chat","type":"private","tags":["prod","team-ml"],
		"experimentalFeatures":{"cacheHttpResponses":true},
		"compute":{"accelerator":"gpu","instanceType":"nvidia-l4","instanceSize":"x4",
			"scaling":{"minReplica":0,"maxReplica":2,"scaleToZeroTimeout":30,"measure":{"pendingRequests":10.5}}},
		"model":{"repository":"acme/llm","framework":"custom","task":"text-generation",
			"env":{"DB_URL":"postgres://user:hunter2@db"},
			"image":{"custom":{"url":"registry.example.com/llm:1.2","port":8080,
				"credentials":{"username":"bot","password":"hunter2"}}}},
		"status":{"state":"running","private":{"serviceName":"com.amazonaws.vpce.us-east-1.vpce-svc-0abc"}}
	}`)
	var ep InferenceEndpoint
	require.NoError(t, json.Unmarshal(data, &ep))
	assert.Equal(t, []string{"prod", "team-ml"}, ep.Tags)
	require.NotNil(t, ep.ExperimentalFeatures)
	require.NotNil(t, ep.ExperimentalFeatures.CacheHTTPResponses)
	assert.True(t, *ep.ExperimentalFeatures.CacheHTTPResponses)
	assert.Equal(t, "gpu", ep.Compute.Accelerator)
	assert.Equal(t, "x4", ep.Compute.InstanceSize)
	require.NotNil(t, ep.Compute.Scaling.ScaleToZeroTimeout)
	assert.Equal(t, int64(30), *ep.Compute.Scaling.ScaleToZeroTimeout)
	require.NotNil(t, ep.Compute.Scaling.Measure)
	assert.Equal(t, "pendingRequests", ep.Compute.Scaling.Measure.Metric)
	require.NotNil(t, ep.Compute.Scaling.Measure.Threshold)
	assert.Equal(t, 10.5, *ep.Compute.Scaling.Measure.Threshold)
	assert.Equal(t, "text-generation", ep.Model.Task)
	assert.Equal(t, "custom", ep.Model.Image.Type)
	assert.Equal(t, "registry.example.com/llm:1.2", ep.Model.Image.URL)
	require.NotNil(t, ep.Status.Private)
	require.NotNil(t, ep.Status.Private.ServiceName)
	assert.Equal(t, "com.amazonaws.vpce.us-east-1.vpce-svc-0abc", *ep.Status.Private.ServiceName)

	raw, err := json.Marshal(ep)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "hunter2", "registry credentials and environment values are never held")
}

// Synthetic: the other union members; no live account was checked.
func TestInferenceEndpointUnions(t *testing.T) {
	var img InferenceEndpointImage
	require.NoError(t, json.Unmarshal([]byte(`{"vLLM":{"url":"ghcr.io/huggingface/vllm:0.9"}}`), &img))
	assert.Equal(t, "vLLM", img.Type)
	assert.Equal(t, "ghcr.io/huggingface/vllm:0.9", img.URL)

	img = InferenceEndpointImage{}
	require.NoError(t, json.Unmarshal([]byte(`{"huggingface":{}}`), &img))
	assert.Equal(t, "huggingface", img.Type)
	assert.Equal(t, "", img.URL)

	var m ScalingMeasure
	require.NoError(t, json.Unmarshal([]byte(`{"inferenceLoad":{"kvCacheUsage":80,"requestsWaiting":5}}`), &m))
	assert.Equal(t, "inferenceLoad", m.Metric)
	assert.Nil(t, m.Threshold, "inferenceLoad carries two targets, not one threshold")

	m = ScalingMeasure{}
	require.NoError(t, json.Unmarshal([]byte(`{"hardwareUsage":80}`), &m))
	assert.Equal(t, "hardwareUsage", m.Metric)
	require.NotNil(t, m.Threshold)
	assert.Equal(t, float64(80), *m.Threshold)

	// Synthetic: a null measure leaves autoscaling unset.
	var sc InferenceEndpointScaling
	require.NoError(t, json.Unmarshal([]byte(`{"minReplica":1,"maxReplica":1,"measure":null}`), &sc))
	assert.Nil(t, sc.Measure)
}
