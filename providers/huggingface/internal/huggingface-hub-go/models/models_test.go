// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package models

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The HuggingFace API returns "gated" either as a bool (false) or as a string
// ("auto"/"manual"); both must decode without error.
func TestGatedValueUnmarshal(t *testing.T) {
	tests := []struct {
		name    string
		json    string
		gated   bool
		mode    string
		wantErr bool
	}{
		{"bool false", `false`, false, "false", false},
		{"bool true", `true`, true, "true", false},
		{"string auto", `"auto"`, true, "auto", false},
		{"string manual", `"manual"`, true, "manual", false},
		{"string false", `"false"`, false, "false", false},
		{"string empty", `""`, false, "", false},
		{"unexpected number", `5`, false, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var g GatedValue
			err := json.Unmarshal([]byte(tt.json), &g)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.gated, g.IsGated)
			assert.Equal(t, tt.mode, g.Mode)
		})
	}
}

func TestModelListUnmarshal(t *testing.T) {
	// Bare array form (the normal list response).
	var arr ModelList
	require.NoError(t, json.Unmarshal([]byte(`[{"id":"a/1"},{"id":"a/2"}]`), &arr))
	require.Len(t, arr.Models, 2)
	assert.Equal(t, "a/1", arr.Models[0].ID)

	// Object-wrapped form.
	var obj ModelList
	require.NoError(t, json.Unmarshal([]byte(`{"models":[{"id":"a/1"}]}`), &obj))
	require.Len(t, obj.Models, 1)

	// A "gated" string inside a list entry must not break array decoding.
	var gated ModelList
	require.NoError(t, json.Unmarshal([]byte(`[{"id":"a/1","gated":"manual"}]`), &gated))
	require.Len(t, gated.Models, 1)
	assert.True(t, gated.Models[0].Gated.IsGated)
}

// Responses built with expand[] carry no modelId at all, because the model
// endpoint's allowlist has no such name. Without the backfill the shipped
// modelId field comes back empty for every listed model, so this pins it. A
// modelId the server does send must survive untouched.
func TestModelListNormalizeBackfillsModelID(t *testing.T) {
	// Live shape of an expand[] response: id present, modelId absent.
	var expanded ModelList
	require.NoError(t, json.Unmarshal([]byte(
		`[{"id":"meta-llama/Llama-3.2-1B-Instruct","gated":"manual"}]`), &expanded))
	require.Len(t, expanded.Models, 1)
	assert.Equal(t, "meta-llama/Llama-3.2-1B-Instruct", expanded.Models[0].ModelID)

	// A server-supplied modelId is not overwritten.
	var explicit ModelList
	require.NoError(t, json.Unmarshal([]byte(
		`[{"id":"acme/new","modelId":"acme/legacy"}]`), &explicit))
	require.Len(t, explicit.Models, 1)
	assert.Equal(t, "acme/legacy", explicit.Models[0].ModelID)

	// The object-wrapped form goes through the same backfill.
	var wrapped ModelList
	require.NoError(t, json.Unmarshal([]byte(`{"models":[{"id":"acme/one"}]}`), &wrapped))
	require.Len(t, wrapped.Models, 1)
	assert.Equal(t, "acme/one", wrapped.Models[0].ModelID)
}

// Without expand[] the model list endpoint omits gated, disabled, sha, author
// and lastModified entirely, so a listed gated model decoded from that response
// reads as ungated. The expanded response is what carries the truth.
func TestModelDecodeGatedFromExpandedList(t *testing.T) {
	// Live: /api/models?author=meta-llama (no expand) omits gated altogether.
	var bare ModelList
	require.NoError(t, json.Unmarshal([]byte(
		`[{"id":"meta-llama/Llama-3.2-1B-Instruct","likes":1649,"private":false}]`), &bare))
	require.Len(t, bare.Models, 1)
	assert.Empty(t, bare.Models[0].Gated.Mode,
		"an omitted gated field must not decode to a mode")

	// Live: the same request with expand[]=gated&expand[]=disabled&expand[]=sha.
	var expanded ModelList
	require.NoError(t, json.Unmarshal([]byte(
		`[{"id":"meta-llama/Llama-3.2-1B-Instruct","author":"meta-llama","disabled":false,`+
			`"gated":"manual","lastModified":"2024-10-24T15:07:51.000Z",`+
			`"sha":"9213176726f574b556790deb65791e0c5aa438b6","createdAt":"2024-09-18T15:12:47.000Z"}]`), &expanded))
	require.Len(t, expanded.Models, 1)
	m := expanded.Models[0]
	assert.True(t, m.Gated.IsGated)
	assert.Equal(t, "manual", m.Gated.Mode)
	assert.Equal(t, "meta-llama", m.Author)
	assert.Equal(t, "9213176726f574b556790deb65791e0c5aa438b6", m.Sha)
	assert.Equal(t, "2024-10-24T15:07:51.000Z", m.LastModified)
	assert.Equal(t, "2024-09-18T15:12:47.000Z", m.CreatedAt)
}

func TestDatasetAndSpaceListUnmarshal(t *testing.T) {
	var dl DatasetList
	require.NoError(t, json.Unmarshal([]byte(`[{"id":"a/d1"}]`), &dl))
	require.Len(t, dl.Datasets, 1)

	var sl SpaceList
	require.NoError(t, json.Unmarshal([]byte(`[{"id":"a/s1"}]`), &sl))
	require.Len(t, sl.Spaces, 1)
}

func TestWebhookListUnmarshal(t *testing.T) {
	// Bare array form.
	var arr WebhookList
	require.NoError(t, json.Unmarshal([]byte(`[{"id":"w1"},{"id":"w2"}]`), &arr))
	require.Len(t, arr, 2)

	// Object-wrapped form.
	var obj WebhookList
	require.NoError(t, json.Unmarshal([]byte(`{"webhooks":[{"id":"w1"}]}`), &obj))
	require.Len(t, obj, 1)
	assert.Equal(t, "w1", obj[0].ID)
}

// Measured: GET https://huggingface.co/api/models?search=Llama-3.1-8B-Instruct&author=meta-llama&limit=1
// with expand[] set to inferenceProviderMapping and baseModels, 2026-12-03
// (trimmed to two providers). The list sends the provider mapping as an array.
func TestModelListDecodeProviderMappingArray(t *testing.T) {
	raw := `[{"_id":"6698d8a0653e4babe21e1e7d","id":"meta-llama/Llama-3.1-8B-Instruct",
		"baseModels":{"relation":"finetune","models":[{"_id":"66944f1fe0c5c2e493a804f5","id":"meta-llama/Llama-3.1-8B"}]},
		"inferenceProviderMapping":[
			{"provider":"amazon-bedrock","providerId":"meta-llama/llama-3.1-8b-instruct","status":"live","task":"conversational","type":"single-model","isModelAuthor":false},
			{"provider":"coreweave","providerId":"meta-llama/llama-3.1-8b-instruct","status":"live","task":"conversational","type":"single-model","isModelAuthor":false}],
		"trendingScore":21}]`
	var ml ModelList
	require.NoError(t, json.Unmarshal([]byte(raw), &ml))
	require.Len(t, ml.Models, 1)
	m := ml.Models[0]
	require.Len(t, m.InferenceProviderMapping, 2)
	assert.Equal(t, "amazon-bedrock", m.InferenceProviderMapping[0].Provider)
	assert.Equal(t, "meta-llama/llama-3.1-8b-instruct", m.InferenceProviderMapping[0].ProviderID)
	assert.Equal(t, "live", m.InferenceProviderMapping[0].Status)
	assert.Equal(t, "conversational", m.InferenceProviderMapping[0].Task)
	require.NotNil(t, m.InferenceProviderMapping[0].IsModelAuthor)
	assert.False(t, *m.InferenceProviderMapping[0].IsModelAuthor)
	require.NotNil(t, m.BaseModels)
	assert.Equal(t, "finetune", m.BaseModels.Relation)
	assert.Equal(t, []RepoIDRef{{ID: "meta-llama/Llama-3.1-8B"}}, m.BaseModels.Models)
}

// Measured: GET https://huggingface.co/api/models/meta-llama/Llama-3.1-8B-Instruct
// with expand[] set to inferenceProviderMapping, safetensors and baseModels,
// 2026-12-03 (trimmed). The detail sends the provider mapping as an object
// keyed by provider; both shapes have to decode to the same list.
func TestModelDecodeProviderMappingObject(t *testing.T) {
	raw := `{"_id":"6698d8a0653e4babe21e1e7d","id":"meta-llama/Llama-3.1-8B-Instruct",
		"safetensors":{"parameters":{"BF16":8030261248},"total":8030261248},
		"inferenceProviderMapping":{
			"deepinfra":{"status":"live","providerId":"meta-llama/llama-3.1-8b-instruct","task":"conversational","isModelAuthor":false},
			"amazon-bedrock":{"status":"live","providerId":"meta-llama/llama-3.1-8b-instruct","task":"conversational","isModelAuthor":false}}}`
	var m Model
	require.NoError(t, json.Unmarshal([]byte(raw), &m))
	require.Len(t, m.InferenceProviderMapping, 2)
	assert.Equal(t, "amazon-bedrock", m.InferenceProviderMapping[0].Provider)
	assert.Equal(t, "deepinfra", m.InferenceProviderMapping[1].Provider)
	assert.Equal(t, "live", m.InferenceProviderMapping[1].Status)
	require.NotNil(t, m.Safetensors)
	assert.Equal(t, map[string]int64{"BF16": 8030261248}, m.Safetensors.Parameters)
	require.NotNil(t, m.Safetensors.Total)
	assert.Equal(t, int64(8030261248), *m.Safetensors.Total)
	assert.Nil(t, m.BaseModels)
	assert.Nil(t, m.GGUF)
}

// Measured: GET https://huggingface.co/api/models?author=openai-community&limit=2
// with expand[] set to inferenceProviderMapping, safetensors, cardData and
// the rest, 2026-12-03 (first entry). A model no provider serves sends an
// empty array, and its card's language is a string, not a list: a typed card
// field would have failed the whole list.
func TestModelListDecodeGPT2(t *testing.T) {
	raw := `[{"_id":"621ffdc036468d709f17434d","id":"openai-community/gpt2",
		"cardData":{"language":"en","tags":["exbert"],"license":"mit"},
		"inferenceProviderMapping":[],"trendingScore":9,
		"safetensors":{"parameters":{"F32":137022720},"total":137022720}}]`
	var ml ModelList
	require.NoError(t, json.Unmarshal([]byte(raw), &ml))
	m := ml.Models[0]
	assert.Equal(t, "mit", m.CardData["license"])
	assert.Equal(t, "en", m.CardData["language"])
	assert.NotNil(t, m.InferenceProviderMapping)
	assert.Empty(t, m.InferenceProviderMapping)
	assert.Equal(t, int64(137022720), *m.Safetensors.Total)
	assert.Nil(t, m.ResourceGroup)
	assert.Nil(t, m.UsedStorage)
}

// Measured: GET https://huggingface.co/api/models/bartowski/Meta-Llama-3.1-8B-Instruct-GGUF
// with expand[] set to gguf and baseModels, and GET
// https://huggingface.co/api/models/openai-community/gpt2?expand[]=usedStorage,
// 2026-12-03 (chat template shortened).
func TestModelDecodeGGUFAndStorage(t *testing.T) {
	raw := `{"_id":"669fce02988201fd4f9ceddc","id":"bartowski/Meta-Llama-3.1-8B-Instruct-GGUF",
		"gguf":{"total":8030261312,"architecture":"llama","context_length":131072,"chat_template":"{{- bos_token }}","bos_token":"<|begin_of_text|>","eos_token":"<|eot_id|>","totalFileSize":32128885888},
		"baseModels":{"relation":"quantized","models":[{"_id":"6698d8a0653e4babe21e1e7d","id":"meta-llama/Llama-3.1-8B-Instruct"}]}}`
	var m Model
	require.NoError(t, json.Unmarshal([]byte(raw), &m))
	require.NotNil(t, m.GGUF)
	assert.Equal(t, "llama", m.GGUF.Architecture)
	assert.Equal(t, int64(8030261312), *m.GGUF.Total)
	assert.Equal(t, int64(131072), *m.GGUF.ContextLength)
	assert.Equal(t, int64(32128885888), *m.GGUF.TotalFileSize)
	assert.Equal(t, "quantized", m.BaseModels.Relation)
	assert.Nil(t, m.InferenceProviderMapping)

	var gpt2 Model
	require.NoError(t, json.Unmarshal([]byte(`{"_id":"621ffdc036468d709f17434d","id":"openai-community/gpt2","usedStorage":11977009063}`), &gpt2))
	require.NotNil(t, gpt2.UsedStorage)
	assert.Equal(t, int64(11977009063), *gpt2.UsedStorage)

	// Synthetic: a repository in an organization resource group, shaped after
	// the Hub OpenAPI document; no public repository has one.
	var grouped Model
	require.NoError(t, json.Unmarshal([]byte(`{"id":"acme/llm","resourceGroup":{"id":"6650b7e5d2a1c3f4e5a6b7c8","name":"research","numUsers":4}}`), &grouped))
	require.NotNil(t, grouped.ResourceGroup)
	assert.Equal(t, "research", grouped.ResourceGroup.Name)
	assert.Equal(t, "6650b7e5d2a1c3f4e5a6b7c8", grouped.ResourceGroup.ID)
}
