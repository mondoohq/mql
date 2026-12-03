// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	hfmodels "go.mondoo.com/mql/providers/huggingface/internal/huggingface-hub-go/models"
)

// Measured: the amazon-bedrock entry of meta-llama/Llama-3.1-8B-Instruct's
// provider mapping, 2026-12-03. One provider serves many models, so the id
// has to carry the model.
func TestInferenceProviderArgs(t *testing.T) {
	p := hfmodels.InferenceProvider{
		Provider: "amazon-bedrock", ProviderID: "meta-llama/llama-3.1-8b-instruct",
		Status: "live", Task: "conversational",
	}
	args := inferenceProviderArgs("meta-llama/Llama-3.1-8B-Instruct", p)
	assert.Equal(t, "amazon-bedrock", args["provider"].Value)
	assert.Equal(t, "meta-llama/llama-3.1-8b-instruct", args["providerModelId"].Value)
	assert.Equal(t, "live", args["status"].Value)
	assert.Equal(t, "conversational", args["task"].Value)
	assert.NotEqual(t, args["__id"].Value, inferenceProviderArgs("meta-llama/Llama-3.1-70B-Instruct", p)["__id"].Value)

	// Synthetic: an entry with only the provider name.
	bare := inferenceProviderArgs("acme/llm", hfmodels.InferenceProvider{Provider: "together"})
	assert.Nil(t, bare["providerModelId"].Value)
	assert.Nil(t, bare["task"].Value)
}

func TestFindModel(t *testing.T) {
	a := &mqlHuggingfaceModel{}
	a.Id.Data = "acme/a"
	b := &mqlHuggingfaceModel{}
	b.Id.Data = "acme/b"
	assert.Same(t, b, findModel([]any{a, b}, "acme/b"))
	assert.Nil(t, findModel([]any{a, b}, "acme/c"))
	assert.Nil(t, findModel(nil, "acme/a"))
}
