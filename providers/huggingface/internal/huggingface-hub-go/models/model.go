// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package models

import (
	"encoding/json"
	"fmt"
	"sort"
)

// ModelListExpand names the fields the model list endpoint must return.
//
// The Hub's expand[] parameter is restrictive rather than additive: a response
// built with expand[] carries only the listed fields (plus id), so every field
// read off a listed model has to appear here or it silently arrives empty.
// Every name is in the allowlist the model endpoint enforces; an unlisted name
// fails the whole request with HTTP 400 rather than being ignored.
//
// Without expand[] the endpoint omits gated, disabled, sha, author and
// lastModified altogether, which is why they are requested explicitly.
// "modelId" is not in the allowlist at all; ModelList.normalize restores it.
// "usedStorage" is not in the list allowlist either; it is read from the
// model detail, which always carries it.
var ModelListExpand = []string{
	"author",
	"baseModels",
	"cardData",
	"createdAt",
	"disabled",
	"downloads",
	"gated",
	"gguf",
	"inferenceProviderMapping",
	"lastModified",
	"library_name",
	"likes",
	"pipeline_tag",
	"private",
	"resourceGroup",
	"safetensors",
	"sha",
	"tags",
}

// ModelExtrasExpand names the fields read off a model that was not listed.
// The model detail leaves baseModels, inferenceProviderMapping and
// resourceGroup out unless they are asked for, so they are requested in a
// call of their own.
var ModelExtrasExpand = []string{
	"baseModels",
	"gguf",
	"inferenceProviderMapping",
	"resourceGroup",
	"safetensors",
	"usedStorage",
}

// GatedValue decodes the Hub's "gated" field, which is either the boolean
// false or one of the strings "auto" and "manual". Mode keeps the distinction
// the boolean throws away: "auto" admits anyone who accepts the terms, while
// "manual" waits for a repository owner to approve each request.
type GatedValue struct {
	IsGated bool
	Mode    string
}

func (g *GatedValue) UnmarshalJSON(data []byte) error {
	var b bool
	if err := json.Unmarshal(data, &b); err == nil {
		g.IsGated = b
		if b {
			g.Mode = "true"
		} else {
			g.Mode = "false"
		}
		return nil
	}

	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		g.IsGated = s != "" && s != "false"
		g.Mode = s
		return nil
	}

	return fmt.Errorf("gated: unexpected type %s", string(data))
}

type ModelConfig struct {
	Architectures   []string       `json:"architectures"`
	ModelType       string         `json:"model_type"`
	TokenizerConfig map[string]any `json:"tokenizer_config"`
}

type ModelIndexResult struct {
	Task struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"task"`
	Dataset struct {
		Name   string `json:"name"`
		Type   string `json:"type"`
		Config string `json:"config"`
		Split  string `json:"split"`
	} `json:"dataset"`
	Metrics []struct {
		Name     string  `json:"name"`
		Type     string  `json:"type"`
		Value    float64 `json:"value"`
		Verified bool    `json:"verified"`
	} `json:"metrics"`
}

type ModelIndex struct {
	Name    string             `json:"name"`
	Results []ModelIndexResult `json:"results"`
}

type TransformersInfo struct {
	AutoModel   string `json:"auto_model"`
	PipelineTag string `json:"pipeline_tag"`
	Processor   string `json:"processor"`
}

type Sibling struct {
	Rfilename string `json:"rfilename"`
}

type Model struct {
	ID               string           `json:"id"`
	ModelID          string           `json:"modelId"`
	Private          bool             `json:"private"`
	PipelineTag      string           `json:"pipeline_tag"`
	LibraryName      string           `json:"library_name"`
	Tags             []string         `json:"tags"`
	Downloads        int              `json:"downloads"`
	Likes            int              `json:"likes"`
	Author           string           `json:"author"`
	Sha              string           `json:"sha"`
	CreatedAt        string           `json:"createdAt"`
	LastModified     string           `json:"lastModified"`
	Gated            GatedValue       `json:"gated"`
	Disabled         bool             `json:"disabled"`
	Config           ModelConfig      `json:"config"`
	TransformersInfo TransformersInfo `json:"transformersInfo"`
	Siblings         []Sibling        `json:"siblings"`
	// CardData is the parsed front matter of the model card. Its keys are
	// free-form: license and language arrive as a string on one card and as
	// a list on another, so it is kept untyped.
	CardData                 map[string]any     `json:"cardData"`
	InferenceProviderMapping InferenceProviders `json:"inferenceProviderMapping"`
	Safetensors              *SafetensorsInfo   `json:"safetensors"`
	GGUF                     *GGUFInfo          `json:"gguf"`
	BaseModels               *BaseModels        `json:"baseModels"`
	ResourceGroup            *ResourceGroup     `json:"resourceGroup"`
	// UsedStorage is the storage in bytes the repository takes, across every
	// revision.
	UsedStorage *int64 `json:"usedStorage"`
}

// InferenceProvider is one third-party inference provider serving the model.
type InferenceProvider struct {
	Provider string `json:"provider"`
	// ProviderID is the provider's own name for the model.
	ProviderID string `json:"providerId"`
	// Status is live or staging.
	Status        string `json:"status"`
	Task          string `json:"task"`
	IsModelAuthor *bool  `json:"isModelAuthor"`
}

// InferenceProviders decodes inferenceProviderMapping, which the Hub sends in
// two shapes: the model list returns an array of entries that each name their
// provider, and the model detail returns an object keyed by provider. Both
// decode into the same list, sorted by provider for the object form. Nil when
// the field was absent or null.
type InferenceProviders []InferenceProvider

func (p *InferenceProviders) UnmarshalJSON(data []byte) error {
	var list []InferenceProvider
	if err := json.Unmarshal(data, &list); err == nil {
		*p = list
		return nil
	}
	var byName map[string]InferenceProvider
	if err := json.Unmarshal(data, &byName); err != nil {
		return err
	}
	if byName == nil {
		*p = nil
		return nil
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	res := make([]InferenceProvider, 0, len(names))
	for _, name := range names {
		entry := byName[name]
		entry.Provider = name
		res = append(res, entry)
	}
	*p = res
	return nil
}

// SafetensorsInfo counts the parameters in the model's safetensors weights,
// in total and per data type (BF16, F32, ...).
type SafetensorsInfo struct {
	Parameters map[string]int64 `json:"parameters"`
	Total      *int64           `json:"total"`
}

// GGUFInfo summarizes the model's GGUF weights. The chat template is not
// decoded.
type GGUFInfo struct {
	Total         *int64 `json:"total"`
	Architecture  string `json:"architecture"`
	ContextLength *int64 `json:"context_length"`
	TotalFileSize *int64 `json:"totalFileSize"`
}

// BaseModels names the models this one derives from and how: adapter,
// finetune, merge, or quantized.
type BaseModels struct {
	Relation string      `json:"relation"`
	Models   []RepoIDRef `json:"models"`
}

type RepoIDRef struct {
	ID string `json:"id"`
}

// ResourceGroup is the organization resource group a repository belongs to.
type ResourceGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ModelDetail is the full model response from GET /api/models/{id}.
// Config intentionally shadows the embedded Model field with an untyped map
// because the detail API returns richer JSON that is passed through as-is.
type ModelDetail struct {
	Model
	Config map[string]any `json:"config"`
}

type ModelList struct {
	Models []Model
}

func (ml *ModelList) UnmarshalJSON(data []byte) error {
	var models []Model
	err := json.Unmarshal(data, &models)
	if err == nil {
		ml.Models = models
		ml.normalize()
		return nil
	}
	if isJSONArray(data) {
		return err
	}

	type Alias ModelList
	aux := &struct {
		*Alias
	}{
		Alias: (*Alias)(ml),
	}
	if err := json.Unmarshal(data, aux); err != nil {
		return err
	}
	ml.normalize()
	return nil
}

// normalize restores modelId, the Hub's legacy alias of id. Responses built
// with expand[] drop modelId entirely (it is not in the endpoint's allowlist),
// so without this the shipped modelId field would come back empty for every
// listed model.
func (ml *ModelList) normalize() {
	for i := range ml.Models {
		if ml.Models[i].ModelID == "" {
			ml.Models[i].ModelID = ml.Models[i].ID
		}
	}
}
