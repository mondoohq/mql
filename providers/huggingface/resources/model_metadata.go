// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	hfmodels "go.mondoo.com/mql/providers/huggingface/internal/huggingface-hub-go/models"
)

// fetchExtras returns the model record carrying the metadata fields: the one
// the list returned, or, for a model created by id, one detail request that
// names those fields, made once.
func (r *mqlHuggingfaceModel) fetchExtras() (*hfmodels.Model, error) {
	if r.listed != nil {
		return r.listed, nil
	}
	r.extrasOnce.Do(func() {
		client := hfConn(r.MqlRuntime).Client()
		r.extras, r.extrasErr = client.GetModelExpanded(context.Background(), r.Id.Data, hfmodels.ModelExtrasExpand)
	})
	return r.extras, r.extrasErr
}

func (r *mqlHuggingfaceModel) inferenceProviders() ([]any, error) {
	m, err := r.fetchExtras()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(m.InferenceProviderMapping))
	for _, p := range m.InferenceProviderMapping {
		pres, err := CreateResource(r.MqlRuntime, "huggingface.model.inferenceProvider", inferenceProviderArgs(r.Id.Data, p))
		if err != nil {
			return nil, err
		}
		res = append(res, pres)
	}
	return res, nil
}

// inferenceProviderArgs maps one provider mapping onto resource arguments. A
// provider serves many models, so the id carries the model.
func inferenceProviderArgs(modelID string, p hfmodels.InferenceProvider) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":            llx.StringData("huggingface.model.inferenceProvider/" + modelID + "/" + p.Provider),
		"provider":        llx.StringData(p.Provider),
		"providerModelId": optionalString(p.ProviderID),
		"status":          optionalString(p.Status),
		"task":            optionalString(p.Task),
	}
}

func (r *mqlHuggingfaceModelInferenceProvider) id() (string, error) {
	return r.__id, nil
}

func (r *mqlHuggingfaceModel) parameterCount() (int64, error) {
	m, err := r.fetchExtras()
	if err != nil {
		return 0, err
	}
	if m.Safetensors == nil || m.Safetensors.Total == nil {
		r.ParameterCount.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *m.Safetensors.Total, nil
}

func (r *mqlHuggingfaceModel) parameterDtypes() (map[string]any, error) {
	m, err := r.fetchExtras()
	if err != nil {
		return nil, err
	}
	if m.Safetensors == nil || m.Safetensors.Parameters == nil {
		r.ParameterDtypes.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return int64Map(m.Safetensors.Parameters), nil
}

func (r *mqlHuggingfaceModel) ggufArchitecture() (string, error) {
	m, err := r.fetchExtras()
	if err != nil {
		return "", err
	}
	if m.GGUF == nil || m.GGUF.Architecture == "" {
		r.GgufArchitecture.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return m.GGUF.Architecture, nil
}

func (r *mqlHuggingfaceModel) ggufContextLength() (int64, error) {
	return r.ggufInt(&r.GgufContextLength, func(g *hfmodels.GGUFInfo) *int64 { return g.ContextLength })
}

func (r *mqlHuggingfaceModel) ggufParameterCount() (int64, error) {
	return r.ggufInt(&r.GgufParameterCount, func(g *hfmodels.GGUFInfo) *int64 { return g.Total })
}

func (r *mqlHuggingfaceModel) ggufFileSize() (int64, error) {
	return r.ggufInt(&r.GgufFileSize, func(g *hfmodels.GGUFInfo) *int64 { return g.TotalFileSize })
}

func (r *mqlHuggingfaceModel) ggufInt(field *plugin.TValue[int64], get func(*hfmodels.GGUFInfo) *int64) (int64, error) {
	m, err := r.fetchExtras()
	if err != nil {
		return 0, err
	}
	if m.GGUF == nil || get(m.GGUF) == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *get(m.GGUF), nil
}

func (r *mqlHuggingfaceModel) baseModelRelation() (string, error) {
	m, err := r.fetchExtras()
	if err != nil {
		return "", err
	}
	if m.BaseModels == nil || m.BaseModels.Relation == "" {
		r.BaseModelRelation.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return m.BaseModels.Relation, nil
}

// baseModels resolves each base model, reusing a model already listed for the
// account and looking any other up once by id. A base model the Hub no longer
// has, or one the credential cannot see, is left out: a model card can name a
// repository that was deleted or made private after the model was published.
func (r *mqlHuggingfaceModel) baseModels() ([]any, error) {
	m, err := r.fetchExtras()
	if err != nil {
		return nil, err
	}
	if m.BaseModels == nil {
		return []any{}, nil
	}
	var listed []any
	root, err := hfRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if models := root.GetModels(); models.Error == nil {
		listed = models.Data
	}

	res := make([]any, 0, len(m.BaseModels.Models))
	for _, ref := range m.BaseModels.Models {
		if ref.ID == "" || ref.ID == r.Id.Data {
			continue
		}
		if found := findModel(listed, ref.ID); found != nil {
			res = append(res, found)
			continue
		}
		base, err := NewResource(r.MqlRuntime, "huggingface.model", map[string]*llx.RawData{
			"id": llx.StringData(ref.ID),
		})
		if isNotFound(err) || isAccessDenied(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("base model %s: %w", ref.ID, err)
		}
		res = append(res, base)
	}
	return res, nil
}

func findModel(models []any, id string) *mqlHuggingfaceModel {
	for _, m := range models {
		if model, ok := m.(*mqlHuggingfaceModel); ok && model.Id.Data == id {
			return model
		}
	}
	return nil
}

func (r *mqlHuggingfaceModel) resourceGroupId() (string, error) {
	m, err := r.fetchExtras()
	if err != nil {
		return "", err
	}
	if m.ResourceGroup == nil || m.ResourceGroup.ID == "" {
		r.ResourceGroupId.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return m.ResourceGroup.ID, nil
}

func (r *mqlHuggingfaceModel) resourceGroupName() (string, error) {
	m, err := r.fetchExtras()
	if err != nil {
		return "", err
	}
	if m.ResourceGroup == nil || m.ResourceGroup.Name == "" {
		r.ResourceGroupName.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return m.ResourceGroup.Name, nil
}

// usedStorage is read from the model detail, which always carries it; the
// list endpoint refuses to return it.
func (r *mqlHuggingfaceModel) usedStorage() (int64, error) {
	var used *int64
	if r.listed == nil {
		m, err := r.fetchExtras()
		if err != nil {
			return 0, err
		}
		used = m.UsedStorage
	} else {
		detail, err := r.fetchDetail()
		if err != nil {
			return 0, err
		}
		used = detail.UsedStorage
	}
	if used == nil {
		r.UsedStorage.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *used, nil
}

// cardLicense reads the license from model card front matter. Cards declare
// it as a string or as a list of identifiers; a list is joined with ", "
// rather than printed as a Go slice.
func cardLicense(cd map[string]any) string {
	switch v := cd["license"].(type) {
	case string:
		return v
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ", ")
	case nil:
		return ""
	default:
		return fmt.Sprintf("%v", v)
	}
}

func int64Map(m map[string]int64) map[string]any {
	res := make(map[string]any, len(m))
	for k, v := range m {
		res[k] = v
	}
	return res
}
