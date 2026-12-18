// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	hfmodels "go.mondoo.com/mql/providers/huggingface/internal/huggingface-hub-go/models"
)

// cardDataArg reads a repository with no card as an empty card, as the model's
// cardData does.
func cardDataArg(cd map[string]any) *llx.RawData {
	if cd == nil {
		return llx.DictData(map[string]any{})
	}
	return llx.DictData(cd)
}

func resourceGroupIDArg(rg *hfmodels.ResourceGroup) *llx.RawData {
	if rg == nil {
		return llx.NilData
	}
	return optionalString(rg.ID)
}

func resourceGroupNameArg(rg *hfmodels.ResourceGroup) *llx.RawData {
	if rg == nil {
		return llx.NilData
	}
	return optionalString(rg.Name)
}

// secrets lists a Space's secrets by name. The Hub never returns their values.
func (r *mqlHuggingfaceSpace) secrets() ([]any, error) {
	secrets, err := hfConn(r.MqlRuntime).Client().ListSpaceSecrets(context.Background(), r.Id.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(secrets))
	for _, sec := range secrets {
		sres, err := CreateResource(r.MqlRuntime, "huggingface.space.secret", spaceSecretArgs(r.Id.Data, sec))
		if err != nil {
			return nil, err
		}
		res = append(res, sres)
	}
	return res, nil
}

// spaceSecretArgs maps a secret onto resource arguments. The same name is set
// on many Spaces, so the id carries the Space.
func spaceSecretArgs(spaceID string, sec hfmodels.SpaceSecret) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData("huggingface.space.secret/" + spaceID + "/" + sec.Key),
		"name":        llx.StringData(sec.Key),
		"description": optionalString(sec.Description),
		"updatedAt":   llx.TimeDataPtr(parseHFTime(sec.UpdatedAt)),
	}
}

func (r *mqlHuggingfaceSpaceSecret) id() (string, error) {
	return r.__id, nil
}

// spaceHardwarePrices reads the price per minute of every Space hardware
// flavor once per connection.
func (r *mqlHuggingface) spaceHardwarePrices() (map[string]float64, error) {
	r.hardwareOnce.Do(func() {
		flavors, err := hfConn(r.MqlRuntime).Client().ListSpaceHardware(context.Background())
		if err != nil {
			r.hardwareErr = err
			return
		}
		r.hardwarePrices = pricesPerMinute(flavors)
	})
	return r.hardwarePrices, r.hardwareErr
}

// pricesPerMinute keys the per-minute price by flavor name. A flavor priced in
// another unit, or without a price, is left out so it reads null rather than
// as a wrong or free rate.
func pricesPerMinute(flavors []hfmodels.SpaceHardwareFlavor) map[string]float64 {
	prices := make(map[string]float64, len(flavors))
	for _, f := range flavors {
		if f.Name == "" || f.UnitCostUSD == nil || f.UnitLabel != "minute" {
			continue
		}
		prices[f.Name] = *f.UnitCostUSD
	}
	return prices
}

type mqlHuggingfaceSpaceRuntimeStatusInternal struct {
	currentFlavor   *string
	requestedFlavor *string
}

func (r *mqlHuggingfaceSpaceRuntimeStatus) currentHardwareCostPerMinute() (float64, error) {
	return r.hardwareCost(&r.CurrentHardwareCostPerMinute, r.currentFlavor)
}

func (r *mqlHuggingfaceSpaceRuntimeStatus) requestedHardwareCostPerMinute() (float64, error) {
	return r.hardwareCost(&r.RequestedHardwareCostPerMinute, r.requestedFlavor)
}

func (r *mqlHuggingfaceSpaceRuntimeStatus) hardwareCost(field *plugin.TValue[float64], flavor *string) (float64, error) {
	if flavor == nil || *flavor == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	root, err := hfRoot(r.MqlRuntime)
	if err != nil {
		return 0, err
	}
	prices, err := root.spaceHardwarePrices()
	if err != nil {
		return 0, err
	}
	price, ok := prices[*flavor]
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return price, nil
}
