// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	together "github.com/togethercomputer/together-go"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

func (r *mqlTogether) instanceTypes() ([]any, error) {
	client := togetherConn(r.MqlRuntime).Client()

	resp, err := client.Endpoints.Hardware.List(context.Background())
	if err != nil {
		return nil, classifyRefusal(err)
	}
	if resp == nil {
		return []any{}, nil
	}

	res := make([]any, 0, len(resp.Data))
	for _, it := range resp.Data {
		obj, err := CreateResource(r.MqlRuntime, "together.instanceType", instanceTypeArgs(it))
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// instanceTypeArgs maps an inference instance type onto together.instanceType.
// The capacity headroom the API attaches to each region is a best-effort
// snapshot and is left out.
func instanceTypeArgs(it together.InferenceInstanceType) map[string]*llx.RawData {
	regions := make([]any, 0, len(it.Regions))
	for _, region := range it.Regions {
		regions = append(regions, region.Name)
	}
	return map[string]*llx.RawData{
		"__id":              llx.StringData(it.ID),
		"id":                llx.StringData(it.ID),
		"name":              llx.StringData(it.Name),
		"description":       llx.StringData(it.Description),
		"gpuType":           llx.StringData(it.GPUType),
		"gpuCount":          llx.IntData(it.GPUCount),
		"gpuMemoryGib":      llx.IntData(it.GPUMemoryGib),
		"priceCentsPerHour": llx.IntData(it.PriceCentsPerHour),
		"regions":           llx.ArrayData(regions, types.String),
		"hipaaRegions":      llx.ArrayData(hipaaRegions(it.Regions), types.String),
	}
}

// hipaaRegions returns the regions that offer the instance type under a
// compliance policy requiring HIPAA-attested clusters.
func hipaaRegions(regions []together.InferenceInstanceTypeRegion) []any {
	res := []any{}
	for _, region := range regions {
		for _, c := range region.Compliance {
			if c.Policy.Hipaa {
				res = append(res, region.Name)
				break
			}
		}
	}
	return res
}

func (r *mqlTogetherInstanceType) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlTogetherEndpointDeployment) instanceType() (*mqlTogetherInstanceType, error) {
	if r.Hardware.Data != "" {
		root, err := togetherRoot(r.MqlRuntime)
		if err != nil {
			return nil, err
		}
		listed := root.GetInstanceTypes()
		if listed.Error != nil {
			return nil, listed.Error
		}
		for _, raw := range listed.Data {
			if it, ok := raw.(*mqlTogetherInstanceType); ok && it.Id.Data == r.Hardware.Data {
				return it, nil
			}
		}
	}
	r.InstanceType.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
