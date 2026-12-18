// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
	kustomizeTypes "sigs.k8s.io/kustomize/api/types"
)

func (k *mqlKustomizeKustomization) helmCharts() ([]any, error) {
	kust, kustPath, err := k.resolveEntry()
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(kust.HelmCharts))
	for i := range kust.HelmCharts {
		chart, err := newMqlKustomizeHelmChart(k.MqlRuntime, kustPath, i, kust, kust.HelmCharts[i])
		if err != nil {
			return nil, err
		}
		out = append(out, chart)
	}
	return out, nil
}

func newMqlKustomizeHelmChart(runtime *plugin.Runtime, kustPath string, idx int, k *kustomizeTypes.Kustomization, chart kustomizeTypes.HelmChart) (*mqlKustomizeHelmChart, error) {
	// The index keeps two entries for the same chart (one release per
	// namespace, say) apart in the resource cache.
	id := "kustomize.helmChart:" + kustPath + ":" + strconv.Itoa(idx) + ":" + chart.Name
	res, err := CreateResource(runtime, "kustomize.helmChart", map[string]*llx.RawData{
		"__id":                  llx.StringData(id),
		"name":                  llx.StringData(chart.Name),
		"version":               llx.StringData(chart.Version),
		"repo":                  llx.StringData(chart.Repo),
		"releaseName":           llx.StringData(chart.ReleaseName),
		"namespace":             llx.StringData(chart.Namespace),
		"valuesFile":            llx.StringData(chart.ValuesFile),
		"additionalValuesFiles": llx.ArrayData(convert.SliceAnyToInterface(chart.AdditionalValuesFiles), types.String),
		"includeCRDs":           llx.BoolData(chart.IncludeCRDs),
		"vendored":              llx.BoolData(isHelmChartVendored(kustPath, k, chart)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlKustomizeHelmChart), nil
}
