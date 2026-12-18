// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/helm/connection"
	"go.mondoo.com/mql/types"
)

// initHelmRenderOptions fills helm.renderOptions from the connection's
// render configuration. Override values never leave the connection; only
// their keys are reported.
func initHelmRenderOptions(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	ro := connection.RenderOptions{Namespace: "default"}
	if conn, ok := runtime.Connection.(*connection.HelmConnection); ok {
		ro = conn.RenderOptions()
	}
	return renderOptionsArgs(ro), nil, nil
}

func renderOptionsArgs(ro connection.RenderOptions) map[string]*llx.RawData {
	valuesFiles := make([]string, 0, len(ro.ValueFiles))
	for _, f := range ro.ValueFiles {
		valuesFiles = append(valuesFiles, connection.RedactLocation(f))
	}
	apiVersions := ro.APIVersions
	if apiVersions == nil {
		apiVersions = []string{}
	}
	return map[string]*llx.RawData{
		"__id":        llx.StringData("helm.renderOptions"),
		"releaseName": llx.StringData(ro.ReleaseName),
		"namespace":   llx.StringData(ro.Namespace),
		"kubeVersion": llx.StringData(ro.KubeVersion),
		"apiVersions": llx.ArrayData(convert.SliceAnyToInterface(apiVersions), types.String),
		"isUpgrade":   llx.BoolData(ro.IsUpgrade),
		"valuesFiles": llx.ArrayData(convert.SliceAnyToInterface(valuesFiles), types.String),
		"setKeys":     llx.ArrayData(convert.SliceAnyToInterface(ro.SetKeys()), types.String),
	}
}
