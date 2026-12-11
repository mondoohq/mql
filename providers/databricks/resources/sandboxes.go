// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"slices"

	"github.com/databricks/databricks-sdk-go/service/sandbox"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// sandboxState reports the sandbox lifecycle state, or null when the server
// returned no status block. An empty string would read as a real state that is
// none of the documented ones.
func sandboxState(s sandbox.Sandbox) *llx.RawData {
	if s.Status == nil || s.Status.State == "" {
		return llx.NilData
	}
	return llx.StringData(string(s.Status.State))
}

// sandboxInactivityTimeoutSeconds reports the configured idle timeout in whole
// seconds, or null when none is set. Zero is never a real timeout, so a nil
// pointer and an unset duration both read as null rather than as "stops at
// once".
func sandboxInactivityTimeoutSeconds(s sandbox.Sandbox) *llx.RawData {
	if s.Spec == nil || s.Spec.Compute == nil || s.Spec.Compute.InactivityTimeout == nil {
		return llx.NilData
	}
	d := s.Spec.Compute.InactivityTimeout.AsDuration()
	if d <= 0 {
		return llx.NilData
	}
	return llx.IntData(int64(d.Seconds()))
}

// presentBool reports a boolean the API sent, or null when the key was absent.
// The SDK records every key the response carried in ForceSendFields, so an
// explicit false is told apart from a setting the server did not report.
func presentBool(v bool, field string, sent []string) *llx.RawData {
	if v || slices.Contains(sent, field) {
		return llx.BoolData(v)
	}
	return llx.NilData
}

// sandboxPersistenceEnabled reports whether the home directory persists, or
// null when the sandbox reports no storage setting.
func sandboxPersistenceEnabled(s sandbox.Sandbox) *llx.RawData {
	if s.Spec == nil || s.Spec.Storage == nil {
		return llx.NilData
	}
	st := s.Spec.Storage
	return presentBool(st.PersistenceEnabled, "PersistenceEnabled", st.ForceSendFields)
}

// sandboxInternetAccess reports whether the sandbox can reach the internet, or
// null when the sandbox reports no network setting. The request default is
// true, so an absent value is not read as false.
func sandboxInternetAccess(s sandbox.Sandbox) *llx.RawData {
	if s.Spec == nil || s.Spec.Network == nil {
		return llx.NilData
	}
	n := s.Spec.Network
	return presentBool(n.InternetAccess, "InternetAccess", n.ForceSendFields)
}

// sandboxCompute reports the vCPU count and memory, each null when unset. A
// sandbox never has zero CPUs or zero memory, so zero means not reported.
func sandboxCompute(s sandbox.Sandbox) (*llx.RawData, *llx.RawData) {
	if s.Spec == nil || s.Spec.Compute == nil {
		return llx.NilData, llx.NilData
	}
	cpu, mem := llx.NilData, llx.NilData
	if s.Spec.Compute.Cpu > 0 {
		cpu = llx.FloatData(s.Spec.Compute.Cpu)
	}
	if s.Spec.Compute.MemoryMib > 0 {
		mem = llx.IntData(int64(s.Spec.Compute.MemoryMib))
	}
	return cpu, mem
}

// sandboxFields maps one sandbox record to its MQL fields. Kept apart from the
// API call so the absent cases can be asserted directly: a sandbox without a
// status block, without a compute spec, or without timestamps has to arrive as
// null rather than as an empty state, a zero timeout, or the zero time.
func sandboxFields(s sandbox.Sandbox) map[string]*llx.RawData {
	cpu, mem := sandboxCompute(s)
	return map[string]*llx.RawData{
		"__id":                     llx.StringData("databricks.sandbox/" + s.Name),
		"name":                     llx.StringData(s.Name),
		"displayName":              llx.StringData(s.DisplayName),
		"state":                    sandboxState(s),
		"inactivityTimeoutSeconds": sandboxInactivityTimeoutSeconds(s),
		"persistenceEnabled":       sandboxPersistenceEnabled(s),
		"cpu":                      cpu,
		"memoryMib":                mem,
		"internetAccess":           sandboxInternetAccess(s),
		"createTime":               llx.TimeDataPtr(sdkTime(s.CreateTime)),
		"updateTime":               llx.TimeDataPtr(sdkTime(s.UpdateTime)),
	}
}

// sandboxes lists the workspace's serverless sandboxes. A caller who may not
// read them gets null rather than an empty list, and a workspace where the
// feature is not served reports none.
func (r *mqlDatabricks) sandboxes() ([]any, error) {
	ws, err := workspaceClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	list, err := ws.Sandbox.ListSandboxesAll(context.Background(), sandbox.ListSandboxesRequest{})
	if err != nil {
		if isDatabricksUnreadable(err) {
			r.Sandboxes = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
			return nil, nil
		}
		if isDatabricksFeatureUnavailable(err) {
			return []any{}, nil
		}
		return nil, err
	}

	out := []any{}
	for i := range list {
		res, err := CreateResource(r.MqlRuntime, "databricks.sandbox", sandboxFields(list[i]))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}
