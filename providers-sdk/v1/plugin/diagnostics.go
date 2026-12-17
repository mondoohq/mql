// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"go.mondoo.com/mql/providers-sdk/v1/diagnostics"
)

// DiagnosticsClient is implemented by a provider handle that can ask its
// process for diagnostics. It is separate from ProviderPlugin so that adding
// it changes no provider implementation: the SDK answers the RPC itself.
type DiagnosticsClient interface {
	Diagnostics(req *DiagnosticsReq) (*DiagnosticsRes, error)
}

// HandleDiagnostics answers a Diagnostics request for this process.
func HandleDiagnostics(req *DiagnosticsReq) *DiagnosticsRes {
	var res diagnostics.Result
	switch req.GetAction() {
	case DiagnosticsReq_ACTION_START:
		res = diagnostics.Start(diagnostics.Options{
			ProfileDir: req.GetProfileDir(),
			Name:       req.GetName(),
			LogLevel:   req.GetLogLevel(),
		})
	case DiagnosticsReq_ACTION_STOP:
		res = diagnostics.Stop()
	default:
		res = diagnostics.Snapshot()
	}
	return DiagnosticsResFrom(res)
}

// DiagnosticsResFrom converts a diagnostics.Result to its wire form.
func DiagnosticsResFrom(res diagnostics.Result) *DiagnosticsRes {
	out := &DiagnosticsRes{
		Pid:      int64(res.Pid),
		Profiles: res.Profiles,
		Warnings: res.Warnings,
	}
	for _, c := range res.Counters {
		out.Counters = append(out.Counters, &DiagnosticsCounter{
			Name:    c.Name,
			Count:   c.Count,
			Errors:  c.Errors,
			TotalNs: c.Total.Nanoseconds(),
			MaxNs:   c.Max.Nanoseconds(),
		})
	}
	return out
}
