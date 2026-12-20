// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/dockercloud/connection"
)

func conn(runtime *plugin.Runtime) *connection.DockercloudConnection {
	return runtime.Connection.(*connection.DockercloudConnection)
}

func timeData(t connection.Time) *llx.RawData {
	return llx.TimeDataPtr(t.T)
}

func strSlice(in []string) []any {
	out := make([]any, 0, len(in))
	for _, s := range in {
		out = append(out, s)
	}
	return out
}

// --- dockercloud ---

func (r *mqlDockercloud) id() (string, error) {
	return "dockercloud", nil
}
