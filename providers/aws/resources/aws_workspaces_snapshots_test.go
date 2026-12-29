// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/workspaces"
	workspacestypes "github.com/aws/aws-sdk-go-v2/service/workspaces/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestWorkspaceSnapshots(t *testing.T) {
	workspace := func(rt *plugin.Runtime) *mqlAwsWorkspacesWorkspace {
		return &mqlAwsWorkspacesWorkspace{MqlRuntime: rt, WorkspaceId: setString("ws-1"), Region: setString("us-east-1")}
	}
	// Synthetic: a rebuild and a restore snapshot taken at the same time; no target showed this.
	taken := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	expires := taken.Add(72 * time.Hour)
	calls := 0
	rt := testRuntime()
	rt.Connection = stubAwsConn(t, func(any) (any, error) {
		calls++
		return &workspaces.DescribeWorkspaceSnapshotsOutput{
			RebuildSnapshots: []workspacestypes.Snapshot{{SnapshotTime: &taken}},
			RestoreSnapshots: []workspacestypes.Snapshot{{SnapshotTime: &taken, ExpirationTime: &expires, SnapshotProperties: &workspacestypes.SnapshotProperties{
				PropertyDifferences: []workspacestypes.SnapshotPropertyDifference{{PropertyName: workspacestypes.SnapshotPropertyNameFirmwareCompatibility}},
			}}},
		}, nil
	})
	ws := workspace(rt)
	rebuild, restore := ws.GetRebuildSnapshots(), ws.GetRestoreSnapshots()
	require.NoError(t, rebuild.Error)
	require.NoError(t, restore.Error)
	require.Len(t, rebuild.Data, 1)
	require.Len(t, restore.Data, 1)
	assert.Equal(t, 1, calls, "one call feeds both fields")
	assert.True(t, rebuild.Data[0].(*mqlAwsWorkspacesWorkspaceSnapshot).ExpiresAt.IsNull())
	snapshot := restore.Data[0].(*mqlAwsWorkspacesWorkspaceSnapshot)
	assert.Equal(t, &expires, snapshot.ExpiresAt.Data)
	assert.Equal(t, []any{"FIRMWARE_COMPATIBILITY"}, snapshot.Differences.Data)

	testRefusedRead(t, "workspaces:DescribeWorkspaceSnapshots", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[[]any] {
		return workspace(rt).GetRestoreSnapshots()
	})
}
