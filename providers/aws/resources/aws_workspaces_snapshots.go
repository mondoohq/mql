// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/service/workspaces"
	workspacestypes "github.com/aws/aws-sdk-go-v2/service/workspaces/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

// fetchSnapshots reads both kinds of snapshots, which one call returns.
func (a *mqlAwsWorkspacesWorkspace) fetchSnapshots() (*workspaces.DescribeWorkspaceSnapshotsOutput, error) {
	a.snapshotsLock.Lock()
	defer a.snapshotsLock.Unlock()
	if a.snapshots != nil || a.snapshotsDenied != nil {
		return a.snapshots, a.snapshotsDenied
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	out, err := conn.Workspaces(a.Region.Data).DescribeWorkspaceSnapshots(context.Background(), &workspaces.DescribeWorkspaceSnapshotsInput{
		WorkspaceId: &a.WorkspaceId.Data,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			a.snapshotsDenied = err
		}
		return nil, err
	}
	a.snapshots = out
	return out, nil
}

func (a *mqlAwsWorkspacesWorkspace) restoreSnapshots() ([]any, error) {
	return a.listSnapshots("restore", &a.RestoreSnapshots, func(out *workspaces.DescribeWorkspaceSnapshotsOutput) []workspacestypes.Snapshot {
		return out.RestoreSnapshots
	})
}

func (a *mqlAwsWorkspacesWorkspace) rebuildSnapshots() ([]any, error) {
	return a.listSnapshots("rebuild", &a.RebuildSnapshots, func(out *workspaces.DescribeWorkspaceSnapshotsOutput) []workspacestypes.Snapshot {
		return out.RebuildSnapshots
	})
}

func (a *mqlAwsWorkspacesWorkspace) listSnapshots(kind string, field *plugin.TValue[[]any], pick func(*workspaces.DescribeWorkspaceSnapshotsOutput) []workspacestypes.Snapshot) ([]any, error) {
	out, err := a.fetchSnapshots()
	if err != nil {
		return readError(err, "workspaces:DescribeWorkspaceSnapshots", field)
	}
	snapshots := pick(out)
	res := make([]any, 0, len(snapshots))
	for i := range snapshots {
		// A snapshot has no ID, so its kind and position tell it apart.
		id := "aws.workspaces.workspace/" + a.Region.Data + "/" + a.WorkspaceId.Data + "/" + kind + "/" + strconv.Itoa(i)
		r, err := CreateResource(a.MqlRuntime, "aws.workspaces.workspace.snapshot", workspaceSnapshotArgs(id, snapshots[i]))
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func workspaceSnapshotArgs(id string, s workspacestypes.Snapshot) map[string]*llx.RawData {
	differences := []any{}
	if s.SnapshotProperties != nil {
		for _, d := range s.SnapshotProperties.PropertyDifferences {
			differences = append(differences, string(d.PropertyName))
		}
	}
	return map[string]*llx.RawData{
		"__id":        llx.StringData(id),
		"createdAt":   llx.TimeDataPtr(s.SnapshotTime),
		"expiresAt":   llx.TimeDataPtr(s.ExpirationTime),
		"differences": llx.ArrayData(differences, types.String),
	}
}
