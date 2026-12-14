// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strconv"

	"github.com/databricks/databricks-sdk-go/service/workspacefilesv2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Workspace objects. The objects API lists one directory at a time and does
// not recurse, so the root lists the top level of the tree and each directory
// lists its own contents on demand. A scan reads only the directories a query
// walks into, never the whole tree.

// workspaceRootPath is the directory the root field lists.
const workspaceRootPath = "/"

func (r *mqlDatabricks) workspaceObjects() ([]any, error) {
	return listWorkspaceObjects(r.MqlRuntime, workspaceRootPath)
}

func (r *mqlDatabricksWorkspaceObject) children() ([]any, error) {
	if r.ObjectType.Data != string(workspacefilesv2.ObjectTypeDirectory) {
		return []any{}, nil
	}
	return listWorkspaceObjects(r.MqlRuntime, r.Path.Data)
}

func listWorkspaceObjects(runtime *plugin.Runtime, parent string) ([]any, error) {
	ws, err := workspaceClient(runtime)
	if err != nil {
		return nil, err
	}
	// ListObjectsAll follows next_page_token until the last page.
	list, err := ws.WorkspaceFilesV2.ListObjectsAll(context.Background(), workspacefilesv2.ListObjectsRequest{Parent: parent})
	if err != nil {
		return nil, classifyDatabricksError(err)
	}
	out := make([]any, 0, len(list))
	for i := range list {
		res, err := CreateResource(runtime, "databricks.workspaceObject", workspaceObjectFields(list[i]))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// workspaceObjectFields maps one workspace object to its MQL fields. The
// object id is unique in the workspace and survives renames and moves, so it
// keys the cache rather than the path.
func workspaceObjectFields(o workspacefilesv2.ObjectInfo) map[string]*llx.RawData {
	isGitFolder := o.DirectoryInfo != nil && o.DirectoryInfo.IsGitFolder
	return map[string]*llx.RawData{
		"__id":        llx.StringData("databricks.workspaceObject/" + strconv.FormatInt(o.ObjectId, 10)),
		"id":          llx.IntData(o.ObjectId),
		"objectType":  llx.StringData(string(o.ObjectType)),
		"path":        llx.StringData(o.Path),
		"createTime":  llx.TimeDataPtr(sdkTime(o.CreateTime)),
		"updateTime":  llx.TimeDataPtr(sdkTime(o.UpdateTime)),
		"isGitFolder": llx.BoolData(isGitFolder),
	}
}
