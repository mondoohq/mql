// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sort"

	"go.mondoo.com/mql/llx"
)

// pathSnapshotRepositories lists the snapshot repositories with their type
// alone. Repository settings name the backup location and can hold
// credentials, so the cluster is asked to leave them out of the answer.
const pathSnapshotRepositories = "/_snapshot?filter_path=*.type"

func (r *mqlOpensearchCluster) snapshotRepositories() ([]any, error) {
	var resp map[string]struct {
		Type string `json:"type"`
	}
	if err := osConnection(r.MqlRuntime).Get(pathSnapshotRepositories, &resp); err != nil {
		return nil, refusal(err, permRepositoryGet)
	}

	names := make([]string, 0, len(resp))
	for name := range resp {
		names = append(names, name)
	}
	sort.Strings(names)

	list := make([]any, 0, len(names))
	for _, name := range names {
		res, err := CreateResource(r.MqlRuntime, "opensearch.snapshotRepository", map[string]*llx.RawData{
			"__id": llx.StringData(r.__id + "/snapshotrepository/" + name),
			"name": llx.StringData(name),
			"type": llx.StringData(resp[name].Type),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}
