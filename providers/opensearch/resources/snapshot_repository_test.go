// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"
)

func TestSnapshotRepositories(t *testing.T) {
	runtime := newNodesTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte(syntheticRootInfo))
			return
		}
		// Settings can hold credentials, so they must not be asked for.
		if r.URL.Path != "/_snapshot" || r.URL.Query().Get("filter_path") != "*.type" {
			t.Errorf("unexpected request %s", r.URL)
		}
		// Measured: repository r, opensearch:3.10.1 container, 2026-12-22.
		// Synthetic: the second one.
		_, _ = w.Write([]byte(`{"r":{"type":"fs"},"nightly.eu":{"type":"s3"}}`))
	})
	list, err := (&mqlOpensearchCluster{__id: "c", MqlRuntime: runtime}).snapshotRepositories()
	mustNoErr(t, err)
	var got []string
	for _, x := range list {
		repo := x.(*mqlOpensearchSnapshotRepository)
		got = append(got, repo.Name.Data+" "+repo.Type.Data)
	}
	wantEqual(t, "repositories", []string{"nightly.eu s3", "r fs"}, got)

	list, err = clusterAnswering(t, map[string]string{"/_snapshot": `{}`}).snapshotRepositories()
	mustNoErr(t, err)
	wantEqual(t, "no repositories", []any{}, list)

	_, err = clusterAnswering(t, nil).snapshotRepositories()
	wantForbidden(t, "snapshotRepositories", err, "cluster:admin/repository/get")
}
