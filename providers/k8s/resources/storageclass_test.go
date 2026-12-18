// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: storage_edges.yaml volumes and claims across two classes, claims
// of the same name in two namespaces, and a claim and a volume naming no class.
func TestStorageClassReverseEdges(t *testing.T) {
	runtime := storageEdgesRuntime(t)
	cases := []struct {
		class      string
		wantPVs    []string
		wantClaims []string
	}{
		{"fast", []string{"pv-csi", "pv-unregistered"}, []string{"apps/data-web-0", "apps/data-web-1-0", "other/data-web-0"}},
		{"slow", []string{}, []string{"apps/data-web-cache"}},
	}
	for _, tc := range cases {
		t.Run(tc.class, func(t *testing.T) {
			obj, err := NewResource(runtime, "k8s.storageclass", map[string]*llx.RawData{"name": llx.StringData(tc.class)})
			require.NoError(t, err)
			sc := obj.(*mqlK8sStorageclass)
			pvs := sc.GetPersistentVolumes()
			require.NoError(t, pvs.Error)
			assert.Equal(t, tc.wantPVs, mqlResourceNames(t, pvs.Data))
			claims := sc.GetPersistentVolumeClaims()
			require.NoError(t, claims.Error)
			assert.Equal(t, tc.wantClaims, mqlResourceNames(t, claims.Data))
		})
	}
}
