// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"reflect"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/nutanix/connection"
)

func TestHandleTargets(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "all expands to clusters+nodes",
			in:   []string{connection.DiscoveryAll},
			want: []string{connection.DiscoveryClusters, connection.DiscoveryNodes},
		},
		{
			name: "auto expands to clusters+nodes",
			in:   []string{connection.DiscoveryAuto},
			want: []string{connection.DiscoveryClusters, connection.DiscoveryNodes},
		},
		{
			name: "explicit clusters passthrough",
			in:   []string{connection.DiscoveryClusters},
			want: []string{connection.DiscoveryClusters},
		},
		{
			name: "explicit nodes passthrough",
			in:   []string{connection.DiscoveryNodes},
			want: []string{connection.DiscoveryNodes},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := handleTargets(tc.in)
			sort.Strings(got)
			want := append([]string{}, tc.want...)
			sort.Strings(want)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("handleTargets(%v) = %v, want %v", tc.in, got, want)
			}
		})
	}
}

// Synthetic: Prism Central lists itself among its clusters; the entry with both
// functions is a combination the API schema allows. No target showed this.
func TestDiscoverClustersSkipsPrismCentral(t *testing.T) {
	runtime := apiRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s", r.URL.Path)
	}, connection.DiscoveryClusters)
	seedClusters(t, runtime,
		decodeCluster(t, pcClusterJSON),
		decodeCluster(t, aosClusterJSON),
		decodeCluster(t, `{"extId":"both-1","name":"both","config":{"clusterFunction":["PRISM_CENTRAL","AOS"]}}`),
		decodeCluster(t, `{"extId":"unknown-1","name":"unknown"}`),
	)

	inv, err := Discover(runtime, nil)
	require.NoError(t, err)
	names := []string{}
	for _, asset := range inv.Spec.Assets {
		names = append(names, asset.Name)
	}
	assert.Equal(t, []string{"prod", "both", "unknown"}, names)

	// The record stays available to queries on the Prism Central asset.
	root, err := getMqlNutanix(runtime)
	require.NoError(t, err)
	assert.Len(t, root.GetClusters().Data, 4)
}
