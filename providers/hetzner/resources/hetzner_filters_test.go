// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/hetzner/connection"
)

// Synthetic: in-memory items standing in for a project list.
type labelled struct {
	name     string
	location string
	labels   map[string]string
}

func runFilterList(t *testing.T, f connection.DiscoveryFilters, all, selected []labelled) ([]string, int, []string, error) {
	t.Helper()
	allCalls := 0
	var selectors []string
	out, err := filterList(f,
		func() ([]labelled, error) {
			allCalls++
			return all, nil
		},
		func(opts hcloud.ListOpts) ([]labelled, *hcloud.Response, error) {
			selectors = append(selectors, opts.LabelSelector)
			return selected, &hcloud.Response{}, nil
		},
		func(l labelled) string { return l.location },
		func(l labelled) map[string]string { return l.labels },
	)
	names := make([]string, 0, len(out))
	for _, l := range out {
		names = append(names, l.name)
	}
	return names, allCalls, selectors, err
}

func TestFilterList(t *testing.T) {
	all := []labelled{
		{"a", "fsn1", map[string]string{"env": "prod"}},
		{"b", "nbg1", map[string]string{"env": "prod", "lifecycle": "temporary"}},
		{"c", "hel1", map[string]string{"env": "dev"}},
	}

	t.Run("no filters returns the shared list as is", func(t *testing.T) {
		names, allCalls, selectors, err := runFilterList(t, connection.DiscoveryFilters{}, all, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{"a", "b", "c"}, names)
		assert.Equal(t, 1, allCalls)
		assert.Empty(t, selectors)
	})

	t.Run("include labels fetch with a selector instead of the shared list", func(t *testing.T) {
		// The selected answer still carries a dev item, standing in for an
		// API that ignored the selector: the item check must drop it.
		f := connection.DiscoveryFilters{Labels: map[string][]string{"env": {"prod"}}}
		names, allCalls, selectors, err := runFilterList(t, f, all, all)
		require.NoError(t, err)
		assert.Equal(t, []string{"a", "b"}, names)
		assert.Equal(t, 0, allCalls)
		assert.Equal(t, []string{"env==prod"}, selectors)
	})

	t.Run("locations and exclude labels reuse the shared list", func(t *testing.T) {
		f := connection.DiscoveryFilters{
			ExcludeLocations: []string{"hel1"},
			ExcludeLabels:    map[string][]string{"lifecycle": {"temporary"}},
		}
		names, allCalls, selectors, err := runFilterList(t, f, all, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{"a"}, names)
		assert.Equal(t, 1, allCalls)
		assert.Empty(t, selectors)
	})

	t.Run("a failed list is an error, not an empty selection", func(t *testing.T) {
		want := errors.New("connection refused")
		f := connection.DiscoveryFilters{Locations: []string{"fsn1"}}
		_, err := filterList(f,
			func() ([]labelled, error) { return nil, want },
			nil,
			func(l labelled) string { return l.location },
			func(l labelled) map[string]string { return l.labels },
		)
		assert.ErrorIs(t, err, want)
	})
}

func TestServerLocation(t *testing.T) {
	assert.Equal(t, "fsn1", serverLocation(&hcloud.Server{Location: &hcloud.Location{Name: "fsn1"}}))
	assert.Empty(t, serverLocation(&hcloud.Server{}))
}
