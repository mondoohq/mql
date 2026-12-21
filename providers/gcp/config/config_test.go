// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"slices"
	"testing"

	"go.mondoo.com/mql/providers/gcp/resources"
)

// Every discovery target the provider handles must be offered in --help and
// shell completion.
func TestDiscoveryListsEveryTarget(t *testing.T) {
	listed := Config.Connectors[0].Discovery
	for _, target := range resources.AllAPIResources {
		if !slices.Contains(listed, target) {
			t.Errorf("discovery target %q is missing from the connector's Discovery list", target)
		}
	}
}
