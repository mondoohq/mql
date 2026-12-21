// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers/azure/resources"
)

// The --discover help is built from Connectors[].Discovery, so every target
// the provider supports has to be listed there.
func TestDiscoveryListsEveryTarget(t *testing.T) {
	want := append([]string{
		resources.DiscoverySubscriptions,
		resources.DiscoveryInstances,
	}, resources.AllAPIResources...)

	for _, c := range Config.Connectors {
		assert.ElementsMatch(t, want, c.Discovery, "connector %q", c.Name)
	}
}
