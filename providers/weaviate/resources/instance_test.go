// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: a server refusing the schema and node requests; no live server
// was checked.
func TestInstanceListsRefused(t *testing.T) {
	t.Run("collections", func(t *testing.T) {
		assertRefusal(t, func(rt *plugin.Runtime) ([]any, error) {
			return testInstance(t, rt).collections()
		}, "read_collections")
	})
	t.Run("nodes", func(t *testing.T) {
		assertRefusal(t, func(rt *plugin.Runtime) ([]any, error) {
			return testInstance(t, rt).nodes()
		}, "read_nodes")
	})
}
