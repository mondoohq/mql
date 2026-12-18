// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/edr"
	"go.mondoo.com/mql/providers/os/resources/rmm"
)

func TestPickResources(t *testing.T) {
	all := []any{"a", "b", "c"}

	assert.Equal(t, []any{"a", "c"}, pickResources(all, []int{0, 2}))
	assert.Equal(t, []any{}, pickResources(all, nil))
	assert.Equal(t, []any{}, pickResources(nil, []int{0, 1}),
		"an index into a list that could not be read must not panic")
	assert.Equal(t, []any{"b"}, pickResources(all, []int{-1, 1, 99}),
		"out-of-range indices are dropped rather than crashing the scan")
}

func TestCatalogOnlyCostsWhatThePlatformNeeds(t *testing.T) {
	// Listing processes and reading the system extension database are not
	// free, so they are only fetched where a catalog entry reads them. These
	// assertions fail if a future entry adds that cost to a platform that
	// cannot use it.
	assert.False(t, catalogNeedsProcesses(edr.Catalog, edr.PlatformWindows),
		"no Windows agent is recognized by a process, so no scan should list them")
	assert.False(t, catalogNeedsProcesses(edr.Catalog, edr.PlatformLinux))
	assert.True(t, catalogNeedsProcesses(edr.Catalog, edr.PlatformMacOS),
		"Malwarebytes on macOS is recognized by its process")

	assert.False(t, catalogNeedsSystemExtensions(edr.Catalog, edr.PlatformWindows),
		"system extensions exist only on macOS")
	assert.False(t, catalogNeedsSystemExtensions(edr.Catalog, edr.PlatformLinux))
	assert.True(t, catalogNeedsSystemExtensions(edr.Catalog, edr.PlatformMacOS))

	assert.False(t, catalogNeedsProcesses(edr.Catalog, "freebsd"))
	assert.False(t, catalogNeedsSystemExtensions(edr.Catalog, "freebsd"))

	assert.False(t, catalogNeedsProcesses(rmm.Catalog, edr.PlatformWindows),
		"every Windows management agent runs as a service")
	assert.True(t, catalogNeedsProcesses(rmm.Catalog, edr.PlatformLinux),
		"the Kaseya VSA agent on Linux is recognized by its process")
	assert.True(t, catalogNeedsProcesses(rmm.Catalog, edr.PlatformMacOS),
		"the N-sight agent on macOS is recognized by its process")
	for _, platform := range []string{edr.PlatformWindows, edr.PlatformLinux, edr.PlatformMacOS} {
		assert.False(t, catalogNeedsSystemExtensions(rmm.Catalog, platform),
			"no management agent is recognized by a system extension")
	}
}

func TestDetectAgents(t *testing.T) {
	// Measured: Windows Server 2016 en-US, 2026-12-05, scanning as a
	// batch-logon standard user. The service list fails with this error while
	// WinDefend runs; an administrator scan lists microsoft-defender.
	servicesErr := errors.New("could not retrieve service list: powershell: the command produced no output")
	defender := edr.Detection{Product: edr.Product{ID: "microsoft-defender"}}

	found := func(edr.Inventory) []edr.Detection { return []edr.Detection{defender} }
	none := func(edr.Inventory) []edr.Detection { return nil }
	withFailure := func() *agentInventory {
		inv := &agentInventory{}
		inv.fail(servicesErr)
		return inv
	}

	t.Run("nothing found and a source failed is nothing found before structured errors", func(t *testing.T) {
		require.False(t, plugin.StructuredErrors())
		detections, err := detectAgents(withFailure(), none)
		require.NoError(t, err)
		assert.Empty(t, detections)
	})

	t.Run("nothing found and a source failed is the source error with structured errors", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		_, err := detectAgents(withFailure(), none)
		require.ErrorIs(t, err, servicesErr)
	})

	t.Run("the source error keeps its classification", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		// Synthetic: a refused package list; no target showed this.
		inv := &agentInventory{}
		inv.fail(fmt.Errorf("could not read package list: %w", llx.Forbidden(errors.New("access denied"))))
		inv.fail(servicesErr)
		_, err := detectAgents(inv, none)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
		assert.ErrorIs(t, err, servicesErr, "every failed source is reported")
	})

	t.Run("a product found despite a failed source is still reported", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		detections, err := detectAgents(withFailure(), found)
		require.NoError(t, err)
		assert.Equal(t, []edr.Detection{defender}, detections)
	})

	t.Run("nothing found with every source read is nothing found", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		detections, err := detectAgents(&agentInventory{}, none)
		require.NoError(t, err)
		assert.Empty(t, detections)
	})
}
