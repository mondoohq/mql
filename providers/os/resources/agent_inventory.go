// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/edr"
)

// agentInventory is the asset state an agent catalog (edr, rmm) is matched
// against, together with the live resources each slice was built from. The
// index slices of an edr.Detection point into both, so a product hands out the
// package, service and process resources the scan already built instead of
// rebuilding them from names.
type agentInventory struct {
	edr.Inventory
	packages  []any
	services  []any
	processes []any
	sysExts   []any
	failures  []error
}

// agentPlatform maps the asset's platform onto the catalog's platform keys. An
// asset that is none of the three has no catalog entries and is not scanned.
func agentPlatform(runtime *plugin.Runtime) string {
	conn, ok := runtime.Connection.(shared.Connection)
	if !ok {
		return ""
	}
	asset := conn.Asset()
	if asset == nil || asset.Platform == nil {
		return ""
	}
	switch {
	case asset.Platform.IsFamily(inventory.FAMILY_WINDOWS):
		return edr.PlatformWindows
	case asset.Platform.IsFamily(inventory.FAMILY_DARWIN):
		return edr.PlatformMacOS
	case asset.Platform.IsFamily(inventory.FAMILY_LINUX):
		return edr.PlatformLinux
	}
	return ""
}

// readAgentInventory gathers the asset state the catalog reads. Each source is
// fetched once, and the packages and services resources are cached by the
// runtime, so the edr and rmm resources share one read. A source that cannot
// be read leaves its slice empty rather than failing the resource: a missing
// service manager must not hide the agents that packages and paths still prove
// are installed. The failures are recorded on the inventory, see detectAgents.
func readAgentInventory(runtime *plugin.Runtime, platform string, catalog []edr.Product) *agentInventory {
	inv := &agentInventory{Inventory: edr.Inventory{Platform: platform}}
	inv.PathExists = pathExistsFunc(runtime, inv.fail)

	var err error
	inv.Packages, inv.packages, err = readAgentPackages(runtime)
	inv.fail(err)
	inv.Services, inv.services, err = readAgentServices(runtime)
	inv.fail(err)

	// Processes and system extensions are only read when a catalog entry for
	// this platform asks for them, since listing processes is not free.
	if catalogNeedsProcesses(catalog, platform) {
		inv.Processes, inv.processes, err = readAgentProcesses(runtime)
		inv.fail(err)
	}
	if catalogNeedsSystemExtensions(catalog, platform) {
		inv.SystemExtensions, inv.sysExts, err = readAgentSystemExtensions(runtime)
		inv.fail(err)
	}
	return inv
}

// fail records a source that could not be read.
func (inv *agentInventory) fail(err error) {
	if err == nil {
		return
	}
	log.Debug().Err(err).Msg("mql[agents]> could not read agent inventory source")
	inv.failures = append(inv.failures, err)
}

// detectAgents runs a catalog's detection over the inventory. Products found
// are returned even when a source failed, since what was read still proves
// them. Finding nothing while a source failed is not an answer: the agent may
// be exactly what the unread source would have shown, and an empty list passes
// every `none` and `all` check. That case returns the source errors, which
// keep their classification. Before structured errors it reported nothing
// detected, as v13 did.
func detectAgents(inv *agentInventory, detect func(edr.Inventory) []edr.Detection) ([]edr.Detection, error) {
	detections := detect(inv.Inventory)
	if len(detections) > 0 || len(inv.failures) == 0 || !plugin.StructuredErrors() {
		return detections, nil
	}
	return nil, errors.Join(inv.failures...)
}

func readAgentPackages(runtime *plugin.Runtime) ([]edr.Package, []any, error) {
	raw, err := CreateResource(runtime, "packages", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, fmt.Errorf("could not read packages: %w", err)
	}
	list := raw.(*mqlPackages).GetList()
	if list.Error != nil {
		return nil, nil, fmt.Errorf("could not read package list: %w", list.Error)
	}

	packages := make([]edr.Package, 0, len(list.Data))
	resources := make([]any, 0, len(list.Data))
	for i := range list.Data {
		pkg, ok := list.Data[i].(*mqlPackage)
		if !ok {
			continue
		}
		packages = append(packages, edr.Package{
			Name:    pkg.Name.Data,
			Version: pkg.Version.Data,
		})
		resources = append(resources, pkg)
	}
	return packages, resources, nil
}

func readAgentServices(runtime *plugin.Runtime) ([]edr.Service, []any, error) {
	raw, err := CreateResource(runtime, "services", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, fmt.Errorf("could not read services: %w", err)
	}
	list := raw.(*mqlServices).GetList()
	if list.Error != nil {
		return nil, nil, fmt.Errorf("could not read service list: %w", list.Error)
	}

	services := make([]edr.Service, 0, len(list.Data))
	resources := make([]any, 0, len(list.Data))
	for i := range list.Data {
		svc, ok := list.Data[i].(*mqlService)
		if !ok {
			continue
		}
		services = append(services, edr.Service{
			Name:      svc.Name.Data,
			Installed: svc.Installed.Data,
			Running:   svc.Running.Data,
			Enabled:   svc.Enabled.Data,
		})
		resources = append(resources, svc)
	}
	return services, resources, nil
}

func readAgentProcesses(runtime *plugin.Runtime) ([]edr.Process, []any, error) {
	raw, err := CreateResource(runtime, "processes", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, fmt.Errorf("could not read processes: %w", err)
	}
	list := raw.(*mqlProcesses).GetList()
	if list.Error != nil {
		return nil, nil, fmt.Errorf("could not read process list: %w", list.Error)
	}

	processes := make([]edr.Process, 0, len(list.Data))
	resources := make([]any, 0, len(list.Data))
	for i := range list.Data {
		proc, ok := list.Data[i].(*mqlProcess)
		if !ok {
			continue
		}
		processes = append(processes, edr.Process{
			Executable: proc.GetExecutable().Data,
			State:      proc.GetState().Data,
		})
		resources = append(resources, proc)
	}
	return processes, resources, nil
}

func readAgentSystemExtensions(runtime *plugin.Runtime) ([]edr.SystemExtension, []any, error) {
	raw, err := CreateResource(runtime, "macos", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, fmt.Errorf("could not read macos: %w", err)
	}
	list := raw.(*mqlMacos).GetSystemExtensions()
	if list.Error != nil {
		return nil, nil, fmt.Errorf("could not read system extensions: %w", list.Error)
	}

	extensions := make([]edr.SystemExtension, 0, len(list.Data))
	resources := make([]any, 0, len(list.Data))
	for i := range list.Data {
		ext, ok := list.Data[i].(*mqlMacosSystemExtension)
		if !ok {
			continue
		}
		extensions = append(extensions, edr.SystemExtension{
			Identifier: ext.Identifier.Data,
			Version:    ext.Version.Data,
			Enabled:    ext.GetEnabled().Data,
			Active:     ext.GetActive().Data,
		})
		resources = append(resources, ext)
	}
	return extensions, resources, nil
}

// pathExistsFunc reports whether a catalog path exists. A path that is absent
// is false; a stat that fails otherwise (a refused directory) is handed to
// fail, since the path was never checked.
func pathExistsFunc(runtime *plugin.Runtime, fail func(error)) func(string) bool {
	conn, ok := runtime.Connection.(shared.Connection)
	if !ok {
		return func(string) bool { return false }
	}
	afs := &afero.Afero{Fs: conn.FileSystem()}
	return func(path string) bool {
		exists, err := afs.Exists(path)
		if err != nil {
			fail(fmt.Errorf("could not stat %s: %w", path, err))
			return false
		}
		return exists
	}
}

func catalogNeedsProcesses(catalog []edr.Product, platform string) bool {
	for i := range catalog {
		if sig, ok := catalog[i].Platforms[platform]; ok && sig.ProcessPattern != nil {
			return true
		}
	}
	return false
}

func catalogNeedsSystemExtensions(catalog []edr.Product, platform string) bool {
	for i := range catalog {
		if sig, ok := catalog[i].Platforms[platform]; ok && len(sig.SystemExtensions) > 0 {
			return true
		}
	}
	return false
}

func pickResources(all []any, idx []int) []any {
	picked := make([]any, 0, len(idx))
	for _, i := range idx {
		if i >= 0 && i < len(all) {
			picked = append(picked, all[i])
		}
	}
	return picked
}
