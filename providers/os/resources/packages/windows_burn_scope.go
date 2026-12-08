// Copyright Mondoo, Inc. 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers/os/registry"
	"go.mondoo.com/mql/providers/os/resources/powershell"
)

// A WiX Burn bundle can register its own Add/Remove Programs entry in the
// installing user's hive while every package it installed is per machine. The
// python.org installer does this for an all-users install (InstallAllUsers=1):
// the bundle ("Python 3.13.15 (64-bit)") sits in HKCU, so it would be reported
// install-scope=user, although its MSIs ("Python 3.13.15 Core Interpreter
// (64-bit)", ...) are installed for the machine. A fix that runs as SYSTEM can
// update such an install, and a per-user scope would wrongly say it cannot.
//
// The registry keeps no link from a bundle to its MSIs that can be read
// cheaply: the MSIs register no dependency providers, and the bundle's own
// entry lists no members. The members are recognized as siblings instead:
// MSI entries with the bundle's version and publisher whose DisplayName starts
// with the bundle's name, architecture suffix removed. When at least one such
// sibling exists and Windows Installer records every one of them in the
// per-machine context, the bundle is per machine too.
//
// The per-machine context is read from Windows Installer's own record
// (UserData\S-1-5-18\Products), not from the Uninstall key's hive: a per-user
// MSI registers its Uninstall entry under HKLM as well, so the hive cannot tell
// a genuine per-user install (bundle and MSIs for one user) from an all-users
// one. A sibling missing from that record keeps the bundle per user.

// msiMachineProductsKey lists the MSI products installed per machine, one
// subkey per packed ProductCode.
const (
	msiMachineProductsKey     = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products`
	msiMachineProductsHiveKey = `Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products`
)

// msiMachineProductsScript lists the per-machine products key for remote
// connections, as a JSON array of the packed ProductCodes. -InputObject keeps a
// single subkey an array. An absent key prints nothing.
const msiMachineProductsScript = `
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products'
if (Test-Path $k) {
  ConvertTo-Json -InputObject @(Get-ChildItem $k -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName }) -Compress
}
`

// msiProductsFromPackedNames turns packed ProductCodes (the subkey names) into
// the set of upper-case, unbraced ProductCodes. Names that are not packed GUIDs
// are skipped.
func msiProductsFromPackedNames(names []string) map[string]bool {
	out := map[string]bool{}
	for _, n := range names {
		if pc := unpackMsiGUID(strings.TrimSpace(n)); pc != "" {
			out[pc] = true
		}
	}
	return out
}

// msiMachineProductsFromKeys reads the per-machine products key through a
// children lister (the local registry or a loaded SOFTWARE hive). A read
// failure returns nil: no bundle is re-scoped.
func msiMachineProductsFromKeys(children func() ([]registry.RegistryKeyChild, error)) map[string]bool {
	kids, err := children()
	if err != nil {
		log.Debug().Err(err).Msg("could not read the Windows Installer per-machine products key")
		return nil
	}
	names := make([]string, 0, len(kids))
	for _, k := range kids {
		names = append(names, k.Name)
	}
	return msiProductsFromPackedNames(names)
}

// parseMsiMachineProducts accepts msiMachineProductsScript's array, and a bare
// string, which is what ConvertTo-Json prints for one element that reached it
// through a pipe.
func parseMsiMachineProducts(data []byte) (map[string]bool, error) {
	var names []string
	if err := json.Unmarshal(data, &names); err != nil {
		var one string
		if err := json.Unmarshal(data, &one); err != nil {
			return nil, err
		}
		names = []string{one}
	}
	return msiProductsFromPackedNames(names), nil
}

// msiMachineProductsRemote runs msiMachineProductsScript. Any failure returns
// nil, which leaves every bundle's scope as read.
func (w *WinPkgManager) msiMachineProductsRemote() map[string]bool {
	cmd, err := w.conn.RunCommand(powershell.Encode(msiMachineProductsScript))
	if err != nil {
		log.Debug().Err(err).Msg("could not read the Windows Installer per-machine products key")
		return nil
	}
	data, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return nil
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return map[string]bool{}
	}
	out, err := parseMsiMachineProducts(data)
	if err != nil {
		log.Debug().Err(err).Msg("could not parse the Windows Installer per-machine products key")
		return nil
	}
	return out
}

// isUserScopedBurnBundle reports whether p is a Burn bundle's own Uninstall
// entry read from a user's hive.
func isUserScopedBurnBundle(p *Package) bool {
	id := p.installIdentity
	return p.Format == "windows/app" && p.InstallScope == installScopeUser &&
		id != nil && !id.windowsInstaller && normalizeGUID(id.bundleUpgradeCode) != ""
}

// hasUserScopedBurnBundle reports whether any package could be re-scoped, so
// that hosts without one never read the per-machine products key.
func hasUserScopedBurnBundle(pkgs []Package) bool {
	for i := range pkgs {
		if isUserScopedBurnBundle(&pkgs[i]) {
			return true
		}
	}
	return false
}

// burnBundleNameStem is the bundle's DisplayName in lower case, with its
// whitespace collapsed and its architecture suffixes ("(64-bit)", "(x64)")
// removed: "Python 3.13.15 (64-bit)" -> "python 3.13.15".
func burnBundleNameStem(name string) string {
	stem := strings.ToLower(strings.Join(strings.Fields(name), " "))
	for {
		stripped := displayNameArchSuffix.ReplaceAllString(stem, "")
		if stripped == stem {
			return strings.TrimSpace(stem)
		}
		stem = stripped
	}
}

// applyBurnBundleMachineScope re-scopes every user-hive Burn bundle whose
// sibling MSIs (see the comment at the top of this file) are all per machine.
// machineProducts is the set read from UserData\S-1-5-18\Products; nil means
// it could not be read, and nothing changes. It must run while the packages
// still carry their installIdentity, before applyInstallIdentityQualifiers
// stamps install-scope on the purl.
func applyBurnBundleMachineScope(pkgs []Package, machineProducts map[string]bool) {
	if machineProducts == nil {
		return
	}
	for i := range pkgs {
		b := &pkgs[i]
		if !isUserScopedBurnBundle(b) {
			continue
		}
		stem := burnBundleNameStem(b.Name)
		vendor := strings.TrimSpace(b.Vendor)
		version := strings.TrimSpace(b.Version)
		if stem == "" || vendor == "" || version == "" {
			continue
		}
		members, allMachine := 0, true
		for j := range pkgs {
			m := &pkgs[j]
			id := m.installIdentity
			if j == i || m.Format != "windows/app" || id == nil || !id.windowsInstaller {
				continue
			}
			pc := normalizeGUID(id.uninstallKey)
			if pc == "" || strings.TrimSpace(m.Version) != version || !strings.EqualFold(strings.TrimSpace(m.Vendor), vendor) {
				continue
			}
			if !strings.HasPrefix(strings.ToLower(strings.Join(strings.Fields(m.Name), " ")), stem+" ") {
				continue
			}
			members++
			if !machineProducts[pc] {
				allMachine = false
			}
		}
		if members > 0 && allMachine {
			log.Debug().Str("bundle", b.Name).Int("members", members).Msg("Burn bundle in a user hive installed only per-machine packages, reporting it per machine")
			b.InstallScope = installScopeMachine
			b.InstallUser = ""
		}
	}
}
