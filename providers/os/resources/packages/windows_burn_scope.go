// Copyright Mondoo, Inc. 2024, 2026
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
// (UserData\S-1-5-18\Products, msiInstallContexts), not from the Uninstall key's hive: a per-user
// MSI registers its Uninstall entry under HKLM as well, so the hive cannot tell
// a genuine per-user install (bundle and MSIs for one user) from an all-users
// one. A sibling missing from that record keeps the bundle per user.

// msiUserDataKey is Windows Installer's own record of where each MSI product
// is installed: one subkey per install context (S-1-5-18 for per machine, a
// user's SID for a per-user install), each holding Products\<packed
// ProductCode>.
const (
	msiUserDataKey     = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData`
	msiUserDataHiveKey = `Microsoft\Windows\CurrentVersion\Installer\UserData`
)

// msiUserDataScript dumps the install contexts for remote connections: one row
// per context, S its SID and P the packed ProductCodes under it. -InputObject
// and @() keep single elements arrays. An absent key prints nothing.
const msiUserDataScript = `
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData'
if (Test-Path $k) {
  $rows = @(Get-ChildItem $k -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{ S = $_.PSChildName; P = @(Get-ChildItem (Join-Path $_.PSPath 'Products') -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName }) }
  })
  ConvertTo-Json -InputObject $rows -Compress -Depth 3
}
`

// msiUserDataRow is one install context: S the SID, P the packed ProductCodes.
type msiUserDataRow struct {
	S string   `json:"S"`
	P []string `json:"P"`
}

// msiInstallContextsFromRows maps each ProductCode (upper case, unbraced) to
// the SIDs of the contexts it is installed in.
func msiInstallContextsFromRows(rows []msiUserDataRow) map[string][]string {
	out := map[string][]string{}
	for _, r := range rows {
		sid := strings.TrimSpace(r.S)
		if sid == "" {
			continue
		}
		for _, packed := range r.P {
			if pc := unpackMsiGUID(strings.TrimSpace(packed)); pc != "" {
				out[pc] = append(out[pc], sid)
			}
		}
	}
	return out
}

// msiInstallContextsFromKeys reads the UserData key through a children lister
// (the local registry or a loaded SOFTWARE hive), given the path below the
// UserData key ("" for the key itself). A failure to read the key returns nil,
// which leaves every scope as read; a context without Products is skipped.
func msiInstallContextsFromKeys(children func(sub string) ([]registry.RegistryKeyChild, error)) map[string][]string {
	sids, err := children("")
	if err != nil {
		log.Debug().Err(err).Msg("could not read the Windows Installer UserData key")
		return nil
	}
	rows := make([]msiUserDataRow, 0, len(sids))
	for _, s := range sids {
		products, err := children(s.Name + `\Products`)
		if err != nil {
			continue
		}
		row := msiUserDataRow{S: s.Name}
		for _, p := range products {
			row.P = append(row.P, p.Name)
		}
		rows = append(rows, row)
	}
	return msiInstallContextsFromRows(rows)
}

// parseMsiUserDataRows accepts msiUserDataScript's array, and a single bare
// object (what ConvertTo-Json prints for one element that reached it through a
// pipe).
func parseMsiUserDataRows(data []byte) ([]msiUserDataRow, error) {
	var rows []msiUserDataRow
	if err := json.Unmarshal(data, &rows); err == nil {
		return rows, nil
	}
	var one msiUserDataRow
	if err := json.Unmarshal(data, &one); err != nil {
		return nil, err
	}
	return []msiUserDataRow{one}, nil
}

// msiInstallContextsRemote runs msiUserDataScript. Any failure returns nil.
func (w *WinPkgManager) msiInstallContextsRemote() map[string][]string {
	cmd, err := w.conn.RunCommand(powershell.Encode(msiUserDataScript))
	if err != nil {
		log.Debug().Err(err).Msg("could not read the Windows Installer UserData key")
		return nil
	}
	data, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return nil
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return map[string][]string{}
	}
	rows, err := parseMsiUserDataRows(data)
	if err != nil {
		log.Debug().Err(err).Msg("could not parse the Windows Installer UserData key")
		return nil
	}
	return msiInstallContextsFromRows(rows)
}

// msiMachineProducts is the set of ProductCodes installed per machine
// (context S-1-5-18). Nil in, nil out.
func msiMachineProducts(contexts map[string][]string) map[string]bool {
	if contexts == nil {
		return nil
	}
	out := map[string]bool{}
	for pc, sids := range contexts {
		for _, sid := range sids {
			if strings.EqualFold(sid, systemSID) {
				out[pc] = true
			}
		}
	}
	return out
}

// applyMsiUserContext re-scopes an MSI entry to the user Windows Installer
// installed it for. A per-user MSI registers its Uninstall entry under HKLM,
// so it is read as machine scope; its UserData context says otherwise. Only an
// MSI installed in exactly one context, a real user's SID (never S-1-5-18,
// S-1-5-19 or S-1-5-20), changes: one installed per machine, or for several
// users through one shared entry, keeps its scope.
func applyMsiUserContext(pkgs []Package, contexts map[string][]string) {
	for i := range pkgs {
		p := &pkgs[i]
		id := p.installIdentity
		if p.Format != "windows/app" || p.InstallScope != installScopeMachine || id == nil || !id.windowsInstaller {
			continue
		}
		pc := normalizeGUID(id.uninstallKey)
		sids := contexts[pc]
		if pc == "" || len(sids) != 1 || isWellKnownSystemSID(sids[0]) || !isValidSID(sids[0]) {
			continue
		}
		p.InstallScope = installScopeUser
		p.InstallUser = sids[0]
	}
}

// isUserScopedBurnBundle reports whether p is a Burn bundle's own Uninstall
// entry read from a user's hive.
func isUserScopedBurnBundle(p *Package) bool {
	id := p.installIdentity
	return p.Format == "windows/app" && p.InstallScope == installScopeUser &&
		id != nil && !id.windowsInstaller && normalizeGUID(id.bundleUpgradeCode) != ""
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

// burnBundleSiblings returns the normalized ProductCodes of the MSI entries
// recognized as the members of the Burn bundle pkgs[i]: same version and
// publisher, and a DisplayName starting with the bundle's name stem. It
// returns nil when the bundle has no name, publisher or version to match on.
func burnBundleSiblings(pkgs []Package, i int) []string {
	b := &pkgs[i]
	stem := burnBundleNameStem(b.Name)
	vendor := strings.TrimSpace(b.Vendor)
	version := strings.TrimSpace(b.Version)
	if stem == "" || vendor == "" || version == "" {
		return nil
	}
	var members []string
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
		members = append(members, pc)
	}
	return members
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
		members := burnBundleSiblings(pkgs, i)
		allMachine := true
		for _, pc := range members {
			if !machineProducts[pc] {
				allMachine = false
			}
		}
		if len(members) > 0 && allMachine {
			log.Debug().Str("bundle", b.Name).Int("members", len(members)).Msg("Burn bundle in a user hive installed only per-machine packages, reporting it per machine")
			b.InstallScope = installScopeMachine
			b.InstallUser = ""
		}
	}
}

// dropSupersededBurnBundles removes a Burn bundle entry that is the leftover
// of an upgrade run in a different context: another bundle with the same
// BundleUpgradeCode and publisher is installed at a higher version, and
//
//   - both are machine scope (after applyBurnBundleMachineScope), or
//   - the older one is orphaned: no MSI of its own is left (burnBundleSiblings
//     finds none), while the newer one has its MSIs. The newer bundle's
//     siblings show that this product's MSIs follow the bundle's name, so an
//     older bundle without any is not one whose MSIs are merely named
//     differently.
//
// Burn upgrades a related bundle (same BundleUpgradeCode) only in its own
// registration context. An all-users python.org install registered by an
// administrator in that administrator's hive, then upgraded by the same
// installer run as SYSTEM (a remediation), leaves the old bundle entry
// behind: the MSIs move to the new version, the new bundle registers in
// LocalSystem's hive, and the old entry keeps reporting the old version.
// Captured on Windows 11 after upgrading 3.13.15 to 3.13.17 as SYSTEM:
//
//	HKEY_USERS\<admin>  "Python 3.13.15 (64-bit)" 3.13.15150.0  (stale)
//	HKEY_USERS\S-1-5-18 "Python 3.13.17 (64-bit)" 3.13.17150.0
//	HKLM                "Python 3.13.17 Core Interpreter (64-bit)" 3.13.17150.0, ...
//
// When an MSI the new install did not select stays at the old version, the
// old bundle keeps that one sibling and is re-scoped to machine first; when
// none stays, it is still read from the user hive and is orphaned. A per-user
// bundle that still has its MSIs is a real install that may legitimately sit
// beside a machine install of the same product, and is kept. Versions must be
// numeric (windowsNumericVersion); a group with any other version is left
// alone.
func dropSupersededBurnBundles(pkgs []Package) []Package {
	type key struct{ upgradeCode, vendor string }
	type bundle struct {
		key      key
		version  []uint64
		machine  bool
		orphaned bool
		members  bool
	}
	bundles := map[int]bundle{}
	unorderable := map[key]bool{}
	for i := range pkgs {
		p := &pkgs[i]
		id := p.installIdentity
		if p.Format != "windows/app" || id == nil || id.windowsInstaller {
			continue
		}
		k := key{normalizeGUID(id.bundleUpgradeCode), strings.ToLower(strings.TrimSpace(p.Vendor))}
		if k.upgradeCode == "" || k.vendor == "" {
			continue
		}
		v, _ := windowsNumericVersion(p.Version)
		if v == nil {
			unorderable[k] = true
			continue
		}
		hasMembers := len(burnBundleSiblings(pkgs, i)) > 0
		machine := p.InstallScope == installScopeMachine
		bundles[i] = bundle{key: k, version: v, machine: machine, members: hasMembers,
			orphaned: p.InstallScope == installScopeUser && !hasMembers}
	}
	superseded := func(i int, b bundle) bool {
		if unorderable[b.key] || (!b.machine && !b.orphaned) {
			return false
		}
		for j, o := range bundles {
			if j == i || o.key != b.key || compareWindowsNumericVersions(o.version, b.version) <= 0 {
				continue
			}
			if b.machine && o.machine {
				return true
			}
			if b.orphaned && o.members {
				return true
			}
		}
		return false
	}
	out := make([]Package, 0, len(pkgs))
	for i := range pkgs {
		if b, ok := bundles[i]; ok && superseded(i, b) {
			log.Debug().Str("bundle", pkgs[i].Name).Str("version", pkgs[i].Version).Msg("dropping a Burn bundle entry superseded by a newer bundle of the same upgrade code")
			continue
		}
		out = append(out, pkgs[i])
	}
	return out
}
