// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package services

import (
	"sort"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// systemdUnitsNotListed returns, sorted, the units list-units reported that
// list-unit-files did not. list-unit-files names a template
// (refresh-policy-routes@.timer) but never its instances
// (refresh-policy-routes@ens5.timer), so those are only known from
// list-units. Units that load as not-found (named by another unit's After=)
// and uninstantiated templates are left out. loaded maps each list-units unit
// name to whether it loaded.
func systemdUnitsNotListed(loaded map[string]bool, listed map[string]bool) []string {
	res := []string{}
	for unit, ok := range loaded {
		if ok && !listed[unit] && !isSystemdTemplateUnit(unit) {
			res = append(res, unit)
		}
	}
	sort.Strings(res)
	return res
}

// showSystemdUnitStates reads Id, Names, LoadState, ActiveState,
// UnitFileState and Description of each unit with `systemctl show`, keyed by
// unit name: by Id, and by every other name in Names. Asked about an alias
// (systemd-udevd-control.socket), systemctl answers with the record of the
// unit it names, whose Id is that unit's name (systemd-udevd-varlink.socket),
// so a record keyed by Id alone is not found under the name that was asked
// for. A unit's own record always wins over an alias claim on its name. A
// unit whose record could not be read is missing from the result.
func showSystemdUnitStates(conn shared.Connection, units []string) map[string]map[string]string {
	res := map[string]map[string]string{}
	for start := 0; start < len(units); start += systemdUnitShowChunk {
		end := min(start+systemdUnitShowChunk, len(units))
		cmd, err := conn.RunCommand(buildSystemdShowCommandWith(systemdServiceShowProperties, units[start:end]))
		if err == nil && cmd.ExitStatus != 0 {
			err = systemctlError("systemctl show", cmd)
		}
		if err != nil {
			log.Debug().Err(err).Msg("mql[systemd]> could not read the state of units without a unit file")
			continue
		}
		records, err := parseSystemdShowRecords(cmd.Stdout)
		if err != nil {
			log.Debug().Err(err).Msg("mql[systemd]> could not parse the state of units without a unit file")
			continue
		}
		for _, record := range records {
			id := record["Id"]
			if id == "" || record["LoadState"] != "loaded" {
				continue
			}
			res[id] = record
			for _, name := range strings.Fields(record["Names"]) {
				if existing, ok := res[name]; ok && existing["Id"] == name {
					continue
				}
				res[name] = record
			}
		}
	}
	return res
}

// unloadedUnitRow points at the state of a unit-file row that list-units did
// not report.
type unloadedUnitRow struct {
	description *string
	running     *bool
	enabled     *bool
	masked      *bool
	static      *bool
}

// resolveUnloadedUnitRows fills in the state of the unit-file rows that
// list-units did not report, the way SystemDServiceManager.resolveUnloadedUnits
// does for services. list-units only lists the units systemd has loaded, and
// only under their own names.
//
// An alias row (systemd-udevd-control.socket on systemd 262) takes all of its
// state from the unit it names: list-unit-files reports it as "alias" on
// systemd 245 and later and as the target's state before that, and neither
// tells whether the unit runs.
//
// A disabled unit nothing pulls in is not loaded (ssh.socket on Debian, any
// disabled timer), so only its description is missing; `systemctl show` loads
// the unit file to answer. Templates are left out: "systemctl show" on
// name@.socket yields no record. A failed show leaves the rows as
// list-unit-files reported them.
func resolveUnloadedUnitRows(conn shared.Connection, rows map[string]unloadedUnitRow) {
	units := make([]string, 0, len(rows))
	for unit := range rows {
		if !isSystemdTemplateUnit(unit) {
			units = append(units, unit)
		}
	}
	if len(units) == 0 {
		return
	}
	sort.Strings(units)
	shown := showSystemdUnitStates(conn, units)
	for unit, row := range rows {
		record, ok := shown[unit]
		if !ok {
			continue
		}
		if record["Id"] != unit {
			*row.description = record["Description"]
			*row.running = record["ActiveState"] == "active"
			applyUnitFileState(row.enabled, row.masked, row.static, record["UnitFileState"])
			continue
		}
		if *row.description == "" {
			*row.description = record["Description"]
		}
	}
}
