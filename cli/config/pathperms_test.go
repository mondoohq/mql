// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPathAccess_ChangeableBy(t *testing.T) {
	const (
		users   = "S-1-5-32-545"
		alice   = "S-1-5-21-1-2-3-1001"
		bob     = "S-1-5-21-1-2-3-1002"
		full    = 0x1f01ff // icacls F
		read    = 0x1200a9 // icacls RX
		addFile = 0x2
	)
	admins := []accessEntry{{sid: sidSystem, mask: full}, {sid: sidAdministrators, mask: full}}
	with := func(entries ...accessEntry) []accessEntry {
		return append(append([]accessEntry{}, admins...), entries...)
	}

	// Synthetic: access lists put together by hand. TestCheckPaths reads real
	// ones on Windows.
	for name, test := range map[string]struct {
		access pathAccess
		want   string
	}{
		"others only read":          {pathAccess{owner: sidAdministrators, allow: with(accessEntry{sid: users, mask: read})}, ""},
		"owned by the current user": {pathAccess{owner: alice, allow: with(accessEntry{sid: alice, mask: full})}, ""},
		"owned by TrustedInstaller": {pathAccess{owner: sidTrustedInstaller, allow: admins}, ""},
		"owned by someone else":     {pathAccess{owner: bob, allow: admins}, bob},
		"no access list":            {pathAccess{owner: sidSystem, unrestricted: true}, "S-1-1-0"},
		"users add files":           {pathAccess{owner: sidSystem, allow: with(accessEntry{sid: users, mask: addFile})}, users},
		"only in what is created":   {pathAccess{owner: sidSystem, allow: with(accessEntry{sid: users, mask: full, inheritOnly: true})}, ""},
		"delete":                    {pathAccess{owner: sidSystem, allow: with(accessEntry{sid: bob, mask: 0x10000})}, bob},
		"change the access list":    {pathAccess{owner: sidSystem, allow: with(accessEntry{sid: bob, mask: 0x40000})}, bob},
		"generic write":             {pathAccess{owner: sidSystem, allow: with(accessEntry{sid: bob, mask: 0x40000000})}, bob},
		"generic read":              {pathAccess{owner: sidSystem, allow: with(accessEntry{sid: bob, mask: 0x80000000})}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, test.want, test.access.changeableBy(alice))
		})
	}
}

func TestPermissionsHint(t *testing.T) {
	assert.Contains(t, permissionsHint(SystemDataPath("providers", "os")), `icacls "`+SystemDataPath()+`" /setowner`)
	assert.Empty(t, permissionsHint(t.TempDir()), "the commands let every user read the folder, so they are for system folders only")
}
