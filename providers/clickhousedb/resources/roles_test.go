// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"reflect"
	"testing"

	"go.mondoo.com/mql/llx"
)

// system.role_grants rows read live from ClickHouse 26.9: roleuser holds
// analyst, etl and limited; roleuser2 holds analyst and etl. A row names either
// a user or a role as the grantee.
func TestGroupRoleGrants(t *testing.T) {
	rows := []roleGrantRow{
		{user: "roleuser2", granted: "etl"},
		{user: "roleuser2", granted: "analyst"},
		{user: "roleuser", granted: "etl"},
		{user: "roleuser", granted: "analyst"},
		{user: "roleuser", granted: "limited"},
		{role: "analyst", granted: "limited"},
	}
	users, roles := groupRoleGrants(rows)
	if want := []string{"analyst", "etl", "limited"}; !reflect.DeepEqual(users["roleuser"], want) {
		t.Errorf("roleuser roles = %v, want %v", users["roleuser"], want)
	}
	if want := []string{"analyst", "etl"}; !reflect.DeepEqual(users["roleuser2"], want) {
		t.Errorf("roleuser2 roles = %v, want %v", users["roleuser2"], want)
	}
	if want := []string{"limited"}; !reflect.DeepEqual(roles["analyst"], want) {
		t.Errorf("analyst roles = %v, want %v", roles["analyst"], want)
	}
	if _, ok := users["analyst"]; ok {
		t.Error("a role grantee was filed as a user")
	}
}

// Synthetic: the refusal of the system.role_grants read, built from the
// captured exception for system.users.
func TestHeldRolesRefused(t *testing.T) {
	inst := &mqlClickhousedbInstance{}
	inst.roleGrantsOnce.Do(func() { inst.roleGrantsErr = errUsersDenied })

	setStructuredErrors(t, false)
	if list, err := heldRoles(inst, "u", true); err != nil || list == nil || len(list) != 0 {
		t.Errorf("without structured errors = %v, %v; want an empty list", list, err)
	}
	setStructuredErrors(t, true)
	if _, err := heldRoles(inst, "u", true); !errors.Is(err, llx.ErrForbidden) {
		t.Errorf("with structured errors = %v, want forbidden", err)
	}
}
