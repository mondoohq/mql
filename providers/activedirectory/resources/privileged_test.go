// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "testing"

func TestGrantsPrivilege(t *testing.T) {
	// Synthetic: Protected Users is the one group of privilegedGroups whose
	// membership grants no privilege.
	for _, pg := range privilegedGroups {
		want := pg.Label != "Protected Users"
		if got := pg.grantsPrivilege(); got != want {
			t.Errorf("%s grantsPrivilege = %v, want %v", pg.Label, got, want)
		}
	}
}
