// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "testing"

// TestRestrictionNamesProject pins which restrictions resolve to a project.
// A group ID or an expression in restrictionValue must not be looked up as
// a project ID.
//
// Synthetic: restriction types from CircleCI's OpenAPI document (project,
// expression, group); no target showed this.
func TestRestrictionNamesProject(t *testing.T) {
	cases := []struct {
		name            string
		restrictionType string
		value           string
		want            bool
	}{
		{"project with an id", "project", "00000000-0000-0000-0000-000000000001", true},
		{"project without a value", "project", "", false},
		{"group", "group", "00000000-0000-0000-0000-000000000002", false},
		{"expression", "expression", `pipeline.git.branch == "main"`, false},
		{"unknown type", "", "00000000-0000-0000-0000-000000000001", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := restrictionNamesProject(tc.restrictionType, tc.value); got != tc.want {
				t.Fatalf("expected %v, got %v", tc.want, got)
			}
		})
	}
}
