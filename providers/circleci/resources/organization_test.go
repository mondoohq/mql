// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"reflect"
	"testing"
)

// TestProjectSlugsKeepsFirstSeenOrder covers the join of the two project
// sources: a project both of them name is listed once, and a record without
// a slug adds nothing.
//
// Synthetic: invented slugs; no target showed this.
func TestProjectSlugsKeepsFirstSeenOrder(t *testing.T) {
	var s projectSlugs
	for _, slug := range []string{
		"gh/example-org/api",
		"gh/example-org/web",
		"",
		"gh/example-org/api",
		"gh/example-org/docs",
		"gh/example-org/web",
	} {
		s.add(slug)
	}
	want := []string{"gh/example-org/api", "gh/example-org/web", "gh/example-org/docs"}
	if !reflect.DeepEqual(s.list, want) {
		t.Fatalf("expected %v, got %v", want, s.list)
	}
}

// TestInsightsNameIsProjectSlug pins which organizations may build a project
// slug from an insights project name. For a GitHub App or GitLab
// organization the slug ends in the project ID, so a name would address a
// project that does not exist.
//
// Synthetic: VCS types from the organization schema of CircleCI's OpenAPI
// document (github, bitbucket, circleci); no target showed this.
func TestInsightsNameIsProjectSlug(t *testing.T) {
	cases := []struct {
		vcsType string
		want    bool
	}{
		{"github", true},
		{"bitbucket", true},
		{"gh", true},
		{"bb", true},
		{"circleci", false},
		{"", false},
		{"gitlab", false},
	}
	for _, tc := range cases {
		t.Run(tc.vcsType, func(t *testing.T) {
			if got := insightsNameIsProjectSlug(tc.vcsType); got != tc.want {
				t.Fatalf("insightsNameIsProjectSlug(%q): expected %v, got %v", tc.vcsType, tc.want, got)
			}
		})
	}
}
