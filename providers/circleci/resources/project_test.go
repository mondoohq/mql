// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/circleci/connection"
)

// projectWithSettings builds a project whose settings are already memoized,
// so the accessors read them without a connection.
func projectWithSettings(t *testing.T, payload string) *mqlCircleciProject {
	t.Helper()
	var rec connection.ProjectSettings
	if err := json.Unmarshal([]byte(payload), &rec); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	p := &mqlCircleciProject{}
	p.settings = &rec.Advanced
	p.settingsDone.Store(true)
	return p
}

// Synthetic: payloads written from the project_settings schema of
// https://circleci.com/api/v2/openapi.json; no target was read.
func TestPrOnlyBranchOverrides(t *testing.T) {
	t.Run("configured", func(t *testing.T) {
		p := projectWithSettings(t, `{"advanced":{"pr_only_branch_overrides":["main","release/*"]}}`)
		got, err := p.prOnlyBranchOverrides()
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 || got[0] != "main" || got[1] != "release/*" {
			t.Fatalf("expected [main release/*], got %v", got)
		}
		if p.PrOnlyBranchOverrides.State&plugin.StateIsNull != 0 {
			t.Fatal("configured overrides must not read as null")
		}
	})

	t.Run("explicitly empty", func(t *testing.T) {
		p := projectWithSettings(t, `{"advanced":{"pr_only_branch_overrides":[]}}`)
		got, err := p.prOnlyBranchOverrides()
		if err != nil {
			t.Fatal(err)
		}
		if got == nil || len(got) != 0 {
			t.Fatalf("expected an empty list, got %#v", got)
		}
		if p.PrOnlyBranchOverrides.State&plugin.StateIsNull != 0 {
			t.Fatal("an explicit empty list states that no overrides exist and must not read as null")
		}
	})

	t.Run("omitted", func(t *testing.T) {
		p := projectWithSettings(t, `{"advanced":{"build_prs_only":true}}`)
		got, err := p.prOnlyBranchOverrides()
		if err != nil {
			t.Fatal(err)
		}
		if got != nil {
			t.Fatalf("expected nil, got %v", got)
		}
		if p.PrOnlyBranchOverrides.State&plugin.StateIsNull == 0 {
			t.Fatal("omitted overrides must read as null, not as an empty list")
		}
	})
}
