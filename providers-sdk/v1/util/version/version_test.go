// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/mod/modfile"
)

func TestCommitTitle_ShortListsProviders(t *testing.T) {
	confs := updateConfs{
		{name: "aws", version: "13.53.1"},
		{name: "azure", version: "13.34.1"},
	}
	got := confs.commitTitle()
	want := "🎉 aws-13.53.1, azure-13.34.1"
	if got != want {
		t.Fatalf("commitTitle() = %q, want %q", got, want)
	}
}

func TestCommitTitle_LongFallsBackToCount(t *testing.T) {
	// Build enough providers that the enumerated title exceeds GitHub's limit.
	var confs updateConfs
	for i := range 72 {
		confs = append(confs, &providerConf{
			name:    fmt.Sprintf("provider%02d", i),
			version: "13.0.1",
		})
	}

	got := confs.commitTitle()
	if utf8.RuneCountInString(got) > maxTitleLen {
		t.Fatalf("commitTitle() length = %d chars, exceeds limit of %d: %q",
			utf8.RuneCountInString(got), maxTitleLen, got)
	}
	want := "🎉 Release 72 providers"
	if got != want {
		t.Fatalf("commitTitle() = %q, want %q", got, want)
	}
}

const testConfig = `var Config = plugin.Provider{
	Name:    "os",
	ID:      "go.mondoo.com/mql/providers/os",
	Version: "14.9.0",
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
		{ID: "go.mondoo.com/mql/providers/network", Name: "network", MinVersion: "13.0.0"},
	},
}`

func TestGetVersion_IgnoresMinVersion(t *testing.T) {
	// MinVersion listed before Version must not be picked up either.
	content := `Requires: []plugin.ProviderDep{{Name: "core", MinVersion: "13.0.0"}},
	Version: "14.9.0",`
	if got := getVersion(content); got != "14.9.0" {
		t.Fatalf("getVersion() = %q, want %q", got, "14.9.0")
	}
}

func TestSetVersion_KeepsMinVersion(t *testing.T) {
	got := setVersion(testConfig, "14.9.1")
	want := strings.Replace(testConfig, `Version: "14.9.0"`, `Version: "14.9.1"`, 1)
	if got != want {
		t.Fatalf("setVersion() =\n%s\nwant\n%s", got, want)
	}
	if n := strings.Count(got, `MinVersion: "13.0.0"`); n != 2 {
		t.Fatalf("setVersion() changed dependency MinVersions, %d of 2 left:\n%s", n, got)
	}
}

func parseRequires(t *testing.T, gomod string) []*modfile.Require {
	t.Helper()
	f, err := modfile.Parse("go.mod", []byte(gomod), nil)
	require.NoError(t, err)
	return f.Require
}

func TestPinnedVersion(t *testing.T) {
	// The first two shapes are copied from providers/nutanix/go.mod and the
	// root go.mod; the rest are synthetic edge cases.
	reqs := parseRequires(t, `module example.com/m

go 1.27

require (
	// pin v4.0.2
	github.com/nutanix/ntnx-api-golang-clients/clustermgmt-go-client/v4 v4.0.2
	github.com/hashicorp/go-plugin v1.8.1 // pinned past v1.8.0 for a fix
	// pinned because of a bug
	example.com/prose v1.2.0
	// pin latest
	example.com/notaversion v1.0.0
	// pin v6.3.0
	sigs.k8s.io/structured-merge-diff/v6 v6.4.0 // indirect
	example.com/unpinned v1.0.0
)
`)
	want := map[string]string{
		"github.com/nutanix/ntnx-api-golang-clients/clustermgmt-go-client/v4": "v4.0.2",
		// A pin on an indirect requirement counts: a transitive module that
		// breaks the build is held back the same way.
		"sigs.k8s.io/structured-merge-diff/v6": "v6.3.0",
	}
	got := map[string]string{}
	for _, r := range reqs {
		if v, ok := pinnedVersion(r); ok {
			got[r.Mod.Path] = v
		}
	}
	// A suffix comment, a "pinned ..." sentence and a non-version are not pins.
	assert.Equal(t, want, got)
}

func TestDowngrades(t *testing.T) {
	// Synthetic: the shape of a pin that holds a module below its earlier
	// version, next to a real downgrade from update ordering.
	reqs := parseRequires(t, `module example.com/m

go 1.27

require (
	example.com/pinned v1.0.0
	example.com/lowered v1.1.0
	example.com/raised v1.5.0
	example.com/new v0.1.0
)
`)
	before := map[string]string{
		"example.com/pinned":  "v1.3.0",
		"example.com/lowered": "v1.2.0",
		"example.com/raised":  "v1.4.0",
	}
	pins := map[string]string{"example.com/pinned": "v1.0.0"}

	assert.Equal(t, []downgrade{{path: "example.com/lowered", before: "v1.2.0", after: "v1.1.0"}},
		downgrades(reqs, before, pins))
	// Without the pin, the pinned module counts as a downgrade too.
	assert.Len(t, downgrades(reqs, before, nil), 2)
}
