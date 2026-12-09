// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package platforms

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadsOf_Names(t *testing.T) {
	tests := []struct {
		name string
		mql  string
		want []string
	}{
		{"double quotes", `asset.platform == "tailscale-org"`, []string{"tailscale-org"}},
		{"single quotes", `asset.platform == 'windows'`, []string{"windows"}},
		{"not equal", `asset.platform != "cos"`, []string{"cos"}},
		{"string on the left", `"aws" == asset.platform`, []string{"aws"}},
		{"or chain", `asset.platform == "okta" || asset.platform == "okta-org"`, []string{"okta", "okta-org"}},
		{"and with another field", `asset.platform == "ubuntu" && asset.version == "24.04"`, []string{"ubuntu"}},
		{"lines", "asset.platform == \"redhat\"\nasset.version == /^7\\./\nasset.kind != \"container-image\"", []string{"redhat"}},
		{"parentheses", `asset.kind == "baremetal" && (asset.platform == "debian" || asset.platform == "ubuntu")`, []string{"debian", "ubuntu"}},
		{"argument of a call", `packages.where(asset.platform == "sles").length > 0`, []string{"sles"}},
		{"block of another resource", `users { asset.platform == "macos" }`, []string{"macos"}},
		{"case of a switch", `switch { case asset.platform == "photon": true; default: false; }`, []string{"photon"}},
		{"comment", "# asset.platform == \"ignored\"\nasset.platform == \"k8s-pod\"", []string{"k8s-pod"}},
		{"same name two times", `asset.platform == "aws" || asset.platform == "aws"`, []string{"aws"}},
		{"no platform", `asset.kind == "api"`, nil},
		{"another field with the same prefix", `asset.platformMetadata["k"] == "aks"`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reads, err := ReadsOf(tt.mql)
			require.NoError(t, err)
			assert.Equal(t, Reads{Names: tt.want}, reads)
		})
	}
}

func TestReadsOf_Families(t *testing.T) {
	tests := []struct {
		name string
		mql  string
		want []string
	}{
		{"double quotes", `asset.family.contains("linux")`, []string{"linux"}},
		{"single quotes", `asset.family.contains('unix')`, []string{"unix"}},
		{"or chain", `asset.family.contains("redhat") || asset.family.contains("debian")`, []string{"debian", "redhat"}},
		{"compared with false", `asset.family.contains("windows") == false`, []string{"windows"}},
		{"parentheses", `asset.kind == "api" && (asset.family.contains("google") || asset.family.contains("aws"))`, []string{"aws", "google"}},
		{"argument of a call", `packages.where(asset.family.contains("suse")).length > 0`, []string{"suse"}},
		{"same family two times", `asset.family.contains("k8s") && asset.family.contains("k8s")`, []string{"k8s"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reads, err := ReadsOf(tt.mql)
			require.NoError(t, err)
			assert.Equal(t, Reads{Families: tt.want}, reads)
		})
	}
}

func TestReadsOf_Unchecked(t *testing.T) {
	tests := []struct {
		name string
		mql  string
	}{
		{"regular expression", `asset.platform == /^(sles|opensuse)/`},
		{"contains", `asset.platform.contains("windows")`},
		{"concatenation", `asset.platform + " " + asset.version == "debian 12"`},
		{"list", `["debian", "ubuntu"].contains(asset.platform)`},
		{"property", `asset.platform == props.platform`},
		{"variable", "p = asset.platform\np == \"debian\""},
		{"block on asset", `asset { platform == "debian" }`},
		{"family with a regular expression", `asset.family.contains(/redhat|debian/)`},
		{"family with a condition", `asset.family.contains(_ == "linux")`},
		{"family compared with a list", `asset.family == ["linux", "unix"]`},
		{"family with another call", `asset.family.containsOnly(["linux"])`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reads, err := ReadsOf(tt.mql)
			require.NoError(t, err)
			assert.Equal(t, Reads{Unchecked: 1}, reads)
		})
	}
}

func TestReadsOf_NamesAndUnchecked(t *testing.T) {
	reads, err := ReadsOf(`asset.platform == "debian" || asset.platform == /^(sles|opensuse)/`)
	require.NoError(t, err)
	assert.Equal(t, Reads{Names: []string{"debian"}, Unchecked: 1}, reads)
}

func TestReadsOf_NamesAndFamilies(t *testing.T) {
	reads, err := ReadsOf(`asset.family.contains("linux") && asset.platform != "cos"`)
	require.NoError(t, err)
	assert.Equal(t, Reads{Names: []string{"cos"}, Families: []string{"linux"}}, reads)
}

func TestReadsOf_InvalidMQL(t *testing.T) {
	_, err := ReadsOf(`asset.platform == "debian" ||`)
	assert.Error(t, err)
}
