// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

func TestPlatformCatalog(t *testing.T) {
	require.NotEmpty(t, Platforms)
	for _, pi := range Platforms {
		require.NotEmpty(t, pi.Name)
		assert.Same(t, pi, PlatformByName(pi.Name), pi.Name)

		p := &inventory.Platform{}
		pi.Apply(p)
		assert.True(t, pi.Consistent(p), pi.Name)
		assert.Equal(t, pi.Title, p.Title, pi.Name)
	}
}

// The platform the provider stamps on an asset must come from the catalog, so
// a rename in one place cannot leave the other behind.
func TestControllerPlatformIsDeclared(t *testing.T) {
	p := NewJenkinsPlatform("2.580.3")

	require.NotNil(t, PlatformByName(p.Name))
	assert.Equal(t, "jenkins", p.Name)
	assert.Equal(t, "Jenkins", p.Title)
	assert.Equal(t, []string{"jenkins"}, p.Family)
	assert.Equal(t, "api", p.Kind)
	assert.Equal(t, "jenkins", p.Runtime)
	assert.Equal(t, "2.580.3", p.Version)
	assert.True(t, PlatformByName(p.Name).Consistent(p))
}

func TestPlatformByNameReportsAnUnknownName(t *testing.T) {
	assert.Nil(t, PlatformByName("not-a-platform"))
}

func TestPlatformID(t *testing.T) {
	const prefix = "//platformid.api.mondoo.app/runtime/jenkins/address/"
	tests := []struct {
		base string
		want string
	}{
		// Measured: the id of the controller scanned on 2026-12-16.
		{"http://127.0.0.1:18081", "127.0.0.1:18081"},

		// Synthetic: one controller is one asset, whichever scheme, case of
		// the host name or spelling of the default port reaches it.
		{"https://jenkins.example.com", "jenkins.example.com"},
		{"http://jenkins.example.com", "jenkins.example.com"},
		{"https://Jenkins.Example.COM:443", "jenkins.example.com"},
		{"http://jenkins.example.com:80", "jenkins.example.com"},
		// Synthetic: another port is another controller.
		{"http://jenkins.example.com:8080", "jenkins.example.com:8080"},
		{"https://jenkins.example.com:80", "jenkins.example.com:80"},
		// Synthetic: so is another context path, and its case counts.
		{"https://jenkins.example.com/ci", "jenkins.example.com/ci"},
		{"https://jenkins.example.com/CI", "jenkins.example.com/CI"},
		{"https://jenkins.example.com/team%20a", "jenkins.example.com/team%20a"},
		// Synthetic: an IPv6 address keeps its brackets.
		{"http://[::1]:8080", "[::1]:8080"},
	}
	for _, tc := range tests {
		assert.Equal(t, prefix+tc.want, PlatformID(tc.base), tc.base)
	}
}
