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
	p := NewJenkinsPlatform()

	require.NotNil(t, PlatformByName(p.Name))
	assert.Equal(t, "jenkins", p.Name)
	assert.Equal(t, "Jenkins", p.Title)
	assert.Equal(t, []string{"jenkins"}, p.Family)
	assert.Equal(t, "api", p.Kind)
	assert.Equal(t, "jenkins", p.Runtime)
	assert.True(t, PlatformByName(p.Name).Consistent(p))
}

func TestPlatformByNameReportsAnUnknownName(t *testing.T) {
	assert.Nil(t, PlatformByName("not-a-platform"))
}

func TestSplitBaseURL(t *testing.T) {
	base, user, password, err := SplitBaseURL("https://admin:s3cret@jenkins.example.com/ci/")
	require.NoError(t, err)
	assert.Equal(t, "https://jenkins.example.com/ci", base)
	assert.Equal(t, "admin", user)
	assert.Equal(t, "s3cret", password)

	base, user, password, err = SplitBaseURL("https://jenkins.example.com")
	require.NoError(t, err)
	assert.Equal(t, "https://jenkins.example.com", base)
	assert.Empty(t, user)
	assert.Empty(t, password)

	for _, bad := range []string{"jenkins.example.com", "://admin:s3cret@", "https://"} {
		_, _, _, err = SplitBaseURL(bad)
		require.Error(t, err, bad)
		assert.NotContains(t, err.Error(), "s3cret", "the error must not quote the URL")
	}
}
