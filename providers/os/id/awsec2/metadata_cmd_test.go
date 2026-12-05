// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package awsec2

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/detector"
)

func TestEC2RoleProviderInstanceIdentityUnix(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/instance-identity_document_linux.toml"))
	require.NoError(t, err)
	platform, ok := detector.DetectOS(conn)
	require.True(t, ok)

	metadata := NewCommandInstanceMetadata(conn, platform, nil)
	ident, err := metadata.Identify()

	assert.Nil(t, err)
	assert.Equal(t, "ec2-name", ident.InstanceName)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/aws/ec2/v1/accounts/123456789012/regions/us-west-2/instances/i-1234567890abcdef0", ident.InstanceID)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/aws/accounts/123456789012", ident.AccountID)
}

func TestEC2RoleProviderInstanceIdentityUnixNoName(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/instance-identity_document_linux_no_tags.toml"))
	require.NoError(t, err)
	platform, ok := detector.DetectOS(conn)
	require.True(t, ok)

	metadata := NewCommandInstanceMetadata(conn, platform, nil)
	ident, err := metadata.Identify()

	assert.Nil(t, err)
	assert.Equal(t, "i-1234567890abcdef0", ident.InstanceName)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/aws/ec2/v1/accounts/123456789012/regions/us-west-2/instances/i-1234567890abcdef0", ident.InstanceID)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/aws/accounts/123456789012", ident.AccountID)
}

func TestEC2RoleProviderInstanceIdentityWindows(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/instance-identity_document_windows.toml"))
	require.NoError(t, err)
	platform, ok := detector.DetectOS(conn)
	require.True(t, ok)

	metadata := NewCommandInstanceMetadata(conn, platform, nil)
	ident, err := metadata.Identify()

	assert.Nil(t, err)
	assert.Equal(t, "ec2-name-windows", ident.InstanceName)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/aws/ec2/v1/accounts/123456789012/regions/us-east-1/instances/i-1234567890abcdef0", ident.InstanceID)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/aws/accounts/123456789012", ident.AccountID)
}

func TestEC2RoleProviderInstanceIdentityWindowsNoName(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/instance-identity_document_windows_no_tags.toml"))
	require.NoError(t, err)
	platform, ok := detector.DetectOS(conn)
	require.True(t, ok)

	metadata := NewCommandInstanceMetadata(conn, platform, nil)
	ident, err := metadata.Identify()

	assert.Nil(t, err)
	assert.Equal(t, "i-1234567890abcdef0", ident.InstanceName)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/aws/ec2/v1/accounts/123456789012/regions/us-east-1/instances/i-1234567890abcdef0", ident.InstanceID)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/aws/accounts/123456789012", ident.AccountID)
}

func TestEC2InstanceIdentityAlpineWithoutCurl(t *testing.T) {
	// Measured: Alpine 3.21 on EC2 has no curl, so IMDS is read through nc.
	// Without the fallback, curl's "not found" left stdout empty and the
	// identity document failed to decode with EOF.
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/instance-identity_document_alpine_nc.toml"))
	require.NoError(t, err)
	platform, ok := detector.DetectOS(conn)
	require.True(t, ok)
	require.Equal(t, "alpine", platform.Name)

	metadata := NewCommandInstanceMetadata(conn, platform, nil)
	ident, err := metadata.Identify()
	require.NoError(t, err)
	assert.Equal(t, "i-1234567890abcdef0", ident.InstanceName)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/aws/ec2/v1/accounts/123456789012/regions/us-west-2/instances/i-1234567890abcdef0", ident.InstanceID)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/aws/accounts/123456789012", ident.AccountID)
}

func TestEC2InstanceIdentityCurlFails(t *testing.T) {
	// Synthetic: a failed curl must surface its own error, not a JSON EOF.
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/instance-identity_document_linux_curl_fails.toml"))
	require.NoError(t, err)
	platform, ok := detector.DetectOS(conn)
	require.True(t, ok)

	metadata := NewCommandInstanceMetadata(conn, platform, nil)
	_, err = metadata.Identify()
	require.Error(t, err)
	assert.ErrorContains(t, err, "exit status 28")
	assert.ErrorContains(t, err, "curl: (28) Connection timed out")
}
