// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	fsxtypes "github.com/aws/aws-sdk-go-v2/service/fsx/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/utils/syncx"
)

func TestFsxDeployment(t *testing.T) {
	for _, tc := range []struct {
		name       string
		fs         fsxtypes.FileSystem
		deployment any
		backups    any
		volumes    any
	}{
		// Synthetic: one file system per type; no target showed this.
		{"windows", fsxtypes.FileSystem{WindowsConfiguration: &fsxtypes.WindowsFileSystemConfiguration{
			DeploymentType: fsxtypes.WindowsDeploymentTypeMultiAz1, CopyTagsToBackups: aws.Bool(true),
		}}, "MULTI_AZ_1", true, nil},
		{"lustre", fsxtypes.FileSystem{LustreConfiguration: &fsxtypes.LustreFileSystemConfiguration{
			DeploymentType: fsxtypes.LustreDeploymentTypePersistent2, CopyTagsToBackups: aws.Bool(false),
		}}, "PERSISTENT_2", false, nil},
		{"ontap", fsxtypes.FileSystem{OntapConfiguration: &fsxtypes.OntapFileSystemConfiguration{
			DeploymentType: fsxtypes.OntapDeploymentTypeSingleAz1,
		}}, "SINGLE_AZ_1", nil, nil},
		{"openzfs", fsxtypes.FileSystem{OpenZFSConfiguration: &fsxtypes.OpenZFSFileSystemConfiguration{
			DeploymentType: fsxtypes.OpenZFSDeploymentTypeSingleAz2, CopyTagsToBackups: aws.Bool(true), CopyTagsToVolumes: aws.Bool(false),
		}}, "SINGLE_AZ_2", true, false},
		// Measured: an OpenZFS file system with copied tags, eu-west-3, 2026-12-29.
		{"openzfs in one zone", fsxtypes.FileSystem{OpenZFSConfiguration: &fsxtypes.OpenZFSFileSystemConfiguration{
			DeploymentType: fsxtypes.OpenZFSDeploymentTypeSingleAz1, CopyTagsToBackups: aws.Bool(true), CopyTagsToVolumes: aws.Bool(true),
		}}, "SINGLE_AZ_1", true, true},
		{"no configuration", fsxtypes.FileSystem{}, nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deployment, backups, volumes := fsxDeployment(tc.fs)
			assert.Equal(t, tc.deployment, deployment.Value)
			assert.Equal(t, tc.backups, backups.Value)
			assert.Equal(t, tc.volumes, volumes.Value)
		})
	}
}

func TestFsxFilesystemInitResolvesTheScannedAsset(t *testing.T) {
	// Synthetic: the connection cannot make a call, so the init has to answer
	// from the resource the lister cached under the ARN of the asset.
	const assetArn = "arn:aws:fsx:us-east-1:123456789012:file-system/fs-0123456789abcdef0"
	runtime := testAwsIdentifierRuntime(connection.PlatformFsxFilesystem, "asset", []string{assetArn})
	runtime.Resources = &syncx.Map[plugin.Resource]{}
	listed, err := CreateResource(runtime, ResourceAwsFsxFilesystem, map[string]*llx.RawData{"__id": llx.StringData(assetArn), "arn": llx.StringData(assetArn)})
	require.NoError(t, err)

	_, got, err := initAwsFsxFilesystem(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Same(t, listed, got)

	// An asset of another platform does not lend its ARN.
	other := testAwsIdentifierRuntime(connection.PlatformAccount, "asset", []string{assetArn})
	_, _, err = initAwsFsxFilesystem(other, map[string]*llx.RawData{})
	assert.ErrorContains(t, err, "required to fetch")
}
