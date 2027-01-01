// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	fsxtypes "github.com/aws/aws-sdk-go-v2/service/fsx/types"
	"github.com/stretchr/testify/assert"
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
