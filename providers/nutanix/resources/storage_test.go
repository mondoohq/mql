// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	clustermgmtconfig "github.com/nutanix/ntnx-api-golang-clients/clustermgmt-go-client/v4/models/clustermgmt/v4/config"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: the v4 API marks isEncrypted and isSoftwareEncryptionEnabled
// optional; no target showed a container without them. An absent value must
// read as null, not as false, which would claim the container is unencrypted.
func TestNewMqlStorageContainerAbsentEncryptionIsNull(t *testing.T) {
	container, err := newMqlStorageContainer(newTestRuntime(), &clustermgmtconfig.StorageContainer{
		ExtId: new("container-enc-absent"),
		Name:  new("default"),
	})
	if err != nil {
		t.Fatalf("newMqlStorageContainer returned error: %v", err)
	}
	assertNullState(t, "storage.container.isEncrypted", container.IsEncrypted.State)
	assertNullState(t, "storage.container.isSoftwareEncryptionEnabled", container.IsSoftwareEncryptionEnabled.State)
}

// Synthetic: reported values pass through, including an explicit false.
func TestNewMqlStorageContainerEncryptionValues(t *testing.T) {
	container, err := newMqlStorageContainer(newTestRuntime(), &clustermgmtconfig.StorageContainer{
		ExtId:                       new("container-enc-set"),
		Name:                        new("encrypted"),
		IsEncrypted:                 new(true),
		IsSoftwareEncryptionEnabled: new(false),
	})
	if err != nil {
		t.Fatalf("newMqlStorageContainer returned error: %v", err)
	}
	if container.IsEncrypted.State != plugin.StateIsSet || !container.IsEncrypted.Data {
		t.Errorf("isEncrypted = %v (state %v), want true", container.IsEncrypted.Data, container.IsEncrypted.State)
	}
	if container.IsSoftwareEncryptionEnabled.State != plugin.StateIsSet || container.IsSoftwareEncryptionEnabled.Data {
		t.Errorf("isSoftwareEncryptionEnabled = %v (state %v), want false", container.IsSoftwareEncryptionEnabled.Data, container.IsSoftwareEncryptionEnabled.State)
	}
}
