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

// Synthetic: the v4 API marks the storage container flags optional; no target
// showed a container without them. An absent flag reads as null, not false.
func TestNewMqlStorageContainerAbsentFlagsAreNull(t *testing.T) {
	container, err := newMqlStorageContainer(newTestRuntime(), &clustermgmtconfig.StorageContainer{
		ExtId: new("container-flags-absent"),
		Name:  new("default"),
	})
	if err != nil {
		t.Fatalf("newMqlStorageContainer returned error: %v", err)
	}
	assertNullState(t, "storage.container.isCompressionEnabled", container.IsCompressionEnabled.State)
	assertNullState(t, "storage.container.isInlineEcEnabled", container.IsInlineEcEnabled.State)
	assertNullState(t, "storage.container.isNfsWhitelistInherited", container.IsNfsWhitelistInherited.State)
	assertNullState(t, "storage.container.isInternal", container.IsInternal.State)
	assertNullState(t, "storage.container.isMarkedForRemoval", container.IsMarkedForRemoval.State)
}

// Synthetic: reported flags pass through, including an explicit false.
func TestNewMqlStorageContainerFlagValues(t *testing.T) {
	container, err := newMqlStorageContainer(newTestRuntime(), &clustermgmtconfig.StorageContainer{
		ExtId:                   new("container-flags-set"),
		Name:                    new("default"),
		IsCompressionEnabled:    new(true),
		IsInlineEcEnabled:       new(false),
		IsNfsWhitelistInherited: new(true),
		IsInternal:              new(false),
		IsMarkedForRemoval:      new(false),
	})
	if err != nil {
		t.Fatalf("newMqlStorageContainer returned error: %v", err)
	}
	assertBoolValue(t, "storage.container.isCompressionEnabled", container.IsCompressionEnabled, true)
	assertBoolValue(t, "storage.container.isInlineEcEnabled", container.IsInlineEcEnabled, false)
	assertBoolValue(t, "storage.container.isNfsWhitelistInherited", container.IsNfsWhitelistInherited, true)
	assertBoolValue(t, "storage.container.isInternal", container.IsInternal, false)
	assertBoolValue(t, "storage.container.isMarkedForRemoval", container.IsMarkedForRemoval, false)
}
