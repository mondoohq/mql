// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	aci "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/containerinstance/armcontainerinstance/v4"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
)

// aciInitContainerSpecs converts init containers to the shape of a regular
// container, of which they support a subset.
func aciInitContainerSpecs(specs []*aci.InitContainerDefinition) []*aci.Container {
	res := []*aci.Container{}
	for _, ic := range specs {
		if ic == nil || ic.Properties == nil {
			continue
		}
		c := &aci.Container{
			Name: ic.Name,
			Properties: &aci.ContainerProperties{
				Image:                ic.Properties.Image,
				Command:              ic.Properties.Command,
				EnvironmentVariables: ic.Properties.EnvironmentVariables,
				VolumeMounts:         ic.Properties.VolumeMounts,
				SecurityContext:      ic.Properties.SecurityContext,
			},
		}
		res = append(res, c)
	}
	return res
}

func (a *mqlAzureSubscriptionContainerInstanceServiceContainerGroup) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func (a *mqlAzureSubscriptionContainerInstanceServiceContainerGroup) profile() (*mqlAzureSubscriptionContainerInstanceServiceContainerGroupProfile, error) {
	return aciProfileByID(a.MqlRuntime, a.cacheProfileID, &a.Profile)
}

// aciProfileByID resolves a container group profile from the subscription's
// list. An empty ID sets field to null.
func aciProfileByID(runtime *plugin.Runtime, id string, field *plugin.TValue[*mqlAzureSubscriptionContainerInstanceServiceContainerGroupProfile]) (*mqlAzureSubscriptionContainerInstanceServiceContainerGroupProfile, error) {
	if id == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	_, res, err := initFromServiceList(runtime, map[string]*llx.RawData{"id": llx.StringData(id)},
		ResourceAzureSubscriptionContainerInstanceService, (*mqlAzureSubscriptionContainerInstanceService).GetContainerGroupProfiles, ResourceAzureSubscriptionContainerInstanceServiceContainerGroupProfile)
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionContainerInstanceServiceContainerGroupProfile), nil
}

type mqlAzureSubscriptionContainerInstanceServiceContainerGroupIdentityAccessRuleInternal struct {
	cacheIdentityID string
}

func (a *mqlAzureSubscriptionContainerInstanceServiceContainerGroupIdentityAccessRule) managedIdentity() (*mqlAzureSubscriptionManagedIdentity, error) {
	return userAssignedIdentityRef(a.MqlRuntime, a.cacheIdentityID, &a.ManagedIdentity)
}

func aciIdentityAccessRulesToMql(runtime *plugin.Runtime, groupID string, acls []*aci.IdentityAccessControl) ([]any, error) {
	res := []any{}
	for i, acl := range acls {
		if acl == nil {
			continue
		}
		r, err := CreateResource(runtime, ResourceAzureSubscriptionContainerInstanceServiceContainerGroupIdentityAccessRule, map[string]*llx.RawData{
			"__id":      llx.StringData(fmt.Sprintf("%s/identityAccessRules/%d", groupID, i)),
			"principal": llx.StringDataPtr(acl.Identity),
			"access":    llx.StringDataPtr(stringEnumPtr(acl.Access)),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlAzureSubscriptionContainerInstanceServiceContainerGroupIdentityAccessRule).cacheIdentityID = convert.ToValue(acl.Identity)
		res = append(res, r)
	}
	return res, nil
}

type mqlAzureSubscriptionContainerInstanceServiceContainerGroupSecretReferenceInternal struct {
	cacheIdentityID string
	cacheSecretURI  string
}

func (a *mqlAzureSubscriptionContainerInstanceServiceContainerGroupSecretReference) managedIdentity() (*mqlAzureSubscriptionManagedIdentity, error) {
	return userAssignedIdentityRef(a.MqlRuntime, a.cacheIdentityID, &a.ManagedIdentity)
}

func (a *mqlAzureSubscriptionContainerInstanceServiceContainerGroupSecretReference) secret() (*mqlAzureSubscriptionKeyVaultServiceSecret, error) {
	if a.cacheSecretURI == "" {
		a.Secret.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newKeyVaultSecretResource(a.MqlRuntime, a.cacheSecretURI)
}

func aciSecretReferencesToMql(runtime *plugin.Runtime, groupID string, refs []*aci.SecretReference) ([]any, error) {
	res := []any{}
	for _, ref := range refs {
		if ref == nil {
			continue
		}
		r, err := CreateResource(runtime, ResourceAzureSubscriptionContainerInstanceServiceContainerGroupSecretReference, map[string]*llx.RawData{
			"__id": llx.StringData(subResourceCacheID(nil, groupID, "secretReferences", convert.ToValue(ref.Name))),
			"name": llx.StringDataPtr(ref.Name),
		})
		if err != nil {
			return nil, err
		}
		secret := r.(*mqlAzureSubscriptionContainerInstanceServiceContainerGroupSecretReference)
		secret.cacheIdentityID = convert.ToValue(ref.Identity)
		secret.cacheSecretURI = convert.ToValue(ref.SecretReferenceURI)
		res = append(res, secret)
	}
	return res, nil
}

func (a *mqlAzureSubscriptionContainerInstanceService) containerGroupProfiles() ([]any, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	client, err := aci.NewCGProfilesClient(a.SubscriptionId.Data, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	return listPagedWithPermission(a.MqlRuntime, &a.ContainerGroupProfiles, "container group profiles",
		"Microsoft.ContainerInstance/containerGroupProfiles/read",
		client.NewListBySubscriptionPager(nil),
		func(page aci.CGProfilesClientListBySubscriptionResponse) []*aci.ContainerGroupProfile {
			return page.Value
		},
		aciProfileToMql)
}

type mqlAzureSubscriptionContainerInstanceServiceContainerGroupProfileInternal struct {
	cacheSystemData       any
	cacheEncryptionKeyURI string
}

func (a *mqlAzureSubscriptionContainerInstanceServiceContainerGroupProfile) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionContainerInstanceServiceContainerGroupProfile) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func (a *mqlAzureSubscriptionContainerInstanceServiceContainerGroupProfile) encryptionKey() (*mqlAzureSubscriptionKeyVaultServiceKey, error) {
	return keyVaultKeyField(a.MqlRuntime, a.cacheEncryptionKeyURI, &a.EncryptionKey)
}

func aciProfileToMql(runtime *plugin.Runtime, profile *aci.ContainerGroupProfile) (plugin.Resource, error) {
	p := orZero(profile.Properties)
	id := convert.ToValue(profile.ID)
	containers, err := aciContainersToMQL(runtime, id, p.Containers, "containers")
	if err != nil {
		return nil, err
	}
	initContainers, err := aciContainersToMQL(runtime, id, aciInitContainerSpecs(p.InitContainers), "initContainers")
	if err != nil {
		return nil, err
	}
	credentials, err := convert.JsonToDictSlice(redactedImageRegistryCredentials(p.ImageRegistryCredentials))
	if err != nil {
		return nil, err
	}
	volumes, err := convert.JsonToDictSlice(redactedVolumes(p.Volumes))
	if err != nil {
		return nil, err
	}
	revisions := []any{}
	for _, r := range p.RegisteredRevisions {
		if r != nil {
			revisions = append(revisions, int64(*r))
		}
	}
	containerType := types.Resource(ResourceAzureSubscriptionContainerInstanceServiceContainerGroupContainer)
	res, err := CreateResource(runtime, ResourceAzureSubscriptionContainerInstanceServiceContainerGroupProfile, map[string]*llx.RawData{
		"id":                       llx.StringDataPtr(profile.ID),
		"name":                     llx.StringDataPtr(profile.Name),
		"location":                 llx.StringDataPtr(profile.Location),
		"tags":                     llx.MapData(convert.PtrMapStrToInterface(profile.Tags), types.String),
		"revision":                 llx.IntDataPtr(p.Revision),
		"registeredRevisions":      llx.ArrayData(revisions, types.Int),
		"osType":                   llx.StringDataPtr(stringEnumPtr(p.OSType)),
		"restartPolicy":            llx.StringDataPtr(stringEnumPtr(p.RestartPolicy)),
		"sku":                      llx.StringDataPtr(stringEnumPtr(p.SKU)),
		"priority":                 llx.StringDataPtr(stringEnumPtr(p.Priority)),
		"zones":                    llx.ArrayData(strPtrsToAny(profile.Zones), types.String),
		"ipAddressType":            llx.StringDataPtr(stringEnumPtr(orZero(p.IPAddress).Type)),
		"imageRegistryCredentials": llx.ArrayData(credentials, types.Dict),
		"volumes":                  llx.ArrayData(withLegacyAzureFileIdentityKey(volumes), types.Dict),
		"containers":               llx.ArrayData(containers, containerType),
		"initContainers":           llx.ArrayData(initContainers, containerType),
	})
	if err != nil {
		return nil, err
	}
	mqlProfile := res.(*mqlAzureSubscriptionContainerInstanceServiceContainerGroupProfile)
	encryption := orZero(p.EncryptionProperties)
	mqlProfile.cacheEncryptionKeyURI = keyVaultKeyURI(convert.ToValue(encryption.VaultBaseURL), convert.ToValue(encryption.KeyName), convert.ToValue(encryption.KeyVersion))
	mqlProfile.cacheSystemData, err = convert.JsonToDict(profile.SystemData)
	return mqlProfile, err
}

func (a *mqlAzureSubscriptionContainerInstanceService) nGroups() ([]any, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	client, err := aci.NewNGroupsClient(a.SubscriptionId.Data, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	return listPagedWithPermission(a.MqlRuntime, &a.NGroups, "NGroups",
		"Microsoft.ContainerInstance/ngroups/read",
		client.NewListPager(nil),
		func(page aci.NGroupsClientListResponse) []*aci.NGroup { return page.Value },
		aciNGroupToMql)
}

type mqlAzureSubscriptionContainerInstanceServiceNGroupInternal struct {
	cacheSystemData any
}

func (a *mqlAzureSubscriptionContainerInstanceServiceNGroup) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionContainerInstanceServiceNGroup) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func aciNGroupToMql(runtime *plugin.Runtime, g *aci.NGroup) (plugin.Resource, error) {
	p := orZero(g.Properties)
	elastic := orZero(p.ElasticProfile)
	rolling := orZero(orZero(p.UpdateProfile).RollingUpdateProfile)
	profiles := []any{}
	for i, stub := range p.ContainerGroupProfiles {
		if stub == nil {
			continue
		}
		r, err := CreateResource(runtime, ResourceAzureSubscriptionContainerInstanceServiceNGroupProfileUse, map[string]*llx.RawData{
			"__id":     llx.StringData(fmt.Sprintf("%s/profiles/%d", convert.ToValue(g.ID), i)),
			"revision": llx.IntDataPtr(stub.Revision),
		})
		if err != nil {
			return nil, err
		}
		use := r.(*mqlAzureSubscriptionContainerInstanceServiceNGroupProfileUse)
		use.cacheProfileID = convert.ToValue(orZero(stub.Resource).ID)
		use.cacheGatewayID = convert.ToValue(orZero(orZero(stub.NetworkProfile).ApplicationGateway).Resource)
		for _, subnet := range orZero(stub.ContainerGroupProperties).SubnetIDs {
			if subnet != nil && subnet.ID != nil {
				use.cacheSubnetIDs = append(use.cacheSubnetIDs, *subnet.ID)
			}
		}
		profiles = append(profiles, use)
	}
	args := map[string]*llx.RawData{
		"id":                       llx.StringDataPtr(g.ID),
		"name":                     llx.StringDataPtr(g.Name),
		"location":                 llx.StringDataPtr(g.Location),
		"tags":                     llx.MapData(convert.PtrMapStrToInterface(g.Tags), types.String),
		"provisioningState":        llx.StringDataPtr(stringEnumPtr(p.ProvisioningState)),
		"zones":                    llx.ArrayData(strPtrsToAny(g.Zones), types.String),
		"desiredCount":             llx.IntDataPtr(elastic.DesiredCount),
		"desiredCountMaintained":   llx.BoolDataPtr(elastic.MaintainDesiredCount),
		"containerGroupNamePrefix": llx.StringDataPtr(orZero(orZero(elastic.ContainerGroupNamingPolicy).GUIDNamingPolicy).Prefix),
		"faultDomainCount":         llx.IntDataPtr(orZero(p.PlacementProfile).FaultDomainCount),
		"updateMode":               llx.StringDataPtr(stringEnumPtr(orZero(p.UpdateProfile).UpdateMode)),
		"inPlaceUpdateEnabled":     llx.BoolDataPtr(rolling.InPlaceUpdate),
		"maxBatchPercent":          llx.IntDataPtr(rolling.MaxBatchPercent),
		"maxUnhealthyPercent":      llx.IntDataPtr(rolling.MaxUnhealthyPercent),
		"pauseBetweenBatches":      llx.StringDataPtr(rolling.PauseTimeBetweenBatches),
		"profiles":                 llx.ArrayData(profiles, types.Resource(ResourceAzureSubscriptionContainerInstanceServiceNGroupProfileUse)),
	}
	ident := orZero(g.Identity)
	if err := setResourceIdentity(runtime, args, sortedUserAssignedIdentityIDs(ident.UserAssignedIdentities),
		identityType(ident.Type), identityPrincipalId(ident.PrincipalID), identityTenantId(ident.TenantID)); err != nil {
		return nil, err
	}
	res, err := CreateResource(runtime, ResourceAzureSubscriptionContainerInstanceServiceNGroup, args)
	if err != nil {
		return nil, err
	}
	group := res.(*mqlAzureSubscriptionContainerInstanceServiceNGroup)
	group.cacheSystemData, err = convert.JsonToDict(g.SystemData)
	return group, err
}

type mqlAzureSubscriptionContainerInstanceServiceNGroupProfileUseInternal struct {
	cacheProfileID string
	cacheGatewayID string
	cacheSubnetIDs []string
}

func (a *mqlAzureSubscriptionContainerInstanceServiceNGroupProfileUse) profile() (*mqlAzureSubscriptionContainerInstanceServiceContainerGroupProfile, error) {
	return aciProfileByID(a.MqlRuntime, a.cacheProfileID, &a.Profile)
}

func (a *mqlAzureSubscriptionContainerInstanceServiceNGroupProfileUse) subnets() ([]any, error) {
	return azureResourceRefsByID(a.MqlRuntime, ResourceAzureSubscriptionNetworkServiceSubnet, a.cacheSubnetIDs)
}

func (a *mqlAzureSubscriptionContainerInstanceServiceNGroupProfileUse) applicationGateway() (*mqlAzureSubscriptionNetworkServiceApplicationGateway, error) {
	if a.cacheGatewayID == "" {
		a.ApplicationGateway.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAzureSubscriptionNetworkServiceApplicationGateway, map[string]*llx.RawData{"id": llx.StringData(a.cacheGatewayID)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionNetworkServiceApplicationGateway), nil
}

func (a *mqlAzureSubscriptionContainerInstanceService) sandboxGroups() ([]any, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	client, err := aci.NewSandboxGroupsClient(a.SubscriptionId.Data, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	return listPagedWithPermission(a.MqlRuntime, &a.SandboxGroups, "sandbox groups",
		"Microsoft.ContainerInstance/sandboxGroups/read",
		client.NewListBySubscriptionPager(nil),
		func(page aci.SandboxGroupsClientListBySubscriptionResponse) []*aci.SandboxGroup { return page.Value },
		aciSandboxGroupToMql)
}

type mqlAzureSubscriptionContainerInstanceServiceSandboxGroupInternal struct {
	cacheSystemData        any
	cacheSubnetIDs         []string
	cacheManagementGroupID string
}

func (a *mqlAzureSubscriptionContainerInstanceServiceSandboxGroup) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionContainerInstanceServiceSandboxGroup) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func (a *mqlAzureSubscriptionContainerInstanceServiceSandboxGroup) subnets() ([]any, error) {
	return azureResourceRefsByID(a.MqlRuntime, ResourceAzureSubscriptionNetworkServiceSubnet, a.cacheSubnetIDs)
}

func (a *mqlAzureSubscriptionContainerInstanceServiceSandboxGroup) managementResourceGroup() (*mqlAzureSubscriptionResourcegroup, error) {
	return resourceGroupOf(a.MqlRuntime, a.cacheManagementGroupID, &a.ManagementResourceGroup)
}

func aciSandboxGroupToMql(runtime *plugin.Runtime, g *aci.SandboxGroup) (plugin.Resource, error) {
	p := orZero(g.Properties)
	args := map[string]*llx.RawData{
		"id":                llx.StringDataPtr(g.ID),
		"name":              llx.StringDataPtr(g.Name),
		"location":          llx.StringDataPtr(g.Location),
		"tags":              llx.MapData(convert.PtrMapStrToInterface(g.Tags), types.String),
		"provisioningState": llx.StringDataPtr(stringEnumPtr(p.ProvisioningState)),
	}
	ident := orZero(g.Identity)
	if err := setResourceIdentity(runtime, args, sortedUserAssignedIdentityIDs(ident.UserAssignedIdentities),
		identityType(ident.Type), identityPrincipalId(ident.PrincipalID), identityTenantId(ident.TenantID)); err != nil {
		return nil, err
	}
	res, err := CreateResource(runtime, ResourceAzureSubscriptionContainerInstanceServiceSandboxGroup, args)
	if err != nil {
		return nil, err
	}
	group := res.(*mqlAzureSubscriptionContainerInstanceServiceSandboxGroup)
	group.cacheManagementGroupID = convert.ToValue(p.ManagementResourceGroupID)
	for _, subnet := range orZero(p.NetworkProfile).Subnets {
		if subnet != nil && subnet.ID != nil {
			group.cacheSubnetIDs = append(group.cacheSubnetIDs, *subnet.ID)
		}
	}
	group.cacheSystemData, err = convert.JsonToDict(g.SystemData)
	return group, err
}
