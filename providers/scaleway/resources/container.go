// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	container "github.com/scaleway/scaleway-sdk-go/api/container/v1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

type mqlScalewayContainerNamespaceInternal struct {
	cacheProjectID string
}

func (r *mqlScaleway) containerNamespaces() ([]any, error) {
	c := conn(r.MqlRuntime)
	api := container.NewAPI(c.Client())
	orgID := c.OrganizationID()
	namespaces, err := listAllRegions(r.MqlRuntime, api.Regions(), permContainersReadOnly, func(region scw.Region) ([]*container.Namespace, error) {
		resp, err := api.ListNamespaces(&container.ListNamespacesRequest{Region: region, OrganizationID: &orgID}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Namespaces, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(namespaces))
	for _, n := range namespaces {
		if n == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.containerNamespace", containerNamespaceArgs(n))
		if err != nil {
			return nil, err
		}
		res.(*mqlScalewayContainerNamespace).cacheProjectID = n.ProjectID
		out = append(out, res)
	}
	return out, nil
}

// containerNamespaceArgs maps a namespace. The API returns secret variables
// with their values; only the names are kept.
func containerNamespaceArgs(n *container.Namespace) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                           llx.StringData("scaleway.containerNamespace/" + n.ID),
		"id":                             llx.StringData(n.ID),
		"name":                           llx.StringData(n.Name),
		"description":                    llx.StringData(n.Description),
		"status":                         llx.StringData(enumString(n.Status)),
		"region":                         llx.StringData(n.Region.String()),
		"tags":                           llx.ArrayData(tagsToAny(n.Tags), types.String),
		"createdAt":                      llx.TimeDataPtr(n.CreatedAt),
		"updatedAt":                      llx.TimeDataPtr(n.UpdatedAt),
		"environmentVariableNames":       llx.ArrayData(envNames(n.EnvironmentVariables), types.String),
		"secretEnvironmentVariableNames": llx.ArrayData(envNames(n.SecretEnvironmentVariables), types.String),
	}
}

func (r *mqlScalewayContainerNamespace) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayContainerNamespace) containers() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	all := rt.GetContainers()
	if all.Error != nil {
		return nil, all.Error
	}
	return filterList(all.Data, func(c *mqlScalewayContainer) bool { return c.cacheNamespaceID == r.Id.Data }), nil
}

type mqlScalewayContainerInternal struct {
	cacheNamespaceID      string
	cachePrivateNetworkID string
}

func (r *mqlScaleway) containers() ([]any, error) {
	c := conn(r.MqlRuntime)
	api := container.NewAPI(c.Client())
	orgID := c.OrganizationID()
	containers, err := listAllRegions(r.MqlRuntime, api.Regions(), permContainersReadOnly, func(region scw.Region) ([]*container.Container, error) {
		resp, err := api.ListContainers(&container.ListContainersRequest{Region: region, OrganizationID: &orgID}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Containers, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(containers))
	for _, ct := range containers {
		if ct == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.container", containerArgs(ct))
		if err != nil {
			return nil, err
		}
		res.(*mqlScalewayContainer).cacheNamespaceID = ct.NamespaceID
		res.(*mqlScalewayContainer).cachePrivateNetworkID = strPtr(ct.PrivateNetworkID)
		out = append(out, res)
	}
	return out, nil
}

// containerArgs maps a container. The API returns secret variables with
// their values; only the names are kept.
func containerArgs(ct *container.Container) map[string]*llx.RawData {
	privateEndpoint := llx.NilData
	if ct.PrivateEndpoint != nil && *ct.PrivateEndpoint != "" {
		privateEndpoint = llx.StringData(*ct.PrivateEndpoint)
	}
	return map[string]*llx.RawData{
		"__id":                           llx.StringData("scaleway.container/" + ct.ID),
		"id":                             llx.StringData(ct.ID),
		"name":                           llx.StringData(ct.Name),
		"description":                    llx.StringData(ct.Description),
		"status":                         llx.StringData(enumString(ct.Status)),
		"image":                          llx.StringData(ct.Image),
		"privacy":                        llx.StringData(enumString(ct.Privacy)),
		"httpsOnly":                      llx.BoolData(ct.HTTPSConnectionsOnly),
		"sandbox":                        llx.StringData(enumString(ct.Sandbox)),
		"protocol":                       llx.StringData(enumString(ct.Protocol)),
		"port":                           llx.IntData(int64(ct.Port)),
		"minScale":                       llx.IntData(int64(ct.MinScale)),
		"maxScale":                       llx.IntData(int64(ct.MaxScale)),
		"memoryLimitBytes":               llx.IntData(int64(ct.MemoryLimitBytes)),
		"cpuLimitMvcpu":                  llx.IntData(int64(ct.MvcpuLimit)),
		"localStorageLimitBytes":         llx.IntData(int64(ct.LocalStorageLimitBytes)),
		"timeoutSeconds":                 nullableDuration(ct.Timeout),
		"publicEndpoint":                 llx.StringData(ct.PublicEndpoint),
		"defaultPublicEndpointEnabled":   llx.BoolData(ct.DefaultPublicEndpointEnabled),
		"privateEndpoint":                privateEndpoint,
		"region":                         llx.StringData(ct.Region.String()),
		"tags":                           llx.ArrayData(tagsToAny(ct.Tags), types.String),
		"createdAt":                      llx.TimeDataPtr(ct.CreatedAt),
		"updatedAt":                      llx.TimeDataPtr(ct.UpdatedAt),
		"environmentVariableNames":       llx.ArrayData(envNames(ct.EnvironmentVariables), types.String),
		"secretEnvironmentVariableNames": llx.ArrayData(envNames(ct.SecretEnvironmentVariables), types.String),
	}
}

func (r *mqlScalewayContainer) namespace() (*mqlScalewayContainerNamespace, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	all := rt.GetContainerNamespaces()
	if all.Error != nil {
		return nil, all.Error
	}
	n, ok, err := lookupByID(r.MqlRuntime, all.Data, r.cacheNamespaceID, func(n *mqlScalewayContainerNamespace) string { return n.Id.Data })
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Namespace.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return n, nil
}

func (r *mqlScalewayContainer) privateNetwork() (*mqlScalewayVpcPrivateNetwork, error) {
	return setPrivateNetwork(r.MqlRuntime, &r.PrivateNetwork, r.cachePrivateNetworkID)
}
