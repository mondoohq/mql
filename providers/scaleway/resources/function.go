// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"

	function "github.com/scaleway/scaleway-sdk-go/api/function/v1beta1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

type mqlScalewayFunctionNamespaceInternal struct {
	cacheProjectID           string
	cacheRegistryNamespaceID string
}

func (r *mqlScaleway) functionNamespaces() ([]any, error) {
	c := conn(r.MqlRuntime)
	api := function.NewAPI(c.Client())
	orgID := c.OrganizationID()
	namespaces, err := listAllRegions(r.MqlRuntime, api.Regions(), permFunctionsReadOnly, func(region scw.Region) ([]*function.Namespace, error) {
		resp, err := api.ListNamespaces(&function.ListNamespacesRequest{Region: region, OrganizationID: &orgID}, scw.WithAllPages())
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
		res, err := CreateResource(r.MqlRuntime, "scaleway.functionNamespace", functionNamespaceArgs(n))
		if err != nil {
			return nil, err
		}
		ns := res.(*mqlScalewayFunctionNamespace)
		ns.cacheProjectID = n.ProjectID
		ns.cacheRegistryNamespaceID = n.RegistryNamespaceID
		out = append(out, res)
	}
	return out, nil
}

func functionNamespaceArgs(n *function.Namespace) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                           llx.StringData("scaleway.functionNamespace/" + n.ID),
		"id":                             llx.StringData(n.ID),
		"name":                           llx.StringData(n.Name),
		"description":                    llx.StringData(strPtr(n.Description)),
		"status":                         llx.StringData(enumString(n.Status)),
		"region":                         llx.StringData(n.Region.String()),
		"tags":                           llx.ArrayData(tagsToAny(n.Tags), types.String),
		"createdAt":                      llx.TimeDataPtr(n.CreatedAt),
		"updatedAt":                      llx.TimeDataPtr(n.UpdatedAt),
		"environmentVariableNames":       llx.ArrayData(envNames(n.EnvironmentVariables), types.String),
		"secretEnvironmentVariableNames": llx.ArrayData(hashedSecretNames(n.SecretEnvironmentVariables), types.String),
	}
}

// hashedSecretNames returns the sorted names of secret variables. The API
// sends a hash of each value, which is dropped as well.
func hashedSecretNames(vars []*function.SecretHashedValue) []any {
	names := make([]string, 0, len(vars))
	for _, v := range vars {
		if v != nil {
			names = append(names, v.Key)
		}
	}
	slices.Sort(names)
	return strsToAny(names)
}

func (r *mqlScalewayFunctionNamespace) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayFunctionNamespace) registryNamespace() (*mqlScalewayRegistryNamespace, error) {
	n, ok, err := registryNamespaceByID(r.MqlRuntime, r.cacheRegistryNamespaceID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.RegistryNamespace.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return n, nil
}

func (r *mqlScalewayFunctionNamespace) functions() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	all := rt.GetFunctions()
	if all.Error != nil {
		return nil, all.Error
	}
	return filterList(all.Data, func(f *mqlScalewayFunction) bool { return f.cacheNamespaceID == r.Id.Data }), nil
}

type mqlScalewayFunctionInternal struct {
	cacheNamespaceID      string
	cachePrivateNetworkID string
}

func (r *mqlScaleway) functions() ([]any, error) {
	c := conn(r.MqlRuntime)
	api := function.NewAPI(c.Client())
	orgID := c.OrganizationID()
	functions, err := listAllRegions(r.MqlRuntime, api.Regions(), permFunctionsReadOnly, func(region scw.Region) ([]*function.Function, error) {
		resp, err := api.ListFunctions(&function.ListFunctionsRequest{Region: region, OrganizationID: &orgID}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Functions, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(functions))
	for _, f := range functions {
		if f == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.function", functionArgs(f))
		if err != nil {
			return nil, err
		}
		fn := res.(*mqlScalewayFunction)
		fn.cacheNamespaceID = f.NamespaceID
		fn.cachePrivateNetworkID = strPtr(f.PrivateNetworkID)
		out = append(out, res)
	}
	return out, nil
}

func functionArgs(f *function.Function) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                           llx.StringData("scaleway.function/" + f.ID),
		"id":                             llx.StringData(f.ID),
		"name":                           llx.StringData(f.Name),
		"description":                    llx.StringData(strPtr(f.Description)),
		"status":                         llx.StringData(enumString(f.Status)),
		"runtime":                        llx.StringData(enumString(f.Runtime)),
		"handler":                        llx.StringData(f.Handler),
		"privacy":                        llx.StringData(enumString(f.Privacy)),
		"httpsOnly":                      llx.BoolData(f.HTTPOption == function.FunctionHTTPOptionRedirected),
		"sandbox":                        llx.StringData(enumString(f.Sandbox)),
		"minScale":                       llx.IntData(int64(f.MinScale)),
		"maxScale":                       llx.IntData(int64(f.MaxScale)),
		"memoryLimitMb":                  llx.IntData(int64(f.MemoryLimit)),
		"cpuLimitMvcpu":                  llx.IntData(int64(f.CPULimit)),
		"timeoutSeconds":                 nullableDuration(f.Timeout),
		"domainName":                     llx.StringData(f.DomainName),
		"region":                         llx.StringData(f.Region.String()),
		"tags":                           llx.ArrayData(tagsToAny(f.Tags), types.String),
		"createdAt":                      llx.TimeDataPtr(f.CreatedAt),
		"updatedAt":                      llx.TimeDataPtr(f.UpdatedAt),
		"readyAt":                        llx.TimeDataPtr(f.ReadyAt),
		"environmentVariableNames":       llx.ArrayData(envNames(f.EnvironmentVariables), types.String),
		"secretEnvironmentVariableNames": llx.ArrayData(hashedSecretNames(f.SecretEnvironmentVariables), types.String),
	}
}

// nullableDuration reports a duration in seconds, or null when it is absent.
func nullableDuration(d *scw.Duration) *llx.RawData {
	if d == nil {
		return llx.NilData
	}
	return llx.IntData(durationSeconds(d))
}

func (r *mqlScalewayFunction) namespace() (*mqlScalewayFunctionNamespace, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	all := rt.GetFunctionNamespaces()
	if all.Error != nil {
		return nil, all.Error
	}
	n, ok, err := lookupByID(r.MqlRuntime, all.Data, r.cacheNamespaceID, func(n *mqlScalewayFunctionNamespace) string { return n.Id.Data })
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Namespace.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return n, nil
}

func (r *mqlScalewayFunction) privateNetwork() (*mqlScalewayVpcPrivateNetwork, error) {
	return setPrivateNetwork(r.MqlRuntime, &r.PrivateNetwork, r.cachePrivateNetworkID)
}
