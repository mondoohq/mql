// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"
	"strings"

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

// ---- Runtime catalog ----

// functionRuntimes lists the runtime catalog of a region once per
// connection. A refusal is kept too, so the functions of a region the key
// cannot read do not each ask again; a transient failure is retried by the
// next caller.
func (r *mqlScaleway) functionRuntimes(region scw.Region) ([]*function.Runtime, error) {
	return r.functionRuntimeCatalog.get(region, func() ([]*function.Runtime, error) {
		resp, err := function.NewAPI(conn(r.MqlRuntime).Client()).ListFunctionRuntimes(&function.ListFunctionRuntimesRequest{Region: region})
		if err != nil {
			return nil, classifyError(err, permFunctionsReadOnly)
		}
		return resp.Runtimes, nil
	})
}

// findRuntime returns the catalog entry of a function's runtime, or nil when
// the catalog does not list it.
func findRuntime(runtimes []*function.Runtime, name string) *function.Runtime {
	if name == "" {
		return nil
	}
	for _, rt := range runtimes {
		if rt != nil && strings.EqualFold(rt.Name, name) {
			return rt
		}
	}
	return nil
}

// runtimeInfo looks the function's runtime up in the catalog of its region,
// listed once per region and connection.
func (r *mqlScalewayFunction) runtimeInfo() (*function.Runtime, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	runtimes, err := rt.functionRuntimes(scw.Region(r.Region.Data))
	if err != nil {
		return nil, err
	}
	return findRuntime(runtimes, r.Runtime.Data), nil
}

func (r *mqlScalewayFunction) runtimeStatus() (string, error) {
	rt, err := r.runtimeInfo()
	if err != nil {
		return "", err
	}
	// A runtime the catalog does not list, or lists without a status, is
	// unknown, not supported.
	if rt == nil || enumString(rt.Status) == "" {
		r.RuntimeStatus.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return enumString(rt.Status), nil
}

func (r *mqlScalewayFunction) runtimeStatusMessage() (string, error) {
	rt, err := r.runtimeInfo()
	if err != nil {
		return "", err
	}
	if rt == nil {
		r.RuntimeStatusMessage.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return rt.StatusMessage, nil
}

func (r *mqlScalewayFunction) runtimeEndOfLife() (bool, error) {
	rt, err := r.runtimeInfo()
	if err != nil {
		return false, err
	}
	if rt == nil || enumString(rt.Status) == "" {
		r.RuntimeEndOfLife.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return rt.Status == function.RuntimeStatusEndOfLife, nil
}

// ---- Authentication tokens ----

type mqlScalewayFunctionTokenInternal struct {
	cacheFunctionID  string
	cacheNamespaceID string
}

// functionTokens lists the tokens of every region once; functions and
// namespaces pick theirs from it.
func (r *mqlScaleway) functionTokens() ([]any, error) {
	api := function.NewAPI(conn(r.MqlRuntime).Client())
	tokens, err := listAllRegions(r.MqlRuntime, api.Regions(), permFunctionsReadOnly, func(region scw.Region) ([]*function.Token, error) {
		resp, err := api.ListTokens(&function.ListTokensRequest{Region: region}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Tokens, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(tokens))
	for _, t := range tokens {
		if t == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.functionToken", functionTokenArgs(t))
		if err != nil {
			return nil, err
		}
		tok := res.(*mqlScalewayFunctionToken)
		tok.cacheFunctionID = strPtr(t.FunctionID)
		tok.cacheNamespaceID = strPtr(t.NamespaceID)
		out = append(out, res)
	}
	return out, nil
}

// functionTokenArgs maps a token. The token value and its public key are
// dropped.
func functionTokenArgs(t *function.Token) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":         llx.StringData("scaleway.functionToken/" + t.ID),
		"id":           llx.StringData(t.ID),
		"description":  llx.StringData(strPtr(t.Description)),
		"status":       llx.StringData(enumString(t.Status)),
		"expiresAt":    llx.TimeDataPtr(t.ExpiresAt),
		"neverExpires": llx.BoolData(t.ExpiresAt == nil),
	}
}

// tokensOf returns the tokens for which keep holds, from the once-fetched
// list of all tokens.
func tokensOf(runtime *plugin.Runtime, keep func(*mqlScalewayFunctionToken) bool) ([]any, error) {
	rt, err := root(runtime)
	if err != nil {
		return nil, err
	}
	all := rt.GetFunctionTokens()
	if all.Error != nil {
		return nil, all.Error
	}
	return filterList(all.Data, keep), nil
}

func (r *mqlScalewayFunction) tokens() ([]any, error) {
	return tokensOf(r.MqlRuntime, func(t *mqlScalewayFunctionToken) bool { return t.cacheFunctionID == r.Id.Data })
}

func (r *mqlScalewayFunctionNamespace) tokens() ([]any, error) {
	return tokensOf(r.MqlRuntime, func(t *mqlScalewayFunctionToken) bool { return t.cacheNamespaceID == r.Id.Data })
}

func (r *mqlScalewayFunctionToken) function() (*mqlScalewayFunction, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	all := rt.GetFunctions()
	if all.Error != nil {
		return nil, all.Error
	}
	f, ok, err := lookupByID(r.MqlRuntime, all.Data, r.cacheFunctionID, func(f *mqlScalewayFunction) string { return f.Id.Data })
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Function.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return f, nil
}

func (r *mqlScalewayFunctionToken) namespace() (*mqlScalewayFunctionNamespace, error) {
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
