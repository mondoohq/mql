// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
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

// ---- Cron schedules, triggers and custom domains ----

// errFunctionWithoutID is returned instead of listing with an empty function
// filter, which would be dropped from the request.
var errFunctionWithoutID = errors.New("scaleway.function has no id")

// functionByID resolves a function id through the once-listed functions,
// marking the field null when the function is not among them.
func functionByID(runtime *plugin.Runtime, field *plugin.TValue[*mqlScalewayFunction], id string) (*mqlScalewayFunction, error) {
	rt, err := root(runtime)
	if err != nil {
		return nil, err
	}
	all := rt.GetFunctions()
	if all.Error != nil {
		return nil, all.Error
	}
	f, ok, err := lookupByID(runtime, all.Data, id, func(f *mqlScalewayFunction) string { return f.Id.Data })
	if err != nil {
		return nil, err
	}
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return f, nil
}

// nullableString reports a string, or null when it is empty.
func nullableString(s string) *llx.RawData {
	if s == "" {
		return llx.NilData
	}
	return llx.StringData(s)
}

type mqlScalewayFunctionCronInternal struct {
	cacheFunctionID string
}

// listFunctionCrons lists the crons of one function. The crons API only
// lists per function. Entries of another function are dropped, so a filter
// the API ignores cannot attribute a cron to the wrong function.
func listFunctionCrons(api *function.API, region scw.Region, functionID string) ([]*function.Cron, error) {
	if functionID == "" {
		return nil, errFunctionWithoutID
	}
	resp, err := api.ListCrons(&function.ListCronsRequest{Region: region, FunctionID: functionID}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permFunctionsReadOnly)
	}
	out := make([]*function.Cron, 0, len(resp.Crons))
	for _, c := range resp.Crons {
		if c != nil && c.FunctionID == functionID {
			out = append(out, c)
		}
	}
	return out, nil
}

// functionCronArgs maps a cron. The arguments passed to the function are
// dropped; only their presence is kept.
func functionCronArgs(c *function.Cron, region scw.Region) map[string]*llx.RawData {
	if c.Region != "" {
		region = c.Region
	}
	return map[string]*llx.RawData{
		"__id":     llx.StringData("scaleway.functionCron/" + region.String() + "/" + c.ID),
		"id":       llx.StringData(c.ID),
		"name":     llx.StringData(c.Name),
		"schedule": llx.StringData(c.Schedule),
		"status":   llx.StringData(enumString(c.Status)),
		"hasArgs":  llx.BoolData(c.Args != nil && len(*c.Args) > 0),
		"region":   llx.StringData(region.String()),
	}
}

func (r *mqlScalewayFunction) crons() ([]any, error) {
	region := scw.Region(r.Region.Data)
	crons, err := listFunctionCrons(function.NewAPI(conn(r.MqlRuntime).Client()), region, r.Id.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(crons))
	for _, c := range crons {
		res, err := CreateResource(r.MqlRuntime, "scaleway.functionCron", functionCronArgs(c, region))
		if err != nil {
			return nil, err
		}
		res.(*mqlScalewayFunctionCron).cacheFunctionID = c.FunctionID
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlScalewayFunctionCron) function() (*mqlScalewayFunction, error) {
	return functionByID(r.MqlRuntime, &r.Function, r.cacheFunctionID)
}

type mqlScalewayFunctionDomainInternal struct {
	cacheFunctionID string
}

// listFunctionDomains lists the custom domains of one function. The domains
// API only lists per function. Entries of another function are dropped.
func listFunctionDomains(api *function.API, region scw.Region, functionID string) ([]*function.Domain, error) {
	if functionID == "" {
		return nil, errFunctionWithoutID
	}
	resp, err := api.ListDomains(&function.ListDomainsRequest{Region: region, FunctionID: functionID}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permFunctionsReadOnly)
	}
	out := make([]*function.Domain, 0, len(resp.Domains))
	for _, d := range resp.Domains {
		if d != nil && d.FunctionID == functionID {
			out = append(out, d)
		}
	}
	return out, nil
}

// functionDomainArgs maps a custom domain. A domain carries no region of its
// own, so the id takes the region of its function.
func functionDomainArgs(d *function.Domain, region scw.Region) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":         llx.StringData("scaleway.functionDomain/" + region.String() + "/" + d.ID),
		"id":           llx.StringData(d.ID),
		"hostname":     llx.StringData(d.Hostname),
		"status":       llx.StringData(enumString(d.Status)),
		"errorMessage": nullableString(strPtr(d.ErrorMessage)),
	}
}

func (r *mqlScalewayFunction) domains() ([]any, error) {
	region := scw.Region(r.Region.Data)
	domains, err := listFunctionDomains(function.NewAPI(conn(r.MqlRuntime).Client()), region, r.Id.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(domains))
	for _, d := range domains {
		res, err := CreateResource(r.MqlRuntime, "scaleway.functionDomain", functionDomainArgs(d, region))
		if err != nil {
			return nil, err
		}
		res.(*mqlScalewayFunctionDomain).cacheFunctionID = d.FunctionID
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlScalewayFunctionDomain) function() (*mqlScalewayFunction, error) {
	return functionByID(r.MqlRuntime, &r.Function, r.cacheFunctionID)
}

type mqlScalewayFunctionTriggerInternal struct {
	cacheFunctionID      string
	cacheSourceProjectID string
}

// functionNamespaceRef names one namespace to list the triggers of.
type functionNamespaceRef struct {
	id     string
	region scw.Region
}

func (n functionNamespaceRef) String() string { return n.region.String() + "/" + n.id }

// listNamespaceTriggers lists the triggers of one namespace. The triggers
// API lists per function, namespace or project, never unfiltered.
func listNamespaceTriggers(api *function.API, ns functionNamespaceRef) ([]*function.Trigger, error) {
	resp, err := api.ListTriggers(&function.ListTriggersRequest{Region: ns.region, NamespaceID: &ns.id}, scw.WithAllPages())
	if err != nil {
		return nil, err
	}
	return resp.Triggers, nil
}

// functionTriggers lists the triggers of every listed namespace once;
// functions pick theirs from it.
func (r *mqlScaleway) functionTriggers() ([]any, error) {
	namespaces := r.GetFunctionNamespaces()
	if namespaces.Error != nil {
		return nil, namespaces.Error
	}
	refs := make([]functionNamespaceRef, 0, len(namespaces.Data))
	for _, e := range namespaces.Data {
		if ns, ok := e.(*mqlScalewayFunctionNamespace); ok && ns.Id.Data != "" {
			refs = append(refs, functionNamespaceRef{id: ns.Id.Data, region: scw.Region(ns.Region.Data)})
		}
	}
	api := function.NewAPI(conn(r.MqlRuntime).Client())
	triggers, err := listPartitions(refs, permFunctionsReadOnly, func(ns functionNamespaceRef) ([]*function.Trigger, error) {
		triggers, err := listNamespaceTriggers(api, ns)
		if err != nil {
			return nil, err
		}
		// A trigger without a region of its own is in its namespace's.
		for _, t := range triggers {
			if t != nil && t.Region == "" {
				t.Region = ns.region
			}
		}
		return triggers, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(triggers))
	for _, t := range triggers {
		if t == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.functionTrigger", functionTriggerArgs(t))
		if err != nil {
			return nil, err
		}
		trigger := res.(*mqlScalewayFunctionTrigger)
		trigger.cacheFunctionID = t.FunctionID
		trigger.cacheSourceProjectID = triggerSourceProjectID(t)
		out = append(out, res)
	}
	return out, nil
}

// triggerSourceProjectID returns the project of the Scaleway queue or
// subject a trigger reads, or "" for a source outside Scaleway.
func triggerSourceProjectID(t *function.Trigger) string {
	switch {
	case t.ScwSqsConfig != nil:
		return t.ScwSqsConfig.MnqProjectID
	case t.ScwNatsConfig != nil:
		return t.ScwNatsConfig.MnqProjectID
	}
	return ""
}

// functionTriggerArgs maps a trigger. Only the Scaleway Messaging and
// Queuing sources are read, and of those not the credential. The
// configuration of a source outside Scaleway carries access keys and is
// dropped as a whole.
func functionTriggerArgs(t *function.Trigger) map[string]*llx.RawData {
	var queue, subject, natsAccount, sourceRegion string
	switch {
	case t.ScwSqsConfig != nil:
		queue = t.ScwSqsConfig.Queue
		sourceRegion = t.ScwSqsConfig.MnqRegion
	case t.ScwNatsConfig != nil:
		subject = t.ScwNatsConfig.Subject
		natsAccount = t.ScwNatsConfig.MnqNatsAccountID
		sourceRegion = t.ScwNatsConfig.MnqRegion
	}
	return map[string]*llx.RawData{
		"__id":          llx.StringData("scaleway.functionTrigger/" + t.Region.String() + "/" + t.ID),
		"id":            llx.StringData(t.ID),
		"name":          llx.StringData(t.Name),
		"description":   llx.StringData(t.Description),
		"status":        llx.StringData(enumString(t.Status)),
		"errorMessage":  nullableString(strPtr(t.ErrorMessage)),
		"inputType":     llx.StringData(enumString(t.InputType)),
		"queueName":     nullableString(queue),
		"subjectName":   nullableString(subject),
		"natsAccountId": nullableString(natsAccount),
		"sourceRegion":  nullableString(sourceRegion),
		"region":        llx.StringData(t.Region.String()),
	}
}

func (r *mqlScalewayFunction) triggers() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	all := rt.GetFunctionTriggers()
	if all.Error != nil {
		return nil, all.Error
	}
	return filterList(all.Data, func(t *mqlScalewayFunctionTrigger) bool { return t.cacheFunctionID == r.Id.Data }), nil
}

func (r *mqlScalewayFunctionTrigger) function() (*mqlScalewayFunction, error) {
	return functionByID(r.MqlRuntime, &r.Function, r.cacheFunctionID)
}

func (r *mqlScalewayFunctionTrigger) sourceProject() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.SourceProject, r.cacheSourceProjectID)
}

// sourceInOtherProject compares the project of the trigger's source with
// the project of the function's namespace. It is null whenever either side
// is unknown, so an unreadable project never reads as the same project.
func (r *mqlScalewayFunctionTrigger) sourceInOtherProject() (bool, error) {
	null := func() (bool, error) {
		r.SourceInOtherProject.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	if r.cacheSourceProjectID == "" {
		return null()
	}
	fn := r.GetFunction()
	if fn.Error != nil {
		return false, fn.Error
	}
	if fn.Data == nil {
		return null()
	}
	ns := fn.Data.GetNamespace()
	if ns.Error != nil {
		return false, ns.Error
	}
	if ns.Data == nil || ns.Data.cacheProjectID == "" {
		return null()
	}
	return ns.Data.cacheProjectID != r.cacheSourceProjectID, nil
}
