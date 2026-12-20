// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/dockercloud/connection"
	"go.mondoo.com/mql/types"
)

// --- dockercloud.sandboxes ---

func (r *mqlDockercloudSandboxes) id() (string, error) {
	return "dockercloud.sandboxes", nil
}

// errNoOrganization answers organization-only fields on an account scan.
var errNoOrganization = llx.NotApplicable(errors.New("AI Governance policies belong to an organization; connect with --organization"))

func (r *mqlDockercloudSandboxes) organizationPolicies() ([]any, error) {
	c := conn(r.MqlRuntime)
	org := c.Organization()
	if org == "" {
		return nil, errNoOrganization
	}
	policies, err := c.ListGovernancePolicies(context.Background(), org)
	if err != nil {
		return nil, connection.Classify(err)
	}
	res := make([]any, 0, len(policies))
	for _, p := range policies {
		o, err := CreateResource(r.MqlRuntime, "dockercloud.sandboxes.organizationPolicy", map[string]*llx.RawData{
			"__id":      llx.StringData(orgID(org) + "/governancePolicy/" + p.ID),
			"id":        llx.StringData(p.ID),
			"name":      llx.StringData(p.Name),
			"type":      llx.StringData(p.Type),
			"orgWide":   llx.BoolData(len(p.Scope.Teams) == 0),
			"createdAt": timeData(p.CreatedAt),
			"updatedAt": timeData(p.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		pol := o.(*mqlDockercloudSandboxesOrganizationPolicy)
		pol.org = org
		pol.teamIDs = p.Scope.Teams
		res = append(res, o)
	}
	return res, nil
}

func (r *mqlDockercloudSandboxes) sandboxes() ([]any, error) {
	sbs, err := conn(r.MqlRuntime).ListSandboxes(context.Background())
	if err != nil {
		return nil, connection.Classify(err)
	}
	res := make([]any, 0, len(sbs))
	for _, sb := range sbs {
		kits := make([]any, 0, len(sb.Kits))
		for _, k := range sb.Kits {
			kits = append(kits, map[string]any{
				"ref":    k.Ref,
				"digest": k.Digest,
				"kind":   k.Kind,
				"name":   k.Name,
			})
		}
		creds, vols := []any{}, []any{}
		if sb.Bindings != nil {
			for _, b := range sb.Bindings.Credentials {
				creds = append(creds, map[string]any{
					"service":    b.Service,
					"secretId":   b.SecretID,
					"outcome":    b.Outcome,
					"declaredBy": b.DeclaredBy,
				})
			}
			for _, b := range sb.Bindings.Volumes {
				vols = append(vols, map[string]any{
					"path":       b.Path,
					"volumeId":   b.VolumeID,
					"outcome":    b.Outcome,
					"declaredBy": b.DeclaredBy,
				})
			}
		}
		o, err := CreateResource(r.MqlRuntime, "dockercloud.sandboxes.sandbox", map[string]*llx.RawData{
			"__id":               llx.StringData("dockercloud.sandboxes.sandbox/" + sb.ID),
			"id":                 llx.StringData(sb.ID),
			"displayName":        llx.StringData(sb.DisplayName),
			"status":             llx.StringData(sb.Status),
			"imageRef":           llx.StringData(sb.ImageRef),
			"createdAt":          timeData(sb.CreatedAt),
			"onTimeout":          llx.StringData(sb.OnTimeout),
			"kits":               llx.ArrayData(kits, types.Dict),
			"credentialBindings": llx.ArrayData(creds, types.Dict),
			"volumeBindings":     llx.ArrayData(vols, types.Dict),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, o)
	}
	return res, nil
}

func (r *mqlDockercloudSandboxes) personalPolicies() ([]any, error) {
	policies, err := conn(r.MqlRuntime).ListPersonalPolicies(context.Background())
	if err != nil {
		return nil, connection.Classify(err)
	}
	res := make([]any, 0, len(policies))
	for _, p := range policies {
		o, err := CreateResource(r.MqlRuntime, "dockercloud.sandboxes.personalPolicy", map[string]*llx.RawData{
			"__id":        llx.StringData("dockercloud.sandboxes.personalPolicy/" + p.ID),
			"id":          llx.StringData(p.ID),
			"name":        llx.StringData(p.DisplayName),
			"description": llx.StringData(p.Description),
			"appliesTo":   llx.StringData(p.AppliesTo),
			"enabled":     llx.BoolData(p.Enabled),
			"managedBy":   llx.StringData(p.ManagedBy),
			"builtIn":     llx.BoolData(p.BuiltIn),
			"approval":    llx.StringData(p.Approval),
			"createdAt":   timeData(p.CreatedAt),
			"updatedAt":   timeData(p.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		o.(*mqlDockercloudSandboxesPersonalPolicy).cacheRules = p.Rules
		res = append(res, o)
	}
	return res, nil
}

// --- dockercloud.sandboxes.organizationPolicy ---

type mqlDockercloudSandboxesOrganizationPolicyInternal struct {
	org     string
	teamIDs []string

	detailOnce sync.Once
	detail     *connection.GovernancePolicy
	detailErr  error
}

func (r *mqlDockercloudSandboxesOrganizationPolicy) loadDetail() (*connection.GovernancePolicy, error) {
	r.detailOnce.Do(func() {
		r.detail, r.detailErr = conn(r.MqlRuntime).GetGovernancePolicy(context.Background(), r.org, r.Id.Data)
		r.detailErr = connection.Classify(r.detailErr)
	})
	return r.detail, r.detailErr
}

// teams resolves the team ids of the policy scope against the organization's
// team list, which carries each team's UUID.
func (r *mqlDockercloudSandboxesOrganizationPolicy) teams() ([]any, error) {
	if len(r.teamIDs) == 0 {
		return []any{}, nil
	}
	org, err := orgResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if org == nil {
		return []any{}, nil
	}
	all := org.GetTeams()
	if all.Error != nil {
		return nil, all.Error
	}
	byUUID := make(map[string]any, len(all.Data))
	for _, t := range all.Data {
		team := t.(*mqlDockercloudHubOrganizationTeam)
		byUUID[strings.ToLower(team.Uuid.Data)] = t
	}
	res := make([]any, 0, len(r.teamIDs))
	for _, id := range r.teamIDs {
		t, ok := byUUID[strings.ToLower(id)]
		if !ok {
			log.Debug().Str("policy", r.Id.Data).Str("team", id).Msg("dockercloud> policy scope names a team the organization does not list")
			continue
		}
		res = append(res, t)
	}
	return res, nil
}

func (r *mqlDockercloudSandboxesOrganizationPolicy) domain() (string, error) {
	d, err := r.loadDetail()
	if err != nil {
		return "", err
	}
	if d.AllowlistV0 == nil || d.AllowlistV0.Domain == "" {
		r.Domain.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return d.AllowlistV0.Domain, nil
}

func (r *mqlDockercloudSandboxesOrganizationPolicy) cedarPolicy() (string, error) {
	d, err := r.loadDetail()
	if err != nil {
		return "", err
	}
	if d.CedarV1 == nil {
		r.CedarPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return d.CedarV1.Text, nil
}

func (r *mqlDockercloudSandboxesOrganizationPolicy) cedarSchemaUrl() (string, error) {
	d, err := r.loadDetail()
	if err != nil {
		return "", err
	}
	if d.CedarV1 == nil {
		r.CedarSchemaUrl.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return d.CedarV1.SchemaURL, nil
}

func (r *mqlDockercloudSandboxesOrganizationPolicy) rules() ([]any, error) {
	d, err := r.loadDetail()
	if err != nil {
		return nil, err
	}
	if d.AllowlistV0 == nil {
		return []any{}, nil
	}
	res := make([]any, 0, len(d.AllowlistV0.Rules))
	for _, rule := range d.AllowlistV0.Rules {
		httpRes := make([]any, 0, len(rule.HTTPResources))
		for _, h := range rule.HTTPResources {
			var params []connection.GovernanceHTTPQueryParameter
			if h.Query != nil {
				params = h.Query.Parameters
			}
			httpRes = append(httpRes, httpTargetDict(h.Host, h.Port, h.Path, params))
		}
		o, err := CreateResource(r.MqlRuntime, "dockercloud.sandboxes.organizationPolicy.rule", map[string]*llx.RawData{
			"__id":          llx.StringData(r.__id + "/rule/" + rule.ID),
			"id":            llx.StringData(rule.ID),
			"name":          llx.StringData(rule.Name),
			"actions":       llx.ArrayData(strSlice(rule.Actions), types.String),
			"resources":     llx.ArrayData(strSlice(rule.Resources), types.String),
			"httpResources": llx.ArrayData(httpRes, types.Dict),
			"decision":      llx.StringData(rule.Decision),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, o)
	}
	return res, nil
}

// httpTargetDict renders an HTTP rule target. A nil port means every port.
func httpTargetDict(host string, port *int64, path string, params []connection.GovernanceHTTPQueryParameter) map[string]any {
	qp := make([]any, 0, len(params))
	for _, p := range params {
		qp = append(qp, map[string]any{"name": p.Name, "valuePattern": p.ValuePattern})
	}
	var portVal any
	if port != nil {
		portVal = *port
	}
	return map[string]any{
		"host":            host,
		"port":            portVal,
		"path":            path,
		"queryParameters": qp,
	}
}

// --- dockercloud.sandboxes.sandbox ---

type mqlDockercloudSandboxesSandboxInternal struct {
	netOnce sync.Once
	net     *connection.SandboxNetworkPolicy
	netErr  error
}

func (r *mqlDockercloudSandboxesSandbox) loadNetworkPolicy() (*connection.SandboxNetworkPolicy, error) {
	r.netOnce.Do(func() {
		r.net, r.netErr = conn(r.MqlRuntime).GetSandboxNetworkPolicy(context.Background(), r.Id.Data)
		r.netErr = connection.Classify(r.netErr)
	})
	return r.net, r.netErr
}

func (r *mqlDockercloudSandboxesSandbox) networkPolicyMode() (string, error) {
	np, err := r.loadNetworkPolicy()
	if err != nil {
		return "", err
	}
	if np.Effective.Mode == "" {
		r.NetworkPolicyMode.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return np.Effective.Mode, nil
}

func networkRuleDicts(rules []connection.NetworkPolicyRule) []any {
	res := make([]any, 0, len(rules))
	for _, n := range rules {
		res = append(res, map[string]any{"network": n.Network, "layer": n.Layer})
	}
	return res
}

func (r *mqlDockercloudSandboxesSandbox) allowedNetworks() ([]any, error) {
	np, err := r.loadNetworkPolicy()
	if err != nil {
		return nil, err
	}
	return networkRuleDicts(np.Effective.AllowNetworks), nil
}

func (r *mqlDockercloudSandboxesSandbox) deniedNetworks() ([]any, error) {
	np, err := r.loadNetworkPolicy()
	if err != nil {
		return nil, err
	}
	return networkRuleDicts(np.Effective.DenyNetworks), nil
}

// --- dockercloud.sandboxes.personalPolicy ---

type mqlDockercloudSandboxesPersonalPolicyInternal struct {
	cacheRules []connection.PolicyRule
}

func (r *mqlDockercloudSandboxesPersonalPolicy) rules() ([]any, error) {
	res := make([]any, 0, len(r.cacheRules))
	for _, rule := range r.cacheRules {
		httpTargets := make([]any, 0, len(rule.HTTPTargets))
		for _, h := range rule.HTTPTargets {
			httpTargets = append(httpTargets, httpTargetDict(h.Host, h.Port, h.Path, h.QueryParameters))
		}
		o, err := CreateResource(r.MqlRuntime, "dockercloud.sandboxes.personalPolicy.rule", map[string]*llx.RawData{
			"__id":            llx.StringData(r.__id + "/rule/" + rule.ID),
			"id":              llx.StringData(rule.ID),
			"name":            llx.StringData(rule.DisplayName),
			"decision":        llx.StringData(rule.Decision),
			"actions":         llx.ArrayData(strSlice(rule.Actions), types.String),
			"targets":         llx.ArrayData(strSlice(rule.Targets), types.String),
			"httpTargets":     llx.ArrayData(httpTargets, types.Dict),
			"excludedTargets": llx.ArrayData(strSlice(rule.ExcludedTargets), types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, o)
	}
	return res, nil
}
