// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	networksecurity "google.golang.org/api/networksecurity/v1"
	"google.golang.org/api/option"
)

// Cloud NGFW Enterprise firewall endpoints and their associations, and Secure
// Web Proxy gateway security policies.

// wildcardLocationUnsupported reports whether a list call rejected the
// locations/- wildcard. Network Security answers a method that does not
// aggregate across locations with a 400 naming the "aggregated list".
func wildcardLocationUnsupported(err error) bool {
	gerr, ok := googleAPIError(err)
	if !ok || gerr.Code != http.StatusBadRequest {
		return false
	}
	return strings.Contains(strings.ToLower(gerr.Error()), "aggregated list")
}

// listAcrossLocations lists a location-scoped collection under scope
// ("projects/{id}" or "organizations/{id}"). It asks once with the
// locations/- wildcard and, when the method rejects the wildcard, once per
// location that locations returns. A location that refuses the call is
// logged and skipped, keeping what the others returned (ADR 046 section 8).
func listAcrossLocations(scope string, locations func() ([]string, error), list func(parent string) ([]any, error)) ([]any, error) {
	res, err := list(scope + "/locations/-")
	if err == nil || !wildcardLocationUnsupported(err) {
		return append([]any{}, res...), err
	}
	locs, err := locations()
	if err != nil {
		return nil, err
	}
	res = []any{}
	for i, r := range fanOut(locs, func(l string) ([]any, error) { return list(scope + "/locations/" + l) }) {
		if r.err != nil {
			if !isInapplicable(r.err) {
				return nil, r.err
			}
			log.Warn().Err(r.err).Str("location", locs[i]).Msg("could not list network security resources in location, skipping")
		}
		// Pages read before a location refused are kept.
		res = append(res, r.items...)
	}
	return res, nil
}

// zonesOnly keeps the zone ids of a location list (us-central1-a), which is
// where firewall endpoints and their associations live.
func zonesOnly(locations []*networksecurity.Location) []string {
	var res []string
	for _, l := range locations {
		if l == nil || l.LocationId == "" || !zonalLocationSuffix.MatchString(l.LocationId) {
			continue
		}
		res = append(res, l.LocationId)
	}
	return res
}

// networkSecurityHTTPClientFor returns the authenticated HTTP client for the API. Each caller
// constructs its own service from it, inline, so the permission extractor can
// trace the calls made on it.
func networkSecurityHTTPClientFor(runtime *plugin.Runtime) (*http.Client, error) {
	conn, ok := runtime.Connection.(*connection.GcpConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not a GCP connection")
	}
	return conn.Client(networksecurity.CloudPlatformScope)
}

// Firewall endpoints

type mqlGcpOrganizationFirewallEndpointInternal struct {
	cacheAssociations     []*networksecurity.FirewallEndpointAssociationReference
	cacheBillingProjectId string
	cacheKmsKeyName       string
}

func (g *mqlGcpOrganizationFirewallEndpoint) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// googleDurationMillis converts a google-duration string ("1s", "0.500s")
// into milliseconds. Empty or unparseable values yield nil.
func googleDurationMillis(d string) *int64 {
	if d == "" {
		return nil
	}
	parsed, err := time.ParseDuration(d)
	if err != nil {
		return nil
	}
	ms := parsed.Milliseconds()
	return &ms
}

// firewallEndpointWildfireArgs maps an endpoint's WildFire settings onto the
// resource's wildfire* fields. Every field is null when the endpoint carries
// no WildFire settings, so an absent block never reads as disabled.
func firewallEndpointWildfireArgs(w *networksecurity.FirewallEndpointWildfireSettings) map[string]*llx.RawData {
	if w == nil {
		return map[string]*llx.RawData{
			"wildfireEnabled":             llx.NilData,
			"wildfireLookupTimeoutAction": llx.NilData,
			"wildfireLookupDurationMs":    llx.NilData,
			"wildfireRegion":              llx.NilData,
			"wildfireInlineCloudAnalysis": llx.NilData,
		}
	}
	inline := llx.NilData
	if a := w.WildfireInlineCloudAnalysisSettings; a != nil {
		var maxDuration any
		if ms := googleDurationMillis(a.MaxAnalysisDuration); ms != nil {
			maxDuration = *ms
		}
		inline = llx.DictData(map[string]any{
			"timeoutAction":                    a.TimeoutAction,
			"maxAnalysisDurationMs":            maxDuration,
			"submissionTimeoutLoggingDisabled": a.SubmissionTimeoutLoggingDisabled,
		})
	}
	return map[string]*llx.RawData{
		"wildfireEnabled":             llx.BoolData(w.Enabled),
		"wildfireLookupTimeoutAction": llx.StringData(w.WildfireRealtimeLookupTimeoutAction),
		"wildfireLookupDurationMs":    llx.IntDataPtr(googleDurationMillis(w.WildfireRealtimeLookupDuration)),
		"wildfireRegion":              llx.StringData(w.WildfireRegion),
		"wildfireInlineCloudAnalysis": inline,
	}
}

func newMqlFirewallEndpoint(runtime *plugin.Runtime, e *networksecurity.FirewallEndpoint) (*mqlGcpOrganizationFirewallEndpoint, error) {
	jumboFrames := false
	httpPartialResponseBlocked := false
	contentCloudRegion := ""
	if e.EndpointSettings != nil {
		jumboFrames = e.EndpointSettings.JumboFramesEnabled
		httpPartialResponseBlocked = e.EndpointSettings.HttpPartialResponseBlocked
		contentCloudRegion = e.EndpointSettings.ContentCloudRegion
	}
	args := map[string]*llx.RawData{
		"name":                       llx.StringData(e.Name),
		"zone":                       llx.StringData(parseLocationFromPath(e.Name)),
		"description":                llx.StringData(e.Description),
		"state":                      llx.StringData(e.State),
		"reconciling":                llx.BoolData(e.Reconciling),
		"jumboFramesEnabled":         llx.BoolData(jumboFrames),
		"httpPartialResponseBlocked": llx.BoolData(httpPartialResponseBlocked),
		"contentCloudRegion":         llx.StringData(contentCloudRegion),
		"labels":                     llx.MapData(convert.MapToInterfaceMap(e.Labels), types.String),
		"created":                    llx.TimeDataPtr(parseTime(e.CreateTime)),
		"updated":                    llx.TimeDataPtr(parseTime(e.UpdateTime)),
	}
	maps.Copy(args, firewallEndpointWildfireArgs(e.WildfireSettings))
	res, err := CreateResource(runtime, "gcp.organization.firewallEndpoint", args)
	if err != nil {
		return nil, err
	}
	mqlEndpoint := res.(*mqlGcpOrganizationFirewallEndpoint)
	mqlEndpoint.cacheAssociations = e.Associations
	mqlEndpoint.cacheBillingProjectId = e.BillingProjectId
	mqlEndpoint.cacheKmsKeyName = e.KmsKey
	return mqlEndpoint, nil
}

func (g *mqlGcpOrganizationFirewallEndpoint) kmsKey() (*mqlGcpProjectKmsServiceKeyringCryptokey, error) {
	return newKmsCryptoKeyRef(g.MqlRuntime, &g.KmsKey, g.cacheKmsKeyName)
}

func (g *mqlGcpOrganization) firewallEndpoints() ([]any, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	org := organizationResourceName(g.Id.Data)
	httpClient, err := networkSecurityHTTPClientFor(g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	nsSvc, err := networksecurity.NewService(context.Background(), option.WithHTTPClient(httpClient))
	if err != nil {
		return nil, err
	}
	ctx := context.Background()

	zones := func() ([]string, error) {
		var locs []*networksecurity.Location
		err := nsSvc.Organizations.Locations.List(org).Pages(ctx, func(page *networksecurity.ListLocationsResponse) error {
			locs = append(locs, page.Locations...)
			return nil
		})
		return zonesOnly(locs), err
	}
	res, err := listAcrossLocations(org, zones, func(parent string) ([]any, error) {
		var res []any
		err := nsSvc.Organizations.Locations.FirewallEndpoints.List(parent).Pages(ctx, func(page *networksecurity.ListFirewallEndpointsResponse) error {
			for _, u := range page.Unreachable {
				log.Warn().Str("location", u).Msg("could not list firewall endpoints in an unreachable location")
			}
			for _, e := range page.FirewallEndpoints {
				if e == nil {
					continue
				}
				mqlEndpoint, err := newMqlFirewallEndpoint(g.MqlRuntime, e)
				if err != nil {
					return err
				}
				res = append(res, mqlEndpoint)
			}
			return nil
		})
		return res, err
	})
	if err != nil {
		return listRefusal(err, "could not list firewall endpoints", "networksecurity.firewallEndpoints.list")
	}
	return res, nil
}

func (g *mqlGcpOrganizationFirewallEndpoint) associatedNetworks() ([]any, error) {
	res := []any{}
	seen := map[string]bool{}
	for _, a := range g.cacheAssociations {
		if a == nil || a.Network == "" || seen[a.Network] {
			continue
		}
		seen[a.Network] = true
		network, err := getNetworkByUrl(a.Network, g.MqlRuntime)
		if err != nil {
			// A network in a project this scan cannot read establishes nothing
			// about the others the endpoint serves.
			if classifyRefusal(err) != nil {
				log.Warn().Err(err).Str("network", a.Network).Msg("could not resolve firewall endpoint network")
				continue
			}
			return nil, err
		}
		if network != nil {
			res = append(res, network)
		}
	}
	return res, nil
}

func (g *mqlGcpOrganizationFirewallEndpoint) billingProject() (*mqlGcpProject, error) {
	if g.cacheBillingProjectId == "" {
		g.BillingProject.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(g.MqlRuntime, "gcp.project", map[string]*llx.RawData{
		"id": llx.StringData(g.cacheBillingProjectId),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProject), nil
}

// getFirewallEndpointByName reads one firewall endpoint by its full resource
// name. Endpoints are normally organization-scoped, but the API also accepts
// project-scoped ones, so both parents are handled.
func getFirewallEndpointByName(runtime *plugin.Runtime, name string) (*mqlGcpOrganizationFirewallEndpoint, error) {
	httpClient, err := networkSecurityHTTPClientFor(runtime)
	if err != nil {
		return nil, err
	}
	nsSvc, err := networksecurity.NewService(context.Background(), option.WithHTTPClient(httpClient))
	if err != nil {
		return nil, err
	}
	var e *networksecurity.FirewallEndpoint
	if strings.HasPrefix(name, "projects/") {
		e, err = nsSvc.Projects.Locations.FirewallEndpoints.Get(name).Do()
	} else {
		e, err = nsSvc.Organizations.Locations.FirewallEndpoints.Get(name).Do()
	}
	if err != nil {
		if rerr := classifyRefusal(err, "networksecurity.firewallEndpoints.get"); rerr != nil {
			return nil, rerr
		}
		return nil, err
	}
	return newMqlFirewallEndpoint(runtime, e)
}

// Firewall endpoint associations

type mqlGcpProjectNetworkSecurityServiceFirewallEndpointAssociationInternal struct {
	cacheNetwork             string
	cacheFirewallEndpoint    string
	cacheTlsInspectionPolicy string
}

func (g *mqlGcpProjectNetworkSecurityServiceFirewallEndpointAssociation) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectNetworkSecurityService) firewallEndpointAssociations() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	project := "projects/" + g.ProjectId.Data
	httpClient, err := networkSecurityHTTPClientFor(g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	nsSvc, err := networksecurity.NewService(context.Background(), option.WithHTTPClient(httpClient))
	if err != nil {
		return nil, err
	}
	ctx := context.Background()

	zones := func() ([]string, error) {
		var locs []*networksecurity.Location
		err := nsSvc.Projects.Locations.List(project).Pages(ctx, func(page *networksecurity.ListLocationsResponse) error {
			locs = append(locs, page.Locations...)
			return nil
		})
		return zonesOnly(locs), err
	}
	res, err := listAcrossLocations(project, zones, func(parent string) ([]any, error) {
		var res []any
		err := nsSvc.Projects.Locations.FirewallEndpointAssociations.List(parent).Pages(ctx, func(page *networksecurity.ListFirewallEndpointAssociationsResponse) error {
			for _, u := range page.Unreachable {
				log.Warn().Str("location", u).Msg("could not list firewall endpoint associations in an unreachable location")
			}
			for _, a := range page.FirewallEndpointAssociations {
				if a == nil {
					continue
				}
				mqlAssoc, err := CreateResource(g.MqlRuntime, "gcp.project.networkSecurityService.firewallEndpointAssociation", map[string]*llx.RawData{
					"name":        llx.StringData(a.Name),
					"zone":        llx.StringData(parseLocationFromPath(a.Name)),
					"state":       llx.StringData(a.State),
					"disabled":    llx.BoolData(a.Disabled),
					"reconciling": llx.BoolData(a.Reconciling),
					"labels":      llx.MapData(convert.MapToInterfaceMap(a.Labels), types.String),
					"created":     llx.TimeDataPtr(parseTime(a.CreateTime)),
					"updated":     llx.TimeDataPtr(parseTime(a.UpdateTime)),
				})
				if err != nil {
					return err
				}
				ref := mqlAssoc.(*mqlGcpProjectNetworkSecurityServiceFirewallEndpointAssociation)
				ref.cacheNetwork = a.Network
				ref.cacheFirewallEndpoint = a.FirewallEndpoint
				ref.cacheTlsInspectionPolicy = a.TlsInspectionPolicy
				res = append(res, mqlAssoc)
			}
			return nil
		})
		return res, err
	})
	if err != nil {
		return listRefusal(err, "could not list firewall endpoint associations", "networksecurity.firewallEndpointAssociations.list")
	}
	return res, nil
}

func (g *mqlGcpProjectNetworkSecurityServiceFirewallEndpointAssociation) network() (*mqlGcpProjectComputeServiceNetwork, error) {
	if g.cacheNetwork == "" {
		g.Network.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return getNetworkByUrl(g.cacheNetwork, g.MqlRuntime)
}

func (g *mqlGcpProjectNetworkSecurityServiceFirewallEndpointAssociation) firewallEndpoint() (*mqlGcpOrganizationFirewallEndpoint, error) {
	if g.cacheFirewallEndpoint == "" {
		g.FirewallEndpoint.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return getFirewallEndpointByName(g.MqlRuntime, g.cacheFirewallEndpoint)
}

func (g *mqlGcpProjectNetworkSecurityServiceFirewallEndpointAssociation) tlsInspectionPolicy() (*mqlGcpProjectNetworkSecurityServiceTlsInspectionPolicy, error) {
	policy, err := tlsInspectionPolicyByName(g.MqlRuntime, g.cacheTlsInspectionPolicy)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		g.TlsInspectionPolicy.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return policy, nil
}

// tlsInspectionPolicyByName resolves a TLS inspection policy from its full
// resource name through the owning project's cached policy list. It returns
// nil for an empty name or a policy the list does not hold.
func tlsInspectionPolicyByName(runtime *plugin.Runtime, name string) (*mqlGcpProjectNetworkSecurityServiceTlsInspectionPolicy, error) {
	if name == "" {
		return nil, nil
	}
	projectId := projectFromResourceName(name)
	if projectId == "" {
		return nil, nil
	}
	obj, err := CreateResource(runtime, "gcp.project.networkSecurityService", map[string]*llx.RawData{
		"projectId": llx.StringData(projectId),
	})
	if err != nil {
		return nil, err
	}
	policies := obj.(*mqlGcpProjectNetworkSecurityService).GetTlsInspectionPolicies()
	if policies.Error != nil {
		return nil, policies.Error
	}
	for _, p := range policies.Data {
		policy, ok := p.(*mqlGcpProjectNetworkSecurityServiceTlsInspectionPolicy)
		if ok && policy.Name.Data == name {
			return policy, nil
		}
	}
	return nil, nil
}

// Secure Web Proxy gateway security policies

type mqlGcpProjectNetworkSecurityServiceGatewaySecurityPolicyInternal struct {
	cacheTlsInspectionPolicy string
}

func (g *mqlGcpProjectNetworkSecurityServiceGatewaySecurityPolicy) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectNetworkSecurityServiceGatewaySecurityPolicyRule) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectNetworkSecurityService) gatewaySecurityPolicies() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data
	httpClient, err := networkSecurityHTTPClientFor(g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	nsSvc, err := networksecurity.NewService(context.Background(), option.WithHTTPClient(httpClient))
	if err != nil {
		return nil, err
	}
	ctx := context.Background()

	regions := func() ([]string, error) {
		return listNetworkSecurityLocations(ctx, nsSvc, projectId)
	}
	res, err := listAcrossLocations("projects/"+projectId, regions, func(parent string) ([]any, error) {
		var res []any
		err := nsSvc.Projects.Locations.GatewaySecurityPolicies.List(parent).Pages(ctx, func(page *networksecurity.ListGatewaySecurityPoliciesResponse) error {
			for _, p := range page.GatewaySecurityPolicies {
				if p == nil {
					continue
				}
				mqlPolicy, err := CreateResource(g.MqlRuntime, "gcp.project.networkSecurityService.gatewaySecurityPolicy", map[string]*llx.RawData{
					"name":        llx.StringData(p.Name),
					"location":    llx.StringData(parseLocationFromPath(p.Name)),
					"description": llx.StringData(p.Description),
					"created":     llx.TimeDataPtr(parseTime(p.CreateTime)),
					"updated":     llx.TimeDataPtr(parseTime(p.UpdateTime)),
				})
				if err != nil {
					return err
				}
				mqlPolicy.(*mqlGcpProjectNetworkSecurityServiceGatewaySecurityPolicy).cacheTlsInspectionPolicy = p.TlsInspectionPolicy
				res = append(res, mqlPolicy)
			}
			return nil
		})
		return res, err
	})
	if err != nil {
		return listRefusal(err, "could not list gateway security policies", "networksecurity.gatewaySecurityPolicies.list")
	}
	return res, nil
}

func (g *mqlGcpProjectNetworkSecurityServiceGatewaySecurityPolicy) tlsInspectionPolicy() (*mqlGcpProjectNetworkSecurityServiceTlsInspectionPolicy, error) {
	policy, err := tlsInspectionPolicyByName(g.MqlRuntime, g.cacheTlsInspectionPolicy)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		g.TlsInspectionPolicy.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return policy, nil
}

func (g *mqlGcpProjectNetworkSecurityServiceGatewaySecurityPolicy) rules() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	httpClient, err := networkSecurityHTTPClientFor(g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	nsSvc, err := networksecurity.NewService(context.Background(), option.WithHTTPClient(httpClient))
	if err != nil {
		return nil, err
	}
	ctx := context.Background()

	res := []any{}
	err = nsSvc.Projects.Locations.GatewaySecurityPolicies.Rules.List(g.Name.Data).Pages(ctx, func(page *networksecurity.ListGatewaySecurityPolicyRulesResponse) error {
		for _, r := range page.GatewaySecurityPolicyRules {
			if r == nil {
				continue
			}
			mqlRule, err := CreateResource(g.MqlRuntime, "gcp.project.networkSecurityService.gatewaySecurityPolicy.rule", map[string]*llx.RawData{
				"name":                 llx.StringData(r.Name),
				"description":          llx.StringData(r.Description),
				"priority":             llx.IntData(r.Priority),
				"enabled":              llx.BoolData(r.Enabled),
				"basicProfile":         llx.StringData(r.BasicProfile),
				"sessionMatcher":       llx.StringData(r.SessionMatcher),
				"applicationMatcher":   llx.StringData(r.ApplicationMatcher),
				"tlsInspectionEnabled": llx.BoolData(r.TlsInspectionEnabled),
				"created":              llx.TimeDataPtr(parseTime(r.CreateTime)),
				"updated":              llx.TimeDataPtr(parseTime(r.UpdateTime)),
			})
			if err != nil {
				return err
			}
			res = append(res, mqlRule)
		}
		return nil
	})
	if err != nil {
		return listRefusal(err, "could not list gateway security policy rules", "networksecurity.gatewaySecurityPolicyRules.list")
	}
	return res, nil
}
