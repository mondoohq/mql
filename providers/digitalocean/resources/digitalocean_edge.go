// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// listeners builds one resource per forwarding rule so the certificate a
// listener presents can be reached from the rule itself.
func (l *mqlDigitaloceanLoadBalancer) listeners() ([]any, error) {
	id := l.GetId()
	if id.Error != nil {
		return nil, id.Error
	}

	all := make([]any, 0, len(l.cacheForwardingRules))
	for _, rule := range l.cacheForwardingRules {
		res, err := CreateResource(l.MqlRuntime, "digitalocean.loadBalancer.listener", map[string]*llx.RawData{
			// An entry port can only be bound once per load balancer, so the
			// protocol and port pair is a stable key.
			"__id":           llx.StringData("digitalocean.loadBalancer.listener/" + id.Data + "/" + rule.EntryProtocol + ":" + strconv.Itoa(rule.EntryPort)),
			"loadBalancerId": llx.StringData(id.Data),
			"entryProtocol":  llx.StringData(rule.EntryProtocol),
			"entryPort":      llx.IntData(int64(rule.EntryPort)),
			"targetProtocol": llx.StringData(rule.TargetProtocol),
			"targetPort":     llx.IntData(int64(rule.TargetPort)),
			"tlsPassthrough": llx.BoolData(rule.TlsPassthrough),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlDigitaloceanLoadBalancerListener).cacheCertificateID = rule.CertificateID
		all = append(all, res)
	}
	return all, nil
}

type mqlDigitaloceanLoadBalancerListenerInternal struct {
	// cacheCertificateID holds the certificate the listener presents, so
	// certificate() can resolve it without refetching the load balancer.
	cacheCertificateID string
}

// certificate resolves the certificate the listener presents. A listener on a
// plaintext protocol, or one that passes TLS through to the backend, has none.
func (l *mqlDigitaloceanLoadBalancerListener) certificate() (*mqlDigitaloceanCertificate, error) {
	if l.cacheCertificateID == "" {
		l.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	parent, err := parentDigitalocean(l.MqlRuntime)
	if err != nil {
		return nil, err
	}
	cert, err := parent.certificateByID(l.cacheCertificateID)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		l.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return cert, nil
}

// appCorsPolicies flattens the CORS policy on each ingress route.
//
// Origins are written "<kind>:<value>" because the kind (exact, prefix, or
// regex) decides how broadly the origin matches, and a broad origin combined
// with allowCredentials is the misconfiguration worth finding.
func appCorsPolicies(spec *godo.AppSpec) []any {
	if spec == nil || spec.Ingress == nil {
		return []any{}
	}

	policies := []any{}
	for _, rule := range spec.Ingress.Rules {
		if rule == nil || rule.CORS == nil {
			continue
		}

		origins := []any{}
		for _, o := range rule.CORS.AllowOrigins {
			if o == nil {
				continue
			}
			switch {
			case o.Exact != "":
				origins = append(origins, "exact:"+o.Exact)
			case o.Prefix != "":
				origins = append(origins, "prefix:"+o.Prefix)
			case o.Regex != "":
				origins = append(origins, "regex:"+o.Regex)
			}
		}

		path := ""
		if rule.Match != nil && rule.Match.Path != nil && rule.Match.Path.Prefix != nil {
			path = *rule.Match.Path.Prefix
		}

		policies = append(policies, map[string]any{
			"path":             path,
			"allowOrigins":     origins,
			"allowMethods":     toAnySlice(rule.CORS.AllowMethods),
			"allowHeaders":     toAnySlice(rule.CORS.AllowHeaders),
			"exposeHeaders":    toAnySlice(rule.CORS.ExposeHeaders),
			"maxAge":           rule.CORS.MaxAge,
			"allowCredentials": rule.CORS.AllowCredentials,
		})
	}
	return policies
}

// appEnvVars lists the environment variables defined for the app and each of
// its components, reporting where each value is held and whether it is stored
// encrypted. Values themselves are never included.
func appEnvVars(spec *godo.AppSpec) []any {
	if spec == nil {
		return []any{}
	}

	vars := []any{}
	appendVars := func(component string, envs []*godo.AppVariableDefinition) {
		for _, e := range envs {
			if e == nil {
				continue
			}
			vars = append(vars, map[string]any{
				"component": component,
				"key":       e.Key,
				"scope":     string(e.Scope),
				"type":      string(e.Type),
			})
		}
	}

	// An empty component name marks a variable shared by the whole app.
	appendVars("", spec.Envs)
	// ForEachAppComponentSpec never returns an error when the callback doesn't.
	_ = spec.ForEachAppComponentSpec(func(c godo.AppComponentSpec) error {
		appendVars(c.GetName(), componentEnvs(c))
		return nil
	})
	return vars
}

// componentEnvs returns the environment variables declared on a component.
//
// AppComponentSpec exposes only the name and type, and the env vars live on
// each concrete spec, so this switches over the component types that carry
// them. Database components declare none. TestAppComponentEnvsCoverage fails if
// the SDK grows a component type this misses.
func componentEnvs(c godo.AppComponentSpec) []*godo.AppVariableDefinition {
	switch t := c.(type) {
	case *godo.AppServiceSpec:
		return t.Envs
	case *godo.AppWorkerSpec:
		return t.Envs
	case *godo.AppJobSpec:
		return t.Envs
	case *godo.AppStaticSiteSpec:
		return t.Envs
	case *godo.AppFunctionsSpec:
		return t.Envs
	}
	return nil
}

// appSecureHeader returns the header the ingress sets or strips, as a key,
// value, and whether it is removed rather than set.
func appSecureHeader(spec *godo.AppSpec) (key, value string, removed bool) {
	if spec == nil || spec.Ingress == nil || spec.Ingress.SecureHeader == nil {
		return "", "", false
	}
	h := spec.Ingress.SecureHeader
	return h.Key, h.Value, h.RemoveHeader
}

// toAnySlice widens a string slice for storage in a dict.
func toAnySlice(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

// ----- Load balancer settings blocks -----

// loadBalancerHealthProbeArgs maps a load balancer's health check. Zero
// ports, intervals, and thresholds are not values the API reports, so they
// read null, as does a path on a TCP probe.
func loadBalancerHealthProbeArgs(lbID string, hc *godo.HealthCheck) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.loadBalancer.healthProbe", lbID)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":                   llx.StringData(id),
		"protocol":               stringOrNull(hc.Protocol),
		"port":                   intOrNull(int64(hc.Port)),
		"path":                   stringOrNull(hc.Path),
		"checkIntervalSeconds":   intOrNull(int64(hc.CheckIntervalSeconds)),
		"responseTimeoutSeconds": intOrNull(int64(hc.ResponseTimeoutSeconds)),
		"healthyThreshold":       intOrNull(int64(hc.HealthyThreshold)),
		"unhealthyThreshold":     intOrNull(int64(hc.UnhealthyThreshold)),
		"proxyProtocol":          llx.BoolDataPtr(hc.ProxyProtocol),
	}, nil
}

func (l *mqlDigitaloceanLoadBalancer) healthProbe() (*mqlDigitaloceanLoadBalancerHealthProbe, error) {
	if l.cacheHealthCheck == nil {
		l.HealthProbe.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	args, err := loadBalancerHealthProbeArgs(l.Id.Data, l.cacheHealthCheck)
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(l.MqlRuntime, "digitalocean.loadBalancer.healthProbe", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlDigitaloceanLoadBalancerHealthProbe), nil
}

// loadBalancerSessionAffinityArgs maps a load balancer's sticky sessions. The
// cookie settings are only reported for cookie affinity.
func loadBalancerSessionAffinityArgs(lbID string, ss *godo.StickySessions) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.loadBalancer.sessionAffinity", lbID)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":             llx.StringData(id),
		"type":             stringOrNull(ss.Type),
		"cookieName":       stringOrNull(ss.CookieName),
		"cookieTtlSeconds": intOrNull(int64(ss.CookieTtlSeconds)),
	}, nil
}

func (l *mqlDigitaloceanLoadBalancer) sessionAffinity() (*mqlDigitaloceanLoadBalancerSessionAffinity, error) {
	if l.cacheStickySessions == nil {
		l.SessionAffinity.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	args, err := loadBalancerSessionAffinityArgs(l.Id.Data, l.cacheStickySessions)
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(l.MqlRuntime, "digitalocean.loadBalancer.sessionAffinity", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlDigitaloceanLoadBalancerSessionAffinity), nil
}

// loadBalancerGlobalSettingsArgs maps a global load balancer's routing
// settings. CDN state is null when the API sends no CDN block.
func loadBalancerGlobalSettingsArgs(lbID string, g *godo.GLBSettings) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.loadBalancer.globalSettings", lbID)
	if err != nil {
		return nil, err
	}
	var cdn *bool
	if g.CDN != nil {
		v := g.CDN.IsEnabled
		cdn = &v
	}
	priorities := make(map[string]any, len(g.RegionPriorities))
	for region, prio := range g.RegionPriorities {
		priorities[region] = int64(prio)
	}
	return map[string]*llx.RawData{
		"__id":              llx.StringData(id),
		"targetProtocol":    stringOrNull(g.TargetProtocol),
		"targetPort":        intOrNull(int64(g.TargetPort)),
		"cdnEnabled":        llx.BoolDataPtr(cdn),
		"regionPriorities":  llx.MapData(priorities, types.Int),
		"failoverThreshold": intOrNull(int64(g.FailoverThreshold)),
	}, nil
}

func (l *mqlDigitaloceanLoadBalancer) globalSettings() (*mqlDigitaloceanLoadBalancerGlobalSettings, error) {
	if l.cacheGLBSettings == nil {
		l.GlobalSettings.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	args, err := loadBalancerGlobalSettingsArgs(l.Id.Data, l.cacheGLBSettings)
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(l.MqlRuntime, "digitalocean.loadBalancer.globalSettings", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlDigitaloceanLoadBalancerGlobalSettings), nil
}

// loadBalancerDomainArgs maps one domain of a global load balancer. A domain
// name is unique on a load balancer, so it keys the resource.
func loadBalancerDomainArgs(lbID string, d *godo.LBDomain) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.loadBalancer.domain", lbID, d.Name)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":                      llx.StringData(id),
		"name":                      llx.StringData(d.Name),
		"isManaged":                 llx.BoolData(d.IsManaged),
		"status":                    stringOrNull(d.Status),
		"verificationErrorReasons":  llx.ArrayData(toStringSlice(d.VerificationErrorReasons), types.String),
		"sslValidationErrorReasons": llx.ArrayData(toStringSlice(d.SSLValidationErrorReasons), types.String),
	}, nil
}

type mqlDigitaloceanLoadBalancerDomainInternal struct {
	cacheCertificateID string
}

func (l *mqlDigitaloceanLoadBalancer) globalDomains() ([]any, error) {
	out := make([]any, 0, len(l.cacheDomains))
	for _, d := range l.cacheDomains {
		if d == nil {
			continue
		}
		args, err := loadBalancerDomainArgs(l.Id.Data, d)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(l.MqlRuntime, "digitalocean.loadBalancer.domain", args)
		if err != nil {
			return nil, err
		}
		res.(*mqlDigitaloceanLoadBalancerDomain).cacheCertificateID = d.CertificateID
		out = append(out, res)
	}
	return out, nil
}

func (d *mqlDigitaloceanLoadBalancerDomain) certificate() (*mqlDigitaloceanCertificate, error) {
	if d.cacheCertificateID == "" {
		d.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(d.MqlRuntime)
	if err != nil {
		return nil, err
	}
	cert, err := parent.certificateByID(d.cacheCertificateID)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		d.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return cert, nil
}
