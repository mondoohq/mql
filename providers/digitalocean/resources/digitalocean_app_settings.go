// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"strconv"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
	"go.mondoo.com/mql/types"
)

// ----- App-wide spec settings -----

// appSettings holds the app-wide switches of an app spec.
type appSettings struct {
	egressType              string
	maintenanceEnabled      bool
	maintenanceArchived     bool
	disableEdgeCache        bool
	disableEmailObfuscation bool
	features                []any
}

// appSpecSettings reads the app-wide switches. An archived app is always in
// maintenance mode, as the spec documents, so archiving reports both.
func appSpecSettings(spec *godo.AppSpec) appSettings {
	st := appSettings{features: []any{}}
	if spec == nil {
		return st
	}
	if spec.Egress != nil {
		st.egressType = string(spec.Egress.Type)
	}
	if spec.Maintenance != nil {
		st.maintenanceArchived = spec.Maintenance.Archive
		st.maintenanceEnabled = spec.Maintenance.Enabled || spec.Maintenance.Archive
	}
	st.disableEdgeCache = spec.DisableEdgeCache
	st.disableEmailObfuscation = spec.DisableEmailObfuscation
	st.features = toStringSlice(spec.Features)
	return st
}

// ----- Component references -----

// componentByName resolves a component of the app by name. Component names
// are unique within an app across every component type.
func (r *mqlDigitaloceanApp) componentByName(name string) (*mqlDigitaloceanAppComponent, error) {
	if name == "" {
		return nil, nil
	}
	comps := r.GetComponents()
	if comps.Error != nil {
		return nil, comps.Error
	}
	for _, c := range comps.Data {
		mc, ok := c.(*mqlDigitaloceanAppComponent)
		if ok && mc.Name.Data == name {
			return mc, nil
		}
	}
	return nil, nil
}

// appComponentRef resolves a component name through the owning app, setting
// the null state on the target when the name is empty or not in the spec.
func appComponentRef(app *mqlDigitaloceanApp, name string, target *plugin.TValue[*mqlDigitaloceanAppComponent]) (*mqlDigitaloceanAppComponent, error) {
	if app == nil || name == "" {
		target.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	c, err := app.componentByName(name)
	if err != nil {
		return nil, err
	}
	if c == nil {
		target.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return c, nil
}

// ----- Environment variables -----

// appEnvVar is one environment variable together with the component that
// declares it; an empty component marks a variable shared by the whole app.
type appEnvVar struct {
	component string
	def       *godo.AppVariableDefinition
}

// appEnvVarDefs lists the variables declared on the app and on each
// component, in spec order.
func appEnvVarDefs(spec *godo.AppSpec) []appEnvVar {
	if spec == nil {
		return nil
	}
	var out []appEnvVar
	for _, e := range spec.Envs {
		if e != nil {
			out = append(out, appEnvVar{def: e})
		}
	}
	_ = spec.ForEachAppComponentSpec(func(c godo.AppComponentSpec) error {
		for _, e := range componentEnvs(c) {
			if e != nil {
				out = append(out, appEnvVar{component: c.GetName(), def: e})
			}
		}
		return nil
	})
	return out
}

// appEnvVarArgs maps one environment variable. The value is never read: a
// GENERAL value is plain text that may still be a credential, and a SECRET
// value is ciphertext. A key is unique within its component, so component and
// key identify the variable.
func appEnvVarArgs(appID string, v appEnvVar) (map[string]*llx.RawData, error) {
	scope := v.component
	if scope == "" {
		scope = "#app"
	}
	id, err := resourceID("digitalocean.app.envVar", appID, scope, v.def.Key)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":  llx.StringData(id),
		"key":   llx.StringData(v.def.Key),
		"scope": stringOrNull(string(v.def.Scope)),
		"type":  stringOrNull(string(v.def.Type)),
	}, nil
}

type mqlDigitaloceanAppEnvVarInternal struct {
	cacheApp       *mqlDigitaloceanApp
	cacheComponent string
}

func (r *mqlDigitaloceanApp) environmentVariables() ([]any, error) {
	if r.Id.Data == "" {
		return nil, errors.New("cannot list app environment variables without an app id")
	}
	defs := appEnvVarDefs(r.cacheSpec)
	out := make([]any, 0, len(defs))
	for _, v := range defs {
		args, err := appEnvVarArgs(r.Id.Data, v)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.app.envVar", args)
		if err != nil {
			return nil, err
		}
		ev := res.(*mqlDigitaloceanAppEnvVar)
		ev.cacheApp = r
		ev.cacheComponent = v.component
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanAppEnvVar) component() (*mqlDigitaloceanAppComponent, error) {
	return appComponentRef(r.cacheApp, r.cacheComponent, &r.Component)
}

// ----- CORS policies -----

// appCorsOrigins writes each allowed origin as "<kind>:<value>".
func appCorsOrigins(origins []*godo.AppStringMatch) []any {
	out := []any{}
	for _, o := range origins {
		if o == nil {
			continue
		}
		switch {
		case o.Exact != "":
			out = append(out, "exact:"+o.Exact)
		case o.Prefix != "":
			out = append(out, "prefix:"+o.Prefix)
		case o.Regex != "":
			out = append(out, "regex:"+o.Regex)
		}
	}
	return out
}

// appCorsPolicyArgs maps the CORS policy of one ingress rule. Rules carry no
// id, so the rule's position in the spec keys the policy.
func appCorsPolicyArgs(appID string, pos int, rule *godo.AppIngressSpecRule) (map[string]*llx.RawData, string, error) {
	id, err := resourceID("digitalocean.app.corsPolicy", appID, strconv.Itoa(pos))
	if err != nil {
		return nil, "", err
	}
	path := ""
	if rule.Match != nil && rule.Match.Path != nil && rule.Match.Path.Prefix != nil {
		path = *rule.Match.Path.Prefix
	}
	component := ""
	if rule.Component != nil {
		component = rule.Component.Name
	}
	c := rule.CORS
	return map[string]*llx.RawData{
		"__id":             llx.StringData(id),
		"path":             stringOrNull(path),
		"allowOrigins":     llx.ArrayData(appCorsOrigins(c.AllowOrigins), types.String),
		"allowMethods":     llx.ArrayData(toStringSlice(c.AllowMethods), types.String),
		"allowHeaders":     llx.ArrayData(toStringSlice(c.AllowHeaders), types.String),
		"exposeHeaders":    llx.ArrayData(toStringSlice(c.ExposeHeaders), types.String),
		"maxAge":           stringOrNull(c.MaxAge),
		"allowCredentials": llx.BoolData(c.AllowCredentials),
	}, component, nil
}

type mqlDigitaloceanAppCorsPolicyInternal struct {
	cacheApp       *mqlDigitaloceanApp
	cacheComponent string
}

func (r *mqlDigitaloceanApp) corsRules() ([]any, error) {
	out := []any{}
	if r.cacheSpec == nil || r.cacheSpec.Ingress == nil {
		return out, nil
	}
	for i, rule := range r.cacheSpec.Ingress.Rules {
		if rule == nil || rule.CORS == nil {
			continue
		}
		args, component, err := appCorsPolicyArgs(r.Id.Data, i, rule)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.app.corsPolicy", args)
		if err != nil {
			return nil, err
		}
		p := res.(*mqlDigitaloceanAppCorsPolicy)
		p.cacheApp = r
		p.cacheComponent = component
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanAppCorsPolicy) component() (*mqlDigitaloceanAppComponent, error) {
	return appComponentRef(r.cacheApp, r.cacheComponent, &r.Component)
}

// ----- Custom domains -----

// appDomainArgs maps one domain attached to the app.
func appDomainArgs(appID string, d *godo.AppDomain) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.app.domain", appID, d.ID)
	if err != nil {
		return nil, err
	}
	spec := d.Spec
	if spec == nil {
		spec = &godo.AppDomainSpec{}
	}
	return map[string]*llx.RawData{
		"__id":                 llx.StringData(id),
		"id":                   llx.StringData(d.ID),
		"name":                 llx.StringData(spec.Domain),
		"type":                 stringOrNull(string(spec.Type)),
		"wildcard":             llx.BoolData(spec.Wildcard),
		"zone":                 stringOrNull(spec.Zone),
		"minimumTlsVersion":    stringOrNull(spec.MinimumTLSVersion),
		"phase":                stringOrNull(string(d.Phase)),
		"certificateExpiresAt": timeOrNull(d.CertificateExpiresAt),
	}, nil
}

func (r *mqlDigitaloceanApp) customDomains() ([]any, error) {
	out := make([]any, 0, len(r.cacheDomains))
	for _, d := range r.cacheDomains {
		if d == nil {
			continue
		}
		args, err := appDomainArgs(r.Id.Data, d)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.app.domain", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// ----- Database components -----

// appDatabaseComponentArgs maps one database component. The cluster name is
// kept off the resource and resolved by the cluster accessor.
func appDatabaseComponentArgs(appID string, d *godo.AppDatabaseSpec) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.app.databaseComponent", appID, d.Name)
	if err != nil {
		return nil, err
	}
	engine := string(d.Engine)
	if d.Engine == godo.AppDatabaseSpecEngine_Unset {
		engine = ""
	}
	return map[string]*llx.RawData{
		"__id":       llx.StringData(id),
		"name":       llx.StringData(d.Name),
		"engine":     stringOrNull(engine),
		"version":    stringOrNull(d.Version),
		"production": llx.BoolData(d.Production),
		"dbName":     stringOrNull(d.DBName),
		"dbUser":     stringOrNull(d.DBUser),
	}, nil
}

type mqlDigitaloceanAppDatabaseComponentInternal struct {
	cacheClusterName string
}

func (r *mqlDigitaloceanApp) databaseComponents() ([]any, error) {
	out := []any{}
	if r.cacheSpec == nil {
		return out, nil
	}
	for _, d := range r.cacheSpec.Databases {
		if d == nil {
			continue
		}
		args, err := appDatabaseComponentArgs(r.Id.Data, d)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.app.databaseComponent", args)
		if err != nil {
			return nil, err
		}
		res.(*mqlDigitaloceanAppDatabaseComponent).cacheClusterName = d.ClusterName
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanAppDatabaseComponent) cluster() (*mqlDigitaloceanDatabase, error) {
	if r.cacheClusterName == "" {
		r.Cluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	db, err := parent.databaseByName(r.cacheClusterName)
	if err != nil {
		return nil, err
	}
	if db == nil {
		r.Cluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return db, nil
}

// appDatabaseClusterNames lists the distinct cluster names the app's database
// components attach to.
func appDatabaseClusterNames(spec *godo.AppSpec) []string {
	if spec == nil {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, d := range spec.Databases {
		if d == nil || d.ClusterName == "" {
			continue
		}
		if _, ok := seen[d.ClusterName]; ok {
			continue
		}
		seen[d.ClusterName] = struct{}{}
		out = append(out, d.ClusterName)
	}
	return out
}

func (r *mqlDigitaloceanApp) databases() ([]any, error) {
	names := appDatabaseClusterNames(r.cacheSpec)
	out := make([]any, 0, len(names))
	if len(names) == 0 {
		return out, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		db, err := parent.databaseByName(n)
		if err != nil {
			return nil, err
		}
		if db != nil {
			out = append(out, db)
		}
	}
	return out, nil
}

// ----- Component health -----

// appComponentHealthArgs maps the health of one component.
func appComponentHealthArgs(appID string, h *godo.ComponentHealth) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.app.componentHealth", appID, h.Name)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":               llx.StringData(id),
		"state":              llx.StringData(string(h.State)),
		"cpuUsagePercent":    llx.FloatData(h.CPUUsagePercent),
		"memoryUsagePercent": llx.FloatData(h.MemoryUsagePercent),
		"replicasDesired":    llx.IntData(h.ReplicasDesired),
		"replicasReady":      llx.IntData(h.ReplicasReady),
	}, nil
}

type mqlDigitaloceanAppComponentHealthInternal struct {
	cacheApp       *mqlDigitaloceanApp
	cacheComponent string
}

func (r *mqlDigitaloceanApp) health() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	h, _, err := conn.Client().Apps.GetAppHealth(context.Background(), r.Id.Data)
	if err != nil {
		// An app that has never deployed has no health to report.
		if isDoNotFound(err) {
			return []any{}, nil
		}
		return nil, classifyDoError(err)
	}
	out := []any{}
	if h == nil {
		return out, nil
	}
	for _, c := range h.Components {
		if c == nil || c.Name == "" {
			continue
		}
		args, err := appComponentHealthArgs(r.Id.Data, c)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.app.componentHealth", args)
		if err != nil {
			return nil, err
		}
		ch := res.(*mqlDigitaloceanAppComponentHealth)
		ch.cacheApp = r
		ch.cacheComponent = c.Name
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanAppComponentHealth) component() (*mqlDigitaloceanAppComponent, error) {
	return appComponentRef(r.cacheApp, r.cacheComponent, &r.Component)
}
