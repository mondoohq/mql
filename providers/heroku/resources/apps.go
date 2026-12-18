// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"

	heroku "github.com/heroku/heroku-go/v6"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/heroku/connection"
	"go.mondoo.com/mql/types"
)

type mqlHerokuAppInternal struct {
	stackID        string
	stackName      string
	buildStackID   string
	buildStackName string
	teamID         string
	spaceID        string

	// detail holds the app info read for an app built from a team app
	// record, which carries no acm or generation.
	detailLock    sync.Mutex
	detailFetched bool
	detail        *heroku.App
}

func newHerokuApp(runtime *plugin.Runtime, a *heroku.App) (*mqlHerokuApp, error) {
	obj, err := CreateResource(runtime, "heroku.app", map[string]*llx.RawData{
		"__id":                         llx.StringData(a.ID),
		"id":                           llx.StringData(a.ID),
		"name":                         llx.StringData(a.Name),
		"region":                       llx.StringData(a.Region.Name),
		"generation":                   stringData(a.Generation.Name),
		"acmEnabled":                   llx.BoolData(a.Acm),
		"maintenanceEnabled":           llx.BoolData(a.Maintenance),
		"internalRouting":              llx.BoolDataPtr(a.InternalRouting),
		"ownerEmail":                   llx.StringData(a.Owner.Email),
		"gitUrl":                       stringData(a.GitURL),
		"webUrl":                       llx.StringDataPtr(a.WebURL),
		"buildpackProvidedDescription": llx.StringDataPtr(a.BuildpackProvidedDescription),
		"createdAt":                    timeData(a.CreatedAt),
		"updatedAt":                    timeData(a.UpdatedAt),
		"releasedAt":                   llx.TimeDataPtr(a.ReleasedAt),
		"archivedAt":                   llx.TimeDataPtr(a.ArchivedAt),
	})
	if err != nil {
		return nil, err
	}
	app := obj.(*mqlHerokuApp)
	app.stackID, app.stackName = a.Stack.ID, a.Stack.Name
	app.buildStackID, app.buildStackName = a.BuildStack.ID, a.BuildStack.Name
	switch {
	case a.Team != nil:
		app.teamID = a.Team.ID
	case a.Organization != nil:
		app.teamID = a.Organization.ID
	}
	if a.Space != nil {
		app.spaceID = a.Space.ID
	}
	return app, nil
}

func initHerokuApp(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id, name, identity, err := identityArgs("heroku.app", args)
	if err != nil {
		return nil, nil, err
	}
	app, err := findApp(runtime, id, name, identity)
	if err != nil {
		return nil, nil, err
	}
	if app == nil {
		return nil, nil, errors.New("heroku.app " + identity + " not found")
	}
	return nil, app, nil
}

// findApp resolves an app through the cached app list, and asks the API for an
// app the list does not carry (a team app the account has not joined). It
// returns nil when the API does not know the app.
func findApp(runtime *plugin.Runtime, id, name, identity string) (*mqlHerokuApp, error) {
	root, err := herokuRoot(runtime)
	if err != nil {
		return nil, err
	}
	if apps := root.GetApps(); apps.Error == nil {
		if found := root.findInList("heroku.app", apps.Data, id, name, appIDName); found != nil {
			return found.(*mqlHerokuApp), nil
		}
	}
	// An app another list already built (a team app) is not read again.
	if x, ok := cachedResource(runtime, "heroku.app", id); ok {
		return x.(*mqlHerokuApp), nil
	}
	a, err := fetchMissing(runtime, "heroku.app", identity, func() (*heroku.App, error) {
		return herokuConn(runtime).Client().AppInfo(context.Background(), identity)
	})
	if err != nil || a == nil {
		return nil, err
	}
	return newHerokuApp(runtime, a)
}

func appIDName(x any) (string, string) {
	a := x.(*mqlHerokuApp)
	return a.Id.Data, a.Name.Data
}

// newHerokuTeamApp builds an app from a team app record. The record carries
// no acm or generation; those are read from the app info when queried.
func newHerokuTeamApp(runtime *plugin.Runtime, teamID string, a *heroku.TeamApp) (*mqlHerokuApp, error) {
	ownerEmail := llx.NilData
	if a.Owner != nil {
		ownerEmail = stringData(a.Owner.Email)
	}
	obj, err := CreateResource(runtime, "heroku.app", map[string]*llx.RawData{
		"__id":                         llx.StringData(a.ID),
		"id":                           llx.StringData(a.ID),
		"name":                         llx.StringData(a.Name),
		"region":                       stringData(a.Region.Name),
		"maintenanceEnabled":           llx.BoolData(a.Maintenance),
		"internalRouting":              llx.BoolDataPtr(a.InternalRouting),
		"ownerEmail":                   ownerEmail,
		"gitUrl":                       stringData(a.GitURL),
		"webUrl":                       llx.StringDataPtr(a.WebURL),
		"buildpackProvidedDescription": llx.StringDataPtr(a.BuildpackProvidedDescription),
		"createdAt":                    timeData(a.CreatedAt),
		"updatedAt":                    timeData(a.UpdatedAt),
		"releasedAt":                   llx.TimeDataPtr(a.ReleasedAt),
		"archivedAt":                   llx.TimeDataPtr(a.ArchivedAt),
	})
	if err != nil {
		return nil, err
	}
	app := obj.(*mqlHerokuApp)
	app.stackID, app.stackName = a.Stack.ID, a.Stack.Name
	app.buildStackID, app.buildStackName = a.BuildStack.ID, a.BuildStack.Name
	app.teamID = teamID
	if a.Space != nil {
		app.spaceID = a.Space.ID
	}
	return app, nil
}

// appDetail reads the app info once, for the fields a team app record does
// not carry.
func (r *mqlHerokuApp) appDetail() (*heroku.App, error) {
	r.detailLock.Lock()
	defer r.detailLock.Unlock()
	if r.detailFetched {
		return r.detail, nil
	}
	a, err := herokuConn(r.MqlRuntime).Client().AppInfo(context.Background(), r.Id.Data)
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	r.detail, r.detailFetched = a, true
	return a, nil
}

func (r *mqlHerokuApp) acmEnabled() (bool, error) {
	a, err := r.appDetail()
	if err != nil {
		return false, err
	}
	return a.Acm, nil
}

func (r *mqlHerokuApp) generation() (string, error) {
	a, err := r.appDetail()
	if err != nil {
		return "", err
	}
	if a.Generation.Name == "" {
		r.Generation.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return a.Generation.Name, nil
}

func (r *mqlHerokuApp) stack() (*mqlHerokuStack, error) {
	s, err := stackRef(r.MqlRuntime, r.stackID, r.stackName)
	if err == nil && s == nil {
		r.Stack.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s, err
}

func (r *mqlHerokuApp) buildStack() (*mqlHerokuStack, error) {
	s, err := stackRef(r.MqlRuntime, r.buildStackID, r.buildStackName)
	if err == nil && s == nil {
		r.BuildStack.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s, err
}

func (r *mqlHerokuApp) team() (*mqlHerokuTeam, error) {
	if r.teamID == "" {
		r.Team.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return teamRef(r.MqlRuntime, r.teamID)
}

func (r *mqlHerokuApp) space() (*mqlHerokuSpace, error) {
	if r.spaceID == "" {
		r.Space.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return findSpace(r.MqlRuntime, r.spaceID, "", r.spaceID)
}

// configVarNames reads the app's config vars and keeps only their names. The
// API has no names-only endpoint; ConfigVarNames drops each value while the
// response is decoded.
func (r *mqlHerokuApp) configVarNames() ([]any, error) {
	var names connection.ConfigVarNames
	err := herokuConn(r.MqlRuntime).Client().Get(context.Background(), &names, "/apps/"+r.Id.Data+"/config-vars", nil, nil)
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeReadProtected)
	}
	return strSliceToAny(names), nil
}

func (r *mqlHerokuApp) collaborators() ([]any, error) {
	collabs, err := herokuConn(r.MqlRuntime).Client().CollaboratorList(context.Background(), r.Id.Data, connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(collabs))
	for i := range collabs {
		c := &collabs[i]
		perms := make([]any, 0, len(c.Permissions))
		for _, p := range c.Permissions {
			perms = append(perms, p.Name)
		}
		obj, err := CreateResource(r.MqlRuntime, "heroku.app.collaborator", map[string]*llx.RawData{
			"__id":        llx.StringData(r.Id.Data + "/collaborator/" + c.ID),
			"id":          llx.StringData(c.ID),
			"email":       llx.StringData(c.User.Email),
			"federated":   llx.BoolData(c.User.Federated),
			"role":        llx.StringDataPtr(c.Role),
			"permissions": llx.ArrayData(perms, types.String),
			"createdAt":   timeData(c.CreatedAt),
			"updatedAt":   timeData(c.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

type mqlHerokuDomainInternal struct {
	appID         string
	sniEndpointID string
}

func (r *mqlHerokuApp) domains() ([]any, error) {
	domains, err := herokuConn(r.MqlRuntime).Client().DomainList(context.Background(), r.Id.Data, connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(domains))
	for i := range domains {
		d := &domains[i]
		obj, err := CreateResource(r.MqlRuntime, "heroku.domain", map[string]*llx.RawData{
			"__id":            llx.StringData(d.ID),
			"id":              llx.StringData(d.ID),
			"hostname":        llx.StringData(d.Hostname),
			"kind":            llx.StringData(d.Kind),
			"cname":           llx.StringDataPtr(d.CName),
			"status":          llx.StringData(d.Status),
			"acmStatus":       llx.StringDataPtr(d.AcmStatus),
			"acmStatusReason": llx.StringDataPtr(d.AcmStatusReason),
			"createdAt":       timeData(d.CreatedAt),
			"updatedAt":       timeData(d.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		domain := obj.(*mqlHerokuDomain)
		domain.appID = r.Id.Data
		if d.SniEndpoint != nil {
			domain.sniEndpointID = d.SniEndpoint.ID
		}
		res = append(res, domain)
	}
	return res, nil
}

func (r *mqlHerokuDomain) sniEndpoint() (*mqlHerokuSniEndpoint, error) {
	if r.sniEndpointID == "" {
		r.SniEndpoint.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	app, err := findApp(r.MqlRuntime, r.appID, "", r.appID)
	if err != nil {
		return nil, err
	}
	if app != nil {
		endpoints := app.GetSniEndpoints()
		if endpoints.Error != nil {
			return nil, endpoints.Error
		}
		for _, x := range endpoints.Data {
			if e := x.(*mqlHerokuSniEndpoint); e.Id.Data == r.sniEndpointID {
				return e, nil
			}
		}
	}
	r.SniEndpoint.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

type mqlHerokuSniEndpointInternal struct {
	appID     string
	domainIDs []string
}

func (r *mqlHerokuApp) sniEndpoints() ([]any, error) {
	endpoints, err := herokuConn(r.MqlRuntime).Client().SniEndpointList(context.Background(), r.Id.Data, connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(endpoints))
	for i := range endpoints {
		e := &endpoints[i]
		cert := e.SSLCert
		obj, err := CreateResource(r.MqlRuntime, "heroku.sniEndpoint", map[string]*llx.RawData{
			"__id":                  llx.StringData(e.ID),
			"id":                    llx.StringData(e.ID),
			"name":                  llx.StringData(e.Name),
			"displayName":           llx.StringDataPtr(e.DisplayName),
			"certificateSubject":    stringData(cert.Subject),
			"certificateIssuer":     stringData(cert.Issuer),
			"certificateStartsAt":   timeData(cert.StartsAt),
			"certificateExpiresAt":  timeData(cert.ExpiresAt),
			"certificateCaSigned":   llx.BoolData(cert.IsCaSigned),
			"certificateSelfSigned": llx.BoolData(cert.IsSelfSigned),
			"certificateDomains":    llx.ArrayData(strSliceToAny(anyStrings(cert.CertDomains)), types.String),
			"createdAt":             timeData(e.CreatedAt),
			"updatedAt":             timeData(e.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		endpoint := obj.(*mqlHerokuSniEndpoint)
		endpoint.appID = r.Id.Data
		endpoint.domainIDs = e.Domains
		res = append(res, endpoint)
	}
	return res, nil
}

// anyStrings keeps the string elements of a decoded JSON array.
func anyStrings(in []any) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func (r *mqlHerokuSniEndpoint) domains() ([]any, error) {
	app, err := findApp(r.MqlRuntime, r.appID, "", r.appID)
	if err != nil || app == nil {
		return []any{}, err
	}
	domains := app.GetDomains()
	if domains.Error != nil {
		return nil, domains.Error
	}
	res := []any{}
	for _, x := range domains.Data {
		d := x.(*mqlHerokuDomain)
		if domainServedBy(d.Id.Data, d.Hostname.Data, d.sniEndpointID, r.Id.Data, r.domainIDs) {
			res = append(res, d)
		}
	}
	return res, nil
}

// domainServedBy reports whether a domain belongs to an SNI endpoint: the
// domain names the endpoint, or the endpoint lists the domain by id or
// hostname.
func domainServedBy(domainID, hostname, domainEndpointID, endpointID string, endpointDomains []string) bool {
	if domainEndpointID != "" && domainEndpointID == endpointID {
		return true
	}
	for _, d := range endpointDomains {
		if d != "" && (d == domainID || strings.EqualFold(d, hostname)) {
			return true
		}
	}
	return false
}

type mqlHerokuAddonInternal struct {
	appID string
}

func newHerokuAddon(runtime *plugin.Runtime, a *heroku.AddOn) (*mqlHerokuAddon, error) {
	obj, err := CreateResource(runtime, "heroku.addon", map[string]*llx.RawData{
		"__id":              llx.StringData(a.ID),
		"id":                llx.StringData(a.ID),
		"name":              llx.StringData(a.Name),
		"service":           llx.StringData(a.AddonService.Name),
		"plan":              llx.StringData(a.Plan.Name),
		"externalId":        stringData(a.ProviderID),
		"state":             llx.StringData(a.State),
		"configVarNames":    llx.ArrayData(strSliceToAny(a.ConfigVars), types.String),
		"billingEntityType": stringData(a.BillingEntity.Type),
		"createdAt":         timeData(a.CreatedAt),
		"updatedAt":         timeData(a.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	addon := obj.(*mqlHerokuAddon)
	addon.appID = a.App.ID
	return addon, nil
}

// addons returns the add-ons the app owns or has attached. For an app in the
// account's app list they come from two account-wide lists (add-ons and
// attachments) read once for all apps; any other app is read on its own.
func (r *mqlHerokuApp) addons() ([]any, error) {
	root, err := herokuRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if apps := root.GetApps(); apps.Error == nil && root.findInList("heroku.app", apps.Data, r.Id.Data, "", appIDName) != nil {
		byApp, perApp, err := root.addonIndex()
		if err != nil {
			return nil, err
		}
		if !perApp[r.Id.Data] {
			if list, ok := byApp[r.Id.Data]; ok {
				return list, nil
			}
			return []any{}, nil
		}
	}

	addons, err := herokuConn(r.MqlRuntime).Client().AddOnListByApp(context.Background(), r.Id.Data, connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(addons))
	for i := range addons {
		addon, err := newHerokuAddon(r.MqlRuntime, &addons[i])
		if err != nil {
			return nil, err
		}
		res = append(res, addon)
	}
	return res, nil
}

// addonIndex reads every add-on and every attachment the account can see, once,
// and groups the add-ons by the apps that own or attach them. An app an
// attachment ties to an add-on the add-on list lacks is marked for a per-app
// read.
func (r *mqlHeroku) addonIndex() (map[string][]any, map[string]bool, error) {
	r.addonLock.Lock()
	defer r.addonLock.Unlock()
	if r.addonsLoaded {
		return r.addonsByApp, r.addonsPerApp, nil
	}
	client := herokuConn(r.MqlRuntime).Client()
	addons, err := client.AddOnList(context.Background(), connection.ListRange())
	if err != nil {
		return nil, nil, connection.Classify(err, connection.ScopeRead)
	}
	attachments, err := client.AddOnAttachmentList(context.Background(), connection.ListRange())
	if err != nil {
		return nil, nil, connection.Classify(err, connection.ScopeRead)
	}

	byID := make(map[string]*mqlHerokuAddon, len(addons))
	byApp := map[string][]any{}
	for i := range addons {
		addon, err := newHerokuAddon(r.MqlRuntime, &addons[i])
		if err != nil {
			return nil, nil, err
		}
		byID[addon.Id.Data] = addon
		byApp[addon.appID] = append(byApp[addon.appID], addon)
	}
	perApp := map[string]bool{}
	groupAttachments(byApp, perApp, byID, attachments)

	r.addonsByApp, r.addonsPerApp, r.addonsLoaded = byApp, perApp, true
	return byApp, perApp, nil
}

// groupAttachments adds to byApp each add-on attached to an app other than its
// billing app. An attachment to an add-on that byID lacks marks the app in
// perApp.
func groupAttachments(byApp map[string][]any, perApp map[string]bool, byID map[string]*mqlHerokuAddon, attachments []heroku.AddOnAttachment) {
	for i := range attachments {
		att := &attachments[i]
		appID, addonID := att.App.ID, att.Addon.ID
		if appID == "" || addonID == "" || att.Addon.App.ID == appID {
			continue
		}
		addon, ok := byID[addonID]
		if !ok {
			perApp[appID] = true
			continue
		}
		dup := false
		for _, x := range byApp[appID] {
			if x.(*mqlHerokuAddon).Id.Data == addonID {
				dup = true
				break
			}
		}
		if !dup {
			byApp[appID] = append(byApp[appID], addon)
		}
	}
}

func (r *mqlHerokuAddon) app() (*mqlHerokuApp, error) {
	if r.appID == "" {
		r.App.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	app, err := findApp(r.MqlRuntime, r.appID, "", r.appID)
	if err == nil && app == nil {
		r.App.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return app, err
}

func (r *mqlHerokuApp) formations() ([]any, error) {
	formations, err := herokuConn(r.MqlRuntime).Client().FormationList(context.Background(), r.Id.Data, connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(formations))
	for i := range formations {
		f := &formations[i]
		size := f.DynoSize.Name
		if size == "" {
			size = f.Size
		}
		obj, err := CreateResource(r.MqlRuntime, "heroku.formation", map[string]*llx.RawData{
			"__id":      llx.StringData(f.ID),
			"id":        llx.StringData(f.ID),
			"type":      llx.StringData(f.Type),
			"quantity":  llx.IntData(int64(f.Quantity)),
			"size":      stringData(size),
			"createdAt": timeData(f.CreatedAt),
			"updatedAt": timeData(f.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

func (r *mqlHerokuApp) dynos() ([]any, error) {
	dynos, err := herokuConn(r.MqlRuntime).Client().DynoList(context.Background(), r.Id.Data, connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(dynos))
	for i := range dynos {
		d := &dynos[i]
		obj, err := CreateResource(r.MqlRuntime, "heroku.dyno", map[string]*llx.RawData{
			"__id":           llx.StringData(d.ID),
			"id":             llx.StringData(d.ID),
			"name":           llx.StringData(d.Name),
			"type":           llx.StringData(d.Type),
			"size":           llx.StringData(d.Size),
			"state":          llx.StringData(d.State),
			"releaseVersion": llx.IntData(int64(d.Release.Version)),
			"createdAt":      timeData(d.CreatedAt),
			"updatedAt":      timeData(d.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

type mqlHerokuDrainInternal struct {
	appID   string
	addonID string
}

func (r *mqlHerokuApp) drains() ([]any, error) {
	drains, err := herokuConn(r.MqlRuntime).Client().LogDrainList(context.Background(), r.Id.Data, connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(drains))
	for i := range drains {
		d := &drains[i]
		scheme, host := urlParts(d.URL)
		obj, err := CreateResource(r.MqlRuntime, "heroku.drain", map[string]*llx.RawData{
			"__id":      llx.StringData(d.ID),
			"id":        llx.StringData(d.ID),
			"urlScheme": stringData(scheme),
			"urlHost":   stringData(host),
			"createdAt": timeData(d.CreatedAt),
			"updatedAt": timeData(d.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		drain := obj.(*mqlHerokuDrain)
		drain.appID = r.Id.Data
		if d.Addon != nil {
			drain.addonID = d.Addon.ID
		}
		res = append(res, drain)
	}
	return res, nil
}

// urlParts returns the scheme and host of an outbound URL (a log drain, an
// OAuth redirect). Credentials, path and query are dropped, since such a URL
// often carries a token. A URL that does not parse yields empty parts rather
// than leaking the raw value.
func urlParts(raw string) (scheme, host string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", ""
	}
	return strings.ToLower(u.Scheme), u.Host
}

func (r *mqlHerokuDrain) addon() (*mqlHerokuAddon, error) {
	if r.addonID == "" {
		r.Addon.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	app, err := findApp(r.MqlRuntime, r.appID, "", r.appID)
	if err != nil {
		return nil, err
	}
	if app != nil {
		addons := app.GetAddons()
		if addons.Error != nil {
			return nil, addons.Error
		}
		for _, x := range addons.Data {
			if a := x.(*mqlHerokuAddon); a.Id.Data == r.addonID {
				return a, nil
			}
		}
	}
	r.Addon.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
