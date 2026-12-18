// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/sentry/connection"
)

func (r *mqlSentryOrganization) integrations() ([]any, error) {
	conn := sentryConnection(r.MqlRuntime)
	list, err := conn.Client().Integrations(context.Background(), conn.Organization())
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, i := range list {
		accountType := ""
		if i.AccountType != nil {
			accountType = *i.AccountType
		}
		res, err := CreateResource(r.MqlRuntime, ResourceSentryIntegration, map[string]*llx.RawData{
			"id":                            llx.StringData(string(i.ID)),
			"name":                          optString(i.Name),
			"providerKey":                   optString(i.Provider.Key),
			"providerName":                  optString(i.Provider.Name),
			"domainName":                    optString(i.DomainName),
			"accountType":                   optString(accountType),
			"status":                        optString(i.Status),
			"organizationIntegrationStatus": optString(i.OrganizationIntegrationStatus),
			"scopes":                        stringList(i.Scopes),
			"features":                      stringList(i.Provider.Features),
			"externalId":                    optString(string(i.ExternalID)),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlSentryIntegration) id() (string, error) {
	return "sentry.integration/" + r.Id.Data, nil
}

func initSentryIntegration(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return lookupInit(args, "sentry.integration",
		by("id", func() (map[string]*mqlSentryIntegration, error) { return integrationsByID(runtime) }),
	)
}

type mqlSentryRepositoryInternal struct {
	integrationID string
}

func (r *mqlSentryOrganization) repositories() ([]any, error) {
	conn := sentryConnection(r.MqlRuntime)
	list, err := conn.Client().Repositories(context.Background(), conn.Organization())
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, repo := range list {
		provider := ""
		if repo.Provider != nil {
			provider = repo.Provider.Name
		}
		res, err := CreateResource(r.MqlRuntime, ResourceSentryRepository, map[string]*llx.RawData{
			"id":        llx.StringData(string(repo.ID)),
			"name":      llx.StringData(repo.Name),
			"url":       llx.StringDataPtr(repo.URL),
			"provider":  optString(provider),
			"status":    llx.StringDataPtr(repo.Status),
			"createdAt": llx.TimeDataPtr(repo.DateCreated),
		})
		if err != nil {
			return nil, err
		}
		rr := res.(*mqlSentryRepository)
		rr.integrationID = string(repo.IntegrationID)
		out = append(out, rr)
	}
	return out, nil
}

func (r *mqlSentryRepository) id() (string, error) {
	return "sentry.repository/" + r.Id.Data, nil
}

func initSentryRepository(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	index := func(name string, key func(*mqlSentryRepository) string) func() (map[string]*mqlSentryRepository, error) {
		return func() (map[string]*mqlSentryRepository, error) {
			return listIndex(runtime, "repositories/"+name, (*mqlSentryOrganization).GetRepositories, key)
		}
	}
	return lookupInit(args, "sentry.repository",
		by("id", index("id", func(r *mqlSentryRepository) string { return r.Id.Data })),
		by("name", index("name", func(r *mqlSentryRepository) string { return r.Name.Data })),
	)
}

func (r *mqlSentryRepository) integration() (*mqlSentryIntegration, error) {
	if r.integrationID == "" {
		r.Integration.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	integrations, err := integrationsByID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if i, ok := integrations[r.integrationID]; ok {
		return i, nil
	}
	r.Integration.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlSentryOrganization) customIntegrations() ([]any, error) {
	conn := sentryConnection(r.MqlRuntime)
	list, err := conn.Client().SentryApps(context.Background(), conn.Organization())
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, app := range list {
		res, err := CreateResource(r.MqlRuntime, ResourceSentryCustomIntegration, customIntegrationArgs(app))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// customIntegrationArgs maps a custom integration to the resource's fields.
// Only the scheme and host of the webhook and redirect URLs are kept, since a
// URL can carry a secret in its user info, path or query.
func customIntegrationArgs(app connection.SentryApp) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"uuid":              llx.StringData(app.UUID),
		"slug":              llx.StringData(app.Slug),
		"name":              optString(app.Name),
		"status":            optString(app.Status),
		"author":            llx.StringDataPtr(app.Author),
		"scopes":            stringList(app.Scopes),
		"events":            stringList(app.Events),
		"webhookUrlHost":    optString(connection.URLHost(app.WebhookURL)),
		"webhookUrlScheme":  optString(connection.URLScheme(app.WebhookURL)),
		"redirectUrlHost":   optString(connection.URLHost(app.RedirectURL)),
		"redirectUrlScheme": optString(connection.URLScheme(app.RedirectURL)),
		"allowedOrigins":    stringList(app.AllowedOrigins),
		"alertable":         llx.BoolDataPtr(app.IsAlertable),
		"verifyInstall":     llx.BoolDataPtr(app.VerifyInstall),
	}
}

func (r *mqlSentryCustomIntegration) id() (string, error) {
	return "sentry.customIntegration/" + r.Uuid.Data, nil
}

func initSentryCustomIntegration(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	index := func(name string, key func(*mqlSentryCustomIntegration) string) func() (map[string]*mqlSentryCustomIntegration, error) {
		return func() (map[string]*mqlSentryCustomIntegration, error) {
			return listIndex(runtime, "customIntegrations/"+name, (*mqlSentryOrganization).GetCustomIntegrations, key)
		}
	}
	return lookupInit(args, "sentry.customIntegration",
		by("uuid", index("uuid", func(a *mqlSentryCustomIntegration) string { return a.Uuid.Data })),
		by("slug", index("slug", func(a *mqlSentryCustomIntegration) string { return a.Slug.Data })),
	)
}

type mqlSentryAuthTokenInternal struct {
	projectLastUsedID string
}

func (r *mqlSentryOrganization) authTokens() ([]any, error) {
	conn := sentryConnection(r.MqlRuntime)
	list, err := conn.Client().OrgAuthTokens(context.Background(), conn.Organization())
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, t := range list {
		res, err := CreateResource(r.MqlRuntime, ResourceSentryAuthToken, map[string]*llx.RawData{
			"id":         llx.StringData(string(t.ID)),
			"name":       optString(t.Name),
			"scopes":     stringList(t.Scopes),
			"createdAt":  llx.TimeDataPtr(t.DateCreated),
			"lastUsedAt": llx.TimeDataPtr(t.DateLastUsed),
		})
		if err != nil {
			return nil, err
		}
		tok := res.(*mqlSentryAuthToken)
		tok.projectLastUsedID = string(t.ProjectLastUsedID)
		out = append(out, tok)
	}
	return out, nil
}

func (r *mqlSentryAuthToken) id() (string, error) {
	return "sentry.authToken/" + r.Id.Data, nil
}

func initSentryAuthToken(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return lookupInit(args, "sentry.authToken",
		by("id", func() (map[string]*mqlSentryAuthToken, error) {
			return listIndex(runtime, "authTokens/id", (*mqlSentryOrganization).GetAuthTokens, func(t *mqlSentryAuthToken) string { return t.Id.Data })
		}),
	)
}

func (r *mqlSentryAuthToken) projectLastUsed() (*mqlSentryProject, error) {
	if r.projectLastUsedID == "" {
		r.ProjectLastUsed.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	projects, err := projectsByID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if p, ok := projects[r.projectLastUsedID]; ok {
		return p, nil
	}
	r.ProjectLastUsed.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
