// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/sentry/connection"
	"go.mondoo.com/mql/types"
)

func sentryConnection(runtime *plugin.Runtime) *connection.SentryConnection {
	return runtime.Connection.(*connection.SentryConnection)
}

// initSentryOrganization reads the organization the connection is scoped to.
// Every list field hangs off this resource. Every typed reference and every
// lookup init goes through organization(), so the cached resource is returned
// when it exists and the connection memoizes the record otherwise: the
// organization is read once per connection.
func initSentryOrganization(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	conn := sentryConnection(runtime)
	if res, ok := runtime.Resources.Get(ResourceSentryOrganization + "\x00" + organizationID(conn.Organization())); ok {
		return args, res, nil
	}
	org, err := conn.OrganizationRecord(context.Background())
	if err != nil {
		return nil, nil, err
	}
	return organizationArgs(org), nil, nil
}

// organizationArgs maps the organization record to the resource's fields.
// Settings the server leaves out are null rather than an invented default.
func organizationArgs(org *connection.Organization) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"id":                         llx.StringData(string(org.ID)),
		"slug":                       llx.StringData(org.Slug),
		"name":                       llx.StringData(org.Name),
		"status":                     optString(org.Status.ID),
		"createdAt":                  llx.TimeDataPtr(org.DateCreated),
		"regionUrl":                  optString(org.Links.RegionURL),
		"twoFactorRequired":          llx.BoolDataPtr(org.Require2FA),
		"requireEmailVerification":   llx.BoolDataPtr(org.RequireEmailVerification),
		"ssoEnabled":                 llx.BoolDataPtr(org.HasAuthProvider),
		"ssoRequired":                llx.BoolDataPtr(org.RequiresSso),
		"openMembership":             llx.BoolDataPtr(org.OpenMembership),
		"allowJoinRequests":          llx.BoolDataPtr(org.AllowJoinRequests),
		"allowMemberInvite":          llx.BoolDataPtr(org.AllowMemberInvite),
		"allowMemberProjectCreation": llx.BoolDataPtr(org.AllowMemberProjectCreation),
		"allowSuperuserAccess":       llx.BoolDataPtr(org.AllowSuperuserAccess),
		"defaultRole":                optString(org.DefaultRole),
		"allowSharedIssues":          llx.BoolDataPtr(org.AllowSharedIssues),
		"enhancedPrivacy":            llx.BoolDataPtr(org.EnhancedPrivacy),
		"eventsMemberAdmin":          llx.BoolDataPtr(org.EventsMemberAdmin),
		"alertsMemberWrite":          llx.BoolDataPtr(org.AlertsMemberWrite),
		"attachmentsRole":            optString(org.AttachmentsRole),
		"debugFilesRole":             optString(org.DebugFilesRole),
		"dataScrubber":               llx.BoolDataPtr(org.DataScrubber),
		"dataScrubberDefaults":       llx.BoolDataPtr(org.DataScrubberDefaults),
		"scrubIpAddresses":           llx.BoolDataPtr(org.ScrubIPAddresses),
		"sensitiveFields":            stringList(org.SensitiveFields),
		"safeFields":                 stringList(org.SafeFields),
		"scrapeJavaScript":           llx.BoolDataPtr(org.ScrapeJavaScript),
		"storeCrashReports":          llx.IntDataPtr(org.StoreCrashReports),
	}
}

func organizationID(slug string) string {
	return "sentry.organization/" + slug
}

func (r *mqlSentryOrganization) id() (string, error) {
	return organizationID(r.Slug.Data), nil
}

// organization returns the cached organization resource.
func organization(runtime *plugin.Runtime) (*mqlSentryOrganization, error) {
	res, err := NewResource(runtime, ResourceSentryOrganization, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlSentryOrganization), nil
}

func (r *mqlSentryOrganization) authProvider() (*mqlSentryAuthProvider, error) {
	conn := sentryConnection(r.MqlRuntime)
	ap, err := conn.Client().AuthProvider(context.Background(), conn.Organization())
	if err != nil {
		return nil, err
	}
	if ap == nil {
		r.AuthProvider.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(r.MqlRuntime, ResourceSentryAuthProvider, map[string]*llx.RawData{
		"__id":             llx.StringData("sentry.authProvider/" + r.Slug.Data),
		"id":               llx.StringData(string(ap.ID)),
		"providerName":     llx.StringData(ap.ProviderName),
		"requireLink":      llx.BoolDataPtr(ap.RequireLink),
		"scimEnabled":      llx.BoolDataPtr(ap.ScimEnabled),
		"defaultRole":      optString(ap.DefaultRole),
		"pendingLinkCount": llx.IntDataPtr(ap.PendingLinksCount),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlSentryAuthProvider), nil
}

// mqlSentryOrganizationInternal caches what is derived from the
// organization's lists: the monitors the alerts resolve their projects
// through, and the indexes typed references and lookups read. Each index is
// built once from the cached list; a failed build is not stored, so the next
// read retries.
type mqlSentryOrganizationInternal struct {
	monitorsLock     sync.Mutex
	monitorsFetched  bool
	monitorProjectID map[string]string

	indexLock sync.Mutex
	indexes   map[string]any
}

// cachedIndex returns the index stored under name, building it on first use.
// The build runs outside the lock, since it may read lists that build other
// indexes; when two callers race, the first stored index wins.
func cachedIndex[I any](org *mqlSentryOrganization, name string, build func() (I, error)) (I, error) {
	org.indexLock.Lock()
	if idx, ok := org.indexes[name]; ok {
		org.indexLock.Unlock()
		return idx.(I), nil
	}
	org.indexLock.Unlock()

	idx, err := build()
	if err != nil {
		var zero I
		return zero, err
	}
	org.indexLock.Lock()
	defer org.indexLock.Unlock()
	if existing, ok := org.indexes[name]; ok {
		return existing.(I), nil
	}
	if org.indexes == nil {
		org.indexes = map[string]any{}
	}
	org.indexes[name] = idx
	return idx, nil
}

// byID indexes a resource list by the key each resource reports. A resource
// with an empty key is left out.
func byID[T plugin.Resource](list []any, id func(T) string) map[string]T {
	out := make(map[string]T, len(list))
	for _, item := range list {
		if res, ok := item.(T); ok {
			if k := id(res); k != "" {
				out[k] = res
			}
		}
	}
	return out
}

// listIndex returns the index of one of the organization's lists on one key,
// built once per organization.
func listIndex[T plugin.Resource](runtime *plugin.Runtime, name string, get func(*mqlSentryOrganization) *plugin.TValue[[]any], key func(T) string) (map[string]T, error) {
	org, err := organization(runtime)
	if err != nil {
		return nil, err
	}
	return cachedIndex(org, name, func() (map[string]T, error) {
		list := get(org)
		if list.Error != nil {
			return nil, list.Error
		}
		return byID(list.Data, key), nil
	})
}

func membersByID(runtime *plugin.Runtime) (map[string]*mqlSentryMember, error) {
	return listIndex(runtime, "members/id", (*mqlSentryOrganization).GetMembers, func(m *mqlSentryMember) string { return m.Id.Data })
}

func membersByEmail(runtime *plugin.Runtime) (map[string]*mqlSentryMember, error) {
	return listIndex(runtime, "members/email", (*mqlSentryOrganization).GetMembers, func(m *mqlSentryMember) string { return m.Email.Data })
}

// membersByUserID indexes members by their user account; pending invites
// have none and are left out.
func membersByUserID(runtime *plugin.Runtime) (map[string]*mqlSentryMember, error) {
	return listIndex(runtime, "members/user", (*mqlSentryOrganization).GetMembers, func(m *mqlSentryMember) string { return m.userID })
}

func teamsByID(runtime *plugin.Runtime) (map[string]*mqlSentryTeam, error) {
	return listIndex(runtime, "teams/id", (*mqlSentryOrganization).GetTeams, func(t *mqlSentryTeam) string { return t.Id.Data })
}

func teamsBySlug(runtime *plugin.Runtime) (map[string]*mqlSentryTeam, error) {
	return listIndex(runtime, "teams/slug", (*mqlSentryOrganization).GetTeams, func(t *mqlSentryTeam) string { return t.Slug.Data })
}

func projectsByID(runtime *plugin.Runtime) (map[string]*mqlSentryProject, error) {
	return listIndex(runtime, "projects/id", (*mqlSentryOrganization).GetProjects, func(p *mqlSentryProject) string { return p.Id.Data })
}

func projectsBySlug(runtime *plugin.Runtime) (map[string]*mqlSentryProject, error) {
	return listIndex(runtime, "projects/slug", (*mqlSentryOrganization).GetProjects, func(p *mqlSentryProject) string { return p.Slug.Data })
}

func integrationsByID(runtime *plugin.Runtime) (map[string]*mqlSentryIntegration, error) {
	return listIndex(runtime, "integrations/id", (*mqlSentryOrganization).GetIntegrations, func(i *mqlSentryIntegration) string { return i.Id.Data })
}

// groupBy indexes a resource list by every key each resource reports,
// keeping the list order within each key.
func groupBy[T plugin.Resource](list []any, keys func(T) []string) map[string][]any {
	out := map[string][]any{}
	for _, item := range list {
		res, ok := item.(T)
		if !ok {
			continue
		}
		for _, k := range keys(res) {
			out[k] = append(out[k], res)
		}
	}
	return out
}

// lookupKey is one field a resource can be looked up by, with the index of
// the organization's cached list on that field.
type lookupKey[T plugin.Resource] struct {
	field string
	index func() (map[string]T, error)
}

func by[T plugin.Resource](field string, index func() (map[string]T, error)) lookupKey[T] {
	return lookupKey[T]{field: field, index: index}
}

// lookupInit resolves a resource created from one of its keys alone, as in
// sentry.team(slug: "backend"), against the organization's cached list. The
// first key present in args is used; a miss is a not-found error.
func lookupInit[T plugin.Resource](args map[string]*llx.RawData, name string, keys ...lookupKey[T]) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	fields := make([]string, 0, len(keys))
	for _, k := range keys {
		fields = append(fields, k.field)
		raw, ok := args[k.field]
		if !ok || raw == nil {
			continue
		}
		value, ok := raw.Value.(string)
		if !ok || value == "" {
			return nil, nil, fmt.Errorf("%s requires a non-empty %s", name, k.field)
		}
		resources, err := k.index()
		if err != nil {
			return nil, nil, err
		}
		if res, ok := resources[value]; ok {
			return args, res, nil
		}
		return nil, nil, fmt.Errorf("%s with %s %q not found", name, k.field, value)
	}
	return nil, nil, fmt.Errorf("%s requires one of: %s", name, strings.Join(fields, ", "))
}

// optString maps an unset value to null.
func optString(s string) *llx.RawData {
	if s == "" {
		return llx.NilData
	}
	return llx.StringData(s)
}

func toAnySlice(in []string) []any {
	out := make([]any, 0, len(in))
	for _, s := range in {
		out = append(out, s)
	}
	return out
}

func stringList(in []string) *llx.RawData {
	return llx.ArrayData(toAnySlice(in), types.String)
}
