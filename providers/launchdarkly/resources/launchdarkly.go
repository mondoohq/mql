// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	ldapi "github.com/launchdarkly/api-client-go/v27"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/launchdarkly/connection"
	"go.mondoo.com/mql/types"
)

const (
	// auditLogWindow is how far back the audit log is read.
	auditLogWindow = 7 * 24 * time.Hour
	// auditLogMaxEntries caps the number of audit log entries read.
	auditLogMaxEntries = 200
)

// initLaunchdarkly fills the account's static fields from the caller
// identity. They are plain fields in launchdarkly.lr, so the runtime reads
// them from the creation arguments and never calls an accessor.
func initLaunchdarkly(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	conn := runtime.Connection.(*connection.LaunchdarklyConnection)
	identity, err := conn.CallerIdentity(context.Background())
	if err != nil {
		return nil, nil, err
	}
	args["__id"] = llx.StringData("launchdarkly/" + identity.GetAccountId())
	args["accountId"] = llx.StringDataPtr(identity.AccountId)
	args["authKind"] = llx.StringDataPtr(identity.AuthKind)
	args["tokenKind"] = llx.StringDataPtr(identity.TokenKind)
	return args, nil, nil
}

func conn(runtime *plugin.Runtime) *connection.LaunchdarklyConnection {
	return runtime.Connection.(*connection.LaunchdarklyConnection)
}

// account returns the root resource of the runtime, whose lists are read
// once and shared by every typed reference.
func account(runtime *plugin.Runtime) (*mqlLaunchdarkly, error) {
	res, err := NewResource(runtime, "launchdarkly", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlLaunchdarkly), nil
}

type mqlLaunchdarklyInternal struct {
	indexLock sync.Mutex
	// indexes holds the account's listings keyed for lookups, by index name.
	indexes map[string]map[string]any
}

// index returns the resources of one of the account's listings keyed by
// keys, built once per listing. Every typed reference and every init looks
// resources up here, so a lookup costs neither an API call nor a scan.
func (r *mqlLaunchdarkly) index(name string, list *plugin.TValue[[]any], keys func(any) []string) (map[string]any, error) {
	if list.Error != nil {
		return nil, list.Error
	}
	r.indexLock.Lock()
	defer r.indexLock.Unlock()
	if idx, ok := r.indexes[name]; ok {
		return idx, nil
	}
	idx := make(map[string]any, len(list.Data))
	for _, item := range list.Data {
		for _, k := range keys(item) {
			if k == "" {
				continue
			}
			if _, dup := idx[k]; !dup {
				idx[k] = item
			}
		}
	}
	if r.indexes == nil {
		r.indexes = map[string]map[string]any{}
	}
	r.indexes[name] = idx
	return idx, nil
}

// lookup returns the resource of an account listing that key names, nil when
// key is empty or the listing has no such resource.
func lookup[T any](runtime *plugin.Runtime, key string, name string, list func(*mqlLaunchdarkly) *plugin.TValue[[]any], keys func(T) []string) (T, error) {
	var zero T
	if key == "" {
		return zero, nil
	}
	acc, err := account(runtime)
	if err != nil {
		return zero, err
	}
	idx, err := acc.index(name, list(acc), func(item any) []string { return keys(item.(T)) })
	if err != nil {
		return zero, err
	}
	if res, ok := idx[key]; ok {
		return res.(T), nil
	}
	return zero, nil
}

// stringArg returns the string value of an init argument, empty when it is
// absent or not a string.
func stringArg(args map[string]*llx.RawData, name string) string {
	if v, ok := args[name]; ok && v != nil {
		if s, ok := v.Value.(string); ok {
			return s
		}
	}
	return ""
}

// notFound is the error of an init whose lookup misses.
func notFound(resource, field, value string) error {
	return fmt.Errorf("%s with %s %q not found", resource, field, value)
}

func (r *mqlLaunchdarkly) members() ([]any, error) {
	members, err := conn(r.MqlRuntime).ListMembers(context.Background())
	if err != nil {
		return nil, err
	}
	return newMembers(r.MqlRuntime, members)
}

func (r *mqlLaunchdarkly) teams() ([]any, error) {
	teams, err := conn(r.MqlRuntime).ListTeams(context.Background())
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(teams))
	for i := range teams {
		t, err := newTeam(r.MqlRuntime, &teams[i])
		if err != nil {
			return nil, err
		}
		res = append(res, t)
	}
	return res, nil
}

func (r *mqlLaunchdarkly) customRoles() ([]any, error) {
	roles, err := conn(r.MqlRuntime).ListCustomRoles(context.Background())
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(roles))
	for i := range roles {
		role, err := newCustomRole(r.MqlRuntime, &roles[i])
		if err != nil {
			return nil, err
		}
		res = append(res, role)
	}
	return res, nil
}

func (r *mqlLaunchdarkly) accessTokens() ([]any, error) {
	tokens, err := conn(r.MqlRuntime).ListAccessTokens(context.Background())
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(tokens))
	for i := range tokens {
		t, err := newAccessToken(r.MqlRuntime, &tokens[i])
		if err != nil {
			return nil, err
		}
		res = append(res, t)
	}
	return res, nil
}

func (r *mqlLaunchdarkly) projects() ([]any, error) {
	projects, err := conn(r.MqlRuntime).ListProjects(context.Background())
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(projects))
	for i := range projects {
		p, err := newProject(r.MqlRuntime, &projects[i])
		if err != nil {
			return nil, err
		}
		res = append(res, p)
	}
	return res, nil
}

func (r *mqlLaunchdarkly) webhooks() ([]any, error) {
	hooks, err := conn(r.MqlRuntime).ListWebhooks(context.Background())
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(hooks))
	for i := range hooks {
		h, err := newWebhook(r.MqlRuntime, &hooks[i])
		if err != nil {
			return nil, err
		}
		res = append(res, h)
	}
	return res, nil
}

func (r *mqlLaunchdarkly) relayProxyConfigurations() ([]any, error) {
	configs, err := conn(r.MqlRuntime).ListRelayProxyConfigurations(context.Background())
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(configs))
	for i := range configs {
		c, err := newRelayProxyConfiguration(r.MqlRuntime, &configs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, c)
	}
	return res, nil
}

func (r *mqlLaunchdarkly) ipAllowlist() (*mqlLaunchdarklyIpAllowlist, error) {
	res, err := NewResource(r.MqlRuntime, "launchdarkly.ipAllowlist", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlLaunchdarklyIpAllowlist), nil
}

// initLaunchdarklyIpAllowlist reads the account's IP allowlist. The resource
// shares its path with the account's ipAllowlist field, so both the field
// and the resource path resolve through here.
func initLaunchdarklyIpAllowlist(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	acc, err := account(runtime)
	if err != nil {
		return nil, nil, err
	}
	allowlist, err := conn(runtime).GetIPAllowlist(context.Background())
	if err != nil {
		return nil, nil, err
	}
	args["__id"] = llx.StringData(acc.AccountId.Data + "/ipAllowlist")
	args["sessionAllowlistEnabled"] = llx.BoolData(allowlist.SessionAllowlistEnabled)
	args["apiTokenAllowlistEnabled"] = llx.BoolData(allowlist.APITokenAllowlistEnabled)
	args["entries"] = llx.ArrayData(allowlistEntries(allowlist.Entries), types.Dict)
	return args, nil, nil
}

// allowlistEntries turns IP allowlist entries into dicts.
func allowlistEntries(entries []ldapi.IpAllowlistEntryResponse) []any {
	res := make([]any, 0, len(entries))
	for _, e := range entries {
		entry := map[string]any{
			"id":        e.Id,
			"ipAddress": e.IpAddress,
			"createdAt": msTimeString(e.CreatedAt),
			"updatedAt": msTimeString(e.UpdatedAt),
		}
		if e.Description != nil {
			entry["description"] = *e.Description
		} else {
			entry["description"] = nil
		}
		res = append(res, entry)
	}
	return res
}

func (r *mqlLaunchdarkly) auditLog() ([]any, error) {
	after := time.Now().Add(-auditLogWindow).UnixMilli()
	entries, truncated, err := conn(r.MqlRuntime).ListAuditLog(context.Background(), after, auditLogMaxEntries)
	if err != nil {
		return nil, err
	}
	if truncated {
		log.Warn().Int("entries", len(entries)).Dur("window", auditLogWindow).
			Msg("launchdarkly> the audit log window has more entries than are read; auditLog holds only the newest")
	}
	res := make([]any, 0, len(entries))
	for i := range entries {
		e, err := newAuditLogEntry(r.MqlRuntime, &entries[i])
		if err != nil {
			return nil, err
		}
		res = append(res, e)
	}
	return res, nil
}

// statements turns LaunchDarkly policy statements into dicts. Absent lists
// are empty lists, so a check on `actions` never meets a null.
func statements(stmts []ldapi.Statement) []any {
	res := make([]any, 0, len(stmts))
	for _, s := range stmts {
		res = append(res, map[string]any{
			"effect":       s.Effect,
			"actions":      strSlice(s.Actions),
			"notActions":   strSlice(s.NotActions),
			"resources":    strSlice(s.Resources),
			"notResources": strSlice(s.NotResources),
		})
	}
	return res
}

func strSlice(in []string) []any {
	res := make([]any, 0, len(in))
	for _, s := range in {
		res = append(res, s)
	}
	return res
}

// roleAttributes turns role attributes into a map of string lists. Absent
// attributes are an empty map.
func roleAttributes(attrs *map[string][]string) map[string]any {
	res := map[string]any{}
	if attrs == nil {
		return res
	}
	for k, v := range *attrs {
		res[k] = strSlice(v)
	}
	return res
}

// msTime turns Unix epoch milliseconds into a time. LaunchDarkly reports 0
// for a time it has no value for, which is null.
func msTime(ms int64) *time.Time {
	if ms <= 0 {
		return nil
	}
	t := time.UnixMilli(ms).UTC()
	return &t
}

// msTimeString is msTime as an RFC 3339 string, for dict values. A time
// with no value is nil.
func msTimeString(ms int64) any {
	t := msTime(ms)
	if t == nil {
		return nil
	}
	return t.Format(time.RFC3339)
}

// msTimePtr is msTime for an optional value.
func msTimePtr(ms *int64) *time.Time {
	if ms == nil {
		return nil
	}
	return msTime(*ms)
}

// urlParts returns the host and the scheme of a URL, without the path, the
// query or any user info, which may carry credentials.
func urlParts(raw string) (host string, scheme string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", ""
	}
	return u.Hostname(), u.Scheme
}
