// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/env0/connection"
	"go.mondoo.com/mql/types"
)

// --- shared helpers -------------------------------------------------------

func env0Conn(runtime *plugin.Runtime) *connection.Env0Connection {
	return runtime.Connection.(*connection.Env0Connection)
}

func orgID(runtime *plugin.Runtime) (string, error) {
	return env0Conn(runtime).OrganizationID(context.Background())
}

// get reads an endpoint scoped to the scanned organization and classifies a
// refusal. Responses are memoized on the connection, so resolving references
// against an already fetched list costs no request.
func get(runtime *plugin.Runtime, path string, query url.Values, out any) error {
	if err := env0Conn(runtime).Get(context.Background(), path, query, out); err != nil {
		return connection.Classify(err)
	}
	return nil
}

// orgQuery returns the organizationId query most list endpoints take.
func orgQuery(runtime *plugin.Runtime) (url.Values, error) {
	id, err := orgID(runtime)
	if err != nil {
		return nil, connection.Classify(err)
	}
	return url.Values{"organizationId": []string{id}}, nil
}

// cachedList memoizes a decoded organization list on the connection, so the
// resources that resolve references against it share one request and one
// decode. Only lists the whole organization shares belong here; a per-item
// read is made once by the resource field that needs it.
func cachedList[T any](runtime *plugin.Runtime, key string, load func(*plugin.Runtime) ([]T, error)) ([]T, error) {
	v, err := env0Conn(runtime).Memo("list/"+key, func() (any, error) {
		return load(runtime)
	})
	if err != nil {
		return nil, err
	}
	return v.([]T), nil
}

// groupBy returns the records of a list grouped by a key, built once per
// connection. A record with an empty key is left out.
func groupBy[T any](runtime *plugin.Runtime, key string, fetch func(*plugin.Runtime) ([]T, error), keyOf func(*T) []string) (map[string][]*T, error) {
	v, err := env0Conn(runtime).Memo(key, func() (any, error) {
		recs, err := fetch(runtime)
		if err != nil {
			return nil, err
		}
		idx := map[string][]*T{}
		for i := range recs {
			for _, k := range keyOf(&recs[i]) {
				if k != "" {
					idx[k] = append(idx[k], &recs[i])
				}
			}
		}
		return idx, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(map[string][]*T), nil
}

// indexByID returns the records of a list keyed by ID. The map is built once
// per connection, so resolving many references against a list costs one
// decode, not one per reference. A record with an empty ID is left out.
func indexByID[T any](runtime *plugin.Runtime, key string, fetch func(*plugin.Runtime) ([]T, error), idOf func(*T) string) (map[string]*T, error) {
	v, err := env0Conn(runtime).Memo(key, func() (any, error) {
		recs, err := fetch(runtime)
		if err != nil {
			return nil, err
		}
		idx := make(map[string]*T, len(recs))
		for i := range recs {
			if id := idOf(&recs[i]); id != "" {
				idx[id] = &recs[i]
			}
		}
		return idx, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(map[string]*T), nil
}

// parseTime parses an env0 timestamp. env0 returns ISO 8601 strings; an empty
// or unparseable value is null, not the zero time.
func parseTime(s string) *time.Time {
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000Z0700", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return &t
		}
	}
	return nil
}

// ttlHours converts an env0 TTL duration such as `6-h`, `3-d`, `1-w`, or
// `1-M` to hours; a month counts as 30 days. Anything else, such as
// `Infinite` or `inherit`, is null.
func ttlHours(ttl *string) *int64 {
	if ttl == nil {
		return nil
	}
	num, unit, ok := strings.Cut(*ttl, "-")
	if !ok {
		return nil
	}
	n, err := strconv.ParseInt(num, 10, 64)
	if err != nil || n <= 0 {
		return nil
	}
	var per int64
	switch unit {
	case "h":
		per = 1
	case "d":
		per = 24
	case "w":
		per = 7 * 24
	case "M":
		per = 30 * 24
	default:
		return nil
	}
	h := n * per
	return &h
}

// present decodes whether a JSON value is set (not null, not an empty
// string) without holding the value itself.
type present bool

func (p *present) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	*p = present(s != "" && s != "null" && s != `""`)
	return nil
}

// strPtr returns nil for an empty string, so that an absent value reads null.
func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func strSliceToAny(in []string) []any {
	out := make([]any, len(in))
	for i := range in {
		out[i] = in[i]
	}
	return out
}

func intSliceToAny(in []int64) []any {
	out := make([]any, len(in))
	for i := range in {
		out[i] = in[i]
	}
	return out
}

// toDict round-trips a value through JSON into the generic shape a dict field
// holds.
func toDict(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func dictSlice[T any](in []T) ([]any, error) {
	out := make([]any, 0, len(in))
	for i := range in {
		d, err := toDict(in[i])
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// builtinRoles are the role names env0 ships. Any other role value on a user
// or an assignment is the identifier of a custom role.
var builtinRoles = map[string]bool{
	"Admin":    true,
	"User":     true,
	"Deployer": true,
	"Planner":  true,
	"Viewer":   true,
}

func isCustomRole(role string) bool {
	return role != "" && !builtinRoles[role]
}

// --- root -----------------------------------------------------------------

func (r *mqlEnv0) id() (string, error) {
	return "env0", nil
}

func (r *mqlEnv0) organization() (*mqlEnv0Organization, error) {
	res, err := NewResource(r.MqlRuntime, "env0.organization", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlEnv0Organization), nil
}

// --- organization ---------------------------------------------------------

type ipAllowlistRule struct {
	Type        string `json:"type"`
	Address     string `json:"address,omitempty"`
	Network     string `json:"network,omitempty"`
	Prefix      *int   `json:"prefix,omitempty"`
	Start       string `json:"start,omitempty"`
	End         string `json:"end,omitempty"`
	Family      string `json:"family,omitempty"`
	Description string `json:"description,omitempty"`
}

type organizationRecord struct {
	ID                                  string            `json:"id"`
	Name                                string            `json:"name"`
	Description                         string            `json:"description"`
	Mode                                string            `json:"mode"`
	Role                                string            `json:"role"`
	CreatedAt                           string            `json:"createdAt"`
	UpdatedAt                           string            `json:"updatedAt"`
	MaxTtl                              *string           `json:"maxTtl"`
	DefaultTtl                          *string           `json:"defaultTtl"`
	DoNotReportSkippedStatusChecks      bool              `json:"doNotReportSkippedStatusChecks"`
	DoNotConsiderMergeCommitsForPrPlans bool              `json:"doNotConsiderMergeCommitsForPrPlans"`
	EnableOidc                          bool              `json:"enableOidc"`
	EnforcePrCommenterPermissions       bool              `json:"enforcePrCommenterPermissions"`
	RequireVerifiedVcsUserIds           bool              `json:"requireVerifiedVcsUserIds"`
	AllowMergeableBypassForPrApply      bool              `json:"allowMergeableBypassForPrApply"`
	RequireDestroyEnvironmentPermission bool              `json:"requireDestroyEnvironmentPermission"`
	RequireApprovalForPrApplies         bool              `json:"requireApprovalForPrApplies"`
	DisablePrComments                   bool              `json:"disablePrComments"`
	AllowEnv0Secrets                    bool              `json:"allowEnv0Secrets"`
	AllowDuplicateEnvironmentNames      bool              `json:"allowDuplicateEnvironmentNames"`
	ApiKeyMaxLifetimeSeconds            *float64          `json:"apiKeyMaxLifetimeSeconds"`
	ProjectCustomFlowsPolicy            string            `json:"projectCustomFlowsPolicy"`
	RepositoryCustomFlowsPolicy         string            `json:"repositoryCustomFlowsPolicy"`
	RequireManageCustomFlowsPermission  bool              `json:"requireManageCustomFlowsPermission"`
	IsSelfHostedK8s                     bool              `json:"isSelfHostedK8s"`
	IPAllowlist                         []ipAllowlistRule `json:"ipAllowlist"`
	IPBlocked                           bool              `json:"ipBlocked"`
}

func fetchOrganization(runtime *plugin.Runtime) (*organizationRecord, error) {
	id, err := orgID(runtime)
	if err != nil {
		return nil, connection.Classify(err)
	}
	orgs, err := cachedList(runtime, "organizations", func(runtime *plugin.Runtime) ([]organizationRecord, error) {
		var orgs []organizationRecord
		err := get(runtime, "/organizations", nil, &orgs)
		return orgs, err
	})
	if err != nil {
		return nil, err
	}
	for i := range orgs {
		if orgs[i].ID == id {
			if orgs[i].IPBlocked {
				return nil, llx.Forbidden(fmt.Errorf("env0 organization %q blocks requests from this IP address", orgs[i].Name))
			}
			return &orgs[i], nil
		}
	}
	return nil, fmt.Errorf("env0 organization %q not found for this API key", id)
}

func initEnv0Organization(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	rec, err := fetchOrganization(runtime)
	if err != nil {
		return nil, nil, err
	}
	res, err := newEnv0Organization(runtime, rec)
	if err != nil {
		return nil, nil, err
	}
	return args, res, nil
}

func newEnv0Organization(runtime *plugin.Runtime, rec *organizationRecord) (*mqlEnv0Organization, error) {
	allowlist, err := dictSlice(rec.IPAllowlist)
	if err != nil {
		return nil, err
	}
	var maxLifetime *int64
	if rec.ApiKeyMaxLifetimeSeconds != nil {
		v := int64(*rec.ApiKeyMaxLifetimeSeconds)
		maxLifetime = &v
	}
	res, err := CreateResource(runtime, "env0.organization", map[string]*llx.RawData{
		"__id":                                llx.StringData(rec.ID),
		"id":                                  llx.StringData(rec.ID),
		"name":                                llx.StringData(rec.Name),
		"description":                         llx.StringData(rec.Description),
		"mode":                                llx.StringData(rec.Mode),
		"apiKeyRole":                          llx.StringData(rec.Role),
		"createdAt":                           llx.TimeDataPtr(parseTime(rec.CreatedAt)),
		"updatedAt":                           llx.TimeDataPtr(parseTime(rec.UpdatedAt)),
		"maxTtl":                              llx.StringDataPtr(rec.MaxTtl),
		"maxTtlHours":                         llx.IntDataPtr(ttlHours(rec.MaxTtl)),
		"defaultTtl":                          llx.StringDataPtr(rec.DefaultTtl),
		"defaultTtlHours":                     llx.IntDataPtr(ttlHours(rec.DefaultTtl)),
		"doNotReportSkippedStatusChecks":      llx.BoolData(rec.DoNotReportSkippedStatusChecks),
		"doNotConsiderMergeCommitsForPrPlans": llx.BoolData(rec.DoNotConsiderMergeCommitsForPrPlans),
		"oidcEnabled":                         llx.BoolData(rec.EnableOidc),
		"enforcePrCommenterPermissions":       llx.BoolData(rec.EnforcePrCommenterPermissions),
		"requireVerifiedVcsUserIds":           llx.BoolData(rec.RequireVerifiedVcsUserIds),
		"allowMergeableBypassForPrApply":      llx.BoolData(rec.AllowMergeableBypassForPrApply),
		"requireDestroyEnvironmentPermission": llx.BoolData(rec.RequireDestroyEnvironmentPermission),
		"requireApprovalForPrApplies":         llx.BoolData(rec.RequireApprovalForPrApplies),
		"prCommentsDisabled":                  llx.BoolData(rec.DisablePrComments),
		"allowEnv0Secrets":                    llx.BoolData(rec.AllowEnv0Secrets),
		"allowDuplicateEnvironmentNames":      llx.BoolData(rec.AllowDuplicateEnvironmentNames),
		"apiKeyMaxLifetimeSeconds":            llx.IntDataPtr(maxLifetime),
		"projectCustomFlowsPolicy":            llx.StringDataPtr(strPtr(rec.ProjectCustomFlowsPolicy)),
		"repositoryCustomFlowsPolicy":         llx.StringDataPtr(strPtr(rec.RepositoryCustomFlowsPolicy)),
		"requireManageCustomFlowsPermission":  llx.BoolData(rec.RequireManageCustomFlowsPermission),
		"selfHosted":                          llx.BoolData(rec.IsSelfHostedK8s),
		"ipAllowlist":                         llx.ArrayData(allowlist, types.Dict),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlEnv0Organization), nil
}

func (r *mqlEnv0Organization) id() (string, error) {
	return r.Id.Data, nil
}

// ssoConfigRecord is the single sign-on configuration; env0 answers null
// when none is configured.
type ssoConfigRecord struct {
	ConnectionID   string `json:"connectionId"`
	ConnectionName string `json:"connectionName"`
	Type           string `json:"type"`
}

type mqlEnv0OrganizationInternal struct {
	ssoOnce sync.Once
	sso     *ssoConfigRecord
	ssoErr  error
}

func (r *mqlEnv0Organization) fetchSso() (*ssoConfigRecord, error) {
	r.ssoOnce.Do(func() {
		var rec *ssoConfigRecord
		err := get(r.MqlRuntime, "/organizations/"+url.PathEscape(r.Id.Data)+"/sso", nil, &rec)
		if err != nil && connection.IsNotFound(err) {
			err = nil
		}
		r.sso, r.ssoErr = rec, err
	})
	return r.sso, r.ssoErr
}

func (r *mqlEnv0Organization) ssoEnabled() (bool, error) {
	rec, err := r.fetchSso()
	if err != nil {
		return false, err
	}
	return rec != nil && rec.Type != "", nil
}

func (r *mqlEnv0Organization) ssoType() (string, error) {
	rec, err := r.fetchSso()
	if err != nil {
		return "", err
	}
	if rec == nil || rec.Type == "" {
		r.SsoType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return rec.Type, nil
}

func (r *mqlEnv0Organization) ssoConnectionName() (string, error) {
	rec, err := r.fetchSso()
	if err != nil {
		return "", err
	}
	if rec == nil || rec.ConnectionName == "" {
		r.SsoConnectionName.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return rec.ConnectionName, nil
}
