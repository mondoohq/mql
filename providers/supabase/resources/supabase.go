// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/supabase/connection"
)

// id names the root resource after the scope of its connection. A discovered
// organization or project asset shares the resource cache of the connection
// that discovered it, so a single id would hand every asset the discovery
// root's resource, whose organization and project lists are unscoped: each
// project asset would then evaluate every project of the organization.
func (r *mqlSupabase) id() (string, error) {
	c := supabaseConn(r.MqlRuntime)
	id := "supabase"
	if org := c.OrganizationFilter(); org != "" {
		id += "/organization/" + org
	}
	if ref := c.ProjectFilter(); ref != "" {
		id += "/project/" + ref
	}
	return id, nil
}

// --- shared helpers -------------------------------------------------------

// apiTime decodes a Management API timestamp. Timestamps arrive as RFC 3339
// strings, some with fractional seconds; an absent or empty value stays nil.
type apiTime struct {
	t *time.Time
}

// timeLayouts are the shapes a timestamp is accepted in. The API documents
// RFC 3339, and the layout without a zone covers a timestamp stored without
// one.
var timeLayouts = []string{
	time.RFC3339Nano,
	"2006-01-02T15:04:05.999999999",
	"2006-01-02 15:04:05.999999999Z07:00",
}

func (a *apiTime) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "null" || s == "" {
		return nil
	}
	var str string
	if err := json.Unmarshal(b, &str); err != nil {
		return err
	}
	a.t = parseAPITime(str)
	return nil
}

func parseAPITime(str string) *time.Time {
	if str == "" {
		return nil
	}
	for _, layout := range timeLayouts {
		if tt, err := time.Parse(layout, str); err == nil {
			return &tt
		}
	}
	// A timestamp whose shape changed is reported as null rather than failing
	// the resource, but logged so the change is visible.
	log.Warn().Str("value", str).Msg("supabase> could not parse timestamp; reporting it as null")
	return nil
}

// Time returns the decoded time value, or nil when the source was absent.
func (a apiTime) Time() *time.Time {
	return a.t
}

// strSliceToAny widens a string slice into an any slice for llx.ArrayData.
func strSliceToAny(in []string) []any {
	out := make([]any, len(in))
	for i := range in {
		out[i] = in[i]
	}
	return out
}

// itoa renders an integer as a string.
func itoa(v int64) string {
	return strconv.FormatInt(v, 10)
}

// splitList splits a comma-separated setting into its trimmed, non-empty
// entries.
func splitList(s string) []string {
	out := []string{}
	for part := range strings.SplitSeq(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// supabaseConn returns the Supabase connection backing the runtime.
func supabaseConn(runtime *plugin.Runtime) *connection.SupabaseConnection {
	return runtime.Connection.(*connection.SupabaseConnection)
}

// getSupabase returns the root resource. Cross-resource accessors go through
// it so they reuse its cached organization and project lists.
func getSupabase(runtime *plugin.Runtime) (*mqlSupabase, error) {
	res, err := CreateResource(runtime, "supabase", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlSupabase), nil
}

// projectByRef resolves a project from the root resource's project list.
func projectByRef(runtime *plugin.Runtime, ref string) (*mqlSupabaseProject, error) {
	if ref == "" {
		return nil, nil
	}
	root, err := getSupabase(runtime)
	if err != nil {
		return nil, err
	}
	projects := root.GetProjects()
	if projects.Error != nil {
		return nil, projects.Error
	}
	for _, it := range projects.Data {
		if project, ok := it.(*mqlSupabaseProject); ok && project.Ref.Data == ref {
			return project, nil
		}
	}
	return nil, nil
}

// organizationBySlug resolves an organization from the root resource's
// organization list.
func organizationBySlug(runtime *plugin.Runtime, slug string) (*mqlSupabaseOrganization, error) {
	if slug == "" {
		return nil, nil
	}
	root, err := getSupabase(runtime)
	if err != nil {
		return nil, err
	}
	organizations := root.GetOrganizations()
	if organizations.Error != nil {
		return nil, organizations.Error
	}
	for _, it := range organizations.Data {
		if org, ok := it.(*mqlSupabaseOrganization); ok && org.Slug.Data == slug {
			return org, nil
		}
	}
	return nil, nil
}
