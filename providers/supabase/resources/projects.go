// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/supabase/connection"
	"go.mondoo.com/mql/types"
)

// projectRecord is an entry of GET /v1/projects.
type projectRecord struct {
	Ref              string          `json:"ref"`
	OrganizationSlug string          `json:"organization_slug"`
	Name             string          `json:"name"`
	Region           string          `json:"region"`
	CreatedAt        apiTime         `json:"created_at"`
	Status           string          `json:"status"`
	Database         *projectDBEntry `json:"database"`
}

type projectDBEntry struct {
	Host           string `json:"host"`
	Version        string `json:"version"`
	PostgresEngine string `json:"postgres_engine"`
	ReleaseChannel string `json:"release_channel"`
}

// mqlSupabaseProjectInternal keeps the organization the project belongs to
// and the policies read for all of its tables in one catalog query.
type mqlSupabaseProjectInternal struct {
	cacheOrgSlug string

	policiesLock    sync.Mutex
	policiesFetched bool
	policiesByOid   map[int64][]policyRow
}

// projects lists every project the token can access, narrowed to the
// organization and project the connection is scoped to.
func (r *mqlSupabase) projects() ([]any, error) {
	c := supabaseConn(r.MqlRuntime)

	var records []projectRecord
	if err := c.Get(context.Background(), "/v1/projects", nil, &records); err != nil {
		return nil, connection.Classify(err)
	}

	orgFilter := c.OrganizationFilter()
	projectFilter := c.ProjectFilter()

	res := []any{}
	for i := range records {
		rec := &records[i]
		if orgFilter != "" && rec.OrganizationSlug != orgFilter {
			continue
		}
		if projectFilter != "" && rec.Ref != projectFilter {
			continue
		}
		project, err := newSupabaseProject(r.MqlRuntime, rec)
		if err != nil {
			return nil, err
		}
		res = append(res, project)
	}
	return res, nil
}

func newSupabaseProject(runtime *plugin.Runtime, rec *projectRecord) (*mqlSupabaseProject, error) {
	db := rec.Database
	if db == nil {
		db = &projectDBEntry{}
	}
	res, err := CreateResource(runtime, "supabase.project", map[string]*llx.RawData{
		"__id":                   llx.StringData(rec.Ref),
		"ref":                    llx.StringData(rec.Ref),
		"name":                   llx.StringData(rec.Name),
		"region":                 llx.StringData(rec.Region),
		"status":                 llx.StringData(rec.Status),
		"createdAt":              llx.TimeDataPtr(rec.CreatedAt.Time()),
		"databaseHost":           llx.StringData(db.Host),
		"databaseVersion":        llx.StringData(db.Version),
		"databaseEngine":         llx.StringData(db.PostgresEngine),
		"databaseReleaseChannel": llx.StringData(db.ReleaseChannel),
	})
	if err != nil {
		return nil, err
	}
	project := res.(*mqlSupabaseProject)
	project.cacheOrgSlug = rec.OrganizationSlug
	return project, nil
}

func (p *mqlSupabaseProject) id() (string, error) {
	return p.Ref.Data, nil
}

// projectPath builds a Management API path under the project.
func (p *mqlSupabaseProject) projectPath(suffix string) string {
	return projectPath(p.Ref.Data, suffix)
}

// projectPath builds a Management API path under the project with the given
// ref.
func projectPath(ref, suffix string) string {
	return "/v1/projects/" + url.PathEscape(ref) + suffix
}

func (p *mqlSupabaseProject) organization() (*mqlSupabaseOrganization, error) {
	org, err := organizationBySlug(p.MqlRuntime, p.cacheOrgSlug)
	if err != nil {
		return nil, err
	}
	if org == nil {
		p.Organization.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return org, nil
}

// --- security advisor -----------------------------------------------------

// advisorsRecord is the body of GET /v1/projects/{ref}/advisors/security.
type advisorsRecord struct {
	Lints []advisorLintRecord `json:"lints"`
}

type advisorLintRecord struct {
	Name        string         `json:"name"`
	Title       string         `json:"title"`
	Level       string         `json:"level"`
	Facing      string         `json:"facing"`
	Categories  []string       `json:"categories"`
	Description string         `json:"description"`
	Detail      string         `json:"detail"`
	Remediation string         `json:"remediation"`
	Metadata    map[string]any `json:"metadata"`
	CacheKey    string         `json:"cache_key"`
}

func (p *mqlSupabaseProject) securityLints() ([]any, error) {
	c := supabaseConn(p.MqlRuntime)
	var rec advisorsRecord
	if err := c.Get(context.Background(), p.projectPath("/advisors/security"), nil, &rec); err != nil {
		return nil, connection.Classify(err)
	}

	res := []any{}
	for i, lint := range rec.Lints {
		// The cache key identifies a finding; fall back to its position so a
		// finding without one cannot collide with another.
		key := lint.CacheKey
		if key == "" {
			key = lint.Name + "/" + itoa(int64(i))
		}
		var metadata any
		if lint.Metadata != nil {
			metadata = lint.Metadata
		}
		obj, err := CreateResource(p.MqlRuntime, "supabase.project.advisorLint", map[string]*llx.RawData{
			"__id":        llx.StringData(p.Ref.Data + "/lint/" + key),
			"name":        llx.StringData(lint.Name),
			"title":       llx.StringData(lint.Title),
			"level":       llx.StringData(lint.Level),
			"facing":      llx.StringData(lint.Facing),
			"categories":  llx.ArrayData(strSliceToAny(lint.Categories), types.String),
			"description": llx.StringData(lint.Description),
			"detail":      llx.StringData(lint.Detail),
			"remediation": llx.StringData(lint.Remediation),
			"metadata":    llx.DictData(metadata),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// --- storage --------------------------------------------------------------

// bucketRecord is an entry of GET /v1/projects/{ref}/storage/buckets.
type bucketRecord struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Owner     string  `json:"owner"`
	Public    bool    `json:"public"`
	CreatedAt apiTime `json:"created_at"`
	UpdatedAt apiTime `json:"updated_at"`
}

func (p *mqlSupabaseProject) buckets() ([]any, error) {
	c := supabaseConn(p.MqlRuntime)
	var records []bucketRecord
	if err := c.Get(context.Background(), p.projectPath("/storage/buckets"), nil, &records); err != nil {
		return nil, connection.Classify(err)
	}

	res := []any{}
	for _, rec := range records {
		obj, err := CreateResource(p.MqlRuntime, "supabase.project.bucket", map[string]*llx.RawData{
			"__id":      llx.StringData(p.Ref.Data + "/bucket/" + rec.ID),
			"id":        llx.StringData(rec.ID),
			"name":      llx.StringData(rec.Name),
			"owner":     llx.StringData(rec.Owner),
			"public":    llx.BoolData(rec.Public),
			"createdAt": llx.TimeDataPtr(rec.CreatedAt.Time()),
			"updatedAt": llx.TimeDataPtr(rec.UpdatedAt.Time()),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// --- API keys -------------------------------------------------------------

// apiKeyRecord is an entry of GET /v1/projects/{ref}/api-keys. The record
// also carries the key value and its hash; neither is decoded, so neither can
// reach a resource.
type apiKeyRecord struct {
	ID          *string `json:"id"`
	Name        string  `json:"name"`
	Type        *string `json:"type"`
	Description *string `json:"description"`
	// SecretJwtTemplate holds the claims a secret key is issued with, such as
	// its role. It is a template, not a credential.
	SecretJwtTemplate map[string]any `json:"secret_jwt_template"`
	InsertedAt        apiTime        `json:"inserted_at"`
	UpdatedAt         apiTime        `json:"updated_at"`
}

func derefString(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

func (p *mqlSupabaseProject) apiKeys() ([]any, error) {
	c := supabaseConn(p.MqlRuntime)
	var records []apiKeyRecord
	if err := c.Get(context.Background(), p.projectPath("/api-keys"), nil, &records); err != nil {
		return nil, connection.Classify(err)
	}

	res := []any{}
	for _, rec := range records {
		keyID := derefString(rec.ID)
		// Legacy keys carry no identifier, but their names are unique.
		cacheID := keyID
		if cacheID == "" {
			cacheID = "name:" + rec.Name
		}
		obj, err := CreateResource(p.MqlRuntime, "supabase.project.apiKey", map[string]*llx.RawData{
			"__id":              llx.StringData(p.Ref.Data + "/apiKey/" + cacheID),
			"id":                llx.StringData(keyID),
			"name":              llx.StringData(rec.Name),
			"type":              llx.StringData(derefString(rec.Type)),
			"description":       llx.StringData(derefString(rec.Description)),
			"secretJwtTemplate": llx.DictData(dictOrNil(rec.SecretJwtTemplate)),
			"createdAt":         llx.TimeDataPtr(rec.InsertedAt.Time()),
			"updatedAt":         llx.TimeDataPtr(rec.UpdatedAt.Time()),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// legacyApiKeysRecord is the body of GET /v1/projects/{ref}/api-keys/legacy.
type legacyApiKeysRecord struct {
	Enabled bool `json:"enabled"`
}

func (p *mqlSupabaseProject) legacyApiKeysEnabled() (bool, error) {
	c := supabaseConn(p.MqlRuntime)
	var rec legacyApiKeysRecord
	if err := c.Get(context.Background(), p.projectPath("/api-keys/legacy"), nil, &rec); err != nil {
		return false, connection.Classify(err)
	}
	return rec.Enabled, nil
}

// dictOrNil reports an absent JSON object as null rather than as an empty
// dict.
func dictOrNil(m map[string]any) any {
	if m == nil {
		return nil
	}
	return m
}

// --- branches -------------------------------------------------------------

// branchRecord is an entry of GET /v1/projects/{ref}/branches.
type branchRecord struct {
	ID                   string  `json:"id"`
	Name                 string  `json:"name"`
	ProjectRef           string  `json:"project_ref"`
	IsDefault            bool    `json:"is_default"`
	GitBranch            string  `json:"git_branch"`
	PrNumber             *int64  `json:"pr_number"`
	Persistent           bool    `json:"persistent"`
	WithData             bool    `json:"with_data"`
	PreviewProjectStatus string  `json:"preview_project_status"`
	CreatedAt            apiTime `json:"created_at"`
	UpdatedAt            apiTime `json:"updated_at"`
}

// mqlSupabaseProjectBranchInternal keeps the ref of the project that runs the
// branch.
type mqlSupabaseProjectBranchInternal struct {
	cacheProjectRef string
}

func (p *mqlSupabaseProject) branches() ([]any, error) {
	c := supabaseConn(p.MqlRuntime)
	var records []branchRecord
	if err := c.Get(context.Background(), p.projectPath("/branches"), nil, &records); err != nil {
		return nil, connection.Classify(err)
	}

	res := []any{}
	for _, rec := range records {
		obj, err := CreateResource(p.MqlRuntime, "supabase.project.branch", map[string]*llx.RawData{
			"__id":                 llx.StringData(p.Ref.Data + "/branch/" + rec.ID),
			"id":                   llx.StringData(rec.ID),
			"name":                 llx.StringData(rec.Name),
			"isDefault":            llx.BoolData(rec.IsDefault),
			"gitBranch":            llx.StringData(rec.GitBranch),
			"prNumber":             llx.IntDataPtr(rec.PrNumber),
			"persistent":           llx.BoolData(rec.Persistent),
			"withData":             llx.BoolData(rec.WithData),
			"previewProjectStatus": llx.StringData(rec.PreviewProjectStatus),
			"createdAt":            llx.TimeDataPtr(rec.CreatedAt.Time()),
			"updatedAt":            llx.TimeDataPtr(rec.UpdatedAt.Time()),
		})
		if err != nil {
			return nil, err
		}
		branch := obj.(*mqlSupabaseProjectBranch)
		branch.cacheProjectRef = rec.ProjectRef
		res = append(res, branch)
	}
	return res, nil
}

// project resolves the project that runs the branch from the root project
// list. It is null when that project is outside the connection's scope.
func (b *mqlSupabaseProjectBranch) project() (*mqlSupabaseProject, error) {
	project, err := projectByRef(b.MqlRuntime, b.cacheProjectRef)
	if err != nil {
		return nil, err
	}
	if project == nil {
		b.Project.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return project, nil
}

// --- Edge Functions -------------------------------------------------------

// edgeFunctionRecord is an entry of GET /v1/projects/{ref}/functions.
type edgeFunctionRecord struct {
	ID             string `json:"id"`
	Slug           string `json:"slug"`
	Name           string `json:"name"`
	Status         string `json:"status"`
	Version        int64  `json:"version"`
	VerifyJwt      *bool  `json:"verify_jwt"`
	EntrypointPath string `json:"entrypoint_path"`
	CreatedAt      int64  `json:"created_at"`
	UpdatedAt      int64  `json:"updated_at"`
}

// epochTime converts the integer timestamps of the functions endpoint. The
// API documents them only as int64; values above 1e12 are read as
// milliseconds, smaller ones as seconds, and zero as absent.
func epochTime(v int64) *time.Time {
	if v <= 0 {
		return nil
	}
	var t time.Time
	if v > 1_000_000_000_000 {
		t = time.UnixMilli(v).UTC()
	} else {
		t = time.Unix(v, 0).UTC()
	}
	return &t
}

func (p *mqlSupabaseProject) edgeFunctions() ([]any, error) {
	c := supabaseConn(p.MqlRuntime)
	var records []edgeFunctionRecord
	if err := c.Get(context.Background(), p.projectPath("/functions"), nil, &records); err != nil {
		return nil, connection.Classify(err)
	}

	res := []any{}
	for _, rec := range records {
		obj, err := CreateResource(p.MqlRuntime, "supabase.project.edgeFunction", map[string]*llx.RawData{
			"__id":           llx.StringData(p.Ref.Data + "/function/" + rec.ID),
			"id":             llx.StringData(rec.ID),
			"slug":           llx.StringData(rec.Slug),
			"name":           llx.StringData(rec.Name),
			"status":         llx.StringData(rec.Status),
			"version":        llx.IntData(rec.Version),
			"verifyJwt":      llx.BoolDataPtr(rec.VerifyJwt),
			"entrypointPath": llx.StringData(rec.EntrypointPath),
			"createdAt":      llx.TimeDataPtr(epochTime(rec.CreatedAt)),
			"updatedAt":      llx.TimeDataPtr(epochTime(rec.UpdatedAt)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// edgeFunctionSecretRecord is an entry of GET /v1/projects/{ref}/secrets. The
// entry also carries the secret's value, which is not decoded.
type edgeFunctionSecretRecord struct {
	Name      string  `json:"name"`
	UpdatedAt apiTime `json:"updated_at"`
}

func (p *mqlSupabaseProject) edgeFunctionSecrets() ([]any, error) {
	c := supabaseConn(p.MqlRuntime)
	var records []edgeFunctionSecretRecord
	if err := c.Get(context.Background(), p.projectPath("/secrets"), nil, &records); err != nil {
		return nil, connection.Classify(err)
	}

	res := []any{}
	for _, rec := range records {
		obj, err := CreateResource(p.MqlRuntime, "supabase.project.edgeFunctionSecret", map[string]*llx.RawData{
			"__id":      llx.StringData(p.Ref.Data + "/secret/" + rec.Name),
			"name":      llx.StringData(rec.Name),
			"updatedAt": llx.TimeDataPtr(rec.UpdatedAt.Time()),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// --- third-party auth -----------------------------------------------------

// thirdPartyAuthRecord is an entry of
// GET /v1/projects/{ref}/config/auth/third-party-auth.
type thirdPartyAuthRecord struct {
	ID            string  `json:"id"`
	Type          string  `json:"type"`
	OidcIssuerURL *string `json:"oidc_issuer_url"`
	JwksURL       *string `json:"jwks_url"`
	InsertedAt    apiTime `json:"inserted_at"`
	UpdatedAt     apiTime `json:"updated_at"`
	ResolvedAt    apiTime `json:"resolved_at"`
}

func (p *mqlSupabaseProject) thirdPartyAuth() ([]any, error) {
	c := supabaseConn(p.MqlRuntime)
	var records []thirdPartyAuthRecord
	if err := c.Get(context.Background(), p.projectPath("/config/auth/third-party-auth"), nil, &records); err != nil {
		return nil, connection.Classify(err)
	}

	res := []any{}
	for _, rec := range records {
		obj, err := CreateResource(p.MqlRuntime, "supabase.project.thirdPartyAuthProvider", map[string]*llx.RawData{
			"__id":          llx.StringData(p.Ref.Data + "/thirdPartyAuth/" + rec.ID),
			"id":            llx.StringData(rec.ID),
			"type":          llx.StringData(rec.Type),
			"oidcIssuerUrl": llx.StringData(derefString(rec.OidcIssuerURL)),
			"jwksUrl":       llx.StringData(derefString(rec.JwksURL)),
			"insertedAt":    llx.TimeDataPtr(rec.InsertedAt.Time()),
			"updatedAt":     llx.TimeDataPtr(rec.UpdatedAt.Time()),
			"resolvedAt":    llx.TimeDataPtr(rec.ResolvedAt.Time()),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// --- network bans ---------------------------------------------------------

// networkBansRecord is the body of POST /v1/projects/{ref}/network-bans/retrieve,
// a read that the API serves over POST.
type networkBansRecord struct {
	BannedIpv4Addresses []string `json:"banned_ipv4_addresses"`
}

func (p *mqlSupabaseProject) networkBans() ([]any, error) {
	c := supabaseConn(p.MqlRuntime)
	var rec networkBansRecord
	if err := c.Post(context.Background(), p.projectPath("/network-bans/retrieve"), &rec); err != nil {
		return nil, connection.Classify(err)
	}
	return strSliceToAny(rec.BannedIpv4Addresses), nil
}
