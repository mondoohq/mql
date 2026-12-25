// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/cloudfoundry/connection"
	"go.mondoo.com/mql/types"
)

func cfConn(runtime *plugin.Runtime) *connection.CloudfoundryConnection {
	return runtime.Connection.(*connection.CloudfoundryConnection)
}

// rootOf returns the foundation resource, which holds the lists that the
// other resources resolve their references through.
func rootOf(runtime *plugin.Runtime) (*mqlCloudfoundry, error) {
	r, err := CreateResource(runtime, "cloudfoundry", nil)
	if err != nil {
		return nil, err
	}
	return r.(*mqlCloudfoundry), nil
}

// fetchAll reads every page of a list and classifies a refusal.
func fetchAll[T any](runtime *plugin.Runtime, path string) ([]T, error) {
	recs, err := connection.GetPaged[T](context.Background(), cfConn(runtime), path, nil)
	if err != nil {
		return nil, connection.Classify(err)
	}
	return recs, nil
}

// metadata is the labels and annotations every object carries.
type metadata struct {
	Labels      map[string]*string `json:"labels"`
	Annotations map[string]*string `json:"annotations"`
}

// toOne is a reference to one other object. Data is null when there is none.
type toOne struct {
	Data *struct {
		GUID string `json:"guid"`
	} `json:"data"`
}

func (r toOne) guid() string {
	if r.Data == nil {
		return ""
	}
	return r.Data.GUID
}

// toMany is a reference to several other objects.
type toMany struct {
	Data []struct {
		GUID string `json:"guid"`
	} `json:"data"`
}

func (r toMany) guids() []string {
	out := make([]string, 0, len(r.Data))
	for _, d := range r.Data {
		out = append(out, d.GUID)
	}
	return out
}

func stringMapData(in map[string]*string) *llx.RawData {
	out := make(map[string]any, len(in))
	for k, v := range in {
		if v == nil {
			out[k] = ""
			continue
		}
		out[k] = *v
	}
	return llx.MapData(out, types.String)
}

func stringsAsAny(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

func stringOrNil(s *string) *llx.RawData {
	if s == nil {
		return llx.NilData
	}
	return llx.StringData(*s)
}

// guidOrNil is null for the empty GUID that some foundations give objects
// they do not keep a record of, such as buildpacks.
func guidOrNil(guid string) *llx.RawData {
	if guid == "" {
		return llx.NilData
	}
	return llx.StringData(guid)
}

func intOrNil(i *int64) *llx.RawData {
	if i == nil {
		return llx.NilData
	}
	return llx.IntData(*i)
}

// resourcesOf returns the resources of a list field as their type.
func resourcesOf[T any](tv *plugin.TValue[[]any]) ([]T, error) {
	if tv.Error != nil {
		return nil, tv.Error
	}
	out := make([]T, 0, len(tv.Data))
	for _, item := range tv.Data {
		if t, ok := item.(T); ok {
			out = append(out, t)
		}
	}
	return out, nil
}

// filterAny returns the members of a list that keep answers true for.
func filterAny[T any](tv *plugin.TValue[[]any], keep func(T) bool) ([]any, error) {
	items, err := resourcesOf[T](tv)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, item := range items {
		if keep(item) {
			out = append(out, item)
		}
	}
	return out, nil
}

type mqlCloudfoundryInternal struct {
	lock     sync.Mutex
	infoDone bool
	infoErr  error
	info     infoRecord

	processesDone bool
	processesErr  error
	processes     []*mqlCloudfoundryProcess
}

func (r *mqlCloudfoundry) id() (string, error) {
	return "cloudfoundry", nil
}

type infoRecord struct {
	Name        string `json:"name"`
	Build       string `json:"build"`
	Description string `json:"description"`
}

func (r *mqlCloudfoundry) fetchInfo() (*infoRecord, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.infoDone {
		return &r.info, r.infoErr
	}
	r.infoDone = true
	if err := cfConn(r.MqlRuntime).Get(context.Background(), "/v3/info", nil, &r.info); err != nil {
		r.infoErr = connection.Classify(err)
	}
	return &r.info, r.infoErr
}

func (r *mqlCloudfoundry) name() (string, error) {
	info, err := r.fetchInfo()
	if err != nil {
		return "", err
	}
	return info.Name, nil
}

func (r *mqlCloudfoundry) build() (string, error) {
	info, err := r.fetchInfo()
	if err != nil {
		return "", err
	}
	return info.Build, nil
}

func (r *mqlCloudfoundry) description() (string, error) {
	info, err := r.fetchInfo()
	if err != nil {
		return "", err
	}
	return info.Description, nil
}

type rootRecord struct {
	Links struct {
		V3 *struct {
			Meta struct {
				Version string `json:"version"`
			} `json:"meta"`
		} `json:"cloud_controller_v3"`
	} `json:"links"`
}

func (r *mqlCloudfoundry) apiVersion() (string, error) {
	var root rootRecord
	if err := cfConn(r.MqlRuntime).GetRoot(context.Background(), &root); err != nil {
		return "", connection.Classify(err)
	}
	if root.Links.V3 == nil || root.Links.V3.Meta.Version == "" {
		r.ApiVersion.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return root.Links.V3.Meta.Version, nil
}

// ---- organizations

type organizationRecord struct {
	GUID      string     `json:"guid"`
	Name      string     `json:"name"`
	Suspended bool       `json:"suspended"`
	CreatedAt *time.Time `json:"created_at"`
	UpdatedAt *time.Time `json:"updated_at"`
	Metadata  metadata   `json:"metadata"`
}

func (r *mqlCloudfoundry) organizations() ([]any, error) {
	recs, err := fetchAll[organizationRecord](r.MqlRuntime, "/v3/organizations")
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(recs))
	for i := range recs {
		rec := &recs[i]
		item, err := CreateResource(r.MqlRuntime, "cloudfoundry.organization", map[string]*llx.RawData{
			"__id":        llx.StringData("cloudfoundry.organization/" + rec.GUID),
			"id":          llx.StringData(rec.GUID),
			"name":        llx.StringData(rec.Name),
			"suspended":   llx.BoolData(rec.Suspended),
			"createdAt":   llx.TimeDataPtr(rec.CreatedAt),
			"updatedAt":   llx.TimeDataPtr(rec.UpdatedAt),
			"labels":      stringMapData(rec.Metadata.Labels),
			"annotations": stringMapData(rec.Metadata.Annotations),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

func (o *mqlCloudfoundryOrganization) spaces() ([]any, error) {
	root, err := rootOf(o.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return filterAny(root.GetSpaces(), func(s *mqlCloudfoundrySpace) bool { return s.organizationGUID == o.Id.Data })
}

func (o *mqlCloudfoundryOrganization) roles() ([]any, error) {
	root, err := rootOf(o.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return filterAny(root.GetRoles(), func(x *mqlCloudfoundryRole) bool { return x.organizationGUID == o.Id.Data })
}

// findOrganization returns the organization with a GUID, or nil when the
// login does not see it.
func findOrganization(runtime *plugin.Runtime, guid string) (*mqlCloudfoundryOrganization, error) {
	if guid == "" {
		return nil, nil
	}
	root, err := rootOf(runtime)
	if err != nil {
		return nil, err
	}
	items, err := resourcesOf[*mqlCloudfoundryOrganization](root.GetOrganizations())
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		if item.Id.Data == guid {
			return item, nil
		}
	}
	return nil, nil
}

// ---- spaces

type spaceRecord struct {
	GUID          string     `json:"guid"`
	Name          string     `json:"name"`
	CreatedAt     *time.Time `json:"created_at"`
	UpdatedAt     *time.Time `json:"updated_at"`
	Metadata      metadata   `json:"metadata"`
	Relationships struct {
		Organization toOne `json:"organization"`
	} `json:"relationships"`
}

type mqlCloudfoundrySpaceInternal struct {
	organizationGUID string
}

func (r *mqlCloudfoundry) spaces() ([]any, error) {
	recs, err := fetchAll[spaceRecord](r.MqlRuntime, "/v3/spaces")
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(recs))
	for i := range recs {
		rec := &recs[i]
		item, err := CreateResource(r.MqlRuntime, "cloudfoundry.space", map[string]*llx.RawData{
			"__id":        llx.StringData("cloudfoundry.space/" + rec.GUID),
			"id":          llx.StringData(rec.GUID),
			"name":        llx.StringData(rec.Name),
			"createdAt":   llx.TimeDataPtr(rec.CreatedAt),
			"updatedAt":   llx.TimeDataPtr(rec.UpdatedAt),
			"labels":      stringMapData(rec.Metadata.Labels),
			"annotations": stringMapData(rec.Metadata.Annotations),
		})
		if err != nil {
			return nil, err
		}
		item.(*mqlCloudfoundrySpace).organizationGUID = rec.Relationships.Organization.guid()
		out = append(out, item)
	}
	return out, nil
}

func findSpace(runtime *plugin.Runtime, guid string) (*mqlCloudfoundrySpace, error) {
	if guid == "" {
		return nil, nil
	}
	root, err := rootOf(runtime)
	if err != nil {
		return nil, err
	}
	items, err := resourcesOf[*mqlCloudfoundrySpace](root.GetSpaces())
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		if item.Id.Data == guid {
			return item, nil
		}
	}
	return nil, nil
}

func (s *mqlCloudfoundrySpace) organization() (*mqlCloudfoundryOrganization, error) {
	org, err := findOrganization(s.MqlRuntime, s.organizationGUID)
	if err != nil {
		return nil, err
	}
	if org == nil {
		s.Organization.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return org, nil
}

func (s *mqlCloudfoundrySpace) apps() ([]any, error) {
	root, err := rootOf(s.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return filterAny(root.GetApps(), func(a *mqlCloudfoundryApp) bool { return a.spaceGUID == s.Id.Data })
}

func (s *mqlCloudfoundrySpace) routes() ([]any, error) {
	root, err := rootOf(s.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return filterAny(root.GetRoutes(), func(x *mqlCloudfoundryRoute) bool { return x.spaceGUID == s.Id.Data })
}

func (s *mqlCloudfoundrySpace) serviceInstances() ([]any, error) {
	root, err := rootOf(s.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return filterAny(root.GetServiceInstances(), func(x *mqlCloudfoundryServiceInstance) bool { return x.spaceGUID == s.Id.Data })
}

func (s *mqlCloudfoundrySpace) roles() ([]any, error) {
	root, err := rootOf(s.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return filterAny(root.GetRoles(), func(x *mqlCloudfoundryRole) bool { return x.spaceGUID == s.Id.Data })
}

// ---- domains

type domainRecord struct {
	GUID               string     `json:"guid"`
	Name               string     `json:"name"`
	Internal           bool       `json:"internal"`
	SupportedProtocols []string   `json:"supported_protocols"`
	CreatedAt          *time.Time `json:"created_at"`
	UpdatedAt          *time.Time `json:"updated_at"`
	Relationships      struct {
		Organization toOne `json:"organization"`
	} `json:"relationships"`
}

type mqlCloudfoundryDomainInternal struct {
	organizationGUID string
}

func (r *mqlCloudfoundry) domains() ([]any, error) {
	recs, err := fetchAll[domainRecord](r.MqlRuntime, "/v3/domains")
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(recs))
	for i := range recs {
		rec := &recs[i]
		item, err := CreateResource(r.MqlRuntime, "cloudfoundry.domain", map[string]*llx.RawData{
			"__id":               llx.StringData("cloudfoundry.domain/" + rec.GUID),
			"id":                 llx.StringData(rec.GUID),
			"name":               llx.StringData(rec.Name),
			"internal":           llx.BoolData(rec.Internal),
			"supportedProtocols": llx.ArrayData(stringsAsAny(rec.SupportedProtocols), types.String),
			"createdAt":          llx.TimeDataPtr(rec.CreatedAt),
			"updatedAt":          llx.TimeDataPtr(rec.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		item.(*mqlCloudfoundryDomain).organizationGUID = rec.Relationships.Organization.guid()
		out = append(out, item)
	}
	return out, nil
}

func (d *mqlCloudfoundryDomain) organization() (*mqlCloudfoundryOrganization, error) {
	org, err := findOrganization(d.MqlRuntime, d.organizationGUID)
	if err != nil {
		return nil, err
	}
	if org == nil {
		d.Organization.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return org, nil
}

// ---- buildpacks, stacks, feature flags

type buildpackRecord struct {
	GUID      string     `json:"guid"`
	Name      string     `json:"name"`
	Stack     *string    `json:"stack"`
	Filename  *string    `json:"filename"`
	Position  int64      `json:"position"`
	Enabled   bool       `json:"enabled"`
	Locked    bool       `json:"locked"`
	CreatedAt *time.Time `json:"created_at"`
	UpdatedAt *time.Time `json:"updated_at"`
}

// key is what tells buildpacks apart. Not every foundation gives them a
// GUID, and one name can exist once per stack.
func (b *buildpackRecord) key() string {
	if b.GUID != "" {
		return b.GUID
	}
	stack := ""
	if b.Stack != nil {
		stack = *b.Stack
	}
	return b.Name + "@" + stack
}

func (r *mqlCloudfoundry) buildpacks() ([]any, error) {
	recs, err := fetchAll[buildpackRecord](r.MqlRuntime, "/v3/buildpacks")
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(recs))
	for i := range recs {
		rec := &recs[i]
		item, err := CreateResource(r.MqlRuntime, "cloudfoundry.buildpack", map[string]*llx.RawData{
			"__id":      llx.StringData("cloudfoundry.buildpack/" + rec.key()),
			"id":        guidOrNil(rec.GUID),
			"name":      llx.StringData(rec.Name),
			"stackName": stringOrNil(rec.Stack),
			"filename":  stringOrNil(rec.Filename),
			"position":  llx.IntData(rec.Position),
			"enabled":   llx.BoolData(rec.Enabled),
			"locked":    llx.BoolData(rec.Locked),
			"createdAt": llx.TimeDataPtr(rec.CreatedAt),
			"updatedAt": llx.TimeDataPtr(rec.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

type stackRecord struct {
	GUID        string     `json:"guid"`
	Name        string     `json:"name"`
	Description *string    `json:"description"`
	CreatedAt   *time.Time `json:"created_at"`
	UpdatedAt   *time.Time `json:"updated_at"`
}

func (s *stackRecord) key() string {
	if s.GUID != "" {
		return s.GUID
	}
	return s.Name
}

func (r *mqlCloudfoundry) stacks() ([]any, error) {
	recs, err := fetchAll[stackRecord](r.MqlRuntime, "/v3/stacks")
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(recs))
	for i := range recs {
		rec := &recs[i]
		item, err := CreateResource(r.MqlRuntime, "cloudfoundry.stack", map[string]*llx.RawData{
			"__id":        llx.StringData("cloudfoundry.stack/" + rec.key()),
			"id":          guidOrNil(rec.GUID),
			"name":        llx.StringData(rec.Name),
			"description": stringOrNil(rec.Description),
			"createdAt":   llx.TimeDataPtr(rec.CreatedAt),
			"updatedAt":   llx.TimeDataPtr(rec.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

type featureFlagRecord struct {
	Name      string     `json:"name"`
	Enabled   bool       `json:"enabled"`
	UpdatedAt *time.Time `json:"updated_at"`
}

func (r *mqlCloudfoundry) featureFlags() ([]any, error) {
	recs, err := fetchAll[featureFlagRecord](r.MqlRuntime, "/v3/feature_flags")
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(recs))
	for i := range recs {
		rec := &recs[i]
		item, err := CreateResource(r.MqlRuntime, "cloudfoundry.featureFlag", map[string]*llx.RawData{
			"__id":      llx.StringData("cloudfoundry.featureFlag/" + rec.Name),
			"name":      llx.StringData(rec.Name),
			"enabled":   llx.BoolData(rec.Enabled),
			"updatedAt": llx.TimeDataPtr(rec.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

// ---- security groups

type securityGroupRecord struct {
	GUID            string `json:"guid"`
	Name            string `json:"name"`
	GloballyEnabled struct {
		Running bool `json:"running"`
		Staging bool `json:"staging"`
	} `json:"globally_enabled"`
	Rules []struct {
		Protocol    string  `json:"protocol"`
		Destination string  `json:"destination"`
		Ports       *string `json:"ports"`
		Type        *int64  `json:"type"`
		Code        *int64  `json:"code"`
		Description *string `json:"description"`
		Log         *bool   `json:"log"`
	} `json:"rules"`
	CreatedAt     *time.Time `json:"created_at"`
	UpdatedAt     *time.Time `json:"updated_at"`
	Relationships struct {
		RunningSpaces toMany `json:"running_spaces"`
		StagingSpaces toMany `json:"staging_spaces"`
	} `json:"relationships"`
}

// ruleDicts turns the rules into dicts. A part a rule does not state is null.
func (s *securityGroupRecord) ruleDicts() []any {
	out := make([]any, 0, len(s.Rules))
	for _, rule := range s.Rules {
		d := map[string]any{
			"protocol":    rule.Protocol,
			"destination": rule.Destination,
			"ports":       nil,
			"type":        nil,
			"code":        nil,
			"description": nil,
			"log":         nil,
		}
		if rule.Ports != nil {
			d["ports"] = *rule.Ports
		}
		if rule.Type != nil {
			d["type"] = *rule.Type
		}
		if rule.Code != nil {
			d["code"] = *rule.Code
		}
		if rule.Description != nil {
			d["description"] = *rule.Description
		}
		if rule.Log != nil {
			d["log"] = *rule.Log
		}
		out = append(out, d)
	}
	return out
}

type mqlCloudfoundrySecurityGroupInternal struct {
	runningSpaceGUIDs []string
	stagingSpaceGUIDs []string
}

func (r *mqlCloudfoundry) securityGroups() ([]any, error) {
	recs, err := fetchAll[securityGroupRecord](r.MqlRuntime, "/v3/security_groups")
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(recs))
	for i := range recs {
		rec := &recs[i]
		item, err := CreateResource(r.MqlRuntime, "cloudfoundry.securityGroup", map[string]*llx.RawData{
			"__id":                   llx.StringData("cloudfoundry.securityGroup/" + rec.GUID),
			"id":                     llx.StringData(rec.GUID),
			"name":                   llx.StringData(rec.Name),
			"globallyEnabledRunning": llx.BoolData(rec.GloballyEnabled.Running),
			"globallyEnabledStaging": llx.BoolData(rec.GloballyEnabled.Staging),
			"rules":                  llx.ArrayData(rec.ruleDicts(), types.Dict),
			"createdAt":              llx.TimeDataPtr(rec.CreatedAt),
			"updatedAt":              llx.TimeDataPtr(rec.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		sg := item.(*mqlCloudfoundrySecurityGroup)
		sg.runningSpaceGUIDs = rec.Relationships.RunningSpaces.guids()
		sg.stagingSpaceGUIDs = rec.Relationships.StagingSpaces.guids()
		out = append(out, item)
	}
	return out, nil
}

func spacesByGUID(runtime *plugin.Runtime, guids []string) ([]any, error) {
	root, err := rootOf(runtime)
	if err != nil {
		return nil, err
	}
	want := make(map[string]bool, len(guids))
	for _, g := range guids {
		want[g] = true
	}
	return filterAny(root.GetSpaces(), func(s *mqlCloudfoundrySpace) bool { return want[s.Id.Data] })
}

func (s *mqlCloudfoundrySecurityGroup) runningSpaces() ([]any, error) {
	return spacesByGUID(s.MqlRuntime, s.runningSpaceGUIDs)
}

func (s *mqlCloudfoundrySecurityGroup) stagingSpaces() ([]any, error) {
	return spacesByGUID(s.MqlRuntime, s.stagingSpaceGUIDs)
}

// ---- users and roles

type userRecord struct {
	GUID             string  `json:"guid"`
	Username         *string `json:"username"`
	PresentationName *string `json:"presentation_name"`
	Origin           *string `json:"origin"`
}

func newUser(runtime *plugin.Runtime, rec *userRecord) (*mqlCloudfoundryUser, error) {
	item, err := CreateResource(runtime, "cloudfoundry.user", map[string]*llx.RawData{
		"__id":             llx.StringData("cloudfoundry.user/" + rec.GUID),
		"id":               llx.StringData(rec.GUID),
		"name":             stringOrNil(rec.Username),
		"presentationName": stringOrNil(rec.PresentationName),
		"origin":           stringOrNil(rec.Origin),
	})
	if err != nil {
		return nil, err
	}
	return item.(*mqlCloudfoundryUser), nil
}

func (r *mqlCloudfoundry) users() ([]any, error) {
	recs, err := fetchAll[userRecord](r.MqlRuntime, "/v3/users")
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(recs))
	for i := range recs {
		item, err := newUser(r.MqlRuntime, &recs[i])
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

func (u *mqlCloudfoundryUser) roles() ([]any, error) {
	root, err := rootOf(u.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return filterAny(root.GetRoles(), func(x *mqlCloudfoundryRole) bool { return x.userGUID == u.Id.Data })
}

type roleRecord struct {
	GUID          string     `json:"guid"`
	Type          string     `json:"type"`
	CreatedAt     *time.Time `json:"created_at"`
	Relationships struct {
		User         toOne `json:"user"`
		Organization toOne `json:"organization"`
		Space        toOne `json:"space"`
	} `json:"relationships"`
}

type mqlCloudfoundryRoleInternal struct {
	userGUID         string
	organizationGUID string
	spaceGUID        string
}

func (r *mqlCloudfoundry) roles() ([]any, error) {
	recs, err := fetchAll[roleRecord](r.MqlRuntime, "/v3/roles")
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(recs))
	for i := range recs {
		rec := &recs[i]
		item, err := CreateResource(r.MqlRuntime, "cloudfoundry.role", map[string]*llx.RawData{
			"__id":      llx.StringData("cloudfoundry.role/" + rec.GUID),
			"id":        llx.StringData(rec.GUID),
			"type":      llx.StringData(rec.Type),
			"createdAt": llx.TimeDataPtr(rec.CreatedAt),
		})
		if err != nil {
			return nil, err
		}
		role := item.(*mqlCloudfoundryRole)
		role.userGUID = rec.Relationships.User.guid()
		role.organizationGUID = rec.Relationships.Organization.guid()
		role.spaceGUID = rec.Relationships.Space.guid()
		out = append(out, item)
	}
	return out, nil
}

// user returns the holder of the role. A foundation does not show every
// login the other users; the holder is then known by its GUID alone.
func (x *mqlCloudfoundryRole) user() (*mqlCloudfoundryUser, error) {
	if x.userGUID == "" {
		x.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := rootOf(x.MqlRuntime)
	if err != nil {
		return nil, err
	}
	users, err := resourcesOf[*mqlCloudfoundryUser](root.GetUsers())
	if err != nil {
		return nil, err
	}
	for _, u := range users {
		if u.Id.Data == x.userGUID {
			return u, nil
		}
	}
	return newUser(x.MqlRuntime, &userRecord{GUID: x.userGUID})
}

func (x *mqlCloudfoundryRole) organization() (*mqlCloudfoundryOrganization, error) {
	org, err := findOrganization(x.MqlRuntime, x.organizationGUID)
	if err != nil {
		return nil, err
	}
	if org == nil {
		x.Organization.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return org, nil
}

func (x *mqlCloudfoundryRole) space() (*mqlCloudfoundrySpace, error) {
	space, err := findSpace(x.MqlRuntime, x.spaceGUID)
	if err != nil {
		return nil, err
	}
	if space == nil {
		x.Space.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return space, nil
}

// stackNamed returns the stack of the foundation with the given name, or nil
// when the name is unset or the foundation has no such stack.
func stackNamed(runtime *plugin.Runtime, name *plugin.TValue[string]) (*mqlCloudfoundryStack, error) {
	if name.State&plugin.StateIsNull != 0 || name.Data == "" {
		return nil, nil
	}
	root, err := rootOf(runtime)
	if err != nil {
		return nil, err
	}
	stacks, err := resourcesOf[*mqlCloudfoundryStack](root.GetStacks())
	if err != nil {
		return nil, err
	}
	for _, s := range stacks {
		if s.Name.Data == name.Data {
			return s, nil
		}
	}
	return nil, nil
}

func (b *mqlCloudfoundryBuildpack) stack() (*mqlCloudfoundryStack, error) {
	s, err := stackNamed(b.MqlRuntime, &b.StackName)
	if err != nil {
		return nil, err
	}
	if s == nil {
		b.Stack.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s, nil
}

// buildpacksNamed returns the buildpacks that the names select, in the order
// of the names. A buildpack exists once per stack, so a stack narrows the
// choice; an empty stack, or a buildpack that names none, matches by name.
func buildpacksNamed(names []any, stack string, all []*mqlCloudfoundryBuildpack) []any {
	out := []any{}
	for _, n := range names {
		for _, b := range all {
			if b.Name.Data != n {
				continue
			}
			noStack := b.StackName.State&plugin.StateIsNull != 0 || b.StackName.Data == ""
			if stack == "" || noStack || b.StackName.Data == stack {
				out = append(out, b)
			}
		}
	}
	return out
}
