// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/planetscale/connection"
	"go.mondoo.com/mql/types"
)

// Database engines, as the API's `kind` reports them.
const (
	kindMySQL      = "mysql"
	kindPostgreSQL = "postgresql"
)

func newRegion(runtime *plugin.Runtime, r *connection.Region) (*mqlPlanetscaleRegion, error) {
	slug := r.Slug
	if slug == "" {
		slug = r.ID
	}
	res, err := CreateResource(runtime, "planetscale.region", map[string]*llx.RawData{
		"slug":        llx.StringData(slug),
		"displayName": llx.StringData(r.DisplayName),
		"provider":    llx.StringData(r.Provider),
		"location":    llx.StringData(r.Location),
		"enabled":     llx.BoolData(r.Enabled),
		"tenancy":     llx.StringData(r.Tenancy),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlPlanetscaleRegion), nil
}

func (r *mqlPlanetscaleRegion) id() (string, error) {
	return "planetscale.region/" + r.Slug.Data, nil
}

// regionField resolves a region() accessor from the region object embedded in
// a list answer, and marks the field null when the answer carried none.
func regionField(runtime *plugin.Runtime, r *connection.Region, field *plugin.TValue[*mqlPlanetscaleRegion]) (*mqlPlanetscaleRegion, error) {
	if r == nil || (r.Slug == "" && r.ID == "") {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newRegion(runtime, r)
}

type mqlPlanetscaleDatabaseInternal struct {
	org                *mqlPlanetscaleOrganization
	cacheRegion        *connection.Region
	cacheDefaultBranch string
}

func newDatabase(runtime *plugin.Runtime, org *mqlPlanetscaleOrganization, d *connection.Database) (*mqlPlanetscaleDatabase, error) {
	res, err := CreateResource(runtime, "planetscale.database", map[string]*llx.RawData{
		"id":                                llx.StringData(d.ID),
		"name":                              llx.StringData(d.Name),
		"kind":                              llx.StringData(d.Kind),
		"state":                             llx.StringData(d.State),
		"plan":                              llx.StringData(d.Plan),
		"ready":                             llx.BoolData(d.Ready),
		"sharded":                           llx.BoolData(d.Sharded),
		"requireApprovalForDeploy":          llx.BoolData(d.RequireApprovalForDeploy),
		"allowDataBranching":                llx.BoolData(d.AllowDataBranching),
		"restrictBranchRegion":              llx.BoolData(d.RestrictBranchRegion),
		"insightsEnabled":                   llx.BoolData(d.InsightsEnabled),
		"insightsRawQueries":                llx.BoolData(d.InsightsRawQueries),
		"productionBranchWebConsole":        llx.BoolData(d.ProductionBranchWebConsole),
		"multipleAdminsRequiredForDeletion": llx.BoolData(d.MultipleAdminsRequiredForDeletion),
		"deletionProtected":                 llx.BoolData(d.DeletionProtected),
		"foreignKeysEnabled":                llx.BoolData(d.ForeignKeysEnabled),
		"automaticMigrations":               llx.BoolDataPtr(d.AutomaticMigrations),
		"migrationFramework":                llx.StringDataPtr(d.MigrationFramework),
		"migrationTableName":                llx.StringDataPtr(d.MigrationTableName),
		"encryptionKeyId":                   llx.StringDataPtr(d.EncryptionKeyID),
		"branchCount":                       llx.IntData(d.BranchesCount),
		"productionBranchCount":             llx.IntData(d.ProductionBranchesCount),
		"developmentBranchCount":            llx.IntData(d.DevelopmentBranchesCount),
		"htmlUrl":                           llx.StringData(d.HTMLURL),
		"createdAt":                         llx.TimeDataPtr(d.CreatedAt),
		"updatedAt":                         llx.TimeDataPtr(d.UpdatedAt),
		"schemaLastUpdatedAt":               llx.TimeDataPtr(d.SchemaLastUpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	db := res.(*mqlPlanetscaleDatabase)
	db.org = org
	db.cacheRegion = d.Region
	db.cacheDefaultBranch = d.DefaultBranch
	return db, nil
}

func (d *mqlPlanetscaleDatabase) id() (string, error) {
	return "planetscale.database/" + d.Id.Data, nil
}

func (d *mqlPlanetscaleDatabase) path() string {
	c := conn(d.MqlRuntime)
	return orgPath(c) + "/databases/" + url.PathEscape(d.Name.Data)
}

func (d *mqlPlanetscaleDatabase) region() (*mqlPlanetscaleRegion, error) {
	return regionField(d.MqlRuntime, d.cacheRegion, &d.Region)
}

func (d *mqlPlanetscaleDatabase) defaultBranch() (*mqlPlanetscaleBranch, error) {
	b, err := d.findBranch(d.cacheDefaultBranch)
	if err != nil {
		return nil, err
	}
	if b == nil {
		d.DefaultBranch.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return b, nil
}

// findBranch returns the database's branch with the given name from the
// already-listed branches, or nil.
func (d *mqlPlanetscaleDatabase) findBranch(name string) (*mqlPlanetscaleBranch, error) {
	return d.findBranchBy(func(b *mqlPlanetscaleBranch) bool { return b.Name.Data == name }, name)
}

// findBranchByID returns the database's branch with the given ID from the
// already-listed branches, or nil.
func (d *mqlPlanetscaleDatabase) findBranchByID(id string) (*mqlPlanetscaleBranch, error) {
	return d.findBranchBy(func(b *mqlPlanetscaleBranch) bool { return b.Id.Data == id }, id)
}

func (d *mqlPlanetscaleDatabase) findBranchBy(match func(*mqlPlanetscaleBranch) bool, key string) (*mqlPlanetscaleBranch, error) {
	if key == "" {
		return nil, nil
	}
	branches := d.GetBranches()
	if branches.Error != nil {
		return nil, branches.Error
	}
	for _, x := range branches.Data {
		b := x.(*mqlPlanetscaleBranch)
		if match(b) {
			return b, nil
		}
	}
	return nil, nil
}

func (d *mqlPlanetscaleDatabase) branches() ([]any, error) {
	c := conn(d.MqlRuntime)
	branches, err := connection.GetPaged[connection.Branch](context.Background(), c, d.path()+"/branches", nil)
	if err != nil {
		return nil, connection.Classify(err, "read_branch")
	}
	out := make([]any, 0, len(branches))
	for i := range branches {
		b := &branches[i]
		res, err := CreateResource(d.MqlRuntime, "planetscale.branch", map[string]*llx.RawData{
			"id":                      llx.StringData(b.ID),
			"name":                    llx.StringData(b.Name),
			"kind":                    llx.StringData(b.Kind),
			"state":                   llx.StringData(b.State),
			"ready":                   llx.BoolData(b.Ready),
			"production":              llx.BoolData(b.Production),
			"safeMigrations":          llx.BoolData(b.SafeMigrations),
			"deletionProtected":       llx.BoolData(b.DeletionProtected),
			"clusterSize":             llx.StringData(b.ClusterName),
			"sharded":                 llx.BoolData(b.Sharded),
			"shardCount":              llx.IntDataPtr(b.ShardCount),
			"metal":                   llx.BoolData(b.Metal),
			"directVtgate":            llx.BoolDataPtr(b.DirectVtgate),
			"privateEdgeConnectivity": llx.BoolData(b.PrivateEdgeConnectivity),
			"hasReplicas":             llx.BoolData(b.HasReplicas),
			"hasReadOnlyReplicas":     llx.BoolData(b.HasReadOnlyReplicas),
			"encryptionKeyId":         llx.StringDataPtr(b.EncryptionKeyID),
			"htmlUrl":                 llx.StringData(b.HTMLURL),
			"createdAt":               llx.TimeDataPtr(b.CreatedAt),
			"updatedAt":               llx.TimeDataPtr(b.UpdatedAt),
			"schemaLastUpdatedAt":     llx.TimeDataPtr(b.SchemaLastUpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		branch := res.(*mqlPlanetscaleBranch)
		branch.db = d
		branch.cacheRegion = b.Region
		if b.ParentBranch != nil {
			branch.cacheParent = *b.ParentBranch
		}
		out = append(out, branch)
	}
	return out, nil
}

func (d *mqlPlanetscaleDatabase) backupPolicies() ([]any, error) {
	c := conn(d.MqlRuntime)
	policies, err := connection.GetPaged[connection.BackupPolicy](context.Background(), c, d.path()+"/backup-policies", nil)
	if err != nil {
		return nil, connection.Classify(err, "read_backups")
	}
	out := make([]any, 0, len(policies))
	for i := range policies {
		p := &policies[i]
		res, err := CreateResource(d.MqlRuntime, "planetscale.backupPolicy", map[string]*llx.RawData{
			"id":             llx.StringData(p.ID),
			"name":           llx.StringData(p.Name),
			"displayName":    llx.StringData(p.DisplayName),
			"target":         llx.StringData(p.Target),
			"retentionValue": llx.IntData(p.RetentionValue),
			"retentionUnit":  llx.StringData(p.RetentionUnit),
			"frequencyValue": llx.IntData(p.FrequencyValue),
			"frequencyUnit":  llx.StringData(p.FrequencyUnit),
			"scheduleTime":   llx.StringDataPtr(p.ScheduleTime),
			"scheduleDay":    llx.IntDataPtr(p.ScheduleDay),
			"scheduleWeek":   llx.IntDataPtr(p.ScheduleWeek),
			"required":       llx.BoolData(p.Required),
			"createdAt":      llx.TimeDataPtr(p.CreatedAt),
			"updatedAt":      llx.TimeDataPtr(p.UpdatedAt),
			"lastRanAt":      llx.TimeDataPtr(p.LastRanAt),
			"nextRunAt":      llx.TimeDataPtr(p.NextRunAt),
			"database":       llx.ResourceData(d, "planetscale.database"),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (p *mqlPlanetscaleBackupPolicy) id() (string, error) {
	return "planetscale.backupPolicy/" + p.Id.Data, nil
}

func (d *mqlPlanetscaleDatabase) ipRestrictions() ([]any, error) {
	// IP allowlist rules exist only for PostgreSQL databases. A MySQL
	// database restricts addresses per password.
	if d.Kind.Data != kindPostgreSQL {
		return []any{}, nil
	}
	c := conn(d.MqlRuntime)
	rules, err := connection.GetPaged[connection.IPRestriction](context.Background(), c, d.path()+"/cidrs", nil)
	if err != nil {
		return nil, connection.Classify(err, "read_database")
	}
	out := make([]any, 0, len(rules))
	for i := range rules {
		r := &rules[i]
		res, err := CreateResource(d.MqlRuntime, "planetscale.ipRestriction", map[string]*llx.RawData{
			"id":           llx.StringData(r.ID),
			"databaseName": llx.StringData(r.DatabaseName),
			"role":         llx.StringData(r.Role),
			"cidrs":        llx.ArrayData(stringsToAny(r.CIDRs), types.String),
			"description":  llx.StringDataPtr(r.Description),
			"createdAt":    llx.TimeDataPtr(r.CreatedAt),
			"updatedAt":    llx.TimeDataPtr(r.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlPlanetscaleIpRestriction) id() (string, error) {
	return "planetscale.ipRestriction/" + r.Id.Data, nil
}

type mqlPlanetscaleDeployRequestInternal struct {
	db              *mqlPlanetscaleDatabase
	cacheBranchID   string
	cacheIntoBranch string
}

// deployRequestWindow is how far back deploy requests are read: every open
// deploy request is read, and of the closed ones those deployed within this
// window. A database's full history of deploy requests is never paged
// through.
const deployRequestWindow = 90 * 24 * time.Hour

// deployRequestQueries are the list filters that select the deploy requests
// read at now: the open ones, and those deployed in deployRequestWindow.
func deployRequestQueries(now time.Time) []url.Values {
	now = now.UTC()
	return []url.Values{
		{"state": {"open"}},
		{"deployed_at": {now.Add(-deployRequestWindow).Format(time.RFC3339) + ".." + now.Format(time.RFC3339)}},
	}
}

func (d *mqlPlanetscaleDatabase) deployRequests() ([]any, error) {
	c := conn(d.MqlRuntime)
	var requests []connection.DeployRequest
	seen := map[string]bool{}
	for _, q := range deployRequestQueries(time.Now()) {
		page, err := connection.GetPaged[connection.DeployRequest](context.Background(), c, d.path()+"/deploy-requests", q)
		if err != nil {
			return nil, connection.Classify(err, "read_deploy_request")
		}
		for i := range page {
			if seen[page[i].ID] {
				continue
			}
			seen[page[i].ID] = true
			requests = append(requests, page[i])
		}
	}
	out := make([]any, 0, len(requests))
	for i := range requests {
		r := &requests[i]
		res, err := CreateResource(d.MqlRuntime, "planetscale.deployRequest", map[string]*llx.RawData{
			"id":              llx.StringData(r.ID),
			"number":          llx.IntData(r.Number),
			"branchName":      llx.StringData(r.Branch),
			"branchDeleted":   llx.BoolData(r.BranchDeleted),
			"approved":        llx.BoolData(r.Approved),
			"state":           llx.StringData(r.State),
			"deploymentState": llx.StringData(r.DeploymentState),
			"htmlUrl":         llx.StringData(r.HTMLURL),
			"createdAt":       llx.TimeDataPtr(r.CreatedAt),
			"updatedAt":       llx.TimeDataPtr(r.UpdatedAt),
			"closedAt":        llx.TimeDataPtr(r.ClosedAt),
			"deployedAt":      llx.TimeDataPtr(r.DeployedAt),
		})
		if err != nil {
			return nil, err
		}
		dr := res.(*mqlPlanetscaleDeployRequest)
		dr.db = d
		dr.cacheBranchID = r.BranchID
		dr.cacheIntoBranch = r.IntoBranch
		out = append(out, dr)
	}
	return out, nil
}

func (r *mqlPlanetscaleDeployRequest) id() (string, error) {
	return "planetscale.deployRequest/" + r.Id.Data, nil
}

func (r *mqlPlanetscaleDeployRequest) branch() (*mqlPlanetscaleBranch, error) {
	if r.db == nil || r.BranchDeleted.Data {
		r.Branch.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	// Match on the branch ID: a branch name can be reused after the branch
	// it named is deleted. Fall back to the name only when the answer
	// carried no ID.
	var b *mqlPlanetscaleBranch
	var err error
	if r.cacheBranchID != "" {
		b, err = r.db.findBranchByID(r.cacheBranchID)
	} else {
		b, err = r.db.findBranch(r.BranchName.Data)
	}
	if err != nil {
		return nil, err
	}
	if b == nil {
		r.Branch.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return b, nil
}

func (r *mqlPlanetscaleDeployRequest) intoBranch() (*mqlPlanetscaleBranch, error) {
	if r.db == nil {
		r.IntoBranch.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	b, err := r.db.findBranch(r.cacheIntoBranch)
	if err != nil {
		return nil, err
	}
	if b == nil {
		r.IntoBranch.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return b, nil
}
