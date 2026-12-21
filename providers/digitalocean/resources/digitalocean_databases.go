// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sync"
	"time"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
	"go.mondoo.com/mql/types"
)

type mqlDigitaloceanDatabaseInternal struct {
	cachedBackups []godo.DatabaseBackup
	backupsErr    error
	backupsLock   sync.Mutex
	backupsDone   bool

	// The engine configuration feeds engineConfig and every per-engine
	// setting, so it is read at most once per cluster.
	engineConfigOnce  sync.Once
	engineConfigValue *engineConfig
	engineConfigErr   error

	// The trusted-source rules feed firewallRules, trustedSources, and
	// internetReachable, so they are read at most once per cluster.
	firewallRulesOnce  sync.Once
	firewallRulesValue []godo.DatabaseFirewallRule
	firewallRulesErr   error

	// cacheMaintenanceWindow is the maintenance window from the cluster
	// listing, kept for the maintenanceSchedule accessor.
	cacheMaintenanceWindow *godo.DatabaseMaintenanceWindow
}

// newMqlDatabase builds a database resource. The account lister and
// initDigitaloceanDatabase both go through it, so a cluster scanned as its
// own asset carries the same cached values as one listed from the account.
func newMqlDatabase(runtime *plugin.Runtime, db *godo.Database) (*mqlDigitaloceanDatabase, error) {
	res, err := CreateResource(runtime, "digitalocean.database", databaseArgs(db))
	if err != nil {
		return nil, err
	}
	mqlDB := res.(*mqlDigitaloceanDatabase)
	mqlDB.cacheMaintenanceWindow = db.MaintenanceWindow
	return mqlDB, nil
}

// fetchFirewallRules returns the cluster's trusted-source rules, read once.
func (r *mqlDigitaloceanDatabase) fetchFirewallRules() ([]godo.DatabaseFirewallRule, error) {
	r.firewallRulesOnce.Do(func() {
		conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
		r.firewallRulesValue, _, r.firewallRulesErr = conn.Client().Databases.GetFirewallRules(context.Background(), r.Id.Data)
		if r.firewallRulesErr != nil {
			r.firewallRulesErr = classifyDoError(r.firewallRulesErr)
		}
	})
	return r.firewallRulesValue, r.firewallRulesErr
}

func (r *mqlDigitaloceanDatabase) firewallRules() ([]any, error) {
	rules, err := r.fetchFirewallRules()
	if err != nil {
		return nil, err
	}
	var all []any
	for _, rule := range rules {
		all = append(all, map[string]any{
			"uuid":      rule.UUID,
			"type":      rule.Type,
			"value":     rule.Value,
			"createdAt": rule.CreatedAt.Format(time.RFC3339),
		})
	}
	return all, nil
}

// databaseFirewallRuleArgs maps a trusted-source rule to its MQL fields. The
// rule UUID is unique account-wide, but the cluster is part of the key so a
// rule can never alias one listed under another cluster.
func databaseFirewallRuleArgs(databaseID string, rule *godo.DatabaseFirewallRule) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.database.firewallRule", databaseID, rule.UUID)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":      llx.StringData(id),
		"uuid":      llx.StringData(rule.UUID),
		"type":      llx.StringData(rule.Type),
		"value":     llx.StringData(rule.Value),
		"createdAt": timeOrNull(rule.CreatedAt),
	}, nil
}

func (r *mqlDigitaloceanDatabase) trustedSources() ([]any, error) {
	rules, err := r.fetchFirewallRules()
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(rules))
	for i := range rules {
		args, err := databaseFirewallRuleArgs(r.Id.Data, &rules[i])
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.database.firewallRule", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// Trusted-source rule types, as the API names them.
const (
	dbRuleTypeDroplet = "droplet"
	dbRuleTypeK8s     = "k8s"
	dbRuleTypeApp     = "app"
	dbRuleTypeTag     = "tag"
)

func (r *mqlDigitaloceanDatabaseFirewallRule) droplet() (*mqlDigitaloceanDroplet, error) {
	if r.Type.Data != dbRuleTypeDroplet {
		r.Droplet.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	id, ok := parseDropletID(r.Value.Data)
	if !ok {
		r.Droplet.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return dropletRef(r.MqlRuntime, id, &r.Droplet)
}

func (r *mqlDigitaloceanDatabaseFirewallRule) kubernetesCluster() (*mqlDigitaloceanKubernetesCluster, error) {
	if r.Type.Data != dbRuleTypeK8s || r.Value.Data == "" {
		r.KubernetesCluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	c, err := parent.kubernetesClusterByID(r.Value.Data)
	if err != nil {
		return nil, err
	}
	if c == nil {
		r.KubernetesCluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return c, nil
}

func (r *mqlDigitaloceanDatabaseFirewallRule) app() (*mqlDigitaloceanApp, error) {
	if r.Type.Data != dbRuleTypeApp || r.Value.Data == "" {
		r.App.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	a, err := parent.appByID(r.Value.Data)
	if err != nil {
		return nil, err
	}
	if a == nil {
		r.App.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return a, nil
}

func (r *mqlDigitaloceanDatabaseFirewallRule) tag() (*mqlDigitaloceanTag, error) {
	if r.Type.Data != dbRuleTypeTag || r.Value.Data == "" {
		r.Tag.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	t, err := parent.tagByName(r.Value.Data)
	if err != nil {
		return nil, err
	}
	if t == nil {
		r.Tag.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return t, nil
}

// databaseMaintenanceArgs maps a cluster's maintenance window. A day or hour
// the API omits stays null.
func databaseMaintenanceArgs(databaseID string, mw *godo.DatabaseMaintenanceWindow) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.database.maintenanceSchedule", databaseID)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":        llx.StringData(id),
		"day":         stringOrNull(mw.Day),
		"hour":        stringOrNull(mw.Hour),
		"pending":     llx.BoolData(mw.Pending),
		"description": llx.ArrayData(toStringSlice(mw.Description), types.String),
	}, nil
}

func (r *mqlDigitaloceanDatabase) maintenanceSchedule() (*mqlDigitaloceanDatabaseMaintenanceSchedule, error) {
	if r.cacheMaintenanceWindow == nil {
		r.MaintenanceSchedule.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	args, err := databaseMaintenanceArgs(r.Id.Data, r.cacheMaintenanceWindow)
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(r.MqlRuntime, "digitalocean.database.maintenanceSchedule", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlDigitaloceanDatabaseMaintenanceSchedule), nil
}

// databaseEventArgs maps one cluster event. The API reports the time as an
// RFC 3339 string; one that does not parse is null rather than year 1.
func databaseEventArgs(databaseID string, e *godo.DatabaseEvent) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.database.event", databaseID, e.ID)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":        llx.StringData(id),
		"id":          llx.StringData(e.ID),
		"serviceName": llx.StringData(e.ServiceName),
		"eventType":   llx.StringData(e.EventType),
		"createdAt":   llx.TimeDataPtr(parseDoTime(e.CreateTime)),
	}, nil
}

func (r *mqlDigitaloceanDatabase) events() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()
	events, err := paginate(context.Background(), func(c context.Context, o *godo.ListOptions) ([]godo.DatabaseEvent, *godo.Response, error) {
		return client.Databases.ListDatabaseEvents(c, r.Id.Data, o)
	})
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(events))
	for i := range events {
		args, err := databaseEventArgs(r.Id.Data, &events[i])
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.database.event", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanDatabaseBackup) id() (string, error) {
	return "digitalocean.database.backup/" + r.DatabaseId.Data + "/" +
		r.CreatedAt.Data.UTC().Format(time.RFC3339Nano), nil
}

// fetchBackups returns the retained backups for the cluster, fetching once
// and caching the result so backups(), latestBackupAt(), and backupCount()
// share a single API round-trip. The double-check around `backupsDone`
// keeps concurrent accessors from racing on the cache fields.
func (r *mqlDigitaloceanDatabase) fetchBackups() ([]godo.DatabaseBackup, error) {
	if r.backupsDone {
		return r.cachedBackups, r.backupsErr
	}
	r.backupsLock.Lock()
	defer r.backupsLock.Unlock()
	if r.backupsDone {
		return r.cachedBackups, r.backupsErr
	}
	if !databaseEngineHasBackups(r.Engine.Data) {
		r.backupsDone = true
		return nil, nil
	}

	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	var all []godo.DatabaseBackup
	opt := &godo.ListOptions{PerPage: 200}
	for {
		backups, resp, err := client.Databases.ListBackups(context.Background(), r.Id.Data, opt)
		if err != nil {
			err = classifyDoError(err)
			r.backupsErr = err
			r.backupsDone = true
			return nil, err
		}
		all = append(all, backups...)
		if resp == nil || resp.Links == nil || resp.Links.IsLastPage() {
			break
		}
		page, perr := resp.Links.CurrentPage()
		if perr != nil {
			r.backupsErr = perr
			r.backupsDone = true
			return nil, perr
		}
		opt.Page = page + 1
	}
	r.cachedBackups = all
	r.backupsDone = true
	return all, nil
}

func (r *mqlDigitaloceanDatabase) backups() ([]any, error) {
	backups, err := r.fetchBackups()
	if err != nil {
		return nil, err
	}
	all := make([]any, 0, len(backups))
	for i := range backups {
		b := backups[i]
		res, err := CreateResource(r.MqlRuntime, "digitalocean.database.backup", map[string]*llx.RawData{
			"databaseId":    llx.StringData(r.Id.Data),
			"createdAt":     llx.TimeData(b.CreatedAt),
			"sizeGigabytes": llx.FloatData(b.SizeGigabytes),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDigitaloceanDatabase) latestBackupAt() (*time.Time, error) {
	backups, err := r.fetchBackups()
	if err != nil {
		return nil, err
	}
	if len(backups) == 0 {
		return nil, nil
	}
	latest := backups[0].CreatedAt
	for i := range backups {
		if backups[i].CreatedAt.After(latest) {
			latest = backups[i].CreatedAt
		}
	}
	return &latest, nil
}

func (r *mqlDigitaloceanDatabase) backupCount() (int64, error) {
	backups, err := r.fetchBackups()
	if err != nil {
		return 0, err
	}
	return int64(len(backups)), nil
}

func (r *mqlDigitaloceanDatabase) caCertificate() (string, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()
	ca, _, err := client.Databases.GetCA(context.Background(), r.Id.Data)
	if err != nil {
		// 404 indicates the cluster has no client CA (e.g., engines that
		// don't terminate TLS at the cluster). Treat as absent rather
		// than failing the whole query for this database.
		if isDoNotFound(err) {
			return "", nil
		}
		return "", err
	}
	if ca == nil {
		return "", nil
	}
	return string(ca.Certificate), nil
}
