// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"time"

	"github.com/linode/linodego"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// mqlLinodeDatabaseInternal keeps the ids of the fork source and of the VPC
// and subnet the cluster is attached to, zero when it has none.
type mqlLinodeDatabaseInternal struct {
	cacheForkSourceID int
	cacheVpcId        int
	cacheSubnetId     int
}

// databases lists the managed database clusters of every engine. The list
// carries the access control list and the VPC attachment; credentials live
// behind a separate endpoint that is never called.
func (r *mqlLinode) databases() ([]any, error) {
	dbs, err := conn(r.MqlRuntime).Client().ListDatabases(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeDatabases)
	}
	out := make([]any, 0, len(dbs))
	for i := range dbs {
		res, err := CreateResource(r.MqlRuntime, "linode.database", databaseArgs(&dbs[i]))
		if err != nil {
			return nil, err
		}
		m := res.(*mqlLinodeDatabase)
		if f := dbs[i].Fork; f != nil {
			m.cacheForkSourceID = f.Source
		}
		if pn := dbs[i].PrivateNetwork; pn != nil {
			m.cacheVpcId, m.cacheSubnetId = pn.VPCID, pn.SubnetID
		}
		out = append(out, m)
	}
	return out, nil
}

// databasePublicAccess reports whether a cluster has an endpoint on the
// public network: it is in no VPC, or its VPC attachment keeps public access
// enabled.
func databasePublicAccess(pn *linodego.DatabasePrivateNetwork) bool {
	return pn == nil || pn.VPCID == 0 || pn.PublicAccess
}

// pendingUpdates renders the updates waiting for the maintenance window.
// Times are RFC 3339 strings, null when the API gives none.
func pendingUpdates(pending []linodego.DatabaseMaintenanceWindowPending) []any {
	out := make([]any, 0, len(pending))
	for _, p := range pending {
		out = append(out, map[string]any{
			"description": p.Description,
			"deadline":    rfc3339OrNil(p.Deadline),
			"plannedFor":  rfc3339OrNil(p.PlannedFor),
		})
	}
	return out
}

func rfc3339OrNil(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Format(time.RFC3339)
}

func databaseArgs(db *linodego.Database) map[string]*llx.RawData {
	members := make(map[string]any, len(db.Members))
	for host, role := range db.Members {
		members[host] = string(role)
	}
	allowList := db.AllowList
	if allowList == nil {
		allowList = []string{}
	}
	forkRestoredAt := llx.NilData
	if db.Fork != nil {
		forkRestoredAt = llx.TimeDataPtr(db.Fork.RestoreTime)
	}
	open := anyAddress(allowList)
	public := databasePublicAccess(db.PrivateNetwork)
	return map[string]*llx.RawData{
		"__id":                     llx.StringData(fmt.Sprintf("linode.database/%d", db.ID)),
		"id":                       llx.IntData(db.ID),
		"label":                    llx.StringData(db.Label),
		"engine":                   llx.StringData(db.Engine),
		"version":                  llx.StringData(db.Version),
		"region":                   llx.StringData(db.Region),
		"status":                   llx.StringData(string(db.Status)),
		"type":                     llx.StringData(db.Type),
		"clusterSize":              llx.IntData(db.ClusterSize),
		"platform":                 optString(string(db.Platform)),
		"encrypted":                llx.BoolData(db.Encrypted),
		"primaryHost":              optString(db.Hosts.Primary),
		"standbyHost":              optString(db.Hosts.Standby),
		"port":                     llx.IntData(db.Port),
		"members":                  llx.MapData(members, types.String),
		"allowList":                strArrayData(allowList),
		"allowsAnyAddress":         llx.BoolData(open),
		"publicNetworkAccess":      llx.BoolData(public),
		"internetReachable":        llx.BoolData(public && open),
		"maintenanceFrequency":     optString(string(db.Updates.Frequency)),
		"maintenanceDayOfWeek":     llx.IntData(int(db.Updates.DayOfWeek)),
		"maintenanceHourOfDay":     llx.IntData(db.Updates.HourOfDay),
		"maintenanceDurationHours": llx.IntData(db.Updates.Duration),
		"pendingUpdates":           llx.ArrayData(pendingUpdates(db.Updates.Pending), types.Dict),
		"forkRestoredAt":           forkRestoredAt,
		"oldestRestoreAt":          llx.TimeDataPtr(db.OldestRestoreTime),
		"createdAt":                llx.TimeDataPtr(db.Created),
		"updatedAt":                llx.TimeDataPtr(db.Updated),
	}
}

func (r *mqlLinodeDatabase) id() (string, error) {
	return fmt.Sprintf("linode.database/%d", r.Id.Data), nil
}

// forkSource resolves the source cluster through the root list, so it costs
// no call beyond that list.
func (r *mqlLinodeDatabase) forkSource() (*mqlLinodeDatabase, error) {
	if r.cacheForkSourceID == 0 {
		r.ForkSource.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := rt.databaseIndex()
	if err != nil {
		return nil, err
	}
	if db, ok := idx[int64(r.cacheForkSourceID)]; ok {
		return db, nil
	}
	r.ForkSource.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
