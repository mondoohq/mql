// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net"

	"github.com/linode/linodego"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

type mqlLinodeInstanceInternal struct {
	cacheLkeClusterID int
}

func (r *mqlLinode) instances() ([]any, error) {
	instances, err := conn(r.MqlRuntime).Client().ListInstances(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeLinodes)
	}
	out := make([]any, 0, len(instances))
	for i := range instances {
		res, err := newMqlLinodeInstance(r.MqlRuntime, &instances[i])
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// ipStrings renders the instance addresses, skipping nil entries.
func ipStrings(ips []*net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		out = append(out, ip.String())
	}
	return out
}

func newMqlLinodeInstance(runtime *plugin.Runtime, in *linodego.Instance) (*mqlLinodeInstance, error) {
	backupsEnabled, backupsAvailable := false, false
	backupsLast, backupsDay, backupsWindow := llx.NilData, llx.NilData, llx.NilData
	if b := in.Backups; b != nil {
		backupsEnabled = b.Enabled
		backupsAvailable = b.Available
		backupsLast = llx.TimeDataPtr(b.LastSuccessful)
		backupsDay = optString(b.Schedule.Day)
		backupsWindow = optString(b.Schedule.Window)
	}
	res, err := CreateResource(runtime, "linode.instance", map[string]*llx.RawData{
		"__id":                  llx.StringData(fmt.Sprintf("linode.instance/%d", in.ID)),
		"id":                    llx.IntData(in.ID),
		"label":                 llx.StringData(in.Label),
		"region":                llx.StringData(in.Region),
		"image":                 optString(in.Image),
		"type":                  llx.StringData(in.Type),
		"status":                llx.StringData(string(in.Status)),
		"hypervisor":            optString(in.Hypervisor),
		"ipv4":                  strArrayData(ipStrings(in.IPv4)),
		"ipv6":                  optString(in.IPv6),
		"tags":                  strArrayData(in.Tags),
		"createdAt":             llx.TimeDataPtr(in.Created),
		"updatedAt":             llx.TimeDataPtr(in.Updated),
		"backupsEnabled":        llx.BoolData(backupsEnabled),
		"backupsAvailable":      llx.BoolData(backupsAvailable),
		"lastBackupAt":          backupsLast,
		"backupsScheduleDay":    backupsDay,
		"backupsScheduleWindow": backupsWindow,
		"watchdogEnabled":       llx.BoolData(in.WatchdogEnabled),
		"diskEncrypted":         enabledFlag(string(in.DiskEncryption)),
		"hasUserData":           llx.BoolData(in.HasUserData),
		"maintenancePolicy":     optString(in.MaintenancePolicy),
	})
	if err != nil {
		return nil, err
	}
	m := res.(*mqlLinodeInstance)
	m.cacheLkeClusterID = in.LKEClusterID
	return m, nil
}

func (r *mqlLinodeInstance) id() (string, error) {
	return fmt.Sprintf("linode.instance/%d", r.Id.Data), nil
}

func (r *mqlLinodeInstance) lkeCluster() (*mqlLinodeLkeCluster, error) {
	if r.cacheLkeClusterID == 0 {
		r.LkeCluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := rt.lkeClusterIndex()
	if err != nil {
		return nil, err
	}
	if cl, ok := idx[int64(r.cacheLkeClusterID)]; ok {
		return cl, nil
	}
	r.LkeCluster.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// firewalls reads the instance's firewalls from the reverse index over the
// account's firewall list, so it costs no call beyond that list.
func (r *mqlLinodeInstance) firewalls() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return rt.firewallsOfInstance(r.Id.Data)
}

func (r *mqlLinodeInstance) volumes() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return rt.volumesOfInstance(r.Id.Data)
}

// instancesByID returns the root instances with the given ids, in the order
// the ids are given, skipping ids the list does not hold.
func instancesByID(runtime *plugin.Runtime, ids []int) ([]any, error) {
	out := []any{}
	if len(ids) == 0 {
		return out, nil
	}
	rt, err := root(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := rt.instanceIndex()
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if x, ok := idx[int64(id)]; ok {
			out = append(out, x)
		}
	}
	return out, nil
}
