// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	cs "github.com/codesphere-cloud/cs-go/api/openapi_client"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/codesphere/connection"
)

type mqlCodesphereManagedServiceInternal struct {
	resourceGroupID int64
}

func (r *mqlCodesphere) managedServices() ([]any, error) {
	rgs := r.GetResourceGroups()
	if rgs.Error != nil {
		return nil, rgs.Error
	}
	res := []any{}
	for _, it := range rgs.Data {
		rg := it.(*mqlCodesphereResourceGroup)
		list := rg.GetManagedServices()
		if list.Error != nil {
			// A refused resource group is a gap in that partition, not a failure
			// of the whole list (ADR 046 §8).
			log.Debug().Err(list.Error).Int64("resourceGroup", rg.Id.Data).Msg("codesphere> skipping managed services of resource group")
			continue
		}
		res = append(res, list.Data...)
	}
	return res, nil
}

func (r *mqlCodesphereResourceGroup) managedServices() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.CodesphereConnection)
	list, resp, err := conn.API().ManagedServicesAPI.ManagedServicesList(conn.Context()).Team(int(r.Id.Data)).Execute()
	if err != nil {
		return nil, connection.Classify(resp, err)
	}
	res := make([]any, 0, len(list))
	for i := range list {
		o, err := CreateResource(r.MqlRuntime, "codesphere.managedService", managedServiceArgs(&list[i]))
		if err != nil {
			return nil, err
		}
		ms := o.(*mqlCodesphereManagedService)
		ms.resourceGroupID = r.Id.Data
		res = append(res, ms)
	}
	return res, nil
}

// managedServiceArgs maps a managed service. Its config is left out: it is
// provider-defined and can hold credentials.
func managedServiceArgs(m *cs.ManagedServicesList200ResponseInner) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":                llx.StringData(m.Id),
		"id":                  llx.StringData(m.Id),
		"name":                llx.StringData(m.Name),
		"providerName":        llx.StringData(m.Provider.Name),
		"providerVersion":     llx.StringData(m.Provider.Version),
		"version":             llx.StringDataPtr(m.Version),
		"state":               llx.StringDataPtr(managedServiceState(m.Status)),
		"paused":              llx.BoolData(m.Pause),
		"createdAt":           llx.TimeData(m.CreatedAt),
		"backupsEnabled":      llx.BoolData(false),
		"backupRetentionDays": llx.NilData,
		"backupIntervalHours": llx.NilData,
	}
	switch b := m.Backups; {
	case b.ManagedServicesList200ResponseInnerBackupsAnyOf != nil:
		full := b.ManagedServicesList200ResponseInnerBackupsAnyOf
		args["backupsEnabled"] = llx.BoolData(full.Enabled)
		args["backupRetentionDays"] = llx.IntData(full.DeleteRetentionDays)
		args["backupIntervalHours"] = llx.IntData(full.IntervalH)
	case b.ManagedServicesList200ResponseInnerBackupsAnyOf1 != nil:
		args["backupsEnabled"] = llx.BoolData(b.ManagedServicesList200ResponseInnerBackupsAnyOf1.Enabled)
	}
	return args
}

// managedServiceState reads the state from whichever variant of the status
// the client decoded. Every variant carries a state.
func managedServiceState(s cs.ManagedServicesList200ResponseInnerStatus) *string {
	var state string
	switch {
	case s.ManagedServicesList200ResponseInnerStatusAnyOf != nil:
		state = s.ManagedServicesList200ResponseInnerStatusAnyOf.State
	case s.ManagedServicesList200ResponseInnerStatusAnyOf1 != nil:
		state = s.ManagedServicesList200ResponseInnerStatusAnyOf1.State
	case s.ManagedServicesList200ResponseInnerStatusAnyOf2 != nil:
		state = s.ManagedServicesList200ResponseInnerStatusAnyOf2.State
	case s.ManagedServicesList200ResponseInnerStatusAnyOf3 != nil:
		state = s.ManagedServicesList200ResponseInnerStatusAnyOf3.State
	case s.ManagedServicesList200ResponseInnerStatusAnyOf4 != nil:
		state = s.ManagedServicesList200ResponseInnerStatusAnyOf4.State
	case s.ManagedServicesList200ResponseInnerStatusAnyOf5 != nil:
		state = s.ManagedServicesList200ResponseInnerStatusAnyOf5.State
	case s.ManagedServicesList200ResponseInnerStatusAnyOf6 != nil:
		state = s.ManagedServicesList200ResponseInnerStatusAnyOf6.State
	case s.ManagedServicesList200ResponseInnerStatusAnyOf7 != nil:
		state = s.ManagedServicesList200ResponseInnerStatusAnyOf7.State
	case s.ManagedServicesList200ResponseInnerStatusAnyOf8 != nil:
		state = s.ManagedServicesList200ResponseInnerStatusAnyOf8.State
	case s.ManagedServicesList200ResponseInnerStatusAnyOf9 != nil:
		state = s.ManagedServicesList200ResponseInnerStatusAnyOf9.State
	}
	if state == "" {
		return nil
	}
	return &state
}

func (r *mqlCodesphereManagedService) resourceGroup() (*mqlCodesphereResourceGroup, error) {
	res, err := NewResource(r.MqlRuntime, "codesphere.resourceGroup", map[string]*llx.RawData{
		"id": llx.IntData(r.resourceGroupID),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlCodesphereResourceGroup), nil
}
