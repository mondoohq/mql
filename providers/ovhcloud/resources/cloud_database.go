// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// databaseRecord is GET /cloud/project/{serviceName}/database/service/{clusterId}.
type databaseRecord struct {
	ID                 string                  `json:"id"`
	Engine             string                  `json:"engine"`
	Description        string                  `json:"description"`
	Status             string                  `json:"status"`
	Plan               string                  `json:"plan"`
	Flavor             string                  `json:"flavor"`
	Version            string                  `json:"version"`
	Category           string                  `json:"category"`
	NetworkType        string                  `json:"networkType"`
	NetworkID          string                  `json:"networkId"`
	SubnetID           string                  `json:"subnetId"`
	IPRestrictions     []databaseIPRestriction `json:"ipRestrictions"`
	Backups            *databaseBackups        `json:"backups"`
	BackupTime         string                  `json:"backupTime"`
	DeletionProtection *bool                   `json:"deletionProtection"`
	MaintenanceTime    string                  `json:"maintenanceTime"`
	Nodes              []databaseNode          `json:"nodes"`
	Endpoints          []databaseEndpoint      `json:"endpoints"`
	CreatedAt          ovhTime                 `json:"createdAt"`
}

type databaseIPRestriction struct {
	IP          string `json:"ip"`
	Description string `json:"description"`
	Status      string `json:"status"`
}

type databaseBackups struct {
	Time          string   `json:"time"`
	RetentionDays *int64   `json:"retentionDays"`
	Regions       []string `json:"regions"`
	Pitr          ovhTime  `json:"pitr"`
}

type databaseNode struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Flavor           string `json:"flavor"`
	Region           string `json:"region"`
	AvailabilityZone string `json:"availabilityZone"`
	Role             string `json:"role"`
	Status           string `json:"status"`
}

// databaseEndpoint keeps the endpoint fields that describe exposure. The
// `uri` and `path` the API also returns are left out: a URI can embed a
// username.
type databaseEndpoint struct {
	Component string `json:"component"`
	Domain    string `json:"domain"`
	Port      *int64 `json:"port"`
	Scheme    string `json:"scheme"`
	SSL       bool   `json:"ssl"`
	SSLMode   string `json:"sslMode"`
}

type mqlOvhcloudCloudProjectDatabaseInternal struct {
	projectID string
	networkID string
	ipList    []databaseIPRestriction
}

func (r *mqlOvhcloudCloudProject) databases() ([]any, error) {
	var ids []string
	if err := apiGet(r.MqlRuntime, r.basePath()+"/database/service", "publicCloudProject:apiovh:database/service/get", &ids); err != nil {
		return nil, err
	}
	projectID := r.Id.Data
	return fetchEach(r.MqlRuntime, ids, func(runtime *plugin.Runtime, id string) (plugin.Resource, error) {
		var rec databaseRecord
		if err := apiGet(runtime, "/cloud/project/"+esc(projectID)+"/database/service/"+esc(id), "publicCloudProject:apiovh:database/service/get", &rec); err != nil {
			return nil, err
		}
		return newDatabase(runtime, projectID, rec)
	})
}

func newDatabase(runtime *plugin.Runtime, projectID string, rec databaseRecord) (*mqlOvhcloudCloudProjectDatabase, error) {
	ips, err := toDictList(rec.IPRestrictions)
	if err != nil {
		return nil, err
	}
	nodes, err := toDictList(rec.Nodes)
	if err != nil {
		return nil, err
	}
	endpoints, err := toDictList(rec.Endpoints)
	if err != nil {
		return nil, err
	}

	backupTime := rec.BackupTime
	var retention *int64
	regions := []string{}
	var pitr ovhTime
	if rec.Backups != nil {
		if rec.Backups.Time != "" {
			backupTime = rec.Backups.Time
		}
		retention = rec.Backups.RetentionDays
		regions = rec.Backups.Regions
		pitr = rec.Backups.Pitr
	}

	d, err := newResource[*mqlOvhcloudCloudProjectDatabase](runtime, ResourceOvhcloudCloudProjectDatabase, map[string]*llx.RawData{
		"__id":                  llx.StringData("database/" + projectID + "/" + rec.ID),
		"id":                    llx.StringData(rec.ID),
		"engine":                llx.StringData(rec.Engine),
		"description":           llx.StringData(rec.Description),
		"status":                llx.StringData(rec.Status),
		"plan":                  llx.StringData(rec.Plan),
		"flavor":                llx.StringData(rec.Flavor),
		"version":               llx.StringData(rec.Version),
		"category":              llx.StringData(rec.Category),
		"networkType":           llx.StringData(rec.NetworkType),
		"subnetId":              llx.StringData(rec.SubnetID),
		"allowedIpRanges":       llx.ArrayData(ips, types.Dict),
		"backupTime":            llx.StringData(backupTime),
		"backupRetentionDays":   llx.IntDataPtr(retention),
		"backupRegions":         llx.ArrayData(strSlice(regions), types.String),
		"pointInTimeRecoveryAt": pitr.data(),
		"deletionProtection":    llx.BoolDataPtr(rec.DeletionProtection),
		"maintenanceTime":       llx.StringData(rec.MaintenanceTime),
		"nodes":                 llx.ArrayData(nodes, types.Dict),
		"endpoints":             llx.ArrayData(endpoints, types.Dict),
		"createdAt":             rec.CreatedAt.data(),
	})
	if err != nil {
		return nil, err
	}
	d.projectID = projectID
	d.networkID = rec.NetworkID
	d.ipList = rec.IPRestrictions
	return d, nil
}

func (r *mqlOvhcloudCloudProjectDatabase) privateNetwork() (*mqlOvhcloudCloudProjectPrivateNetwork, error) {
	n, err := privateNetworkByID(r.MqlRuntime, r.projectID, r.networkID)
	if err != nil {
		return nil, err
	}
	if n == nil {
		setNull(&r.PrivateNetwork)
	}
	return n, nil
}

func (r *mqlOvhcloudCloudProjectDatabase) allowsAnyIp() (bool, error) {
	return databaseAllowsAnyIP(r.ipList), nil
}

// databaseAllowsAnyIP reports whether one of the IP restrictions admits
// every address.
func databaseAllowsAnyIP(restrictions []databaseIPRestriction) bool {
	for _, r := range restrictions {
		if isAnyAddress(r.IP) {
			return true
		}
	}
	return false
}
