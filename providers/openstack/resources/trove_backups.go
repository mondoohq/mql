// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/pagination"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// databaseBackupsKey is the collection key of a Trove backup list.
// gophercloud has no client for Trove backups, so the list is read with a raw
// request.
const databaseBackupsKey = "backups"

// databaseBackup is one backup as Trove returns it. Trove writes timestamps
// without a zone, the way it does on instances. `size` is in gibibytes and is
// null until the backup is saved.
type databaseBackup struct {
	ID          string                      `json:"id"`
	Name        string                      `json:"name"`
	Description string                      `json:"description"`
	Status      string                      `json:"status"`
	Size        *float64                    `json:"size"`
	ParentID    string                      `json:"parent_id"`
	InstanceID  string                      `json:"instance_id"`
	Created     gophercloud.JSONRFC3339NoZ  `json:"created"`
	Updated     gophercloud.JSONRFC3339NoZ  `json:"updated"`
	Datastore   databaseBackupDatastoreInfo `json:"datastore"`
}

// databaseBackupDatastoreInfo is the datastore the instance ran when the
// backup was taken.
type databaseBackupDatastoreInfo struct {
	Type    string `json:"type"`
	Version string `json:"version"`
}

// databaseBackupPage is one page of a backup list. Trove links the next page
// under `links`, next to the collection.
type databaseBackupPage struct {
	pagination.LinkedPageBase
}

// ResourceKey names the collection, so that joining the pages does not depend
// on the first page holding a backup.
func (r databaseBackupPage) ResourceKey() string {
	return databaseBackupsKey
}

func (r databaseBackupPage) NextPageURL() (string, error) {
	var s struct {
		Links []gophercloud.Link `json:"links"`
	}
	if err := r.ExtractInto(&s); err != nil {
		return "", err
	}
	return gophercloud.ExtractNextURL(s.Links)
}

func (r databaseBackupPage) IsEmpty() (bool, error) {
	if r.StatusCode == 204 {
		return true, nil
	}
	backups, err := extractDatabaseBackups(r)
	return len(backups) == 0, err
}

func extractDatabaseBackups(page pagination.Page) ([]databaseBackup, error) {
	var s struct {
		Backups []databaseBackup `json:"backups"`
	}
	err := (page.(databaseBackupPage)).ExtractInto(&s)
	return s.Backups, err
}

// listDatabaseInstanceBackups reads every backup of one instance, following
// Trove's page links.
func listDatabaseInstanceBackups(client *gophercloud.ServiceClient, instanceID string) ([]databaseBackup, error) {
	url := client.ServiceURL("instances", instanceID, "backups")
	pager := pagination.NewPager(client, url, func(r pagination.PageResult) pagination.Page {
		return databaseBackupPage{pagination.LinkedPageBase{PageResult: r}}
	})
	pages, err := pager.AllPages(ctx())
	if err != nil {
		return nil, err
	}
	return extractDatabaseBackups(pages)
}

// ---- openstack.db.backup ----

type mqlOpenstackDbBackupInternal struct {
	cacheParentID   string
	cacheInstanceID string
}

func (r *mqlOpenstackDbBackup) id() (string, error) {
	return "openstack.db.backup/" + r.Id.Data, nil
}

func (r *mqlOpenstackDbInstance) backups() ([]any, error) {
	client, err := conn(r.MqlRuntime).DatabaseClient()
	if err != nil {
		return nil, err
	}
	backups, err := listDatabaseInstanceBackups(client, r.Id.Data)
	if err != nil {
		// A refused list is an error. An empty list would say that the
		// instance has no backup.
		return nil, classifyDatabaseError(err)
	}

	out := make([]any, 0, len(backups))
	for i := range backups {
		res, err := newMqlOpenstackDbBackup(r.MqlRuntime, &backups[i])
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func newMqlOpenstackDbBackup(runtime *plugin.Runtime, backup *databaseBackup) (*mqlOpenstackDbBackup, error) {
	res, err := CreateResource(runtime, "openstack.db.backup", map[string]*llx.RawData{
		"__id":             llx.StringData("openstack.db.backup/" + backup.ID),
		"id":               llx.StringData(backup.ID),
		"name":             llx.StringData(backup.Name),
		"description":      llx.StringData(backup.Description),
		"status":           llx.StringData(backup.Status),
		"sizeGb":           llx.FloatDataPtr(backup.Size),
		"incremental":      llx.BoolData(backup.incremental()),
		"datastoreType":    llx.StringData(backup.Datastore.Type),
		"datastoreVersion": llx.StringData(backup.Datastore.Version),
		"createdAt":        llx.TimeDataPtr(timePtr(time.Time(backup.Created))),
		"updatedAt":        llx.TimeDataPtr(timePtr(time.Time(backup.Updated))),
	})
	if err != nil {
		return nil, err
	}
	mqlBackup := res.(*mqlOpenstackDbBackup)
	mqlBackup.cacheParentID = backup.ParentID
	mqlBackup.cacheInstanceID = backup.InstanceID
	return mqlBackup, nil
}

// incremental reports whether the backup builds on another backup.
func (b *databaseBackup) incremental() bool {
	return b.ParentID != ""
}

// parent finds the backup this one builds on among the backups of the same
// instance, which is the list this backup came from. It is null for a full
// backup, and when the parent is no longer listed.
func (r *mqlOpenstackDbBackup) parent() (*mqlOpenstackDbBackup, error) {
	null := func() (*mqlOpenstackDbBackup, error) {
		r.Parent.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if r.cacheParentID == "" || r.cacheInstanceID == "" {
		return null()
	}
	owners, err := listedDatabaseInstances(r.MqlRuntime, []string{r.cacheInstanceID})
	if err != nil {
		return nil, err
	}
	if len(owners) == 0 {
		return null()
	}
	siblings := owners[0].GetBackups()
	if siblings.Error != nil {
		return nil, siblings.Error
	}
	for _, raw := range siblings.Data {
		if backup := raw.(*mqlOpenstackDbBackup); backup.Id.Data == r.cacheParentID {
			return backup, nil
		}
	}
	return null()
}
