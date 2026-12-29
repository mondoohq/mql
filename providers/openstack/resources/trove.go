// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/db/v1/databases"
	"github.com/gophercloud/gophercloud/v2/openstack/db/v1/instances"
	"github.com/gophercloud/gophercloud/v2/openstack/db/v1/users"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// ---- openstack.db.instance ----

type mqlOpenstackDbInstanceInternal struct {
	cacheFlavorID string
	// cacheReplicaOfID is the id of the instance this one replicates from,
	// empty when it is not a replica. cacheReplicaIDs are the ids of the
	// instances that replicate from it.
	cacheReplicaOfID string
	cacheReplicaIDs  []string
}

func (r *mqlOpenstackDbInstance) id() (string, error) {
	return "openstack.db.instance/" + r.Id.Data, nil
}

func initOpenstackDbInstance(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	id, ok := stringArg(args, "id")
	if !ok || id == "" {
		return args, nil, nil
	}
	root, err := CreateResource(runtime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	list := root.(*mqlOpenstack).GetDatabaseInstances()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	for _, raw := range list.Data {
		inst := raw.(*mqlOpenstackDbInstance)
		if inst.Id.Data == id {
			return args, inst, nil
		}
	}
	initSyntheticID("openstack.db.instance", "id", args)
	return args, nil, nil
}

func (o *mqlOpenstack) databaseInstances() ([]any, error) {
	c := conn(o.MqlRuntime)
	client, err := c.DatabaseClient()
	if err != nil {
		if serviceMissing(err) {
			return []any{}, nil
		}
		return nil, err
	}
	pages, err := instances.List(client).AllPages(ctx())
	if err != nil {
		if translateOpenstackError(err) == nil {
			return []any{}, nil
		}
		return nil, err
	}
	items, err := instances.ExtractInstances(pages)
	if err != nil {
		return nil, err
	}
	access := map[string]databaseInstanceAccess{}
	replication := map[string]databaseInstanceReplication{}
	if page, ok := pages.(instances.InstancePage); ok {
		access, err = databaseInstanceAccessByID(page)
		if err != nil {
			return nil, err
		}
		replication, err = databaseInstanceReplicationByID(page)
		if err != nil {
			return nil, err
		}
	}

	out := make([]any, 0, len(items))
	for i := range items {
		inst := &items[i]
		acc := access[inst.ID]
		addresses := make([]any, 0, len(inst.Addresses))
		for _, a := range inst.Addresses {
			addresses = append(addresses, map[string]any{
				"type":    a.Type,
				"address": a.Address,
			})
		}
		res, err := CreateResource(o.MqlRuntime, "openstack.db.instance", map[string]*llx.RawData{
			"__id":             llx.StringData("openstack.db.instance/" + inst.ID),
			"id":               llx.StringData(inst.ID),
			"name":             llx.StringData(inst.Name),
			"status":           llx.StringData(inst.Status),
			"hostname":         llx.StringData(inst.Hostname),
			"datastoreType":    llx.StringData(inst.Datastore.Type),
			"datastoreVersion": llx.StringData(inst.Datastore.Version),
			"volumeSize":       llx.IntData(int64(inst.Volume.Size)),
			"created":          llx.TimeDataPtr(timePtr(inst.Created)),
			"addresses":        dictSliceData(addresses),
			// Null when Trove does not report the setting.
			"publiclyAccessible": llx.BoolDataPtr(acc.IsPublic),
			"allowedCidrs":       acc.allowedCidrsData(),
		})
		if err != nil {
			return nil, err
		}
		mqlInstance := res.(*mqlOpenstackDbInstance)
		mqlInstance.cacheFlavorID = inst.Flavor.ID
		mqlInstance.cacheReplicaOfID = replication[inst.ID].sourceID()
		mqlInstance.cacheReplicaIDs = replication[inst.ID].replicaIDs()
		out = append(out, mqlInstance)
	}
	return out, nil
}

// databaseInstanceAccess is the `access` object of a Trove instance, which
// gophercloud's Instance does not decode. Both members are pointers: Trove
// before Victoria has no `access` object, and later releases report an empty
// one, or one without `allowed_cidrs`, for an instance created without the
// setting.
type databaseInstanceAccess struct {
	IsPublic     *bool     `json:"is_public"`
	AllowedCIDRs *[]string `json:"allowed_cidrs"`
}

// allowedCidrsData returns the allowed CIDRs as a string list, or null when
// Trove did not report one. A reported empty list stays an empty list.
func (a databaseInstanceAccess) allowedCidrsData() *llx.RawData {
	if a.AllowedCIDRs == nil {
		return llx.NilData
	}
	return stringSliceData(*a.AllowedCIDRs)
}

// databaseInstanceAccessByID reads the `access` object of every instance in a
// Trove instance list, keyed by instance id. An instance without the object
// maps to the zero value, whose members are nil.
func databaseInstanceAccessByID(page instances.InstancePage) (map[string]databaseInstanceAccess, error) {
	var body struct {
		Instances []struct {
			ID     string                 `json:"id"`
			Access databaseInstanceAccess `json:"access"`
		} `json:"instances"`
	}
	if err := page.ExtractInto(&body); err != nil {
		return nil, err
	}
	out := make(map[string]databaseInstanceAccess, len(body.Instances))
	for _, inst := range body.Instances {
		out[inst.ID] = inst.Access
	}
	return out, nil
}

func (r *mqlOpenstackDbInstance) flavor() (*mqlOpenstackComputeFlavor, error) {
	if r.cacheFlavorID == "" {
		r.Flavor.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "openstack.compute.flavor", map[string]*llx.RawData{
		"id": llx.StringData(r.cacheFlavorID),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackComputeFlavor), nil
}

func (r *mqlOpenstackDbInstance) databases() ([]any, error) {
	c := conn(r.MqlRuntime)
	client, err := c.DatabaseClient()
	if err != nil {
		if serviceMissing(err) {
			return []any{}, nil
		}
		return nil, err
	}
	pages, err := databases.List(client, r.Id.Data).AllPages(ctx())
	if err != nil {
		if translateOpenstackError(err) == nil {
			return []any{}, nil
		}
		return nil, err
	}
	items, err := databases.ExtractDBs(pages)
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(items))
	for _, db := range items {
		out = append(out, map[string]any{
			"name":    db.Name,
			"charset": db.CharSet,
			"collate": db.Collate,
		})
	}
	return out, nil
}

func (r *mqlOpenstackDbInstance) users() ([]any, error) {
	c := conn(r.MqlRuntime)
	client, err := c.DatabaseClient()
	if err != nil {
		if serviceMissing(err) {
			return []any{}, nil
		}
		return nil, err
	}
	pages, err := users.List(client, r.Id.Data).AllPages(ctx())
	if err != nil {
		if translateOpenstackError(err) == nil {
			return []any{}, nil
		}
		return nil, err
	}
	items, err := users.ExtractUsers(pages)
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(items))
	for _, u := range items {
		dbNames := make([]any, 0, len(u.Databases))
		for _, db := range u.Databases {
			dbNames = append(dbNames, db.Name)
		}
		// The user password (u.Password) is credential material and is not exposed.
		out = append(out, map[string]any{
			"name":      u.Name,
			"databases": dbNames,
		})
	}
	return out, nil
}

// databaseInstanceReplication is the replication part of a Trove instance,
// which gophercloud's Instance does not decode. Trove reports `replica_of` on
// a replica and `replicas` on an instance that has replicas, and leaves the
// key out otherwise.
type databaseInstanceReplication struct {
	ReplicaOf *databaseInstanceLink  `json:"replica_of"`
	Replicas  []databaseInstanceLink `json:"replicas"`
}

// databaseInstanceLink names another Trove instance by its id.
type databaseInstanceLink struct {
	ID string `json:"id"`
}

// sourceID returns the id of the instance this one replicates from, or the
// empty string when it is not a replica.
func (r databaseInstanceReplication) sourceID() string {
	if r.ReplicaOf == nil {
		return ""
	}
	return r.ReplicaOf.ID
}

// replicaIDs returns the ids of the instances that replicate from this one.
func (r databaseInstanceReplication) replicaIDs() []string {
	ids := make([]string, 0, len(r.Replicas))
	for _, replica := range r.Replicas {
		if replica.ID != "" {
			ids = append(ids, replica.ID)
		}
	}
	return ids
}

// databaseInstanceReplicationByID reads the replication part of every instance
// in a Trove instance list, keyed by instance id.
func databaseInstanceReplicationByID(page instances.InstancePage) (map[string]databaseInstanceReplication, error) {
	var body struct {
		Instances []struct {
			ID string `json:"id"`
			databaseInstanceReplication
		} `json:"instances"`
	}
	if err := page.ExtractInto(&body); err != nil {
		return nil, err
	}
	out := make(map[string]databaseInstanceReplication, len(body.Instances))
	for _, inst := range body.Instances {
		out[inst.ID] = inst.databaseInstanceReplication
	}
	return out, nil
}

// listedDatabaseInstances returns the already listed instances that have one
// of the given ids, in the order of ids. An id that the list does not hold is
// an instance the credentials cannot see, and is left out.
func listedDatabaseInstances(runtime *plugin.Runtime, ids []string) ([]*mqlOpenstackDbInstance, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	root, err := CreateResource(runtime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := root.(*mqlOpenstack).GetDatabaseInstances()
	if list.Error != nil {
		return nil, list.Error
	}
	byID := make(map[string]*mqlOpenstackDbInstance, len(list.Data))
	for _, raw := range list.Data {
		inst := raw.(*mqlOpenstackDbInstance)
		byID[inst.Id.Data] = inst
	}
	out := make([]*mqlOpenstackDbInstance, 0, len(ids))
	for _, id := range ids {
		if inst, ok := byID[id]; ok {
			out = append(out, inst)
		}
	}
	return out, nil
}

func (r *mqlOpenstackDbInstance) replicationSource() (*mqlOpenstackDbInstance, error) {
	null := func() (*mqlOpenstackDbInstance, error) {
		r.ReplicationSource.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if r.cacheReplicaOfID == "" {
		return null()
	}
	found, err := listedDatabaseInstances(r.MqlRuntime, []string{r.cacheReplicaOfID})
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return null()
	}
	return found[0], nil
}

func (r *mqlOpenstackDbInstance) replicas() ([]any, error) {
	found, err := listedDatabaseInstances(r.MqlRuntime, r.cacheReplicaIDs)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(found))
	for _, inst := range found {
		out = append(out, inst)
	}
	return out, nil
}

// classifyDatabaseError gives a Trove answer with an error status its error
// kind, so that a refused or unsupported call is told apart from an empty
// list. An error that is not an HTTP answer is returned as it is.
func classifyDatabaseError(err error) error {
	if resp, ok := errors.AsType[gophercloud.ErrUnexpectedResponseCode](err); ok {
		return plugin.ClassifyHTTPStatus(err, resp.Actual, resp.ResponseHeader)
	}
	return err
}

// databaseUserAccount is one user of a Trove instance as the user list
// returns it. gophercloud's User has no host. The list carries no password,
// and this type has no member that could hold one.
type databaseUserAccount struct {
	Name      string  `json:"name"`
	Host      *string `json:"host"`
	Databases []struct {
		Name string `json:"name"`
	} `json:"databases"`
}

// databaseNames returns the names of the databases the account has access to.
func (u databaseUserAccount) databaseNames() []string {
	names := make([]string, 0, len(u.Databases))
	for _, db := range u.Databases {
		names = append(names, db.Name)
	}
	return names
}

// accountKey identifies the account on its instance. Two accounts of one
// instance may share a name and differ in host.
func (u databaseUserAccount) accountKey() string {
	if u.Host == nil {
		return u.Name
	}
	return u.Name + "@" + *u.Host
}

// extractDatabaseUserAccounts reads the accounts of all pages of a Trove user
// list.
func extractDatabaseUserAccounts(page users.UserPage) ([]databaseUserAccount, error) {
	var body struct {
		Users []databaseUserAccount `json:"users"`
	}
	err := page.ExtractInto(&body)
	return body.Users, err
}

func (r *mqlOpenstackDbInstance) userAccounts() ([]any, error) {
	client, err := conn(r.MqlRuntime).DatabaseClient()
	if err != nil {
		return nil, err
	}
	pages, err := users.List(client, r.Id.Data).AllPages(ctx())
	if err != nil {
		return nil, classifyDatabaseError(err)
	}
	page, ok := pages.(users.UserPage)
	if !ok {
		return nil, errors.New("unexpected page type for the Trove user list")
	}
	accounts, err := extractDatabaseUserAccounts(page)
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(accounts))
	for _, account := range accounts {
		res, err := CreateResource(r.MqlRuntime, "openstack.db.userAccount", map[string]*llx.RawData{
			"__id":      llx.StringData("openstack.db.userAccount/" + r.Id.Data + "/" + account.accountKey()),
			"name":      llx.StringData(account.Name),
			"host":      llx.StringDataPtr(account.Host),
			"databases": stringSliceData(account.databaseNames()),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// databaseRootEnabled reads the answer of Trove's root check. It is nil when
// the answer does not hold the setting. gophercloud's Extract reads an absent
// setting as false, so the body is decoded here.
func databaseRootEnabled(res instances.IsRootEnabledResult) (*bool, error) {
	var body struct {
		RootEnabled *bool `json:"rootEnabled"`
	}
	if err := res.ExtractInto(&body); err != nil {
		return nil, err
	}
	return body.RootEnabled, nil
}

// databaseRootUnanswered reports whether Trove declined to say if root is
// enabled: the credentials may not read it (401, 403), the instance is gone
// (404) or not running (422), or the datastore has no root support (501). Any
// other failure is an error.
func databaseRootUnanswered(err error) bool {
	resp, ok := errors.AsType[gophercloud.ErrUnexpectedResponseCode](err)
	if !ok {
		return false
	}
	switch resp.Actual {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound,
		http.StatusUnprocessableEntity, http.StatusNotImplemented:
		return true
	}
	return false
}

func (r *mqlOpenstackDbInstance) rootEnabled() (bool, error) {
	client, err := conn(r.MqlRuntime).DatabaseClient()
	if err != nil {
		return false, err
	}
	enabled, err := databaseRootEnabled(instances.IsRootEnabled(ctx(), client, r.Id.Data))
	if err != nil {
		if !databaseRootUnanswered(err) {
			return false, err
		}
		log.Warn().Err(err).Str("instance", r.Id.Data).Msg("openstack> Trove did not report whether root is enabled")
		enabled = nil
	}
	if enabled == nil {
		// Unknown is a null. False would claim that root is disabled.
		r.RootEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *enabled, nil
}
