// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"
	"sync/atomic"

	albclient "github.com/alibabacloud-go/alb-20200616/v2/client"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
	"go.mondoo.com/mql/types"
)

type albAcl = albclient.ListAclsResponseBodyAcls

// albAclEntry is one entry of an ALB access control list.
type albAclEntry struct {
	cidr        string
	description *string
	status      *string
}

// albListenerKey names a listener by the load balancer it belongs to.
type albListenerKey struct {
	loadBalancerID string
	listenerID     string
}

// mqlAlicloudAlbAclInternal caches the identifiers of the list and memoizes
// its entries, which entries, entryDetails, entryCount and allowsAllAddresses
// all read.
type mqlAlicloudAlbAclInternal struct {
	cacheRegion          string
	cacheResourceGroupID string

	entriesLock    sync.Mutex
	entriesFetched atomic.Bool
	entryList      []albAclEntry
}

// albAclTagsToMap flattens the tag list of an access control list into a
// string map.
func albAclTagsToMap(acl *albAcl) map[string]any {
	out := map[string]any{}
	for _, t := range acl.Tags {
		if t == nil || t.Key == nil {
			continue
		}
		out[*t.Key] = strDeref(t.Value)
	}
	return out
}

// albAclArgs builds the resource arguments for one list returned by ListAcls.
// A value the record leaves out stays null.
func albAclArgs(region string, acl *albAcl) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":             llx.StringData(region + "/" + strDeref(acl.AclId)),
		"regionId":         llx.StringData(region),
		"aclId":            llx.StringDataPtr(acl.AclId),
		"name":             llx.StringDataPtr(acl.AclName),
		"status":           llx.StringDataPtr(acl.AclStatus),
		"addressIpVersion": llx.StringDataPtr(acl.AddressIPVersion),
		"createdAt":        llx.TimeDataPtr(alicloudParseTime(acl.CreateTime)),
		"tags":             llx.MapData(albAclTagsToMap(acl), types.String),
	}
}

// albResource returns the alicloud.alb resource, whose listings the reference
// accessors read.
func albResource(runtime *plugin.Runtime) (*mqlAlicloudAlb, error) {
	res, err := CreateResource(runtime, "alicloud.alb", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAlicloudAlb), nil
}

func (r *mqlAlicloudAlb) acls() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	regions, err := conn.GetRegions()
	if err != nil {
		return nil, err
	}

	res := []any{}
	sweep := newRegionSweep("ALB access control list", "alb:ListAcls")
	for _, region := range regions {
		acls, err := albAclsInRegion(r.MqlRuntime, conn, region)
		if err != nil {
			if err := sweep.failed(region, err); err != nil {
				return nil, err
			}
			continue
		}
		sweep.answered(region)
		res = append(res, acls...)
	}
	return sweep.result(res, &r.Acls)
}

// albAclsInRegion lists every access control list in one region and maps each
// to an alicloud.alb.acl resource.
func albAclsInRegion(runtime *plugin.Runtime, conn *connection.AlicloudConnection, region string) ([]any, error) {
	client, err := conn.AlbClient(region)
	if err != nil {
		return nil, err
	}

	acls, err := modelStudioTokenList(func(token *string) ([]*albAcl, *string, error) {
		resp, err := client.ListAcls(&albclient.ListAclsRequest{
			MaxResults: int32Ptr(lbPageSize),
			NextToken:  token,
		})
		if err != nil {
			return nil, nil, err
		}
		if resp == nil || resp.Body == nil {
			return nil, nil, nil
		}
		return resp.Body.Acls, resp.Body.NextToken, nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(acls))
	for _, acl := range acls {
		if acl == nil || strDeref(acl.AclId) == "" {
			continue
		}
		resource, err := CreateResource(runtime, "alicloud.alb.acl", albAclArgs(region, acl))
		if err != nil {
			return nil, err
		}
		mqlAcl := resource.(*mqlAlicloudAlbAcl)
		mqlAcl.cacheRegion = region
		mqlAcl.cacheResourceGroupID = strDeref(acl.ResourceGroupId)
		res = append(res, mqlAcl)
	}
	return res, nil
}

func (r *mqlAlicloudAlbAcl) id() (string, error) {
	return r.RegionId.Data + "/" + r.AclId.Data, nil
}

func (r *mqlAlicloudAlbAcl) resourceGroup() (*mqlAlicloudResourceManagerResourceGroup, error) {
	return resolveResourceGroup(r.MqlRuntime, r.cacheResourceGroupID, &r.ResourceGroup)
}

// collectAlbAclEntries walks the ListAclEntries pages and returns the entries
// in the order the API lists them. An entry without a CIDR block is skipped.
func collectAlbAclEntries(fetch func(token *string) (*albclient.ListAclEntriesResponseBody, error)) ([]albAclEntry, error) {
	return modelStudioTokenList(func(token *string) ([]albAclEntry, *string, error) {
		body, err := fetch(token)
		if err != nil || body == nil {
			return nil, nil, err
		}
		page := []albAclEntry{}
		for _, e := range body.AclEntries {
			if e == nil || strDeref(e.Entry) == "" {
				continue
			}
			page = append(page, albAclEntry{cidr: *e.Entry, description: e.Description, status: e.Status})
		}
		return page, body.NextToken, nil
	})
}

// aclEntries reads the entries of the list once. They come from a separate
// paged call, so the fields that read them share one walk. A failed walk is
// not cached and is returned.
func (r *mqlAlicloudAlbAcl) aclEntries() ([]albAclEntry, error) {
	if r.entriesFetched.Load() {
		return r.entryList, nil
	}
	r.entriesLock.Lock()
	defer r.entriesLock.Unlock()
	if r.entriesFetched.Load() {
		return r.entryList, nil
	}
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.AlbClient(r.cacheRegion)
	if err != nil {
		return nil, err
	}
	aclID := r.AclId.Data
	entries, err := collectAlbAclEntries(func(token *string) (*albclient.ListAclEntriesResponseBody, error) {
		resp, err := client.ListAclEntries(&albclient.ListAclEntriesRequest{
			AclId:      &aclID,
			MaxResults: int32Ptr(lbPageSize),
			NextToken:  token,
		})
		if err != nil {
			return nil, classifyAlicloudError(err, "alb:ListAclEntries")
		}
		if resp == nil {
			return nil, nil
		}
		return resp.Body, nil
	})
	if err != nil {
		return nil, err
	}
	r.entryList = entries
	r.entriesFetched.Store(true)
	return r.entryList, nil
}

// albAclEntryCidrs lists the CIDR blocks of the entries.
func albAclEntryCidrs(entries []albAclEntry) []any {
	res := make([]any, 0, len(entries))
	for _, e := range entries {
		res = append(res, e.cidr)
	}
	return res
}

// albAclEntryDetails turns the entries into dicts. A description or a status
// the API left out is null.
func albAclEntryDetails(entries []albAclEntry) []any {
	res := make([]any, 0, len(entries))
	for _, e := range entries {
		item := map[string]any{"entry": e.cidr, "description": nil, "status": nil}
		if e.description != nil {
			item["description"] = *e.description
		}
		if e.status != nil {
			item["status"] = *e.status
		}
		res = append(res, item)
	}
	return res
}

func (r *mqlAlicloudAlbAcl) entries() ([]any, error) {
	entries, err := r.aclEntries()
	if err != nil {
		return nil, err
	}
	return albAclEntryCidrs(entries), nil
}

func (r *mqlAlicloudAlbAcl) entryDetails() ([]any, error) {
	entries, err := r.aclEntries()
	if err != nil {
		return nil, err
	}
	return albAclEntryDetails(entries), nil
}

func (r *mqlAlicloudAlbAcl) entryCount() (int64, error) {
	entries, err := r.aclEntries()
	if err != nil {
		return 0, err
	}
	return int64(len(entries)), nil
}

func (r *mqlAlicloudAlbAcl) allowsAllAddresses() (bool, error) {
	entries, err := r.aclEntries()
	if err != nil {
		return false, err
	}
	return aclCoversAllAddresses(albAclEntryCidrs(entries)), nil
}

// albAclRelatedListeners lists the listeners a ListAclRelations answer
// associates with the given list, without repeats. Relations of another list
// are skipped.
func albAclRelatedListeners(body *albclient.ListAclRelationsResponseBody, aclID string) []albListenerKey {
	res := []albListenerKey{}
	if body == nil {
		return res
	}
	seen := map[albListenerKey]struct{}{}
	for _, relation := range body.AclRelations {
		if relation == nil || strDeref(relation.AclId) != aclID {
			continue
		}
		for _, l := range relation.RelatedListeners {
			if l == nil {
				continue
			}
			key := albListenerKey{loadBalancerID: strDeref(l.LoadBalancerId), listenerID: strDeref(l.ListenerId)}
			if key.loadBalancerID == "" || key.listenerID == "" {
				continue
			}
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			res = append(res, key)
		}
	}
	return res
}

// listeners resolves the listeners the list is associated with. The load
// balancer of each is picked out of the account's load balancer listing and
// the listener out of that load balancer's listeners.
func (r *mqlAlicloudAlbAcl) listeners() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.AlbClient(r.cacheRegion)
	if err != nil {
		return nil, err
	}
	aclID := r.AclId.Data
	resp, err := client.ListAclRelations(&albclient.ListAclRelationsRequest{AclIds: []*string{&aclID}})
	if err != nil {
		return nil, classifyAlicloudError(err, "alb:ListAclRelations")
	}
	if resp == nil {
		return []any{}, nil
	}
	keys := albAclRelatedListeners(resp.Body, aclID)
	if len(keys) == 0 {
		return []any{}, nil
	}

	alb, err := albResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	loadBalancers := alb.GetLoadBalancers()
	if loadBalancers.Error != nil {
		return nil, loadBalancers.Error
	}

	res := []any{}
	for _, key := range keys {
		lb := albLoadBalancerWithID(loadBalancers.Data, r.cacheRegion, key.loadBalancerID)
		if lb == nil {
			continue
		}
		listeners := lb.GetListeners()
		if listeners.Error != nil {
			return nil, listeners.Error
		}
		for _, entry := range listeners.Data {
			if listener, ok := entry.(*mqlAlicloudAlbListener); ok && listener.listenerId == key.listenerID {
				res = append(res, listener)
				break
			}
		}
	}
	return res, nil
}

// albLoadBalancerWithID picks the load balancer of one region that has the
// given ID, nil when the listing does not hold it.
func albLoadBalancerWithID(loadBalancers []any, region, id string) *mqlAlicloudAlbLoadBalancer {
	for _, entry := range loadBalancers {
		lb, ok := entry.(*mqlAlicloudAlbLoadBalancer)
		if ok && lb.region == region && lb.loadBalancerId == id {
			return lb
		}
	}
	return nil
}

// albListenerAclType reads the access control mode out of a
// GetListenerAttribute answer, empty when the listener reports none.
func albListenerAclType(attr *albclient.GetListenerAttributeResponseBody) string {
	if attr == nil || attr.AclConfig == nil {
		return ""
	}
	return strDeref(attr.AclConfig.AclType)
}

// albListenerAclIDs lists the IDs of the access control lists a
// GetListenerAttribute answer associates with the listener, in the order the
// API lists them and without repeats.
func albListenerAclIDs(attr *albclient.GetListenerAttributeResponseBody) []string {
	res := []string{}
	if attr == nil || attr.AclConfig == nil {
		return res
	}
	for _, relation := range attr.AclConfig.AclRelations {
		if relation != nil {
			res = appendUnique(res, relation.AclId)
		}
	}
	return res
}

// albAclsWithIDs picks the access control lists of one region that have one of
// the given IDs, in the order the IDs are given. A list the listing does not
// hold is left out.
func albAclsWithIDs(acls []any, region string, ids []string) []any {
	res := []any{}
	for _, id := range ids {
		for _, entry := range acls {
			acl, ok := entry.(*mqlAlicloudAlbAcl)
			if ok && acl.cacheRegion == region && acl.AclId.Data == id {
				res = append(res, acl)
				break
			}
		}
	}
	return res
}

// aclType reports the access control mode of the listener. ListListeners does
// not carry the access control configuration, so it comes from the listener's
// GetListenerAttribute detail, which mutualTlsEnabled reads too.
func (r *mqlAlicloudAlbListener) aclType() (string, error) {
	attr, err := r.listenerAttribute()
	if err != nil {
		return "", classifyAlicloudError(err, "alb:GetListenerAttribute")
	}
	aclType := albListenerAclType(attr)
	if aclType == "" {
		r.AclType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return aclType, nil
}

// acls picks the access control lists the listener names out of the account's
// list of them, which is read once for the scan.
func (r *mqlAlicloudAlbListener) acls() ([]any, error) {
	attr, err := r.listenerAttribute()
	if err != nil {
		return nil, classifyAlicloudError(err, "alb:GetListenerAttribute")
	}
	ids := albListenerAclIDs(attr)
	if len(ids) == 0 {
		return []any{}, nil
	}
	alb, err := albResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	acls := alb.GetAcls()
	if acls.Error != nil {
		return nil, acls.Error
	}
	return albAclsWithIDs(acls.Data, r.region, ids), nil
}
