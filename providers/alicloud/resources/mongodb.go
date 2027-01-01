// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ddsclient "github.com/alibabacloud-go/dds-20151201/v10/client"
	tea "github.com/alibabacloud-go/tea/tea"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
	"go.mondoo.com/mql/types"
)

// mongodbParseTime parses an Alibaba Cloud timestamp string into a *time.Time.
// ApsaraDB for MongoDB returns times in a few ISO 8601 variants (with or
// without seconds), so several layouts are attempted. Returns nil on a nil or
// unparseable input.
func mongodbParseTime(s *string) *time.Time {
	if s == nil || *s == "" {
		return nil
	}
	layouts := []string{
		time.RFC3339,
		"2006-01-02T15:04Z07:00",
		"2006-01-02T15:04:05Z",
		"2006-01-02T15:04Z",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, *s); err == nil {
			return &t
		}
	}
	return nil
}

// mongodbTagsToMap converts the instance tag list into a name/value map.
func mongodbTagsToMap(tags *ddsclient.DescribeDBInstancesResponseBodyDBInstancesDBInstanceTags) map[string]any {
	res := map[string]any{}
	if tags == nil {
		return res
	}
	for _, t := range tags.Tag {
		if t == nil || t.Key == nil {
			continue
		}
		res[*t.Key] = tea.StringValue(t.Value)
	}
	return res
}

func (r *mqlAlicloudMongodb) id() (string, error) {
	return "alicloud.mongodb", nil
}

func (r *mqlAlicloudMongodb) instances() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	regions, err := conn.GetRegions()
	if err != nil {
		return nil, err
	}

	res := []any{}
	sweep := newRegionSweep("MongoDB", "dds:DescribeDBInstances")
	for _, region := range regions {
		client, err := conn.MongoDBClient(region)
		if err != nil {
			return nil, err
		}

		pageNumber := int32(1)
		pageSize := int32(100)
		for {
			resp, err := client.DescribeDBInstances(&ddsclient.DescribeDBInstancesRequest{
				RegionId:   new(region),
				PageNumber: new(pageNumber),
				PageSize:   new(pageSize),
			})
			if err != nil {
				if err := sweep.failed(region, err); err != nil {
					return nil, err
				}
				break
			}
			sweep.answered(region)
			if resp == nil || resp.Body == nil || resp.Body.DBInstances == nil {
				break
			}

			items := resp.Body.DBInstances.DBInstance
			for _, inst := range items {
				if inst == nil || inst.DBInstanceId == nil {
					continue
				}

				mqlInst, err := newMongodbInstance(r.MqlRuntime, region, inst)
				if err != nil {
					return nil, err
				}
				// DescribeDBInstances returns tags inline, so the filter costs
				// nothing beyond the listing already made
				if filteredOutByTags(conn, mqlInst.Tags.Data) {
					continue
				}
				res = append(res, mqlInst)
			}

			// Stop when the current page did not fill or all instances were seen.
			total := tea.Int32Value(resp.Body.TotalCount)
			if len(items) == 0 || int64(pageNumber)*int64(pageSize) >= int64(total) {
				break
			}
			pageNumber++
		}
	}

	return sweep.result(res, &r.Instances)
}

// mqlAlicloudMongodbInstanceInternal caches the per-instance detail responses so
// the several detail-derived accessors each trigger at most one API call.
type mqlAlicloudMongodbInstanceInternal struct {
	region     string
	instanceId string

	cacheRegion    string
	cacheVpcID     string
	cacheVswitchID string

	attrLock    sync.Mutex
	attrFetched atomic.Bool
	attr        *ddsclient.DescribeDBInstanceAttributeResponseBodyDBInstancesDBInstance

	sslOnce sync.Once
	sslBody *ddsclient.DescribeDBInstanceSSLResponseBody
	sslErr  error

	netLock     sync.Mutex
	netDone     bool
	publicAddrs []string
	publicKnown bool
}

// newMongodbInstance builds a fully populated alicloud.mongodb.instance from a
// DescribeDBInstances list item within a region. It is shared by the instances
// list accessor and the by-id init so both produce identical resources.
func newMongodbInstance(runtime *plugin.Runtime, region string, inst *ddsclient.DescribeDBInstancesResponseBodyDBInstancesDBInstance) (*mqlAlicloudMongodbInstance, error) {
	id := tea.StringValue(inst.DBInstanceId)
	resource, err := CreateResource(runtime, "alicloud.mongodb.instance", map[string]*llx.RawData{
		"__id":                  llx.StringData(id),
		"dbInstanceId":          llx.StringDataPtr(inst.DBInstanceId),
		"dbInstanceDescription": llx.StringDataPtr(inst.DBInstanceDescription),
		"dbInstanceType":        llx.StringDataPtr(inst.DBInstanceType),
		"dbInstanceClass":       llx.StringDataPtr(inst.DBInstanceClass),
		"dbInstanceStorage":     llx.IntData(tea.Int32Value(inst.DBInstanceStorage)),
		"engine":                llx.StringDataPtr(inst.Engine),
		"engineVersion":         llx.StringDataPtr(inst.EngineVersion),
		"dbInstanceStatus":      llx.StringDataPtr(inst.DBInstanceStatus),
		"regionId":              llx.StringDataPtr(inst.RegionId),
		"zoneId":                llx.StringDataPtr(inst.ZoneId),
		"secondaryZoneId":       llx.StringDataPtr(inst.SecondaryZoneId),
		"hiddenZoneId":          llx.StringDataPtr(inst.HiddenZoneId),
		"networkType":           llx.StringDataPtr(inst.NetworkType),
		"chargeType":            llx.StringDataPtr(inst.ChargeType),
		"storageType":           llx.StringDataPtr(inst.StorageType),
		"replicationFactor":     llx.StringDataPtr(inst.ReplicationFactor),
		"vpcAuthMode":           llx.StringDataPtr(inst.VpcAuthMode),
		"backupRetentionPolicy": llx.IntData(tea.Int32Value(inst.BackupRetentionPolicy)),
		"capacityUnit":          llx.StringDataPtr(inst.CapacityUnit),
		"kindCode":              llx.StringDataPtr(inst.KindCode),
		"createTime":            llx.TimeDataPtr(mongodbParseTime(inst.CreationTime)),
		"expireTime":            llx.TimeDataPtr(mongodbParseTime(inst.ExpireTime)),
		"destroyTime":           llx.TimeDataPtr(mongodbParseTime(inst.DestroyTime)),
		"releaseTime":           llx.TimeDataPtr(mongodbParseTime(inst.ReleaseTime)),
		"lastDowngradeTime":     llx.StringDataPtr(inst.LastDowngradeTime),
		"lockMode":              llx.StringDataPtr(inst.LockMode),
		"resourceGroupId":       llx.StringDataPtr(inst.ResourceGroupId),
		"tags":                  llx.MapData(mongodbTagsToMap(inst.Tags), types.String),
	})
	if err != nil {
		return nil, err
	}
	mqlInst := resource.(*mqlAlicloudMongodbInstance)
	mqlInst.region = region
	mqlInst.cacheRegion = region
	mqlInst.instanceId = id
	return mqlInst, nil
}

// initAlicloudMongodbInstance resolves an ApsaraDB for MongoDB instance by its
// native DB instance id within a region, reusing an already-listed instance from
// the resource cache. It also backs the discovered mongodb-instance asset, which
// scopes the connection to one instance.
func initAlicloudMongodbInstance(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	// on a discovered MongoDB instance asset, resolve the instance the asset is
	// scoped to
	args = scopedInitArgs(runtime, args, connection.OptionMongodbInstanceID, "dbInstanceId")

	instanceID, err := requiredStringArg(args, "dbInstanceId", "alicloud.mongodb.instance")
	if err != nil {
		return nil, nil, err
	}
	region, err := requiredStringArg(args, "regionId", "alicloud.mongodb.instance")
	if err != nil {
		return nil, nil, err
	}

	if x, ok := runtime.Resources.Get("alicloud.mongodb.instance\x00" + instanceID); ok {
		return nil, x, nil
	}

	conn := runtime.Connection.(*connection.AlicloudConnection)
	client, err := conn.MongoDBClient(region)
	if err != nil {
		return nil, nil, err
	}
	resp, err := client.DescribeDBInstances(&ddsclient.DescribeDBInstancesRequest{
		RegionId:     new(region),
		DBInstanceId: new(instanceID),
	})
	if err != nil {
		return nil, nil, err
	}
	if resp != nil && resp.Body != nil && resp.Body.DBInstances != nil {
		for _, inst := range resp.Body.DBInstances.DBInstance {
			if inst == nil || tea.StringValue(inst.DBInstanceId) != instanceID {
				continue
			}
			res, err := newMongodbInstance(runtime, region, inst)
			if err != nil {
				return nil, nil, err
			}
			return nil, res, nil
		}
	}
	return nil, nil, fmt.Errorf("alicloud.mongodb.instance %q not found in region %q", instanceID, region)
}

func (r *mqlAlicloudMongodbInstance) id() (string, error) {
	return r.DbInstanceId.Data, nil
}

// attribute lazily fetches and caches the DescribeDBInstanceAttribute detail. It
// backs several attribute-derived accessors, so it batches into a single API
// call. A transient error is not cached: attrFetched is only set on success, so
// a later access retries the call.
func (r *mqlAlicloudMongodbInstance) attribute() (*ddsclient.DescribeDBInstanceAttributeResponseBodyDBInstancesDBInstance, error) {
	if r.attrFetched.Load() {
		return r.attr, nil
	}
	r.attrLock.Lock()
	defer r.attrLock.Unlock()
	if r.attrFetched.Load() {
		return r.attr, nil
	}

	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.MongoDBClient(r.region)
	if err != nil {
		return nil, err
	}
	resp, err := client.DescribeDBInstanceAttribute(&ddsclient.DescribeDBInstanceAttributeRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil {
		return nil, err
	}
	if resp != nil && resp.Body != nil && resp.Body.DBInstances != nil && len(resp.Body.DBInstances.DBInstance) > 0 {
		r.attr = resp.Body.DBInstances.DBInstance[0]
		r.cacheVpcID = tea.StringValue(r.attr.VPCId)
		r.cacheVswitchID = tea.StringValue(r.attr.VSwitchId)
	}
	r.attrFetched.Store(true)
	return r.attr, nil
}

func (r *mqlAlicloudMongodbInstance) vpc() (*mqlAlicloudVpcNetwork, error) {
	if _, err := r.attribute(); err != nil {
		return nil, err
	}
	if r.cacheVpcID == "" {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveVpcNetwork(r.MqlRuntime, r.cacheRegion, r.cacheVpcID)
}

func (r *mqlAlicloudMongodbInstance) vswitch() (*mqlAlicloudVpcVswitch, error) {
	if _, err := r.attribute(); err != nil {
		return nil, err
	}
	if r.cacheVswitchID == "" {
		r.Vswitch.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveVpcVswitch(r.MqlRuntime, r.cacheRegion, r.cacheVswitchID)
}

func (r *mqlAlicloudMongodbInstance) storageEngine() (string, error) {
	attr, err := r.attribute()
	if err != nil || attr == nil {
		return "", err
	}
	return tea.StringValue(attr.StorageEngine), nil
}

func (r *mqlAlicloudMongodbInstance) protocolType() (string, error) {
	attr, err := r.attribute()
	if err != nil || attr == nil {
		return "", err
	}
	return tea.StringValue(attr.ProtocolType), nil
}

func (r *mqlAlicloudMongodbInstance) readonlyReplicas() (string, error) {
	attr, err := r.attribute()
	if err != nil || attr == nil {
		return "", err
	}
	return tea.StringValue(attr.ReadonlyReplicas), nil
}

func (r *mqlAlicloudMongodbInstance) maintainStartTime() (string, error) {
	attr, err := r.attribute()
	if err != nil || attr == nil {
		return "", err
	}
	return tea.StringValue(attr.MaintainStartTime), nil
}

func (r *mqlAlicloudMongodbInstance) maintainEndTime() (string, error) {
	attr, err := r.attribute()
	if err != nil || attr == nil {
		return "", err
	}
	return tea.StringValue(attr.MaintainEndTime), nil
}

func (r *mqlAlicloudMongodbInstance) encrypted() (bool, error) {
	attr, err := r.attribute()
	if err != nil || attr == nil {
		return false, err
	}
	return tea.BoolValue(attr.Encrypted), nil
}

// kmsKey resolves the KMS key used for disk encryption, or null when disk
// encryption is disabled.
func (r *mqlAlicloudMongodbInstance) kmsKey() (*mqlAlicloudKmsKey, error) {
	attr, err := r.attribute()
	if err != nil || attr == nil || tea.StringValue(attr.EncryptionKey) == "" {
		r.KmsKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	key, err := resolveKmsKey(r.MqlRuntime, r.cacheRegion, tea.StringValue(attr.EncryptionKey))
	if err != nil || key == nil {
		r.KmsKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return key, nil
}

func (r *mqlAlicloudMongodbInstance) releaseProtection() (bool, error) {
	attr, err := r.attribute()
	if err != nil || attr == nil {
		return false, err
	}
	return tea.BoolValue(attr.DBInstanceReleaseProtection), nil
}

func (r *mqlAlicloudMongodbInstance) currentKernelVersion() (string, error) {
	attr, err := r.attribute()
	if err != nil || attr == nil {
		return "", err
	}
	return tea.StringValue(attr.CurrentKernelVersion), nil
}

// sslInfo lazily fetches and caches the DescribeDBInstanceSSL response, shared by
// sslEnabled and sslExpireTime.
func (r *mqlAlicloudMongodbInstance) sslInfo() (*ddsclient.DescribeDBInstanceSSLResponseBody, error) {
	r.sslOnce.Do(func() {
		conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
		client, err := conn.MongoDBClient(r.region)
		if err != nil {
			r.sslErr = err
			return
		}
		resp, err := client.DescribeDBInstanceSSL(&ddsclient.DescribeDBInstanceSSLRequest{
			DBInstanceId: new(r.instanceId),
		})
		if err != nil {
			r.sslErr = err
			return
		}
		if resp != nil {
			r.sslBody = resp.Body
		}
	})
	return r.sslBody, r.sslErr
}

func (r *mqlAlicloudMongodbInstance) sslEnabled() (bool, error) {
	body, err := r.sslInfo()
	if err != nil || body == nil {
		return false, err
	}
	return tea.StringValue(body.SSLStatus) == "Open", nil
}

func (r *mqlAlicloudMongodbInstance) sslExpireTime() (*time.Time, error) {
	body, err := r.sslInfo()
	if err != nil || body == nil {
		return nil, err
	}
	return mongodbParseTime(body.SSLExpiredTime), nil
}

func (r *mqlAlicloudMongodbInstance) tdeEnabled() (bool, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.MongoDBClient(r.region)
	if err != nil {
		return false, err
	}
	resp, err := client.DescribeDBInstanceTDEInfo(&ddsclient.DescribeDBInstanceTDEInfoRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil {
		return false, err
	}
	if resp == nil || resp.Body == nil {
		return false, nil
	}
	return tea.StringValue(resp.Body.TDEStatus) == "enabled", nil
}

func (r *mqlAlicloudMongodbInstance) securityIPList() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.MongoDBClient(r.region)
	if err != nil {
		return nil, err
	}
	resp, err := client.DescribeSecurityIps(&ddsclient.DescribeSecurityIpsRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.Body == nil {
		return []any{}, nil
	}

	seen := map[string]struct{}{}
	res := []any{}
	appendIps := func(raw *string) {
		if raw == nil {
			return
		}
		for ip := range strings.SplitSeq(*raw, ",") {
			ip = strings.TrimSpace(ip)
			if ip == "" {
				continue
			}
			if _, ok := seen[ip]; ok {
				continue
			}
			seen[ip] = struct{}{}
			res = append(res, ip)
		}
	}

	appendIps(resp.Body.SecurityIps)
	if resp.Body.SecurityIpGroups != nil {
		for _, g := range resp.Body.SecurityIpGroups.SecurityIpGroup {
			if g == nil {
				continue
			}
			appendIps(g.SecurityIpList)
		}
	}
	return res, nil
}

// securityGroups resolves the security groups attached to the instance. The
// group IDs come from DescribeSecurityGroupConfiguration, which is called once
// per instance because the runtime memoizes this field.
// mongodbIsPublicNetwork reports whether a network type names the public
// network. The API reports Public, VPC, or Classic.
func mongodbIsPublicNetwork(networkType *string) bool {
	return strings.EqualFold(strings.TrimSpace(tea.StringValue(networkType)), "Public")
}

// mongodbAppendUnique appends s to list unless it is empty or already present.
func mongodbAppendUnique(list []string, s string) []string {
	if s == "" || slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}

// mongodbReplicaSetPublicAddresses returns the public connection domains of a
// replica set or standalone instance from DescribeReplicaSetRole. ok is false
// when the response carries no node list.
func mongodbReplicaSetPublicAddresses(body *ddsclient.DescribeReplicaSetRoleResponseBody) (addrs []string, ok bool) {
	if body == nil || body.ReplicaSets == nil {
		return nil, false
	}
	addrs = []string{}
	for _, rs := range body.ReplicaSets.ReplicaSet {
		if rs == nil || !mongodbIsPublicNetwork(rs.NetworkType) {
			continue
		}
		addrs = mongodbAppendUnique(addrs, tea.StringValue(rs.ConnectionDomain))
	}
	return addrs, true
}

// mongodbShardingPublicAddresses returns the public endpoints of a sharded
// cluster from DescribeShardingNetworkAddress, both the per-node addresses and
// the compatible connection strings. ok is false when the response carries
// neither list.
func mongodbShardingPublicAddresses(body *ddsclient.DescribeShardingNetworkAddressResponseBody) (addrs []string, ok bool) {
	if body == nil || (body.NetworkAddresses == nil && body.CompatibleConnections == nil) {
		return nil, false
	}
	addrs = []string{}
	if body.NetworkAddresses != nil {
		for _, a := range body.NetworkAddresses.NetworkAddress {
			if a == nil || !mongodbIsPublicNetwork(a.NetworkType) {
				continue
			}
			addrs = mongodbAppendUnique(addrs, tea.StringValue(a.NetworkAddress))
		}
	}
	if body.CompatibleConnections != nil {
		for _, c := range body.CompatibleConnections.CompatibleConnection {
			if c == nil || !mongodbIsPublicNetwork(c.NetworkType) {
				continue
			}
			addrs = mongodbAppendUnique(addrs, tea.StringValue(c.NetworkAddress))
		}
	}
	return addrs, true
}

// fetchPublicAddresses memoizes the instance's public endpoints. A sharded
// cluster lists them through DescribeShardingNetworkAddress; replica set,
// standalone, and serverless instances through DescribeReplicaSetRole, which
// does not apply to sharded clusters. known is false when the API returned no
// endpoint list. Errors are not cached.
func (r *mqlAlicloudMongodbInstance) fetchPublicAddresses() (addrs []string, known bool, err error) {
	r.netLock.Lock()
	defer r.netLock.Unlock()
	if r.netDone {
		return r.publicAddrs, r.publicKnown, nil
	}
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.MongoDBClient(r.region)
	if err != nil {
		return nil, false, err
	}
	if strings.EqualFold(r.DbInstanceType.Data, "sharding") {
		resp, err := client.DescribeShardingNetworkAddress(&ddsclient.DescribeShardingNetworkAddressRequest{
			DBInstanceId: new(r.instanceId),
		})
		if err != nil {
			return nil, false, classifyAlicloudError(err, "dds:DescribeShardingNetworkAddress")
		}
		if resp != nil {
			r.publicAddrs, r.publicKnown = mongodbShardingPublicAddresses(resp.Body)
		}
	} else {
		resp, err := client.DescribeReplicaSetRole(&ddsclient.DescribeReplicaSetRoleRequest{
			DBInstanceId: new(r.instanceId),
		})
		if err != nil {
			return nil, false, classifyAlicloudError(err, "dds:DescribeReplicaSetRole")
		}
		if resp != nil {
			r.publicAddrs, r.publicKnown = mongodbReplicaSetPublicAddresses(resp.Body)
		}
	}
	r.netDone = true
	return r.publicAddrs, r.publicKnown, nil
}

func (r *mqlAlicloudMongodbInstance) publicConnectionStrings() ([]any, error) {
	addrs, known, err := r.fetchPublicAddresses()
	if err != nil {
		return nil, err
	}
	if !known {
		r.PublicConnectionStrings.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return stringsToAny(addrs), nil
}

func (r *mqlAlicloudMongodbInstance) publicNetworkAccess() (bool, error) {
	addrs, known, err := r.fetchPublicAddresses()
	if err != nil {
		return false, err
	}
	if !known {
		r.PublicNetworkAccess.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return len(addrs) > 0, nil
}

// internetReachable combines the public endpoint with the IP whitelist. The
// whitelist is read only when the instance has a public endpoint.
func (r *mqlAlicloudMongodbInstance) internetReachable() (bool, error) {
	public := r.GetPublicNetworkAccess()
	if public.Error != nil {
		return false, public.Error
	}
	if public.IsNull() {
		r.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	if !public.Data {
		return false, nil
	}
	whitelist := r.GetSecurityIPList()
	if whitelist.Error != nil {
		return false, whitelist.Error
	}
	return whitelistAdmitsInternet(whitelistEntries(whitelist.Data)), nil
}

func (r *mqlAlicloudMongodbInstance) securityGroups() ([]any, error) {
	ids, err := r.fetchSecurityGroupIds()
	if err != nil {
		return nil, err
	}
	return resolveEcsSecuritygroups(r.MqlRuntime, r.region, ids)
}

func (r *mqlAlicloudMongodbInstance) fetchSecurityGroupIds() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.MongoDBClient(r.region)
	if err != nil {
		return nil, err
	}
	resp, err := client.DescribeSecurityGroupConfiguration(&ddsclient.DescribeSecurityGroupConfigurationRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.Body == nil || resp.Body.Items == nil {
		return []any{}, nil
	}

	res := []any{}
	for _, rel := range resp.Body.Items.RdsEcsSecurityGroupRel {
		if rel == nil || rel.SecurityGroupId == nil {
			continue
		}
		res = append(res, tea.StringValue(rel.SecurityGroupId))
	}
	return res, nil
}

func (r *mqlAlicloudMongodbInstance) auditPolicyEnabled() (bool, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.MongoDBClient(r.region)
	if err != nil {
		return false, err
	}
	resp, err := client.DescribeAuditPolicy(&ddsclient.DescribeAuditPolicyRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil {
		return false, err
	}
	if resp == nil || resp.Body == nil {
		return false, nil
	}
	return tea.StringValue(resp.Body.LogAuditStatus) == "Enable", nil
}

// accounts lists the database accounts of the instance through
// DescribeAccounts, which takes no paging parameters and returns every
// account, including root.
func (r *mqlAlicloudMongodbInstance) accounts() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.MongoDBClient(r.region)
	if err != nil {
		return nil, err
	}
	resp, err := client.DescribeAccounts(&ddsclient.DescribeAccountsRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil {
		return nil, classifyAlicloudError(err, "dds:DescribeAccounts")
	}
	if resp == nil || resp.Body == nil || resp.Body.Accounts == nil {
		return []any{}, nil
	}

	res := []any{}
	for _, acct := range resp.Body.Accounts.Account {
		if acct == nil || acct.AccountName == nil {
			continue
		}
		var roleItems []*ddsclient.DescribeAccountsResponseBodyAccountsAccountRolesRole
		if acct.Roles != nil {
			roleItems = acct.Roles.Role
		}
		roles := []any{}
		for _, role := range roleItems {
			if role == nil || role.Role == nil {
				continue
			}
			mqlRole, err := newMongodbRole(r.MqlRuntime, r.instanceId, tea.StringValue(role.DBName), tea.StringValue(role.Role))
			if err != nil {
				return nil, err
			}
			roles = append(roles, mqlRole)
		}

		name := tea.StringValue(acct.AccountName)
		dbName := tea.StringValue(acct.DBName)
		characterType := tea.StringValue(acct.CharacterType)
		resource, err := CreateResource(r.MqlRuntime, "alicloud.mongodb.instance.account", map[string]*llx.RawData{
			"__id":          llx.StringData(mongodbAccountID(r.instanceId, characterType, dbName, name)),
			"name":          llx.StringData(name),
			"dbName":        llx.StringDataPtr(acct.DBName),
			"characterType": llx.StringDataPtr(acct.CharacterType),
			"status":        llx.StringDataPtr(acct.AccountStatus),
			"description":   llx.StringDataPtr(acct.AccountDescription),
			"roles":         llx.ArrayData(roles, types.Resource("alicloud.mongodb.instance.role")),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, resource)
	}
	return res, nil
}

// roles lists the roles defined on the instance through DescribeAccountRoles,
// which takes no paging parameters.
func (r *mqlAlicloudMongodbInstance) roles() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.MongoDBClient(r.region)
	if err != nil {
		return nil, err
	}
	resp, err := client.DescribeAccountRoles(&ddsclient.DescribeAccountRolesRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil {
		return nil, classifyAlicloudError(err, "dds:DescribeAccountRoles")
	}
	if resp == nil || resp.Body == nil || resp.Body.Roles == nil {
		return []any{}, nil
	}

	res := []any{}
	for _, role := range resp.Body.Roles.Role {
		if role == nil || role.Role == nil {
			continue
		}
		mqlRole, err := newMongodbRole(r.MqlRuntime, r.instanceId, tea.StringValue(role.DBName), tea.StringValue(role.Role))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlRole)
	}
	return res, nil
}

// databases lists the database names on the instance through
// DescribeDatabases, which takes no paging parameters.
func (r *mqlAlicloudMongodbInstance) databases() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.MongoDBClient(r.region)
	if err != nil {
		return nil, err
	}
	resp, err := client.DescribeDatabases(&ddsclient.DescribeDatabasesRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil {
		return nil, classifyAlicloudError(err, "dds:DescribeDatabases")
	}
	if resp == nil || resp.Body == nil || resp.Body.Databases == nil {
		return []any{}, nil
	}
	res := []any{}
	for _, db := range resp.Body.Databases.Database {
		if db == nil || *db == "" {
			continue
		}
		res = append(res, *db)
	}
	return res, nil
}

// mongodbAccountID keys an account on its instance. MongoDB identifies a user
// by name and authentication database, and a sharded cluster reports the same
// name once per account type (cs, db), so all three are part of the key.
func mongodbAccountID(instanceID, characterType, dbName, name string) string {
	return instanceID + "/account/" + characterType + "/" + dbName + "/" + name
}

// mongodbRoleID keys a role on its instance by the database it is defined in
// and its name.
func mongodbRoleID(instanceID, dbName, role string) string {
	return instanceID + "/role/" + dbName + "/" + role
}

// newMongodbRole builds an alicloud.mongodb.instance.role. Account role grants
// and the instance's role list key the same role identically, so both resolve
// to one cached resource.
func newMongodbRole(runtime *plugin.Runtime, instanceID, dbName, role string) (plugin.Resource, error) {
	return CreateResource(runtime, "alicloud.mongodb.instance.role", map[string]*llx.RawData{
		"__id":   llx.StringData(mongodbRoleID(instanceID, dbName, role)),
		"name":   llx.StringData(role),
		"dbName": llx.StringData(dbName),
	})
}
