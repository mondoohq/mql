// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"sync"

	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	postgres "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/postgres/v20170312"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
	"go.mondoo.com/mql/types"
)

func fetchPostgresInstances(c *postgres.Client) ([]*postgres.DBInstance, error) {
	return pageAll(regionalPageSize, func(i *postgres.DBInstance) string { return strVal(i.DBInstanceId) },
		func(page, size uint64) ([]*postgres.DBInstance, uint64, error) {
			req := postgres.NewDescribeDBInstancesRequest()
			req.Offset, req.Limit = common.Uint64Ptr(offsetPage(page, size)), common.Uint64Ptr(size)
			resp, err := c.DescribeDBInstances(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.DBInstanceSet), u64(resp.Response.TotalCount), nil
		})
}

// fetchPostgresBackupPlan returns the plan the system created for the instance,
// falling back to the first plan.
func fetchPostgresBackupPlan(c *postgres.Client, id string) (*postgres.BackupPlan, error) {
	req := postgres.NewDescribeBackupPlansRequest()
	req.DBInstanceId = common.StringPtr(id)
	resp, err := c.DescribeBackupPlans(req)
	if err != nil || resp.Response == nil {
		return nil, err
	}
	plans := nonNil(resp.Response.Plans)
	for _, p := range plans {
		if strVal(p.PlanType) == "default" {
			return p, nil
		}
	}
	if len(plans) > 0 {
		return plans[0], nil
	}
	return nil, nil
}

// fetchPostgresSSLEnabled reads whether SSL is on. The answer also carries the
// CA certificate, which is not exposed.
func fetchPostgresSSLEnabled(c *postgres.Client, id string) (bool, error) {
	req := postgres.NewDescribeDBInstanceSSLConfigRequest()
	req.DBInstanceId = common.StringPtr(id)
	resp, err := c.DescribeDBInstanceSSLConfig(req)
	if err != nil || resp.Response == nil {
		return false, err
	}
	return resp.Response.SSLEnabled != nil && *resp.Response.SSLEnabled, nil
}

func fetchPostgresSecurityGroupIDs(c *postgres.Client, id string) ([]string, error) {
	req := postgres.NewDescribeDBInstanceSecurityGroupsRequest()
	req.DBInstanceId = common.StringPtr(id)
	resp, err := c.DescribeDBInstanceSecurityGroups(req)
	if err != nil || resp.Response == nil {
		return nil, err
	}
	res := []string{}
	for _, g := range resp.Response.SecurityGroupSet {
		if g != nil && strVal(g.SecurityGroupId) != "" {
			res = append(res, *g.SecurityGroupId)
		}
	}
	return res, nil
}

// fetchPostgresEncryptionKeyID returns the KMS key that encrypts the
// instance's data. An instance with several keys reports the enabled one; no
// key yields an empty ID.
func fetchPostgresEncryptionKeyID(c *postgres.Client, id string) (string, error) {
	req := postgres.NewDescribeEncryptionKeysRequest()
	req.DBInstanceId = common.StringPtr(id)
	resp, err := c.DescribeEncryptionKeys(req)
	if err != nil || resp.Response == nil {
		return "", err
	}
	var first string
	for _, k := range nonNil(resp.Response.EncryptionKeys) {
		keyID := strVal(k.KeyId)
		if keyID == "" {
			continue
		}
		if k.IsEnabled != nil && *k.IsEnabled == 1 {
			return keyID, nil
		}
		if first == "" {
			first = keyID
		}
	}
	return first, nil
}

// postgresTDE decodes IsSupportTDE: 1 means transparent data encryption was
// turned on when the instance was created, 0 that it was not. Absent is
// unknown and reported as null.
func postgresTDE(v *int64) *llx.RawData {
	if v == nil {
		return llx.NilData
	}
	return llx.BoolData(*v == 1)
}

// postgresKnownUnencrypted reports whether the instance list said TDE is
// off. A null encrypted (IsSupportTDE absent) is unknown, not off, so the
// key lookup still runs and DescribeEncryptionKeys answers.
func postgresKnownUnencrypted(encrypted plugin.TValue[bool]) bool {
	return encrypted.State&plugin.StateIsNull == 0 && !encrypted.Data
}

// postgresAccountPageSize is the documented maximum Limit of DescribeAccounts.
const postgresAccountPageSize = 100

// fetchPostgresAccounts lists the accounts of an instance. The walk ends on a
// short or empty page and ignores TotalCount, which the API documents as the
// number of records this call returned, not the number that exist.
func fetchPostgresAccounts(c *postgres.Client, id string) ([]*postgres.AccountInfo, error) {
	return pageAll(postgresAccountPageSize, func(a *postgres.AccountInfo) string { return strVal(a.UserName) },
		func(page, size uint64) ([]*postgres.AccountInfo, uint64, error) {
			req := postgres.NewDescribeAccountsRequest()
			req.DBInstanceId = common.StringPtr(id)
			req.Offset, req.Limit = common.Int64Ptr(int64(offsetPage(page, size))), common.Int64Ptr(int64(size))
			// A fixed order keeps the pages stable while the walk runs.
			req.OrderBy, req.OrderByType = common.StringPtr("name"), common.StringPtr("asc")
			resp, err := c.DescribeAccounts(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.Details), 0, nil
		})
}

// postgresAccountState names the documented account Status codes. An
// undocumented code is reported as its number, and an absent one as null.
func postgresAccountState(v *int64) *llx.RawData {
	if v == nil {
		return llx.NilData
	}
	switch *v {
	case 1:
		return llx.StringData("creating")
	case 2:
		return llx.StringData("normal")
	case 3:
		return llx.StringData("modifying")
	case 4:
		return llx.StringData("resetting-password")
	case 5:
		return llx.StringData("locked")
	case -1:
		return llx.StringData("deleting")
	}
	return llx.StringData(strconv.FormatInt(*v, 10))
}

// postgresAccountArgs builds an account. scope is the region and instance
// ID, which make the account name unique across instances.
func postgresAccountArgs(scope string, a *postgres.AccountInfo) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                     llx.StringData("tencentcloud.postgresql.instance.account/" + scope + "/" + strVal(a.UserName)),
		"name":                     llx.StringDataPtr(a.UserName),
		"type":                     llx.StringDataPtr(nonEmpty(a.UserType)),
		"state":                    postgresAccountState(a.Status),
		"description":              llx.StringDataPtr(a.Remark),
		"presetRoles":              llx.ArrayData(strSlice(a.PGRoles), types.String),
		"camAuthenticationEnabled": llx.BoolDataPtr(a.OpenCam),
		"createdAt":                llx.TimeDataPtr(parseTencentTime(a.CreateTime)),
		"updatedAt":                llx.TimeDataPtr(parseTencentTime(a.UpdateTime)),
		"passwordChangedAt":        llx.TimeDataPtr(parseTencentTime(a.PasswordUpdateTime)),
	}
}

func (r *mqlTencentcloudPostgresql) id() (string, error) {
	return "tencentcloud.postgresql", nil
}

type mqlTencentcloudPostgresqlInstanceInternal struct {
	cacheVpcID    string
	cacheSubnetID string
	lock          sync.Mutex
	plan          *postgres.BackupPlan
	planDone      bool
}

func (r *mqlTencentcloudPostgresql) instances() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.TencentcloudConnection)
	return perRegion(r.MqlRuntime, "postgres:DescribeDBInstances", func(region string) ([]any, error) {
		client, err := conn.Postgres(region)
		if err != nil {
			return nil, err
		}
		instances, err := fetchPostgresInstances(client)
		if err != nil {
			return nil, err
		}
		res := make([]any, 0, len(instances))
		for _, inst := range instances {
			created, err := CreateResource(r.MqlRuntime, "tencentcloud.postgresql.instance", postgresInstanceArgs(region, inst))
			if err != nil {
				return nil, err
			}
			p := created.(*mqlTencentcloudPostgresqlInstance)
			p.cacheVpcID = strVal(inst.VpcId)
			p.cacheSubnetID = strVal(inst.SubnetId)
			res = append(res, p)
		}
		return res, nil
	})
}

// postgresNetwork summarizes the network addresses of an instance: whether
// an internet address is opened, and the public and private endpoints.
type postgresNetwork struct {
	publicOpen bool
	publicHost string
	publicPort int64
	privateIP  string
}

func postgresNetworkInfo(infos []*postgres.DBInstanceNetInfo) postgresNetwork {
	var n postgresNetwork
	for _, info := range infos {
		if info == nil {
			continue
		}
		switch strVal(info.NetType) {
		case "public":
			if strVal(info.Status) == "opened" {
				n.publicOpen = true
				n.publicHost = firstString(strVal(info.Address), strVal(info.Ip))
				n.publicPort = u64Val(info.Port)
			}
		case "private":
			if n.privateIP == "" {
				n.privateIP = strVal(info.Ip)
			}
		}
	}
	return n
}

func firstString(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func postgresInstanceArgs(region string, i *postgres.DBInstance) map[string]*llx.RawData {
	net := postgresNetworkInfo(i.DBInstanceNetInfo)
	return map[string]*llx.RawData{
		"__id":                      llx.StringData("tencentcloud.postgresql.instance/" + region + "/" + strVal(i.DBInstanceId)),
		"instanceId":                llx.StringDataPtr(i.DBInstanceId),
		"name":                      llx.StringDataPtr(i.DBInstanceName),
		"region":                    llx.StringData(region),
		"zone":                      llx.StringDataPtr(i.Zone),
		"status":                    llx.StringDataPtr(i.DBInstanceStatus),
		"dbEngine":                  llx.StringDataPtr(i.DBEngine),
		"dbMajorVersion":            llx.StringDataPtr(i.DBMajorVersion),
		"dbVersion":                 llx.StringDataPtr(i.DBVersion),
		"dbKernelVersion":           llx.StringDataPtr(i.DBKernelVersion),
		"charset":                   llx.StringDataPtr(i.DBCharset),
		"instanceType":              llx.StringDataPtr(i.DBInstanceType),
		"cpu":                       llx.IntData(u64Val(i.DBInstanceCpu)),
		"memoryGb":                  llx.IntData(u64Val(i.DBInstanceMemory)),
		"storageGb":                 llx.IntData(u64Val(i.DBInstanceStorage)),
		"projectId":                 llx.IntData(u64Val(i.ProjectId)),
		"deletionProtectionEnabled": llx.BoolDataPtr(i.DeletionProtection),
		"encrypted":                 postgresTDE(i.IsSupportTDE),
		"publicAccessEnabled":       llx.BoolData(net.publicOpen),
		"publicAccessHost":          llx.StringData(net.publicHost),
		"publicAccessPort":          llx.IntData(net.publicPort),
		"privateAccessIp":           llx.StringData(net.privateIP),
		"createdAt":                 llx.TimeDataPtr(parseTencentTime(i.CreateTime)),
		"updatedAt":                 llx.TimeDataPtr(parseTencentTime(i.UpdateTime)),
		"expiresAt":                 llx.TimeDataPtr(parseTencentTime(i.ExpireTime)),
		"tags":                      llx.MapData(tagMap(i.TagList, func(t *postgres.Tag) (*string, *string) { return t.TagKey, t.TagValue }), types.String),
	}
}

func (r *mqlTencentcloudPostgresqlInstance) client() (*postgres.Client, error) {
	return r.MqlRuntime.Connection.(*connection.TencentcloudConnection).Postgres(r.Region.Data)
}

func (r *mqlTencentcloudPostgresqlInstance) vpc() (*mqlTencentcloudVpcVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlTencentcloudPostgresqlInstance) subnet() (*mqlTencentcloudVpcSubnet, error) {
	s, err := subnetByID(r.MqlRuntime, r.cacheSubnetID)
	if err != nil {
		return nil, err
	}
	if s == nil {
		r.Subnet.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s, nil
}

func (r *mqlTencentcloudPostgresqlInstance) securityGroups() ([]any, error) {
	c, err := r.client()
	if err != nil {
		return nil, err
	}
	ids, err := fetchPostgresSecurityGroupIDs(c, r.InstanceId.Data)
	if err != nil {
		return nil, classifyError(err, "postgres:DescribeDBInstanceSecurityGroups")
	}
	return securityGroupsByID(r.MqlRuntime, ids)
}

func (r *mqlTencentcloudPostgresqlInstance) fetchPlan() (*postgres.BackupPlan, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.planDone {
		return r.plan, nil
	}
	c, err := r.client()
	if err != nil {
		return nil, err
	}
	p, err := fetchPostgresBackupPlan(c, r.InstanceId.Data)
	if err != nil {
		return nil, classifyError(err, "postgres:DescribeBackupPlans")
	}
	r.plan, r.planDone = p, true
	return p, nil
}

func (r *mqlTencentcloudPostgresqlInstance) backupRetentionDays() (int64, error) {
	p, err := r.fetchPlan()
	if err != nil || p == nil {
		return 0, err
	}
	return u64Val(p.BaseBackupRetentionPeriod), nil
}

func (r *mqlTencentcloudPostgresqlInstance) logBackupRetentionDays() (int64, error) {
	p, err := r.fetchPlan()
	if err != nil || p == nil {
		return 0, err
	}
	return u64Val(p.LogBackupRetentionPeriod), nil
}

func (r *mqlTencentcloudPostgresqlInstance) sslEnabled() (bool, error) {
	c, err := r.client()
	if err != nil {
		return false, err
	}
	on, err := fetchPostgresSSLEnabled(c, r.InstanceId.Data)
	if err != nil {
		return false, classifyError(err, "postgres:DescribeDBInstanceSSLConfig")
	}
	return on, nil
}

func (r *mqlTencentcloudPostgresqlInstance) kmsKey() (*mqlTencentcloudKmsKey, error) {
	if postgresKnownUnencrypted(r.Encrypted) {
		r.KmsKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	c, err := r.client()
	if err != nil {
		return nil, err
	}
	keyID, err := fetchPostgresEncryptionKeyID(c, r.InstanceId.Data)
	if err != nil {
		return nil, classifyError(err, "postgres:DescribeEncryptionKeys")
	}
	return kmsKeyField(r.MqlRuntime, keyID, &r.KmsKey)
}

func (r *mqlTencentcloudPostgresqlInstance) accounts() ([]any, error) {
	c, err := r.client()
	if err != nil {
		return nil, err
	}
	accounts, err := fetchPostgresAccounts(c, r.InstanceId.Data)
	if err != nil {
		return nil, classifyError(err, "postgres:DescribeAccounts")
	}
	scope := r.Region.Data + "/" + r.InstanceId.Data
	res := make([]any, 0, len(accounts))
	for _, a := range accounts {
		created, err := CreateResource(r.MqlRuntime, "tencentcloud.postgresql.instance.account", postgresAccountArgs(scope, a))
		if err != nil {
			return nil, err
		}
		res = append(res, created)
	}
	return res, nil
}

// initTencentcloudPostgresqlInstance resolves an instance by instanceId
// through the cached instance list.
func initTencentcloudPostgresqlInstance(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.postgresql.instance", args,
		rootList(runtime, "tencentcloud.postgresql", (*mqlTencentcloudPostgresql).GetInstances),
		selector[*mqlTencentcloudPostgresqlInstance]{"instanceId", func(i *mqlTencentcloudPostgresqlInstance) any { return i.InstanceId.Data }},
	)
}
