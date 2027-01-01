// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"sync"

	cdb "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cdb/v20170320"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
	"go.mondoo.com/mql/types"
)

// mysqlPageSize is the documented maximum Limit of DescribeDBInstances.
const mysqlPageSize = 2000

func fetchMysqlInstances(c *cdb.Client) ([]*cdb.InstanceInfo, error) {
	return pageAll(mysqlPageSize, func(i *cdb.InstanceInfo) string { return strVal(i.InstanceId) },
		func(page, size uint64) ([]*cdb.InstanceInfo, uint64, error) {
			req := cdb.NewDescribeDBInstancesRequest()
			req.Offset, req.Limit = common.Uint64Ptr(offsetPage(page, size)), common.Uint64Ptr(size)
			resp, err := c.DescribeDBInstances(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.Items), i64(resp.Response.TotalCount), nil
		})
}

func fetchMysqlBackupConfig(c *cdb.Client, id string) (*cdb.DescribeBackupConfigResponseParams, error) {
	req := cdb.NewDescribeBackupConfigRequest()
	req.InstanceId = common.StringPtr(id)
	resp, err := c.DescribeBackupConfig(req)
	if err != nil {
		return nil, err
	}
	return resp.Response, nil
}

// fetchMysqlSSLEnabled reads whether SSL is on. Only the status is read; the
// answer also carries a CA download URL, which is not exposed.
func fetchMysqlSSLEnabled(c *cdb.Client, id string) (bool, error) {
	req := cdb.NewDescribeSSLStatusRequest()
	req.InstanceId = common.StringPtr(id)
	resp, err := c.DescribeSSLStatus(req)
	if err != nil || resp.Response == nil {
		return false, err
	}
	return strVal(resp.Response.Status) == "ON", nil
}

func fetchMysqlEncryption(c *cdb.Client, id string) (*cdb.DescribeDBInstanceInfoResponseParams, error) {
	req := cdb.NewDescribeDBInstanceInfoRequest()
	req.InstanceId = common.StringPtr(id)
	resp, err := c.DescribeDBInstanceInfo(req)
	if err != nil {
		return nil, err
	}
	return resp.Response, nil
}

func fetchMysqlSecurityGroupIDs(c *cdb.Client, id string) ([]string, error) {
	req := cdb.NewDescribeDBSecurityGroupsRequest()
	req.InstanceId = common.StringPtr(id)
	resp, err := c.DescribeDBSecurityGroups(req)
	if err != nil || resp.Response == nil {
		return nil, err
	}
	res := []string{}
	for _, g := range resp.Response.Groups {
		if g != nil && strVal(g.SecurityGroupId) != "" {
			res = append(res, *g.SecurityGroupId)
		}
	}
	return res, nil
}

// mysqlAccountPageSize is the documented maximum Limit of DescribeAccounts.
const mysqlAccountPageSize = 100

// mysqlAccountKey identifies an account within its instance. MySQL accounts
// are unique by user and host.
func mysqlAccountKey(a *cdb.AccountInfo) string {
	return strVal(a.User) + "@" + strVal(a.Host)
}

func fetchMysqlAccounts(c *cdb.Client, id string) ([]*cdb.AccountInfo, error) {
	return pageAll(mysqlAccountPageSize, mysqlAccountKey,
		func(page, size uint64) ([]*cdb.AccountInfo, uint64, error) {
			req := cdb.NewDescribeAccountsRequest()
			req.InstanceId = common.StringPtr(id)
			req.Offset, req.Limit = common.Int64Ptr(int64(offsetPage(page, size))), common.Int64Ptr(int64(size))
			resp, err := c.DescribeAccounts(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.Items), i64(resp.Response.TotalCount), nil
		})
}

// fetchMysqlGlobalPrivileges reads the global privileges of one account. The
// database, table and column privileges of the answer are not read.
func fetchMysqlGlobalPrivileges(c *cdb.Client, id, user, host string) ([]any, error) {
	req := cdb.NewDescribeAccountPrivilegesRequest()
	req.InstanceId, req.User, req.Host = common.StringPtr(id), common.StringPtr(user), common.StringPtr(host)
	resp, err := c.DescribeAccountPrivileges(req)
	if err != nil || resp.Response == nil {
		return nil, err
	}
	return strSlice(resp.Response.GlobalPrivileges), nil
}

// fetchMysqlAudit reads the audit state of one instance from the audit
// instance list, filtered to that instance. An instance the list does not
// carry yields nil.
func fetchMysqlAudit(c *cdb.Client, id string) (*cdb.InstanceDbAuditStatus, error) {
	req := cdb.NewDescribeAuditInstanceListRequest()
	req.Filters = []*cdb.AuditInstanceFilters{{
		Name:       common.StringPtr("InstanceId"),
		ExactMatch: common.BoolPtr(true),
		Values:     []*string{common.StringPtr(id)},
	}}
	resp, err := c.DescribeAuditInstanceList(req)
	if err != nil || resp.Response == nil {
		return nil, err
	}
	for _, it := range resp.Response.Items {
		if it != nil && strVal(it.InstanceId) == id {
			return it, nil
		}
	}
	return nil, nil
}

// mysqlAuditEnabled decodes AuditStatus: ON is enabled and OFF is not. No
// record, or any other value, is unknown and reported as nil.
func mysqlAuditEnabled(a *cdb.InstanceDbAuditStatus) *bool {
	if a == nil {
		return nil
	}
	switch strVal(a.AuditStatus) {
	case "ON":
		return common.BoolPtr(true)
	case "OFF":
		return common.BoolPtr(false)
	}
	return nil
}

// mysqlAuditLogRetentionDays returns LogExpireDay, or nil when no record or
// no retention is reported.
func mysqlAuditLogRetentionDays(a *cdb.InstanceDbAuditStatus) *int64 {
	if a == nil || a.LogExpireDay == nil {
		return nil
	}
	return common.Int64Ptr(u64Val(a.LogExpireDay))
}

// mysqlHostIsWildcard reports whether an account host is the % wildcard,
// which lets the account connect from any host. An absent host is unknown.
func mysqlHostIsWildcard(host *string) *bool {
	if host == nil {
		return nil
	}
	return common.BoolPtr(*host == "%")
}

// mysqlAccountArgs builds an account. scope is the region and instance ID,
// which make the user and host unique across instances.
func mysqlAccountArgs(scope string, a *cdb.AccountInfo) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":               llx.StringData("tencentcloud.mysql.instance.account/" + scope + "/" + mysqlAccountKey(a)),
		"user":               llx.StringDataPtr(a.User),
		"host":               llx.StringDataPtr(a.Host),
		"hostIsWildcard":     llx.BoolDataPtr(mysqlHostIsWildcard(a.Host)),
		"description":        llx.StringDataPtr(a.Notes),
		"lockStatus":         llx.StringDataPtr(nonEmpty(a.AccountLockStatus)),
		"maxUserConnections": llx.IntDataPtr(a.MaxUserConnections),
		"updatedAt":          llx.TimeDataPtr(parseTencentTime(a.ModifyTime)),
		"passwordChangedAt":  llx.TimeDataPtr(parseTencentTime(a.ModifyPasswordTime)),
	}
}

func (r *mqlTencentcloudMysql) id() (string, error) {
	return "tencentcloud.mysql", nil
}

type mqlTencentcloudMysqlInstanceInternal struct {
	cacheVpcID    string
	cacheSubnetID string
	lock          sync.Mutex
	backup        *cdb.DescribeBackupConfigResponseParams
	backupDone    bool
	encryption    *cdb.DescribeDBInstanceInfoResponseParams
	encDone       bool
	audit         *cdb.InstanceDbAuditStatus
	auditDone     bool
}

type mqlTencentcloudMysqlInstanceAccountInternal struct {
	// cacheRegion and cacheInstanceID name the instance the account belongs
	// to, which the privilege lookup needs.
	cacheRegion     string
	cacheInstanceID string
}

func (r *mqlTencentcloudMysql) instances() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.TencentcloudConnection)
	return perRegion(r.MqlRuntime, "cdb:DescribeDBInstances", func(region string) ([]any, error) {
		client, err := conn.CDB(region)
		if err != nil {
			return nil, err
		}
		instances, err := fetchMysqlInstances(client)
		if err != nil {
			return nil, err
		}
		res := make([]any, 0, len(instances))
		for _, inst := range instances {
			created, err := CreateResource(r.MqlRuntime, "tencentcloud.mysql.instance", mysqlInstanceArgs(region, inst))
			if err != nil {
				return nil, err
			}
			m := created.(*mqlTencentcloudMysqlInstance)
			m.cacheVpcID = strVal(inst.UniqVpcId)
			m.cacheSubnetID = strVal(inst.UniqSubnetId)
			res = append(res, m)
		}
		return res, nil
	})
}

// mysqlStatus names the documented Status codes. An undocumented code is
// reported as its number.
func mysqlStatus(v *int64) string {
	if v == nil {
		return ""
	}
	switch *v {
	case 0:
		return "creating"
	case 1:
		return "running"
	case 4:
		return "isolating"
	case 5:
		return "isolated"
	}
	return strconv.FormatInt(*v, 10)
}

// mysqlInstanceType names the documented InstanceType codes.
func mysqlInstanceType(v *int64) string {
	if v == nil {
		return ""
	}
	switch *v {
	case 1:
		return "primary"
	case 2:
		return "disaster-recovery"
	case 3:
		return "read-only"
	}
	return strconv.FormatInt(*v, 10)
}

func mysqlInstanceArgs(region string, i *cdb.InstanceInfo) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                   llx.StringData("tencentcloud.mysql.instance/" + region + "/" + strVal(i.InstanceId)),
		"instanceId":             llx.StringDataPtr(i.InstanceId),
		"name":                   llx.StringDataPtr(i.InstanceName),
		"region":                 llx.StringData(region),
		"zone":                   llx.StringDataPtr(i.Zone),
		"engineVersion":          llx.StringDataPtr(i.EngineVersion),
		"instanceType":           llx.StringData(mysqlInstanceType(i.InstanceType)),
		"status":                 llx.StringData(mysqlStatus(i.Status)),
		"cpu":                    llx.IntData(i64Val(i.Cpu)),
		"memoryMb":               llx.IntData(i64Val(i.Memory)),
		"volumeSizeGb":           llx.IntData(i64Val(i.Volume)),
		"projectId":              llx.IntData(i64Val(i.ProjectId)),
		"internetServiceEnabled": llx.BoolData(i64Val(i.WanStatus) == 1),
		"internetHost":           llx.StringDataPtr(i.WanDomain),
		"internetPort":           llx.IntData(i64Val(i.WanPort)),
		"intranetIp":             llx.StringDataPtr(i.Vip),
		"intranetPort":           llx.IntData(i64Val(i.Vport)),
		"createdAt":              llx.TimeDataPtr(parseTencentTime(i.CreateTime)),
		"expiresAt":              llx.TimeDataPtr(parseTencentTime(i.DeadlineTime)),
		"tags":                   llx.MapData(tagMap(i.TagList, func(t *cdb.TagInfoItem) (*string, *string) { return t.TagKey, t.TagValue }), types.String),
	}
}

func (r *mqlTencentcloudMysqlInstance) client() (*cdb.Client, error) {
	return r.MqlRuntime.Connection.(*connection.TencentcloudConnection).CDB(r.Region.Data)
}

func (r *mqlTencentcloudMysqlInstance) vpc() (*mqlTencentcloudVpcVpc, error) {
	v, err := vpcByID(r.MqlRuntime, r.cacheVpcID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlTencentcloudMysqlInstance) subnet() (*mqlTencentcloudVpcSubnet, error) {
	s, err := subnetByID(r.MqlRuntime, r.cacheSubnetID)
	if err != nil {
		return nil, err
	}
	if s == nil {
		r.Subnet.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s, nil
}

func (r *mqlTencentcloudMysqlInstance) securityGroups() ([]any, error) {
	c, err := r.client()
	if err != nil {
		return nil, err
	}
	ids, err := fetchMysqlSecurityGroupIDs(c, r.InstanceId.Data)
	if err != nil {
		return nil, classifyError(err, "cdb:DescribeDBSecurityGroups")
	}
	return securityGroupsByID(r.MqlRuntime, ids)
}

func (r *mqlTencentcloudMysqlInstance) fetchBackup() (*cdb.DescribeBackupConfigResponseParams, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.backupDone {
		return r.backup, nil
	}
	c, err := r.client()
	if err != nil {
		return nil, err
	}
	b, err := fetchMysqlBackupConfig(c, r.InstanceId.Data)
	if err != nil {
		return nil, classifyError(err, "cdb:DescribeBackupConfig")
	}
	if b == nil {
		b = &cdb.DescribeBackupConfigResponseParams{}
	}
	r.backup, r.backupDone = b, true
	return b, nil
}

func (r *mqlTencentcloudMysqlInstance) backupRetentionDays() (int64, error) {
	b, err := r.fetchBackup()
	if err != nil {
		return 0, err
	}
	return i64Val(b.BackupExpireDays), nil
}

func (r *mqlTencentcloudMysqlInstance) binlogRetentionDays() (int64, error) {
	b, err := r.fetchBackup()
	if err != nil {
		return 0, err
	}
	return i64Val(b.BinlogExpireDays), nil
}

func (r *mqlTencentcloudMysqlInstance) backupMethod() (string, error) {
	b, err := r.fetchBackup()
	if err != nil {
		return "", err
	}
	return strVal(b.BackupMethod), nil
}

func (r *mqlTencentcloudMysqlInstance) sslEnabled() (bool, error) {
	c, err := r.client()
	if err != nil {
		return false, err
	}
	on, err := fetchMysqlSSLEnabled(c, r.InstanceId.Data)
	if err != nil {
		return false, classifyError(err, "cdb:DescribeSSLStatus")
	}
	return on, nil
}

func (r *mqlTencentcloudMysqlInstance) fetchEncryption() (*cdb.DescribeDBInstanceInfoResponseParams, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.encDone {
		return r.encryption, nil
	}
	c, err := r.client()
	if err != nil {
		return nil, err
	}
	e, err := fetchMysqlEncryption(c, r.InstanceId.Data)
	if err != nil {
		return nil, classifyError(err, "cdb:DescribeDBInstanceInfo")
	}
	if e == nil {
		e = &cdb.DescribeDBInstanceInfoResponseParams{}
	}
	r.encryption, r.encDone = e, true
	return e, nil
}

func (r *mqlTencentcloudMysqlInstance) encrypted() (bool, error) {
	e, err := r.fetchEncryption()
	if err != nil {
		return false, err
	}
	return strVal(e.Encryption) == "YES", nil
}

func (r *mqlTencentcloudMysqlInstance) kmsKey() (*mqlTencentcloudKmsKey, error) {
	e, err := r.fetchEncryption()
	if err != nil {
		return nil, err
	}
	var keyID string
	if strVal(e.Encryption) == "YES" {
		keyID = strVal(e.KeyId)
	}
	return kmsKeyField(r.MqlRuntime, keyID, &r.KmsKey)
}

func (r *mqlTencentcloudMysqlInstance) accounts() ([]any, error) {
	c, err := r.client()
	if err != nil {
		return nil, err
	}
	accounts, err := fetchMysqlAccounts(c, r.InstanceId.Data)
	if err != nil {
		return nil, classifyError(err, "cdb:DescribeAccounts")
	}
	scope := r.Region.Data + "/" + r.InstanceId.Data
	res := make([]any, 0, len(accounts))
	for _, a := range accounts {
		created, err := CreateResource(r.MqlRuntime, "tencentcloud.mysql.instance.account", mysqlAccountArgs(scope, a))
		if err != nil {
			return nil, err
		}
		ma := created.(*mqlTencentcloudMysqlInstanceAccount)
		ma.cacheRegion, ma.cacheInstanceID = r.Region.Data, r.InstanceId.Data
		res = append(res, ma)
	}
	return res, nil
}

func (r *mqlTencentcloudMysqlInstanceAccount) globalPrivileges() ([]any, error) {
	c, err := r.MqlRuntime.Connection.(*connection.TencentcloudConnection).CDB(r.cacheRegion)
	if err != nil {
		return nil, err
	}
	privs, err := fetchMysqlGlobalPrivileges(c, r.cacheInstanceID, r.User.Data, r.Host.Data)
	if err != nil {
		return nil, classifyError(err, "cdb:DescribeAccountPrivileges")
	}
	if privs == nil {
		privs = []any{}
	}
	return privs, nil
}

func (r *mqlTencentcloudMysqlInstance) fetchAudit() (*cdb.InstanceDbAuditStatus, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.auditDone {
		return r.audit, nil
	}
	c, err := r.client()
	if err != nil {
		return nil, err
	}
	a, err := fetchMysqlAudit(c, r.InstanceId.Data)
	if err != nil {
		return nil, classifyError(err, "cdb:DescribeAuditInstanceList")
	}
	r.audit, r.auditDone = a, true
	return a, nil
}

func (r *mqlTencentcloudMysqlInstance) auditEnabled() (bool, error) {
	a, err := r.fetchAudit()
	if err != nil {
		return false, err
	}
	on := mysqlAuditEnabled(a)
	if on == nil {
		r.AuditEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *on, nil
}

func (r *mqlTencentcloudMysqlInstance) auditLogRetentionDays() (int64, error) {
	a, err := r.fetchAudit()
	if err != nil {
		return 0, err
	}
	days := mysqlAuditLogRetentionDays(a)
	if days == nil {
		r.AuditLogRetentionDays.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *days, nil
}

// initTencentcloudMysqlInstance resolves an instance by instanceId through
// the cached instance list.
func initTencentcloudMysqlInstance(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.mysql.instance", args,
		rootList(runtime, "tencentcloud.mysql", (*mqlTencentcloudMysql).GetInstances),
		selector[*mqlTencentcloudMysqlInstance]{"instanceId", func(i *mqlTencentcloudMysqlInstance) any { return i.InstanceId.Data }},
	)
}
