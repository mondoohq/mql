// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	rdsclient "github.com/alibabacloud-go/rds-20140815/v17/client"
	tea "github.com/alibabacloud-go/tea/tea"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
	"go.mondoo.com/mql/types"
)

// rdsParseTime parses an RFC3339 timestamp returned by the RDS API, returning
// nil when the input is nil or cannot be parsed.
func rdsParseTime(s *string) *time.Time {
	if s == nil || *s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, *s)
	if err != nil {
		return nil
	}
	return &t
}

// rdsStatusEnabled reports whether an RDS on/off status string means on. The
// RDS APIs are not consistent about the spelling: TDE reports Enabled, SQL
// Explorer reports Enable, and both have been seen with surrounding space.
// Anything else, including a nil or empty value, counts as off so a "must be
// enabled" check fails rather than passing on a value nobody recognised.
func rdsStatusEnabled(status *string) bool {
	if status == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(*status)) {
	case "enable", "enabled":
		return true
	default:
		return false
	}
}

// rdsRetentionDays converts the SQL Explorer retention window, which the API
// returns as a string, to a day count. An absent or unparseable value is 0,
// which fails a minimum-retention check rather than satisfying it.
func rdsRetentionDays(configValue *string) int64 {
	if configValue == nil {
		return 0
	}
	days, err := strconv.Atoi(strings.TrimSpace(*configValue))
	if err != nil || days < 0 {
		return 0
	}
	return int64(days)
}

// rdsRunningParameters flattens the running parameter list into a name-keyed
// map. It reads RunningParameters, the values in effect on the instance, and
// not ConfigParameters, which also carries changes that have not been applied
// yet and would report a setting as active before the instance restarts.
func rdsRunningParameters(body *rdsclient.DescribeParametersResponseBody) map[string]any {
	res := map[string]any{}
	if body == nil || body.RunningParameters == nil {
		return res
	}
	for _, param := range body.RunningParameters.DBInstanceParameter {
		if param == nil || param.ParameterName == nil || *param.ParameterName == "" {
			continue
		}
		res[*param.ParameterName] = tea.StringValue(param.ParameterValue)
	}
	return res
}

func (r *mqlAlicloudRds) id() (string, error) {
	return "alicloud.rds", nil
}

type mqlAlicloudRdsInstanceInternal struct {
	region     string
	instanceId string

	cacheRegion           string
	cacheVpcID            string
	cacheVswitchID        string
	cacheMasterInstanceID string

	attrLock sync.Mutex
	attrDone bool
	attr     *rdsclient.DescribeDBInstanceAttributeResponseBodyItemsDBInstanceAttribute
	attrErr  error

	sslLock sync.Mutex
	sslDone bool
	ssl     *rdsclient.DescribeDBInstanceSSLResponseBody
	sslErr  error

	tdeLock sync.Mutex
	tdeDone bool
	tde     *rdsclient.DescribeDBInstanceTDEResponseBody

	operatorLock sync.Mutex
	operator     *rdsOperatorPermission

	backupLock   sync.Mutex
	backupPolicy *rdsBackupPolicy

	crossBackupLock   sync.Mutex
	crossBackupPolicy *rdsCrossBackupPolicy

	netLock  sync.Mutex
	netDone  bool
	netInfos []*rdsclient.DescribeDBInstanceNetInfoResponseBodyDBInstanceNetInfosDBInstanceNetInfo

	storageEncryptionLock sync.Mutex
	storageEncryption     *rdsStorageEncryption
}

// rdsOperatorPermission is the access an account has granted Alibaba Cloud
// technical support to one RDS instance, decoded from DescribeOperatorPermission.
type rdsOperatorPermission struct {
	privileges []string
	created    *time.Time
	expires    *time.Time
}

// rdsOperatorPermissionFrom decodes a DescribeOperatorPermission response. The
// API reports the privileges as one comma-separated string such as
// "Control,Data"; an instance with no grant reports no privileges, which
// decodes to an empty list and null times.
func rdsOperatorPermissionFrom(body *rdsclient.DescribeOperatorPermissionResponseBody) *rdsOperatorPermission {
	res := &rdsOperatorPermission{privileges: []string{}}
	if body == nil {
		return res
	}
	if body.Privileges != nil {
		for p := range strings.SplitSeq(*body.Privileges, ",") {
			if p = strings.TrimSpace(p); p != "" {
				res.privileges = append(res.privileges, p)
			}
		}
	}
	res.created = parseAlicloudTime(body.CreatedTime)
	res.expires = parseAlicloudTime(body.ExpiredTime)
	return res
}

// active reports whether the grant is in effect at now: it names at least one
// privilege and has not expired. A grant without an expiry time is in effect,
// so a check for no standing support access fails on it rather than passing.
func (p *rdsOperatorPermission) active(now time.Time) bool {
	if p == nil || len(p.privileges) == 0 {
		return false
	}
	return p.expires == nil || p.expires.After(now)
}

func (r *mqlAlicloudRds) instances() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	regions, err := conn.GetRegions()
	if err != nil {
		return nil, err
	}

	res := []any{}
	sweep := newRegionSweep("RDS", "rds:DescribeDBInstances")
	for _, region := range regions {
		client, err := conn.RdsClient(region)
		if err != nil {
			return nil, err
		}

		pageNumber := int32(1)
		pageSize := int32(100)
		for {
			resp, err := client.DescribeDBInstances(&rdsclient.DescribeDBInstancesRequest{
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
			if resp == nil || resp.Body == nil || resp.Body.Items == nil {
				break
			}

			items := resp.Body.Items.DBInstance
			for _, inst := range items {
				if inst == nil || inst.DBInstanceId == nil {
					continue
				}

				mqlInst, err := newRdsInstance(r.MqlRuntime, region, inst)
				if err != nil {
					return nil, err
				}
				// instance tags cost a DescribeTags call each, so only read them
				// when a tag filter is actually set
				if conn.Filters.General.HasTags() {
					tags := mqlInst.GetTags()
					if tags.Error != nil {
						return nil, tags.Error
					}
					if filteredOutByTags(conn, tags.Data) {
						continue
					}
				}
				res = append(res, mqlInst)
			}

			if len(items) == 0 || int(pageNumber)*int(pageSize) >= int(tea.Int32Value(resp.Body.TotalRecordCount)) {
				break
			}
			pageNumber++
		}
	}
	return sweep.result(res, &r.Instances)
}

// newRdsInstance builds a fully populated alicloud.rds.instance from a
// DescribeDBInstances list item within a region. It is shared by the instances
// list accessor and the by-id init so both produce identical resources (no husk).
func newRdsInstance(runtime *plugin.Runtime, region string, inst *rdsclient.DescribeDBInstancesResponseBodyItemsDBInstance) (*mqlAlicloudRdsInstance, error) {
	id := tea.StringValue(inst.DBInstanceId) + "/" + region
	resource, err := CreateResource(runtime, "alicloud.rds.instance", map[string]*llx.RawData{
		"__id":                  llx.StringData(id),
		"dbInstanceId":          llx.StringDataPtr(inst.DBInstanceId),
		"dbInstanceDescription": llx.StringDataPtr(inst.DBInstanceDescription),
		"engine":                llx.StringDataPtr(inst.Engine),
		"engineVersion":         llx.StringDataPtr(inst.EngineVersion),
		"dbInstanceStatus":      llx.StringDataPtr(inst.DBInstanceStatus),
		"dbInstanceType":        llx.StringDataPtr(inst.DBInstanceType),
		"dbInstanceClass":       llx.StringDataPtr(inst.DBInstanceClass),
		"dbInstanceStorageType": llx.StringDataPtr(inst.DBInstanceStorageType),
		"dbInstanceNetType":     llx.StringDataPtr(inst.DBInstanceNetType),
		"connectionMode":        llx.StringDataPtr(inst.ConnectionMode),
		"connectionString":      llx.StringDataPtr(inst.ConnectionString),
		"regionId":              llx.StringDataPtr(inst.RegionId),
		"zoneId":                llx.StringDataPtr(inst.ZoneId),
		"instanceNetworkType":   llx.StringDataPtr(inst.InstanceNetworkType),
		"payType":               llx.StringDataPtr(inst.PayType),
		"createTime":            llx.TimeDataPtr(rdsParseTime(inst.CreateTime)),
		"expireTime":            llx.TimeDataPtr(rdsParseTime(inst.ExpireTime)),
		"lockMode":              llx.StringDataPtr(inst.LockMode),
		"lockReason":            llx.StringDataPtr(inst.LockReason),
		"category":              llx.StringDataPtr(inst.Category),
		"deletionProtection":    llx.BoolDataPtr(inst.DeletionProtection),
		"resourceGroupId":       llx.StringDataPtr(inst.ResourceGroupId),
	})
	if err != nil {
		return nil, err
	}

	mqlInst := resource.(*mqlAlicloudRdsInstance)
	mqlInst.region = region
	mqlInst.instanceId = tea.StringValue(inst.DBInstanceId)
	mqlInst.cacheRegion = region
	mqlInst.cacheVpcID = tea.StringValue(inst.VpcId)
	mqlInst.cacheVswitchID = tea.StringValue(inst.VSwitchId)
	mqlInst.cacheMasterInstanceID = tea.StringValue(inst.MasterInstanceId)
	return mqlInst, nil
}

// resolveRdsInstance returns the typed RDS instance for a native DB instance id
// within a region, or (nil, nil) when dbInstanceID is empty (the caller sets
// StateIsNull). The underlying init reuses an already-listed instance from the
// resource cache and otherwise fetches it via DescribeDBInstances.
func resolveRdsInstance(runtime *plugin.Runtime, region, dbInstanceID string) (*mqlAlicloudRdsInstance, error) {
	if dbInstanceID == "" {
		return nil, nil
	}
	res, err := NewResource(runtime, "alicloud.rds.instance", map[string]*llx.RawData{
		"dbInstanceId": llx.StringData(dbInstanceID),
		"regionId":     llx.StringData(region),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAlicloudRdsInstance), nil
}

// initAlicloudRdsInstance resolves an RDS instance by its native DB instance id
// within a region. It backs both direct lookups and the typed masterInstance()
// self-reference, reusing the cached instance when it has already been listed.
func initAlicloudRdsInstance(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	// on a discovered RDS instance asset, resolve the instance the asset is
	// scoped to
	args = scopedInitArgs(runtime, args, connection.OptionRdsInstanceID, "dbInstanceId")

	dbInstanceID, err := requiredStringArg(args, "dbInstanceId", "alicloud.rds.instance")
	if err != nil {
		return nil, nil, err
	}
	region, err := requiredStringArg(args, "regionId", "alicloud.rds.instance")
	if err != nil {
		return nil, nil, err
	}

	// Matches the instance __id: dbInstanceId + "/" + region.
	key := dbInstanceID + "/" + region
	if x, ok := runtime.Resources.Get("alicloud.rds.instance\x00" + key); ok {
		return nil, x, nil
	}

	conn := runtime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RdsClient(region)
	if err != nil {
		return nil, nil, err
	}
	resp, err := client.DescribeDBInstances(&rdsclient.DescribeDBInstancesRequest{
		RegionId:     new(region),
		DBInstanceId: new(dbInstanceID),
	})
	if err != nil {
		return nil, nil, err
	}
	if resp != nil && resp.Body != nil && resp.Body.Items != nil {
		for _, inst := range resp.Body.Items.DBInstance {
			if inst == nil || inst.DBInstanceId == nil || *inst.DBInstanceId != dbInstanceID {
				continue
			}
			res, err := newRdsInstance(runtime, region, inst)
			if err != nil {
				return nil, nil, err
			}
			return nil, res, nil
		}
	}
	return nil, nil, fmt.Errorf("alicloud.rds.instance %q not found in region %q", dbInstanceID, region)
}

func (r *mqlAlicloudRdsInstance) id() (string, error) {
	return r.instanceId + "/" + r.region, nil
}

// fetchAttribute lazily loads the per-instance DescribeDBInstanceAttribute
// detail and caches it. Returns nil when the call fails or returns no detail,
// so callers fall back to their safe default.
func (r *mqlAlicloudRdsInstance) fetchAttribute() *rdsclient.DescribeDBInstanceAttributeResponseBodyItemsDBInstanceAttribute {
	r.attrLock.Lock()
	defer r.attrLock.Unlock()
	if r.attrDone {
		return r.attr
	}
	r.attrDone = true

	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RdsClient(r.region)
	if err != nil {
		return nil
	}
	resp, err := client.DescribeDBInstanceAttribute(&rdsclient.DescribeDBInstanceAttributeRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil {
		r.attrErr = classifyAlicloudError(err, "rds:DescribeDBInstanceAttribute")
		return nil
	}
	if resp == nil || resp.Body == nil || resp.Body.Items == nil {
		return nil
	}
	attrs := resp.Body.Items.DBInstanceAttribute
	if len(attrs) == 0 {
		return nil
	}
	r.attr = attrs[0]
	return r.attr
}

// fetchAttributeChecked is fetchAttribute for the fields that must not read a
// failed call as a setting: it returns the classified error of the
// DescribeDBInstanceAttribute call next to the detail. The detail is nil
// without an error when the API answered with no detail.
func (r *mqlAlicloudRdsInstance) fetchAttributeChecked() (*rdsclient.DescribeDBInstanceAttributeResponseBodyItemsDBInstanceAttribute, error) {
	attr := r.fetchAttribute()
	r.attrLock.Lock()
	defer r.attrLock.Unlock()
	return attr, r.attrErr
}

// rdsMinorVersionAutoUpgrade decodes AutoUpgradeMinorVersion, which the API
// documents as Auto or Manual. A nil, empty, or unrecognised value is nil, so
// the field reads null instead of claiming an upgrade method nobody reported.
func rdsMinorVersionAutoUpgrade(v *string) *bool {
	if v == nil {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(*v)) {
	case "auto":
		return new(true)
	case "manual":
		return new(false)
	}
	return nil
}

// rdsReadOnlyInstanceIds returns the ids of the read-only instances that the
// DescribeDBInstanceAttribute detail lists for a primary instance, without
// empty entries and duplicates.
func rdsReadOnlyInstanceIds(attr *rdsclient.DescribeDBInstanceAttributeResponseBodyItemsDBInstanceAttribute) []string {
	res := []string{}
	if attr == nil || attr.ReadOnlyDBInstanceIds == nil {
		return res
	}
	seen := map[string]struct{}{}
	for _, ro := range attr.ReadOnlyDBInstanceIds.ReadOnlyDBInstanceId {
		if ro == nil {
			continue
		}
		id := strings.TrimSpace(tea.StringValue(ro.DBInstanceId))
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		res = append(res, id)
	}
	return res
}

func (r *mqlAlicloudRdsInstance) minorVersionAutoUpgradeEnabled() (bool, error) {
	attr, err := r.fetchAttributeChecked()
	if err != nil {
		return false, err
	}
	var v *bool
	if attr != nil {
		v = rdsMinorVersionAutoUpgrade(attr.AutoUpgradeMinorVersion)
	}
	return rdsOptionalBool(&r.MinorVersionAutoUpgradeEnabled, v)
}

func (r *mqlAlicloudRdsInstance) maintenanceWindow() (string, error) {
	attr, err := r.fetchAttributeChecked()
	if err != nil {
		return "", err
	}
	var v *string
	if attr != nil {
		v = rdsOptionalString(attr.MaintainTime)
	}
	return rdsOptionalStr(&r.MaintenanceWindow, v)
}

// readOnlyInstances resolves the read-only instances of a primary instance.
// They live in the primary's region, so each id resolves against the instances
// already listed there.
func (r *mqlAlicloudRdsInstance) readOnlyInstances() ([]any, error) {
	attr, err := r.fetchAttributeChecked()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, id := range rdsReadOnlyInstanceIds(attr) {
		inst, err := resolveRdsInstance(r.MqlRuntime, r.region, id)
		if err != nil {
			return nil, err
		}
		res = append(res, inst)
	}
	return res, nil
}

// The blue-green fields, compute burst, vector support and read-only state all
// arrive on the same DescribeDBInstanceAttribute detail, so they share the one
// cached fetch rather than making a call each.

func (r *mqlAlicloudRdsInstance) blueGreenDeploymentName() (string, error) {
	attr := r.fetchAttribute()
	if attr == nil {
		return "", nil
	}
	return tea.StringValue(attr.BlueGreenDeploymentName), nil
}

func (r *mqlAlicloudRdsInstance) blueInstanceName() (string, error) {
	attr := r.fetchAttribute()
	if attr == nil {
		return "", nil
	}
	return tea.StringValue(attr.BlueInstanceName), nil
}

func (r *mqlAlicloudRdsInstance) greenInstanceName() (string, error) {
	attr := r.fetchAttribute()
	if attr == nil {
		return "", nil
	}
	return tea.StringValue(attr.GreenInstanceName), nil
}

func (r *mqlAlicloudRdsInstance) computeBurstEnabled() (bool, error) {
	attr := r.fetchAttribute()
	if attr == nil {
		return false, nil
	}
	return tea.BoolValue(attr.ComputeBurstEnabled), nil
}

func (r *mqlAlicloudRdsInstance) vectorSupportStatus() (string, error) {
	attr := r.fetchAttribute()
	if attr == nil {
		return "", nil
	}
	return tea.StringValue(attr.VectorSupportStatus), nil
}

func (r *mqlAlicloudRdsInstance) readOnlyStatus() (string, error) {
	attr := r.fetchAttribute()
	if attr == nil {
		return "", nil
	}
	return tea.StringValue(attr.ReadOnlyStatus), nil
}

// fetchOperatorPermission loads the access granted to Alibaba Cloud technical
// support with one DescribeOperatorPermission call shared by the four operator
// fields. A failed call is returned as a classified error and not cached, so an
// unreadable grant never reads as "no grant".
func (r *mqlAlicloudRdsInstance) fetchOperatorPermission() (*rdsOperatorPermission, error) {
	r.operatorLock.Lock()
	defer r.operatorLock.Unlock()
	if r.operator != nil {
		return r.operator, nil
	}

	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RdsClient(r.region)
	if err != nil {
		return nil, err
	}
	resp, err := client.DescribeOperatorPermission(&rdsclient.DescribeOperatorPermissionRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil {
		return nil, classifyAlicloudError(err, "rds:DescribeOperatorPermission")
	}
	var body *rdsclient.DescribeOperatorPermissionResponseBody
	if resp != nil {
		body = resp.Body
	}
	r.operator = rdsOperatorPermissionFrom(body)
	return r.operator, nil
}

func (r *mqlAlicloudRdsInstance) operatorPrivileges() ([]any, error) {
	op, err := r.fetchOperatorPermission()
	if err != nil {
		return nil, err
	}
	return stringsToAny(op.privileges), nil
}

func (r *mqlAlicloudRdsInstance) operatorPrivilegesCreateTime() (*time.Time, error) {
	op, err := r.fetchOperatorPermission()
	if err != nil {
		return nil, err
	}
	return op.created, nil
}

func (r *mqlAlicloudRdsInstance) operatorPrivilegesExpireTime() (*time.Time, error) {
	op, err := r.fetchOperatorPermission()
	if err != nil {
		return nil, err
	}
	return op.expires, nil
}

func (r *mqlAlicloudRdsInstance) operatorAccessActive() (bool, error) {
	op, err := r.fetchOperatorPermission()
	if err != nil {
		return false, err
	}
	return op.active(time.Now()), nil
}

func (r *mqlAlicloudRdsInstance) dbInstanceStorage() (int64, error) {
	attr := r.fetchAttribute()
	if attr == nil {
		return 0, nil
	}
	return int64(tea.Int32Value(attr.DBInstanceStorage)), nil
}

func (r *mqlAlicloudRdsInstance) port() (int64, error) {
	attr := r.fetchAttribute()
	if attr == nil || attr.Port == nil {
		return 0, nil
	}
	p, err := strconv.Atoi(strings.TrimSpace(*attr.Port))
	if err != nil {
		return 0, nil
	}
	return int64(p), nil
}

func (r *mqlAlicloudRdsInstance) tags() (map[string]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RdsClient(r.region)
	if err != nil {
		return map[string]any{}, nil
	}
	resp, err := client.DescribeTags(&rdsclient.DescribeTagsRequest{
		RegionId:     new(r.region),
		DBInstanceId: new(r.instanceId),
	})
	if err != nil || resp == nil || resp.Body == nil || resp.Body.Items == nil {
		return map[string]any{}, nil
	}
	res := map[string]any{}
	for _, t := range resp.Body.Items.TagInfos {
		if t == nil || t.TagKey == nil {
			continue
		}
		res[*t.TagKey] = tea.StringValue(t.TagValue)
	}
	return res, nil
}

// fetchSSL lazily loads the per-instance DescribeDBInstanceSSL detail and
// caches it together with the error of the call. The body is nil when the call
// fails or returns nothing. sslEnabled and sslExpireTime ignore the error and
// fall back to their safe default; the other SSL fields return it.
func (r *mqlAlicloudRdsInstance) fetchSSL() (*rdsclient.DescribeDBInstanceSSLResponseBody, error) {
	r.sslLock.Lock()
	defer r.sslLock.Unlock()
	if r.sslDone {
		return r.ssl, r.sslErr
	}
	r.sslDone = true

	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RdsClient(r.region)
	if err != nil {
		r.sslErr = err
		return nil, err
	}
	resp, err := client.DescribeDBInstanceSSL(&rdsclient.DescribeDBInstanceSSLRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil {
		r.sslErr = err
		return nil, err
	}
	if resp == nil || resp.Body == nil {
		return nil, nil
	}
	// the server certificate's private key comes with the response and is
	// never kept
	resp.Body.ServerKey = nil
	r.ssl = resp.Body
	return r.ssl, nil
}

func (r *mqlAlicloudRdsInstance) sslEnabled() (bool, error) {
	ssl, _ := r.fetchSSL()
	if ssl == nil || ssl.SSLEnabled == nil {
		return false, nil
	}
	// MySQL/SQL Server report Yes/No, PostgreSQL reports on/off.
	switch strings.ToLower(strings.TrimSpace(*ssl.SSLEnabled)) {
	case "yes", "on", "1":
		return true, nil
	default:
		return false, nil
	}
}

func (r *mqlAlicloudRdsInstance) sslExpireTime() (*time.Time, error) {
	ssl, _ := r.fetchSSL()
	if ssl == nil {
		return nil, nil
	}
	return rdsParseTime(ssl.SSLExpireTime), nil
}

// rdsOptionalString returns the trimmed value, or nil when the API omitted it
// or sent it empty.
func rdsOptionalString(v *string) *string {
	if v == nil {
		return nil
	}
	s := strings.TrimSpace(*v)
	if s == "" {
		return nil
	}
	return &s
}

func (r *mqlAlicloudRdsInstance) tlsVersion() (string, error) {
	ssl, err := r.fetchSSL()
	if err != nil {
		return "", err
	}
	var v *string
	if ssl != nil {
		v = rdsOptionalString(ssl.TlsVersion)
	}
	if v == nil {
		r.TlsVersion.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *v, nil
}

// forceEncryption decodes ForceEncryption, which the API documents as 1
// (enabled) or 0 (disabled) and returns for SQL Server only.
func (r *mqlAlicloudRdsInstance) forceEncryption() (bool, error) {
	ssl, err := r.fetchSSL()
	if err != nil {
		return false, err
	}
	var v *bool
	if ssl != nil {
		v = rdsTwoState(ssl.ForceEncryption)
	}
	if v == nil {
		r.ForceEncryption.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *v, nil
}

func (r *mqlAlicloudRdsInstance) caType() (string, error) {
	ssl, err := r.fetchSSL()
	if err != nil {
		return "", err
	}
	var v *string
	if ssl != nil {
		v = rdsOptionalString(ssl.CAType)
	}
	if v == nil {
		r.CaType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *v, nil
}

func (r *mqlAlicloudRdsInstance) clientCaEnabled() (bool, error) {
	ssl, err := r.fetchSSL()
	if err != nil {
		return false, err
	}
	if ssl == nil {
		r.ClientCaEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return rdsOptionalString(ssl.ClientCACert) != nil, nil
}

// sslRequiresUpdate decodes RequireUpdate, which MySQL and SQL Server report
// as Yes/No and PostgreSQL as 1/0.
func (r *mqlAlicloudRdsInstance) sslRequiresUpdate() (bool, error) {
	ssl, err := r.fetchSSL()
	if err != nil {
		return false, err
	}
	var v *bool
	if ssl != nil {
		v = rdsTwoState(ssl.RequireUpdate)
	}
	if v == nil {
		r.SslRequiresUpdate.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *v, nil
}

// fetchTDE lazily loads the per-instance DescribeDBInstanceTDE detail and
// caches it, so the TDE status, the key generation mode and the customer key
// share a single call. Returns nil when the call fails or returns no detail, so
// callers fall back to their safe default: encryption reads as off rather than
// on, which fails an encryption check instead of passing it vacuously.
func (r *mqlAlicloudRdsInstance) fetchTDE() *rdsclient.DescribeDBInstanceTDEResponseBody {
	r.tdeLock.Lock()
	defer r.tdeLock.Unlock()
	if r.tdeDone {
		return r.tde
	}
	r.tdeDone = true

	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RdsClient(r.region)
	if err != nil {
		return nil
	}
	resp, err := client.DescribeDBInstanceTDE(&rdsclient.DescribeDBInstanceTDERequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil || resp == nil || resp.Body == nil {
		return nil
	}
	r.tde = resp.Body
	return r.tde
}

func (r *mqlAlicloudRdsInstance) tdeEnabled() (bool, error) {
	tde := r.fetchTDE()
	if tde == nil {
		return false, nil
	}
	return rdsStatusEnabled(tde.TDEStatus), nil
}

func (r *mqlAlicloudRdsInstance) tdeMode() (string, error) {
	tde := r.fetchTDE()
	if tde == nil {
		return "", nil
	}
	return tea.StringValue(tde.TDEMode), nil
}

// tdeEncryptionKey resolves the customer key protecting the instance. It is
// null whenever the instance is not encrypted with a key of its own: TDE off,
// or on with a key Alibaba Cloud generated and holds, in which case the API
// reports no EncryptionKey at all.
func (r *mqlAlicloudRdsInstance) tdeEncryptionKey() (*mqlAlicloudKmsKey, error) {
	tde := r.fetchTDE()
	if tde == nil || tea.StringValue(tde.EncryptionKey) == "" {
		r.TdeEncryptionKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	key, err := resolveKmsKey(r.MqlRuntime, r.cacheRegion, tea.StringValue(tde.EncryptionKey))
	if err != nil || key == nil {
		r.TdeEncryptionKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return key, nil
}

// sqlAuditEnabled reports whether SQL Explorer is collecting statements. A
// failed read returns false so an "auditing is on" check fails rather than
// passing on an instance nobody could read.
func (r *mqlAlicloudRdsInstance) sqlAuditEnabled() (bool, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RdsClient(r.region)
	if err != nil {
		return false, nil
	}
	resp, err := client.DescribeSQLCollectorPolicy(&rdsclient.DescribeSQLCollectorPolicyRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil || resp == nil || resp.Body == nil {
		return false, nil
	}
	return rdsStatusEnabled(resp.Body.SQLCollectorStatus), nil
}

// sqlAuditRetentionDays reads the retention window from
// DescribeSQLCollectorRetention rather than the DescribeSQLCollectorPolicy
// StoragePeriod field, which the API documents as reserved and leaves at 0.
func (r *mqlAlicloudRdsInstance) sqlAuditRetentionDays() (int64, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RdsClient(r.region)
	if err != nil {
		return 0, nil
	}
	resp, err := client.DescribeSQLCollectorRetention(&rdsclient.DescribeSQLCollectorRetentionRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil || resp == nil || resp.Body == nil {
		return 0, nil
	}
	return rdsRetentionDays(resp.Body.ConfigValue), nil
}

// parameters returns the parameter values in effect on the running instance,
// keyed by parameter name. A fetch error is propagated rather than reported as
// an empty map: an empty map reads as "the parameter is unset", which is a
// legitimate answer, and would let a check on log_connections pass judgement on
// an instance whose parameters were never read.
func (r *mqlAlicloudRdsInstance) parameters() (map[string]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RdsClient(r.region)
	if err != nil {
		return nil, err
	}
	resp, err := client.DescribeParameters(&rdsclient.DescribeParametersRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return map[string]any{}, nil
	}
	return rdsRunningParameters(resp.Body), nil
}

func (r *mqlAlicloudRdsInstance) securityIPList() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RdsClient(r.region)
	if err != nil {
		return nil, err
	}
	resp, err := client.DescribeDBInstanceIPArrayList(&rdsclient.DescribeDBInstanceIPArrayListRequest{
		DBInstanceId: new(r.instanceId),
	})
	// Propagate a real fetch error rather than returning an empty list: a
	// swallowed error here reads as a locked-down (empty) whitelist and lets an
	// actually-open instance pass an exposure check. A genuinely empty response
	// (no error, no items) is still a legitimate empty whitelist.
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.Body == nil || resp.Body.Items == nil {
		return []any{}, nil
	}
	res := []any{}
	for _, arr := range resp.Body.Items.DBInstanceIPArray {
		if arr == nil || arr.SecurityIPList == nil {
			continue
		}
		for ip := range strings.SplitSeq(*arr.SecurityIPList, ",") {
			ip = strings.TrimSpace(ip)
			if ip != "" {
				res = append(res, ip)
			}
		}
	}
	return res, nil
}

// rdsPublicConnectionStrings returns the connection strings of an instance's
// internet-facing endpoints, as DescribeDBInstanceNetInfo lists them. The API
// reports the IP type as Public for an internet-facing endpoint, and as Inner
// (classic network) or Private (VPC) for internal ones.
func rdsPublicConnectionStrings(infos []*rdsclient.DescribeDBInstanceNetInfoResponseBodyDBInstanceNetInfosDBInstanceNetInfo) []string {
	res := []string{}
	for _, info := range infos {
		if info == nil || !strings.EqualFold(strings.TrimSpace(tea.StringValue(info.IPType)), "Public") {
			continue
		}
		res = append(res, tea.StringValue(info.ConnectionString))
	}
	return res
}

// rdsHasPublicEndpoint reports whether any of an instance's endpoints is an
// internet-facing one.
func rdsHasPublicEndpoint(infos []*rdsclient.DescribeDBInstanceNetInfoResponseBodyDBInstanceNetInfosDBInstanceNetInfo) bool {
	return len(rdsPublicConnectionStrings(infos)) > 0
}

// fetchNetInfo memoizes DescribeDBInstanceNetInfo, which backs
// publicNetworkAccess and publicConnectionStrings. A nil list with a nil error
// means the API returned no endpoint list. Errors are not cached.
func (r *mqlAlicloudRdsInstance) fetchNetInfo() ([]*rdsclient.DescribeDBInstanceNetInfoResponseBodyDBInstanceNetInfosDBInstanceNetInfo, error) {
	r.netLock.Lock()
	defer r.netLock.Unlock()
	if r.netDone {
		return r.netInfos, nil
	}
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RdsClient(r.region)
	if err != nil {
		return nil, err
	}
	resp, err := client.DescribeDBInstanceNetInfo(&rdsclient.DescribeDBInstanceNetInfoRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil {
		return nil, classifyAlicloudError(err, "rds:DescribeDBInstanceNetInfo")
	}
	if resp != nil && resp.Body != nil && resp.Body.DBInstanceNetInfos != nil {
		r.netInfos = resp.Body.DBInstanceNetInfos.DBInstanceNetInfo
		if r.netInfos == nil {
			r.netInfos = []*rdsclient.DescribeDBInstanceNetInfoResponseBodyDBInstanceNetInfosDBInstanceNetInfo{}
		}
	}
	r.netDone = true
	return r.netInfos, nil
}

func (r *mqlAlicloudRdsInstance) publicNetworkAccess() (bool, error) {
	infos, err := r.fetchNetInfo()
	if err != nil {
		return false, err
	}
	if infos == nil {
		r.PublicNetworkAccess.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return rdsHasPublicEndpoint(infos), nil
}

func (r *mqlAlicloudRdsInstance) publicConnectionStrings() ([]any, error) {
	infos, err := r.fetchNetInfo()
	if err != nil {
		return nil, err
	}
	if infos == nil {
		r.PublicConnectionStrings.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return stringsToAny(rdsPublicConnectionStrings(infos)), nil
}

// internetReachable combines the public endpoint with the IP whitelist. The
// whitelist is read only when the instance has a public endpoint.
func (r *mqlAlicloudRdsInstance) internetReachable() (bool, error) {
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

func (r *mqlAlicloudRdsInstance) vpc() (*mqlAlicloudVpcNetwork, error) {
	if r.cacheVpcID == "" {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveVpcNetwork(r.MqlRuntime, r.cacheRegion, r.cacheVpcID)
}

func (r *mqlAlicloudRdsInstance) vswitch() (*mqlAlicloudVpcVswitch, error) {
	if r.cacheVswitchID == "" {
		r.Vswitch.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveVpcVswitch(r.MqlRuntime, r.cacheRegion, r.cacheVswitchID)
}

// rdsPeerInstance reads the instance id and region of a disaster recovery
// replica or warm standby from the DescribeDBInstanceAttribute detail. The peer
// may live in another region; when the detail names none, it is assumed to
// share the instance's own region. An empty id means no peer is configured.
func rdsPeerInstance(insName, peerRegion *string, ownRegion string) (string, string) {
	id := strings.TrimSpace(tea.StringValue(insName))
	if id == "" {
		return "", ""
	}
	region := strings.TrimSpace(tea.StringValue(peerRegion))
	if region == "" {
		region = ownRegion
	}
	return id, region
}

func (r *mqlAlicloudRdsInstance) drReplicaInstance() (*mqlAlicloudRdsInstance, error) {
	var id, region string
	if attr := r.fetchAttribute(); attr != nil && attr.DrReplicaInfo != nil {
		id, region = rdsPeerInstance(attr.DrReplicaInfo.InsName, attr.DrReplicaInfo.Region, r.region)
	}
	if id == "" {
		r.DrReplicaInstance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveRdsInstance(r.MqlRuntime, region, id)
}

func (r *mqlAlicloudRdsInstance) warmStandbyInstance() (*mqlAlicloudRdsInstance, error) {
	var id, region string
	if attr := r.fetchAttribute(); attr != nil && attr.WarmStandbyInfo != nil {
		id, region = rdsPeerInstance(attr.WarmStandbyInfo.InsName, attr.WarmStandbyInfo.Region, r.region)
	}
	if id == "" {
		r.WarmStandbyInstance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveRdsInstance(r.MqlRuntime, region, id)
}

func (r *mqlAlicloudRdsInstance) masterInstance() (*mqlAlicloudRdsInstance, error) {
	if r.cacheMasterInstanceID == "" {
		r.MasterInstance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveRdsInstance(r.MqlRuntime, r.cacheRegion, r.cacheMasterInstanceID)
}

// securityGroups resolves the security groups attached to the instance. The
// group IDs come from DescribeSecurityGroupConfiguration, which is called once
// per instance because the runtime memoizes this field.
func (r *mqlAlicloudRdsInstance) securityGroups() ([]any, error) {
	ids, err := r.fetchSecurityGroupIds()
	if err != nil {
		return nil, err
	}
	return resolveEcsSecuritygroups(r.MqlRuntime, r.region, ids)
}

func (r *mqlAlicloudRdsInstance) fetchSecurityGroupIds() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RdsClient(r.region)
	if err != nil {
		return []any{}, nil
	}
	resp, err := client.DescribeSecurityGroupConfiguration(&rdsclient.DescribeSecurityGroupConfigurationRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil || resp == nil || resp.Body == nil || resp.Body.Items == nil {
		return []any{}, nil
	}
	res := []any{}
	for _, rel := range resp.Body.Items.EcsSecurityGroupRelation {
		if rel == nil || rel.SecurityGroupId == nil {
			continue
		}
		res = append(res, *rel.SecurityGroupId)
	}
	return res, nil
}

// rdsBackupPolicy is the backup policy of one RDS instance, decoded from
// DescribeBackupPolicy. Each pointer is nil when the instance does not report
// the setting, which the fields surface as null rather than as false or 0.
type rdsBackupPolicy struct {
	immutableBackupEnabled     *bool
	backupRetentionDays        *int64
	preferredBackupPeriod      []string
	preferredBackupTime        string
	logBackupEnabled           *bool
	logBackupRetentionDays     *int64
	localLogRetentionHours     *int64
	highSpaceUsageProtection   *bool
	pitrEnabled                *bool
	pitrRetentionDays          *int64
	backupMethod               string
	backupCompressed           *bool
	archiveBackupRetentionDays *int64
	releasedBackupKeepPolicy   string

	highFrequencyBackupRetentionDays *int64
	incrementalBackupRetentionDays   *int64
	publicDownloadDisabled           *bool
}

// rdsTwoState decodes an on/off setting that the RDS API returns as a string.
// The backup policy alone spells it three ways: Enable/Disable,
// Enable/Disabled, and 1/0, and the SSL detail adds Yes/No. A nil, empty, or
// unrecognised value is nil, so the field reads null instead of claiming a
// state nobody reported.
func rdsTwoState(v *string) *bool {
	if v == nil {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(*v)) {
	case "enable", "enabled", "1", "true", "yes":
		return new(true)
	case "disable", "disabled", "0", "false", "no":
		return new(false)
	}
	return nil
}

// rdsCompressed decodes CompressType, a numeric code where 0 means no
// compression and every other documented value (1, 2, 4, 8) names a
// compression method. A nil, empty, negative, or non-numeric value is nil.
func rdsCompressed(v *string) *bool {
	if v == nil {
		return nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(*v))
	if err != nil || n < 0 {
		return nil
	}
	return new(n != 0)
}

// rdsInt32 widens an optional int32 to an optional int64, keeping nil.
func rdsInt32(v *int32) *int64 {
	if v == nil {
		return nil
	}
	return new(int64(*v))
}

// rdsIntString parses a count the API returns as a string. A nil, empty,
// negative, or non-numeric value is nil.
func rdsIntString(v *string) *int64 {
	if v == nil {
		return nil
	}
	n, err := strconv.ParseInt(strings.TrimSpace(*v), 10, 64)
	if err != nil || n < 0 {
		return nil
	}
	return &n
}

// rdsBackupPolicyFrom decodes a DescribeBackupPolicy response. Log backup is
// read from EnableBackupLog (1/0) and falls back to BackupLog
// (Enable/Disabled), which carries the same setting in another spelling.
func rdsBackupPolicyFrom(body *rdsclient.DescribeBackupPolicyResponseBody) *rdsBackupPolicy {
	res := &rdsBackupPolicy{preferredBackupPeriod: []string{}}
	if body == nil {
		return res
	}
	res.immutableBackupEnabled = body.EnableImmutableBackup
	res.backupRetentionDays = rdsInt32(body.BackupRetentionPeriod)
	if body.PreferredBackupPeriod != nil {
		for day := range strings.SplitSeq(*body.PreferredBackupPeriod, ",") {
			if day = strings.TrimSpace(day); day != "" {
				res.preferredBackupPeriod = append(res.preferredBackupPeriod, day)
			}
		}
	}
	res.preferredBackupTime = tea.StringValue(body.PreferredBackupTime)
	res.logBackupEnabled = rdsTwoState(body.EnableBackupLog)
	if res.logBackupEnabled == nil {
		res.logBackupEnabled = rdsTwoState(body.BackupLog)
	}
	res.logBackupRetentionDays = rdsInt32(body.LogBackupRetentionPeriod)
	res.localLogRetentionHours = rdsInt32(body.LocalLogRetentionHours)
	res.highSpaceUsageProtection = rdsTwoState(body.HighSpaceUsageProtection)
	res.pitrEnabled = body.EnablePitrProtection
	res.pitrRetentionDays = rdsInt32(body.PitrRetentionPeriod)
	res.backupMethod = tea.StringValue(body.BackupMethod)
	res.backupCompressed = rdsCompressed(body.CompressType)
	res.archiveBackupRetentionDays = rdsIntString(body.ArchiveBackupRetentionPeriod)
	res.releasedBackupKeepPolicy = tea.StringValue(body.ReleasedKeepPolicy)
	res.highFrequencyBackupRetentionDays = rdsInt32(body.HighFrequencyBackupRetentionPeriod)
	res.incrementalBackupRetentionDays = rdsInt32(body.IncrementBackupRetentionPeriod)
	res.publicDownloadDisabled = body.DisablePublicAccess
	return res
}

func (r *mqlAlicloudRdsInstance) highFrequencyBackupRetentionDays() (int64, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return 0, err
	}
	return rdsOptionalInt(&r.HighFrequencyBackupRetentionDays, p.highFrequencyBackupRetentionDays)
}

func (r *mqlAlicloudRdsInstance) incrementalBackupRetentionDays() (int64, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return 0, err
	}
	return rdsOptionalInt(&r.IncrementalBackupRetentionDays, p.incrementalBackupRetentionDays)
}

func (r *mqlAlicloudRdsInstance) backupPublicDownloadDisabled() (bool, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return false, err
	}
	return rdsOptionalBool(&r.BackupPublicDownloadDisabled, p.publicDownloadDisabled)
}

// fetchBackupPolicy loads the instance's backup policy with one
// DescribeBackupPolicy call shared by every backup field. A failed call is
// returned as a classified error and not cached, so an unreadable policy never
// reads as "backups off".
func (r *mqlAlicloudRdsInstance) fetchBackupPolicy() (*rdsBackupPolicy, error) {
	r.backupLock.Lock()
	defer r.backupLock.Unlock()
	if r.backupPolicy != nil {
		return r.backupPolicy, nil
	}

	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RdsClient(r.region)
	if err != nil {
		return nil, err
	}
	resp, err := client.DescribeBackupPolicy(&rdsclient.DescribeBackupPolicyRequest{
		DBInstanceId: new(r.instanceId),
	})
	if err != nil {
		return nil, classifyAlicloudError(err, "rds:DescribeBackupPolicy")
	}
	var body *rdsclient.DescribeBackupPolicyResponseBody
	if resp != nil {
		body = resp.Body
	}
	r.backupPolicy = rdsBackupPolicyFrom(body)
	return r.backupPolicy, nil
}

// rdsCrossBackupPolicy is the cross-region backup setting of one RDS instance,
// decoded from DescribeInstanceCrossBackupPolicy. A nil pointer means the
// instance did not report the setting, which the fields surface as null.
type rdsCrossBackupPolicy struct {
	enabled       *bool
	logEnabled    *bool
	region        *string
	retentionDays *int64
	enabledAt     *time.Time
}

// rdsCrossBackupPolicyFrom decodes a DescribeInstanceCrossBackupPolicy
// response. BackupEnabled and LogBackupEnabled are Enable or Disable.
func rdsCrossBackupPolicyFrom(body *rdsclient.DescribeInstanceCrossBackupPolicyResponseBody) *rdsCrossBackupPolicy {
	res := &rdsCrossBackupPolicy{}
	if body == nil {
		return res
	}
	res.enabled = rdsTwoState(body.BackupEnabled)
	res.logEnabled = rdsTwoState(body.LogBackupEnabled)
	res.region = rdsOptionalString(body.CrossBackupRegion)
	res.retentionDays = rdsInt32(body.Retention)
	res.enabledAt = rdsParseTime(body.BackupEnabledTime)
	return res
}

// fetchCrossBackupPolicy loads the instance's cross-region backup setting with
// one DescribeInstanceCrossBackupPolicy call shared by every cross-region
// backup field. A failed call is returned as a classified error and not
// cached, so an unreadable setting never reads as "no cross-region backup".
func (r *mqlAlicloudRdsInstance) fetchCrossBackupPolicy() (*rdsCrossBackupPolicy, error) {
	r.crossBackupLock.Lock()
	defer r.crossBackupLock.Unlock()
	if r.crossBackupPolicy != nil {
		return r.crossBackupPolicy, nil
	}

	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RdsClient(r.region)
	if err != nil {
		return nil, err
	}
	resp, err := client.DescribeInstanceCrossBackupPolicy(&rdsclient.DescribeInstanceCrossBackupPolicyRequest{
		DBInstanceId: new(r.instanceId),
		RegionId:     new(r.region),
	})
	if err != nil {
		return nil, classifyAlicloudError(err, "rds:DescribeInstanceCrossBackupPolicy")
	}
	var body *rdsclient.DescribeInstanceCrossBackupPolicyResponseBody
	if resp != nil {
		body = resp.Body
	}
	r.crossBackupPolicy = rdsCrossBackupPolicyFrom(body)
	return r.crossBackupPolicy, nil
}

func (r *mqlAlicloudRdsInstance) crossRegionBackupEnabled() (bool, error) {
	p, err := r.fetchCrossBackupPolicy()
	if err != nil {
		return false, err
	}
	return rdsOptionalBool(&r.CrossRegionBackupEnabled, p.enabled)
}

func (r *mqlAlicloudRdsInstance) crossRegionLogBackupEnabled() (bool, error) {
	p, err := r.fetchCrossBackupPolicy()
	if err != nil {
		return false, err
	}
	return rdsOptionalBool(&r.CrossRegionLogBackupEnabled, p.logEnabled)
}

func (r *mqlAlicloudRdsInstance) crossRegionBackupRegion() (string, error) {
	p, err := r.fetchCrossBackupPolicy()
	if err != nil {
		return "", err
	}
	return rdsOptionalStr(&r.CrossRegionBackupRegion, p.region)
}

func (r *mqlAlicloudRdsInstance) crossRegionBackupRetentionDays() (int64, error) {
	p, err := r.fetchCrossBackupPolicy()
	if err != nil {
		return 0, err
	}
	return rdsOptionalInt(&r.CrossRegionBackupRetentionDays, p.retentionDays)
}

func (r *mqlAlicloudRdsInstance) crossRegionBackupEnabledAt() (*time.Time, error) {
	p, err := r.fetchCrossBackupPolicy()
	if err != nil {
		return nil, err
	}
	return p.enabledAt, nil
}

// rdsOptionalStr returns *v, or marks field null when v is nil.
func rdsOptionalStr(field *plugin.TValue[string], v *string) (string, error) {
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *v, nil
}

// rdsOptionalBool returns *v, or marks field null when v is nil.
func rdsOptionalBool(field *plugin.TValue[bool], v *bool) (bool, error) {
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *v, nil
}

// rdsOptionalInt returns *v, or marks field null when v is nil.
func rdsOptionalInt(field *plugin.TValue[int64], v *int64) (int64, error) {
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *v, nil
}

func (r *mqlAlicloudRdsInstance) immutableBackupEnabled() (bool, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return false, err
	}
	return rdsOptionalBool(&r.ImmutableBackupEnabled, p.immutableBackupEnabled)
}

func (r *mqlAlicloudRdsInstance) backupRetentionDays() (int64, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return 0, err
	}
	return rdsOptionalInt(&r.BackupRetentionDays, p.backupRetentionDays)
}

func (r *mqlAlicloudRdsInstance) preferredBackupPeriod() ([]any, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return nil, err
	}
	return stringsToAny(p.preferredBackupPeriod), nil
}

func (r *mqlAlicloudRdsInstance) preferredBackupTime() (string, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return "", err
	}
	return p.preferredBackupTime, nil
}

func (r *mqlAlicloudRdsInstance) logBackupEnabled() (bool, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return false, err
	}
	return rdsOptionalBool(&r.LogBackupEnabled, p.logBackupEnabled)
}

func (r *mqlAlicloudRdsInstance) logBackupRetentionDays() (int64, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return 0, err
	}
	return rdsOptionalInt(&r.LogBackupRetentionDays, p.logBackupRetentionDays)
}

func (r *mqlAlicloudRdsInstance) localLogRetentionHours() (int64, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return 0, err
	}
	return rdsOptionalInt(&r.LocalLogRetentionHours, p.localLogRetentionHours)
}

func (r *mqlAlicloudRdsInstance) highSpaceUsageProtection() (bool, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return false, err
	}
	return rdsOptionalBool(&r.HighSpaceUsageProtection, p.highSpaceUsageProtection)
}

func (r *mqlAlicloudRdsInstance) pitrEnabled() (bool, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return false, err
	}
	return rdsOptionalBool(&r.PitrEnabled, p.pitrEnabled)
}

func (r *mqlAlicloudRdsInstance) pitrRetentionDays() (int64, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return 0, err
	}
	return rdsOptionalInt(&r.PitrRetentionDays, p.pitrRetentionDays)
}

func (r *mqlAlicloudRdsInstance) backupMethod() (string, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return "", err
	}
	return p.backupMethod, nil
}

func (r *mqlAlicloudRdsInstance) backupCompressed() (bool, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return false, err
	}
	return rdsOptionalBool(&r.BackupCompressed, p.backupCompressed)
}

func (r *mqlAlicloudRdsInstance) archiveBackupRetentionDays() (int64, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return 0, err
	}
	return rdsOptionalInt(&r.ArchiveBackupRetentionDays, p.archiveBackupRetentionDays)
}

func (r *mqlAlicloudRdsInstance) releasedBackupKeepPolicy() (string, error) {
	p, err := r.fetchBackupPolicy()
	if err != nil {
		return "", err
	}
	return p.releasedBackupKeepPolicy, nil
}

func (r *mqlAlicloudRdsInstance) serverCertificate() (plugin.Resource, error) {
	ssl, err := r.fetchSSL()
	if err != nil {
		return nil, err
	}
	var leaf plugin.Resource
	if ssl != nil {
		leaf, _, err = leafAndChain(r.MqlRuntime, tea.StringValue(ssl.ServerCert))
		if err != nil {
			return nil, err
		}
	}
	if leaf == nil {
		r.ServerCertificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return leaf, nil
}

func (r *mqlAlicloudRdsInstance) clientCaCertificates() ([]any, error) {
	ssl, err := r.fetchSSL()
	if err != nil {
		return nil, err
	}
	if ssl == nil {
		return []any{}, nil
	}
	return certificateList(r.MqlRuntime, tea.StringValue(ssl.ClientCACert))
}

// ---------------------------------------------------------------------------
// alicloud.rds.instance.account
// ---------------------------------------------------------------------------

// rdsAccountsPageSize is the page size of the DescribeAccounts walk, the
// largest the API accepts.
const rdsAccountsPageSize = int32(200)

// rdsAccountsMaxPages bounds the DescribeAccounts walk, so a service that
// keeps answering full pages without a usable total cannot loop forever.
const rdsAccountsMaxPages = 500

type rdsAccountRecord = rdsclient.DescribeAccountsResponseBodyAccountsDBInstanceAccount

// rdsListAccounts walks the pages of DescribeAccounts through fetch, which is
// handed the page number to read. The walk ends on a page that is empty or
// shorter than the page size, or once the pages read cover TotalRecordCount.
// An error ends it and is returned as is, without the pages read so far.
func rdsListAccounts(fetch func(page int32) (*rdsclient.DescribeAccountsResponseBody, error)) ([]*rdsAccountRecord, error) {
	res := []*rdsAccountRecord{}
	for page := int32(1); page <= rdsAccountsMaxPages; page++ {
		body, err := fetch(page)
		if err != nil {
			return nil, err
		}
		if body == nil || body.Accounts == nil {
			break
		}
		items := body.Accounts.DBInstanceAccount
		res = append(res, items...)
		if len(items) < int(rdsAccountsPageSize) {
			break
		}
		if body.TotalRecordCount != nil && int(page)*int(rdsAccountsPageSize) >= int(*body.TotalRecordCount) {
			break
		}
	}
	return res, nil
}

// rdsAccountPrivileged decodes the account type into the privileged
// predicate: Super and Sysadmin are the privileged types, Normal is the
// standard one. Any other value, or none, is nil, so a type nobody recognises
// is not reported as unprivileged.
func rdsAccountPrivileged(accountType *string) *bool {
	if accountType == nil {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(*accountType)) {
	case "super", "sysadmin":
		return new(true)
	case "normal":
		return new(false)
	default:
		return nil
	}
}

// rdsPrivExceeded decodes PrivExceeded, which the API sends as the string 1
// (the account's privileges exceed its type) or 0. Any other value is nil.
func rdsPrivExceeded(v *string) *bool {
	if v == nil {
		return nil
	}
	switch strings.TrimSpace(*v) {
	case "1":
		return new(true)
	case "0":
		return new(false)
	default:
		return nil
	}
}

// rdsAccountDatabasePrivileges flattens the per-database grants of an account
// into dicts with the keys database, privilege and privilegeDetail. Entries
// that name no database are dropped.
func rdsAccountDatabasePrivileges(acct *rdsAccountRecord) []any {
	res := []any{}
	if acct == nil || acct.DatabasePrivileges == nil {
		return res
	}
	for _, p := range acct.DatabasePrivileges.DatabasePrivilege {
		if p == nil || tea.StringValue(p.DBName) == "" {
			continue
		}
		res = append(res, map[string]any{
			"database":        tea.StringValue(p.DBName),
			"privilege":       tea.StringValue(p.AccountPrivilege),
			"privilegeDetail": tea.StringValue(p.AccountPrivilegeDetail),
		})
	}
	return res
}

// rdsAccountID keys an account on its instance.
func rdsAccountID(instanceID, name string) string {
	return instanceID + "/account/" + name
}

// rdsAccountArgs maps one DescribeAccounts record onto the fields of
// alicloud.rds.instance.account. Only the fields named here are read.
func rdsAccountArgs(instanceID string, acct *rdsAccountRecord) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":               llx.StringData(rdsAccountID(instanceID, tea.StringValue(acct.AccountName))),
		"name":               llx.StringDataPtr(acct.AccountName),
		"type":               llx.StringDataPtr(acct.AccountType),
		"privileged":         llx.BoolDataPtr(rdsAccountPrivileged(acct.AccountType)),
		"status":             llx.StringDataPtr(acct.AccountStatus),
		"description":        llx.StringDataPtr(acct.AccountDescription),
		"privilegesExceeded": llx.BoolDataPtr(rdsPrivExceeded(acct.PrivExceeded)),
		"databasePrivileges": llx.ArrayData(rdsAccountDatabasePrivileges(acct), types.Dict),
	}
}

// accounts lists the database accounts of the instance through
// DescribeAccounts. A failed call is returned as a classified error, so an
// instance whose accounts could not be read never reports an empty list.
func (r *mqlAlicloudRdsInstance) accounts() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RdsClient(r.region)
	if err != nil {
		return nil, err
	}
	accounts, err := rdsListAccounts(func(page int32) (*rdsclient.DescribeAccountsResponseBody, error) {
		resp, err := client.DescribeAccounts(&rdsclient.DescribeAccountsRequest{
			DBInstanceId: new(r.instanceId),
			PageNumber:   new(page),
			PageSize:     new(rdsAccountsPageSize),
		})
		if err != nil || resp == nil {
			return nil, err
		}
		return resp.Body, nil
	})
	if err != nil {
		return nil, classifyAlicloudError(err, "rds:DescribeAccounts")
	}

	res := make([]any, 0, len(accounts))
	for _, acct := range accounts {
		if acct == nil || tea.StringValue(acct.AccountName) == "" {
			continue
		}
		resource, err := CreateResource(r.MqlRuntime, "alicloud.rds.instance.account", rdsAccountArgs(r.instanceId, acct))
		if err != nil {
			return nil, err
		}
		res = append(res, resource)
	}
	return res, nil
}

// ---------------------------------------------------------------------------
// cloud disk encryption
// ---------------------------------------------------------------------------

// rdsStorageEncryption is the cloud disk encryption state of one RDS instance,
// decoded from DescribeDBInstanceEncryptionKey. reported is false when the API
// answered without a body, which the fields surface as null.
type rdsStorageEncryption struct {
	reported bool
	keyID    string
}

// rdsStorageEncryptionFrom decodes a DescribeDBInstanceEncryptionKey response.
// The response can carry a key list whose entries say what each key is used
// for; when it does, only an entry used for DiskEncryption counts, so a key
// that serves Transparent Data Encryption is not read as the disk key. A
// response without such a list is read from its top-level EncryptionKey.
func rdsStorageEncryptionFrom(body *rdsclient.DescribeDBInstanceEncryptionKeyResponseBody) *rdsStorageEncryption {
	res := &rdsStorageEncryption{}
	if body == nil {
		return res
	}
	res.reported = true

	labelled := false
	for _, k := range body.EncryptionKeyList {
		if k == nil || tea.StringValue(k.UsedBy) == "" {
			continue
		}
		labelled = true
		if strings.EqualFold(strings.TrimSpace(*k.UsedBy), "DiskEncryption") && tea.StringValue(k.EncryptionKey) != "" {
			res.keyID = strings.TrimSpace(*k.EncryptionKey)
			return res
		}
	}
	if !labelled {
		res.keyID = strings.TrimSpace(tea.StringValue(body.EncryptionKey))
	}
	return res
}

// encrypted is the storageEncrypted predicate: nil when the API reported
// nothing, otherwise whether a disk encryption key is named. It does not
// depend on the key being readable, so a service-managed key keeps it true.
func (e *rdsStorageEncryption) encrypted() *bool {
	if e == nil || !e.reported {
		return nil
	}
	return new(e.keyID != "")
}

// fetchStorageEncryption loads the instance's cloud disk encryption state with
// one DescribeDBInstanceEncryptionKey call shared by storageEncrypted and
// storageEncryptionKey. A failed call is returned as a classified error and
// not cached, so an unreadable state never reads as "not encrypted".
func (r *mqlAlicloudRdsInstance) fetchStorageEncryption() (*rdsStorageEncryption, error) {
	r.storageEncryptionLock.Lock()
	defer r.storageEncryptionLock.Unlock()
	if r.storageEncryption != nil {
		return r.storageEncryption, nil
	}

	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RdsClient(r.region)
	if err != nil {
		return nil, err
	}
	resp, err := client.DescribeDBInstanceEncryptionKey(&rdsclient.DescribeDBInstanceEncryptionKeyRequest{
		DBInstanceId: new(r.instanceId),
		RegionId:     new(r.region),
	})
	if err != nil {
		return nil, classifyAlicloudError(err, "rds:DescribeDBInstanceEncryptionKey")
	}
	var body *rdsclient.DescribeDBInstanceEncryptionKeyResponseBody
	if resp != nil {
		body = resp.Body
	}
	r.storageEncryption = rdsStorageEncryptionFrom(body)
	return r.storageEncryption, nil
}

func (r *mqlAlicloudRdsInstance) storageEncrypted() (bool, error) {
	enc, err := r.fetchStorageEncryption()
	if err != nil {
		return false, err
	}
	return rdsOptionalBool(&r.StorageEncrypted, enc.encrypted())
}

// storageEncryptionKey resolves the KMS key that encrypts the instance's
// cloud disks. It is null when the disks are not encrypted, and when KMS does
// not find the key as a key of the account (a service-managed key);
// storageEncrypted stays true for that one. A refused lookup is an error.
func (r *mqlAlicloudRdsInstance) storageEncryptionKey() (*mqlAlicloudKmsKey, error) {
	enc, err := r.fetchStorageEncryption()
	if err != nil {
		return nil, err
	}
	if enc.keyID == "" {
		r.StorageEncryptionKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	key, err := resolveKmsKey(r.MqlRuntime, r.cacheRegion, enc.keyID)
	if refused := rdsKmsKeyLookupRefused(err); refused != nil {
		return nil, refused
	}
	if err != nil || key == nil {
		r.StorageEncryptionKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return key, nil
}

// rdsKmsKeyLookupRefused returns the classified error when KMS refused or
// could not serve the key lookup (no credential, no permission, throttled,
// unavailable). It returns nil for every other outcome, among them a key
// that KMS does not find, which the caller reports as null.
func rdsKmsKeyLookupRefused(err error) error {
	if err == nil {
		return nil
	}
	classified := classifyAlicloudError(err, "kms:DescribeKey")
	if llx.KindOf(classified) == llx.ErrorKind_ERROR_KIND_UNSPECIFIED {
		return nil
	}
	return classified
}
