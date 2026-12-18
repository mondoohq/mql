// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"

	cloudaudit "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cloudaudit/v20190319"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
	"go.mondoo.com/mql/types"
)

func fetchAuditTracks(c *cloudaudit.Client) ([]*cloudaudit.Tracks, error) {
	return pageAll(camPageSizeDefault, func(t *cloudaudit.Tracks) string { return u64Key(t.TrackId) },
		func(page, size uint64) ([]*cloudaudit.Tracks, uint64, error) {
			req := cloudaudit.NewDescribeAuditTracksRequest()
			req.PageNumber, req.PageSize = common.Uint64Ptr(page), common.Uint64Ptr(size)
			resp, err := c.DescribeAuditTracks(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.Tracks), u64(resp.Response.TotalCount), nil
		})
}

func fetchAuditNames(c *cloudaudit.Client) ([]string, error) {
	resp, err := c.ListAudits(cloudaudit.NewListAuditsRequest())
	if err != nil || resp.Response == nil {
		return nil, err
	}
	res := []string{}
	for _, a := range resp.Response.AuditSummarys {
		if a != nil && strVal(a.AuditName) != "" {
			res = append(res, *a.AuditName)
		}
	}
	return res, nil
}

func fetchAudit(c *cloudaudit.Client, name string) (*cloudaudit.DescribeAuditResponseParams, error) {
	req := cloudaudit.NewDescribeAuditRequest()
	req.AuditName = common.StringPtr(name)
	resp, err := c.DescribeAudit(req)
	if err != nil {
		return nil, err
	}
	return resp.Response, nil
}

func (r *mqlTencentcloudCloudaudit) id() (string, error) {
	return "tencentcloud.cloudaudit", nil
}

func (r *mqlTencentcloudCloudaudit) tracks() ([]any, error) {
	client, err := r.MqlRuntime.Connection.(*connection.TencentcloudConnection).CloudAudit()
	if err != nil {
		return nil, err
	}
	tracks, err := fetchAuditTracks(client)
	if err != nil {
		return nil, classifyError(err, "cloudaudit:DescribeAuditTracks")
	}
	res := make([]any, 0, len(tracks))
	for _, t := range tracks {
		track, err := CreateResource(r.MqlRuntime, "tencentcloud.cloudaudit.track", auditTrackArgs(t))
		if err != nil {
			return nil, err
		}
		res = append(res, track)
	}
	return res, nil
}

func auditTrackArgs(t *cloudaudit.Tracks) map[string]*llx.RawData {
	events := strSlice(t.EventNames)
	args := map[string]*llx.RawData{
		"__id":         llx.StringData("tencentcloud.cloudaudit.track/" + u64Key(t.TrackId)),
		"trackId":      llx.IntData(u64Val(t.TrackId)),
		"name":         llx.StringDataPtr(t.Name),
		"enabled":      llx.BoolData(u64Val(t.Status) == 1),
		"actionType":   llx.StringDataPtr(t.ActionType),
		"resourceType": llx.StringDataPtr(t.ResourceType),
		"eventNames":   llx.ArrayData(events, types.String),
		"logsAllEvents": llx.BoolData(strVal(t.ActionType) == "*" && strVal(t.ResourceType) == "*" &&
			slices.Contains(events, any("*"))),
		"createdAt": llx.TimeDataPtr(parseTencentTime(t.CreateTime)),
	}
	var st cloudaudit.Storage
	if t.Storage != nil {
		st = *t.Storage
	}
	args["storageType"] = llx.StringData(strVal(st.StorageType))
	args["storageRegion"] = llx.StringData(strVal(st.StorageRegion))
	args["storageName"] = llx.StringData(strVal(st.StorageName))
	args["storagePrefix"] = llx.StringData(strVal(st.StoragePrefix))
	args["storageAccountId"] = llx.StringData(strVal(st.StorageAccountId))
	return args
}

type mqlTencentcloudCloudauditAuditInternal struct {
	cacheKmsKeyID  string
	cacheCosBucket string
}

func (r *mqlTencentcloudCloudaudit) audits() ([]any, error) {
	client, err := r.MqlRuntime.Connection.(*connection.TencentcloudConnection).CloudAudit()
	if err != nil {
		return nil, err
	}
	names, err := fetchAuditNames(client)
	if err != nil {
		return nil, classifyError(err, "cloudaudit:ListAudits")
	}
	res := make([]any, 0, len(names))
	for _, name := range names {
		detail, err := fetchAudit(client, name)
		if err != nil {
			return nil, classifyError(err, "cloudaudit:DescribeAudit")
		}
		if detail == nil {
			continue
		}
		created, err := CreateResource(r.MqlRuntime, "tencentcloud.cloudaudit.audit", auditArgs(name, detail))
		if err != nil {
			return nil, err
		}
		audit := created.(*mqlTencentcloudCloudauditAudit)
		audit.cacheCosBucket = strVal(detail.CosBucketName)
		if i64Val(detail.IsEnableKmsEncry) == 1 {
			audit.cacheKmsKeyID = strVal(detail.KeyId)
		}
		res = append(res, audit)
	}
	return res, nil
}

// auditReadWrite names ReadWriteAttribute: 1 read-only, 2 write-only, 3 all.
func auditReadWrite(v *int64) string {
	switch i64Val(v) {
	case 1:
		return "read"
	case 2:
		return "write"
	case 3:
		return "all"
	}
	return ""
}

func auditArgs(name string, d *cloudaudit.DescribeAuditResponseParams) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                 llx.StringData("tencentcloud.cloudaudit.audit/" + name),
		"name":                 llx.StringData(name),
		"enabled":              llx.BoolData(i64Val(d.AuditStatus) == 1),
		"readWriteAttribute":   llx.StringData(auditReadWrite(d.ReadWriteAttribute)),
		"cosRegion":            llx.StringDataPtr(d.CosRegion),
		"logFilePrefix":        llx.StringDataPtr(d.LogFilePrefix),
		"kmsEncryptionEnabled": llx.BoolData(i64Val(d.IsEnableKmsEncry) == 1),
		"kmsRegion":            llx.StringDataPtr(d.KmsRegion),
		"cosBucketName":        llx.StringDataPtr(nonEmpty(d.CosBucketName)),
	}
}

func (r *mqlTencentcloudCloudauditAudit) kmsKey() (*mqlTencentcloudKmsKey, error) {
	return kmsKeyField(r.MqlRuntime, r.cacheKmsKeyID, &r.KmsKey)
}

func (r *mqlTencentcloudCloudauditAudit) cosBucket() (*mqlTencentcloudCosBucket, error) {
	b, err := cosBucketByName(r.MqlRuntime, r.cacheCosBucket)
	if err != nil {
		return nil, err
	}
	if b == nil {
		r.CosBucket.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return b, nil
}

// cosBucket resolves the bucket of a tracking set that delivers to COS; one
// that delivers to CLS or CKafka has none.
func (r *mqlTencentcloudCloudauditTrack) cosBucket() (*mqlTencentcloudCosBucket, error) {
	if r.StorageType.Data != "cos" {
		r.CosBucket.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	b, err := cosBucketByName(r.MqlRuntime, r.StorageName.Data)
	if err != nil {
		return nil, err
	}
	if b == nil {
		r.CosBucket.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return b, nil
}

func i64Val(v *int64) int64 {
	if v == nil {
		return 0
	}
	return *v
}

// initTencentcloudCloudauditTrack resolves a tracking set by trackId or name
// through the cached tracking set list.
func initTencentcloudCloudauditTrack(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.cloudaudit.track", args,
		rootList(runtime, "tencentcloud.cloudaudit", (*mqlTencentcloudCloudaudit).GetTracks),
		selector[*mqlTencentcloudCloudauditTrack]{"trackId", func(t *mqlTencentcloudCloudauditTrack) any { return t.TrackId.Data }},
		selector[*mqlTencentcloudCloudauditTrack]{"name", func(t *mqlTencentcloudCloudauditTrack) any { return t.Name.Data }},
	)
}

// initTencentcloudCloudauditAudit resolves an audit trail by name through the
// cached audit trail list.
func initTencentcloudCloudauditAudit(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.cloudaudit.audit", args,
		rootList(runtime, "tencentcloud.cloudaudit", (*mqlTencentcloudCloudaudit).GetAudits),
		selector[*mqlTencentcloudCloudauditAudit]{"name", func(a *mqlTencentcloudCloudauditAudit) any { return a.Name.Data }},
	)
}
