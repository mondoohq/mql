// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"strings"

	kmsclient "github.com/alibabacloud-go/kms-20160120/v4/client"
	tea "github.com/alibabacloud-go/tea/tea"
	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
	"go.mondoo.com/mql/types"
)

// kmsInstancePageSize is the page size used for ListKmsInstances.
const kmsInstancePageSize = 50

// mqlAlicloudKmsInstanceInternal keeps the network ids and the CA chain of the
// instance for the vpc, vswitches and caCertificates fields.
type mqlAlicloudKmsInstanceInternal struct {
	cacheVpcID      string
	cacheVswitchIDs []string
	cacheCaChain    string
}

func (r *mqlAlicloudKmsInstance) id() (string, error) {
	return r.RegionId.Data + "/" + r.InstanceId.Data, nil
}

// kmsOptionalInt parses a count the API returns as a string. A blank or
// non-numeric value yields nil.
func kmsOptionalInt(v *string) *int64 {
	s := strings.TrimSpace(tea.StringValue(v))
	if s == "" {
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

// kmsLogEnabled decodes the Log flag, documented as 1 (enabled) or 0
// (disabled). An absent flag yields nil.
func kmsLogEnabled(v *int64) *bool {
	if v == nil {
		return nil
	}
	enabled := *v == 1
	return &enabled
}

// kmsInstanceArgs builds the alicloud.kms.instance arguments from a
// GetKmsInstance record. The ARN comes from the listing, which is the only
// response that carries it.
func kmsInstanceArgs(region, arn string, k *kmsclient.GetKmsInstanceResponseBodyKmsInstance) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":               llx.StringData(region + "/" + tea.StringValue(k.InstanceId)),
		"regionId":           llx.StringData(region),
		"instanceId":         llx.StringDataPtr(k.InstanceId),
		"arn":                llx.StringData(arn),
		"instanceName":       llx.StringDataPtr(k.InstanceName),
		"status":             llx.StringDataPtr(k.Status),
		"productType":        llx.StringDataPtr(k.ProductType),
		"productVersion":     llx.StringDataPtr(k.ProductVersion),
		"chargeType":         llx.StringDataPtr(k.ChargeType),
		"spec":               llx.IntDataPtr(k.Spec),
		"keyQuota":           llx.IntDataPtr(k.KeyNum),
		"secretQuota":        llx.IntDataPtr(kmsOptionalInt(k.SecretNum)),
		"vpcQuota":           llx.IntDataPtr(k.VpcNum),
		"logEnabled":         llx.BoolDataPtr(kmsLogEnabled(k.Log)),
		"logStorage":         llx.IntDataPtr(k.LogStorage),
		"deletionProtection": llx.BoolDataPtr(k.DeletionProtection),
		"createTime":         llx.TimeDataPtr(parseAlicloudTime(k.CreateTime)),
		"startTime":          llx.TimeDataPtr(parseAlicloudTime(k.StartDate)),
		"expireTime":         llx.TimeDataPtr(parseAlicloudTime(k.EndDate)),
		"zoneIds":            llx.ArrayData(strPtrsToAny(k.ZoneIds), types.String),
	}
}

// instances lists the KMS instances of every scanned region. ListKmsInstances
// returns only ids, so each instance is read with GetKmsInstance. A region
// that is not activated, or that the credentials may not read, is skipped.
func (r *mqlAlicloudKms) instances() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	regions, err := conn.GetRegions()
	if err != nil {
		return nil, err
	}

	res := []any{}
	sweep := newRegionSweep("KMS instance", "kms:ListKmsInstances")
	for _, region := range regions {
		client, err := conn.KmsClient(region)
		if err != nil {
			return nil, err
		}

		page := int32(1)
		for {
			resp, err := client.ListKmsInstances(&kmsclient.ListKmsInstancesRequest{
				PageNumber: new(page),
				PageSize:   tea.Int32(kmsInstancePageSize),
			})
			if err != nil {
				if err := sweep.failed(region, err); err != nil {
					return nil, err
				}
				break
			}
			sweep.answered(region)
			if resp == nil || resp.Body == nil || resp.Body.KmsInstances == nil {
				break
			}
			items := resp.Body.KmsInstances.KmsInstance
			for _, item := range items {
				if item == nil {
					continue
				}
				instanceID := tea.StringValue(item.KmsInstanceId)
				if instanceID == "" {
					continue
				}
				detail, err := client.GetKmsInstance(&kmsclient.GetKmsInstanceRequest{
					KmsInstanceId: new(instanceID),
				})
				if err != nil {
					log.Warn().Err(err).Str("region", region).Str("kmsInstanceId", instanceID).
						Msg("alicloud> could not read KMS instance")
					continue
				}
				if detail == nil || detail.Body == nil || detail.Body.KmsInstance == nil {
					continue
				}
				k := detail.Body.KmsInstance
				if tea.StringValue(k.InstanceId) == "" {
					k.InstanceId = new(instanceID)
				}
				resource, err := CreateResource(r.MqlRuntime, "alicloud.kms.instance", kmsInstanceArgs(region, tea.StringValue(item.KmsInstanceArn), k))
				if err != nil {
					return nil, err
				}
				instance := resource.(*mqlAlicloudKmsInstance)
				instance.cacheVpcID = tea.StringValue(k.VpcId)
				for _, id := range k.VswitchIds {
					if s := tea.StringValue(id); s != "" {
						instance.cacheVswitchIDs = append(instance.cacheVswitchIDs, s)
					}
				}
				instance.cacheCaChain = tea.StringValue(k.CaCertificateChainPem)
				res = append(res, instance)
			}
			if kmsInstancePageDone(len(items), page, resp.Body.TotalCount) {
				break
			}
			page++
		}
	}
	return sweep.result(res, &r.Instances)
}

// kmsInstancePageDone reports whether a ListKmsInstances walk is complete: the
// page came back short or empty, or every instance the total announces has
// been read.
func kmsInstancePageDone(itemCount int, page int32, total *int64) bool {
	if itemCount < kmsInstancePageSize {
		return true
	}
	return total != nil && int64(page)*kmsInstancePageSize >= *total
}

func (r *mqlAlicloudKmsInstance) vpc() (*mqlAlicloudVpcNetwork, error) {
	res, err := resolveVpcNetwork(r.MqlRuntime, r.RegionId.Data, r.cacheVpcID)
	if err != nil {
		return nil, err
	}
	if res == nil {
		r.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return res, nil
}

func (r *mqlAlicloudKmsInstance) vswitches() ([]any, error) {
	res := []any{}
	for _, id := range r.cacheVswitchIDs {
		vsw, err := resolveVpcVswitch(r.MqlRuntime, r.RegionId.Data, id)
		if err != nil {
			return nil, err
		}
		if vsw != nil {
			res = append(res, vsw)
		}
	}
	return res, nil
}

func (r *mqlAlicloudKmsInstance) caCertificates() ([]any, error) {
	return certificateList(r.MqlRuntime, r.cacheCaChain)
}

// kmsInstanceIn finds a KMS instance in alicloud.kms.instances, which is
// fetched once for the scan. Nil when the id is blank or no instance matches.
func kmsInstanceIn(runtime *plugin.Runtime, region, instanceID string) (*mqlAlicloudKmsInstance, error) {
	if instanceID == "" {
		return nil, nil
	}
	kms, err := CreateResource(runtime, "alicloud.kms", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	instances := kms.(*mqlAlicloudKms).GetInstances()
	if instances.Error != nil {
		return nil, instances.Error
	}
	for _, entry := range instances.Data {
		instance, ok := entry.(*mqlAlicloudKmsInstance)
		if ok && instance.InstanceId.Data == instanceID && (region == "" || instance.RegionId.Data == region) {
			return instance, nil
		}
	}
	return nil, nil
}

func (r *mqlAlicloudKmsKey) kmsInstance() (*mqlAlicloudKmsInstance, error) {
	instance, err := kmsInstanceIn(r.MqlRuntime, r.RegionId.Data, r.DkmsInstanceId.Data)
	if err != nil {
		return nil, err
	}
	if instance == nil {
		r.KmsInstance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return instance, nil
}

func (r *mqlAlicloudKmsSecret) kmsInstance() (*mqlAlicloudKmsInstance, error) {
	instance, err := kmsInstanceIn(r.MqlRuntime, r.RegionId.Data, r.DkmsInstanceId.Data)
	if err != nil {
		return nil, err
	}
	if instance == nil {
		r.KmsInstance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return instance, nil
}
