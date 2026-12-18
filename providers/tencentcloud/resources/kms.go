// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"
	"sync"
	"time"

	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	kms "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/kms/v20190118"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
)

// kmsPageSize is the documented maximum Limit of ListKeyDetail.
const kmsPageSize = 200

func fetchKmsKeys(c *kms.Client) ([]*kms.KeyMetadata, error) {
	return pageAll(kmsPageSize, func(k *kms.KeyMetadata) string { return strVal(k.KeyId) },
		func(page, size uint64) ([]*kms.KeyMetadata, uint64, error) {
			req := kms.NewListKeyDetailRequest()
			req.Offset, req.Limit = common.Uint64Ptr(offsetPage(page, size)), common.Uint64Ptr(size)
			resp, err := c.ListKeyDetail(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.KeyMetadatas), u64(resp.Response.TotalCount), nil
		})
}

func (r *mqlTencentcloudKms) id() (string, error) {
	return "tencentcloud.kms", nil
}

type mqlTencentcloudKmsInternal struct {
	keyIdx idIndex[*mqlTencentcloudKmsKey]

	// disksByKey groups the CBS disk list by the key that encrypts a disk.
	disksByKey multiIndex[*mqlTencentcloudCbsDisk]

	// bucketsByKey groups the COS buckets by the key of their default
	// encryption. Building it reads the encryption of every bucket; a
	// failure is returned and not kept.
	bucketsLock  sync.Mutex
	bucketsByKey map[string][]any
}

func (r *mqlTencentcloudKms) keys() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.TencentcloudConnection)
	return perRegion(r.MqlRuntime, "kms:ListKeyDetail", func(region string) ([]any, error) {
		client, err := conn.KMS(region)
		if err != nil {
			return nil, err
		}
		keys, err := fetchKmsKeys(client)
		if err != nil {
			return nil, err
		}
		res := make([]any, 0, len(keys))
		for _, k := range keys {
			key, err := CreateResource(r.MqlRuntime, "tencentcloud.kms.key", kmsKeyArgs(region, k))
			if err != nil {
				return nil, err
			}
			res = append(res, key)
		}
		return res, nil
	})
}

// epochTime converts KMS timestamps, which are Unix seconds. Zero is unset.
func epochTime(v *uint64) *time.Time {
	return epochAuto(v)
}

func kmsKeyArgs(region string, k *kms.KeyMetadata) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                 llx.StringData("tencentcloud.kms.key/" + region + "/" + strVal(k.KeyId)),
		"keyId":                llx.StringDataPtr(k.KeyId),
		"alias":                llx.StringDataPtr(k.Alias),
		"description":          llx.StringDataPtr(k.Description),
		"region":               llx.StringData(region),
		"state":                llx.StringDataPtr(k.KeyState),
		"enabled":              llx.BoolData(strVal(k.KeyState) == "Enabled"),
		"usage":                llx.StringDataPtr(k.KeyUsage),
		"origin":               llx.StringDataPtr(k.Origin),
		"owner":                llx.StringDataPtr(k.Owner),
		"keyRotationEnabled":   llx.BoolData(k.KeyRotationEnabled != nil && *k.KeyRotationEnabled),
		"rotateDays":           llx.IntData(u64Val(k.RotateDays)),
		"lastRotatedAt":        llx.TimeDataPtr(epochTime(k.LastRotateTime)),
		"nextRotationAt":       llx.TimeDataPtr(epochTime(k.NextRotateTime)),
		"createdAt":            llx.TimeDataPtr(epochTime(k.CreateTime)),
		"deletionScheduledAt":  llx.TimeDataPtr(epochTime(k.DeletionDate)),
		"keyMaterialExpiresAt": llx.TimeDataPtr(epochTime(k.ValidTo)),
	}
}

// kmsKeyByID resolves a key ID through the cached key list. It returns nil
// for an empty ID and for a key outside the regions in scope.
func kmsKeyByID(runtime *plugin.Runtime, keyID string) (*mqlTencentcloudKmsKey, error) {
	if keyID == "" {
		return nil, nil
	}
	res, err := CreateResource(runtime, "tencentcloud.kms", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	root := res.(*mqlTencentcloudKms)
	idx, err := root.keyIdx.get(root.GetKeys(), func(k *mqlTencentcloudKmsKey) string { return k.KeyId.Data })
	if err != nil {
		return nil, err
	}
	return idx[keyID], nil
}

// kmsKeyField resolves a key reference and sets the field null when there is
// none.
func kmsKeyField(runtime *plugin.Runtime, keyID string, field *plugin.TValue[*mqlTencentcloudKmsKey]) (*mqlTencentcloudKmsKey, error) {
	key, err := kmsKeyByID(runtime, keyID)
	if err != nil {
		return nil, err
	}
	if key == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return key, nil
}

func kmsRoot(runtime *plugin.Runtime) (*mqlTencentcloudKms, error) {
	res, err := CreateResource(runtime, "tencentcloud.kms", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlTencentcloudKms), nil
}

// disks lists the CBS disks the key encrypts, through the cached disk list.
func (r *mqlTencentcloudKmsKey) disks() ([]any, error) {
	root, err := kmsRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	cbs, err := cbsRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return root.disksByKey.lookup(cbs.GetDisks(), func(d *mqlTencentcloudCbsDisk) []string {
		return []string{d.cacheKmsKeyID}
	}, r.KeyId.Data)
}

// buckets lists the COS buckets whose default encryption uses the key.
func (r *mqlTencentcloudKmsKey) buckets() ([]any, error) {
	root, err := kmsRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := root.bucketKeyIndex()
	if err != nil {
		return nil, err
	}
	if b, ok := idx[r.KeyId.Data]; ok {
		return slices.Clone(b), nil
	}
	return []any{}, nil
}

func (r *mqlTencentcloudKms) bucketKeyIndex() (map[string][]any, error) {
	r.bucketsLock.Lock()
	defer r.bucketsLock.Unlock()
	if r.bucketsByKey != nil {
		return r.bucketsByKey, nil
	}
	created, err := CreateResource(r.MqlRuntime, "tencentcloud.cos", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	buckets := created.(*mqlTencentcloudCos).GetBuckets()
	if buckets.Error != nil {
		return nil, buckets.Error
	}
	idx := map[string][]any{}
	for _, it := range buckets.Data {
		b := it.(*mqlTencentcloudCosBucket)
		rule, err := b.fetchEncryption()
		if err != nil {
			return nil, err
		}
		if keyID := bucketKmsKeyID(rule); keyID != "" {
			idx[keyID] = append(idx[keyID], b)
		}
	}
	r.bucketsByKey = idx
	return idx, nil
}

// initTencentcloudKmsKey resolves a key by keyId through the cached key list.
func initTencentcloudKmsKey(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.kms.key", args,
		rootList(runtime, "tencentcloud.kms", (*mqlTencentcloudKms).GetKeys),
		selector[*mqlTencentcloudKmsKey]{"keyId", func(k *mqlTencentcloudKmsKey) any { return k.KeyId.Data }},
	)
}
