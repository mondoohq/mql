// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"sync"

	"github.com/linode/linodego"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

type mqlLinodeObjectStorageBucketInternal struct {
	accessLock    sync.Mutex
	accessFetched bool
	cacheAccess   *linodego.ObjectStorageBucketAccessV2
}

// bucketID keys a bucket by region and name: bucket names are unique per
// region, not across the account.
func bucketID(region, label string) string {
	return "linode.objectStorageBucket/" + region + "/" + label
}

func (r *mqlLinode) objectStorageBuckets() ([]any, error) {
	buckets, err := conn(r.MqlRuntime).Client().ListObjectStorageBuckets(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeObjectStorage)
	}
	out := make([]any, 0, len(buckets))
	for i := range buckets {
		b := buckets[i]
		res, err := CreateResource(r.MqlRuntime, "linode.objectStorageBucket", map[string]*llx.RawData{
			"__id":         llx.StringData(bucketID(b.Region, b.Label)),
			"label":        llx.StringData(b.Label),
			"region":       llx.StringData(b.Region),
			"hostname":     llx.StringData(b.Hostname),
			"s3Endpoint":   optString(b.S3Endpoint),
			"endpointType": optString(string(b.EndpointType)),
			"createdAt":    llx.TimeDataPtr(b.Created),
			"objectCount":  llx.IntData(b.Objects),
			"sizeBytes":    llx.IntData(b.Size),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlLinodeObjectStorageBucket) id() (string, error) {
	return bucketID(r.Region.Data, r.Label.Data), nil
}

func (r *mqlLinodeObjectStorageBucket) fetchAccess() (*linodego.ObjectStorageBucketAccessV2, error) {
	r.accessLock.Lock()
	defer r.accessLock.Unlock()
	if r.accessFetched {
		return r.cacheAccess, nil
	}
	// A failed read is not remembered, so a rate limit or an outage does not
	// stick to the bucket for the whole scan.
	a, err := conn(r.MqlRuntime).Client().GetObjectStorageBucketAccessV2(ctx(), r.Region.Data, r.Label.Data)
	if err != nil {
		return nil, classifyError(err, scopeObjectStorage)
	}
	r.accessFetched = true
	r.cacheAccess = a
	return a, nil
}

func (r *mqlLinodeObjectStorageBucket) acl() (string, error) {
	a, err := r.fetchAccess()
	if err != nil {
		return "", err
	}
	return string(a.ACL), nil
}

func (r *mqlLinodeObjectStorageBucket) corsEnabled() (bool, error) {
	a, err := r.fetchAccess()
	if err != nil {
		return false, err
	}
	if a.CorsEnabled == nil {
		r.CorsEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *a.CorsEnabled, nil
}

func (r *mqlLinodeObjectStorageBucket) customCertificate() (bool, error) {
	cert, err := conn(r.MqlRuntime).Client().GetObjectStorageBucketCertV2(ctx(), r.Region.Data, r.Label.Data)
	if err != nil {
		return false, classifyError(err, scopeObjectStorage)
	}
	if cert.SSL == nil {
		r.CustomCertificate.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *cert.SSL, nil
}

type mqlLinodeObjectStorageKeyInternal struct {
	cacheBucketAccess []linodego.ObjectStorageKeyBucketAccess
}

func (r *mqlLinode) objectStorageKeys() ([]any, error) {
	keys, err := conn(r.MqlRuntime).Client().ListObjectStorageKeys(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeObjectStorage)
	}
	out := make([]any, 0, len(keys))
	for i := range keys {
		k := keys[i]
		// AccessKey and SecretKey are never read.
		var access []linodego.ObjectStorageKeyBucketAccess
		if k.BucketAccess != nil {
			access = *k.BucketAccess
		}
		regions := make([]string, 0, len(k.Regions))
		for _, reg := range k.Regions {
			regions = append(regions, reg.ID)
		}
		res, err := CreateResource(r.MqlRuntime, "linode.objectStorageKey", map[string]*llx.RawData{
			"__id":         llx.StringData(fmt.Sprintf("linode.objectStorageKey/%d", k.ID)),
			"id":           llx.IntData(k.ID),
			"label":        llx.StringData(k.Label),
			"limited":      llx.BoolData(k.Limited),
			"bucketAccess": llx.ArrayData(keyBucketAccessDicts(access), types.Dict),
			"regions":      strArrayData(regions),
		})
		if err != nil {
			return nil, err
		}
		m := res.(*mqlLinodeObjectStorageKey)
		m.cacheBucketAccess = access
		out = append(out, m)
	}
	return out, nil
}

func keyBucketAccessDicts(access []linodego.ObjectStorageKeyBucketAccess) []any {
	out := make([]any, 0, len(access))
	for _, a := range access {
		out = append(out, map[string]any{
			"bucketName":  a.BucketName,
			"region":      a.Region,
			"permissions": a.Permissions,
		})
	}
	return out
}

func (r *mqlLinodeObjectStorageKey) id() (string, error) {
	return fmt.Sprintf("linode.objectStorageKey/%d", r.Id.Data), nil
}

func (r *mqlLinodeObjectStorageKey) buckets() ([]any, error) {
	out := []any{}
	if len(r.cacheBucketAccess) == 0 {
		return out, nil
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	byID, err := rt.bucketIndex()
	if err != nil {
		return nil, err
	}
	for _, a := range r.cacheBucketAccess {
		if b, ok := byID[bucketID(a.Region, a.BucketName)]; ok {
			out = append(out, b)
		}
	}
	return out, nil
}
