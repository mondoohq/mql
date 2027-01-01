// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/ovhcloud/connection"
)

// storageListRecord is one element of GET
// /cloud/project/{serviceName}/region/{regionName}/storage.
type storageListRecord struct {
	Name         string  `json:"name"`
	Region       string  `json:"region"`
	VirtualHost  string  `json:"virtualHost"`
	ObjectsCount int64   `json:"objectsCount"`
	ObjectsSize  int64   `json:"objectsSize"`
	OwnerID      int64   `json:"ownerId"`
	CreatedAt    ovhTime `json:"createdAt"`
}

// storageDetailRecord is GET
// /cloud/project/{serviceName}/region/{regionName}/storage/{name}. The list
// does not carry the encryption, versioning, object lock, replication,
// lifecycle and tags, so they come from here, once per container.
type storageDetailRecord struct {
	Encryption *struct {
		SSEAlgorithm string `json:"sseAlgorithm"`
	} `json:"encryption"`
	Versioning *struct {
		Status string `json:"status"`
	} `json:"versioning"`
	ObjectLock *struct {
		Status string `json:"status"`
		Rule   *struct {
			Mode   string `json:"mode"`
			Period string `json:"period"`
		} `json:"rule"`
	} `json:"objectLock"`
	Replication *struct {
		Rules []any `json:"rules"`
	} `json:"replication"`
	Lifecycle *struct {
		Rules []any `json:"rules"`
	} `json:"lifecycle"`
	Tags map[string]string `json:"tags"`
}

type mqlOvhcloudCloudProjectBucketInternal struct {
	projectID  string
	ownerID    int64
	detailLock sync.Mutex
	detail     *storageDetailRecord
}

// regionFetchConcurrency bounds the parallel per-region reads of a project.
const regionFetchConcurrency = 4

// buckets lists the S3 containers of every region of the project. Each
// region is one call, and most regions offer no object storage, so the
// regions are read in parallel (bounded) and the result keeps region order.
func (r *mqlOvhcloudCloudProject) buckets() ([]any, error) {
	regions := r.GetRegions()
	if regions.Error != nil {
		return nil, regions.Error
	}
	names := make([]string, 0, len(regions.Data))
	for _, x := range regions.Data {
		names = append(names, x.(string))
	}
	perRegion := forEachConcurrent(names, regionFetchConcurrency, func(region string) ([]storageListRecord, error) {
		var recs []storageListRecord
		err := apiGet(r.MqlRuntime, r.basePath()+"/region/"+esc(region)+"/storage", "publicCloudProject:apiovh:region/storage/get", &recs)
		return recs, err
	})

	res := []any{}
	var refusal error
	answered := false
	for i, region := range names {
		if err := perRegion[i].err; err != nil {
			// A region without S3 object storage answers 400 or 404. A
			// refused region is a partial result: keep the other regions'
			// containers (ADR 046 §8). Anything else fails the list, which
			// would otherwise be short without saying so.
			refused := errors.Is(err, llx.ErrForbidden)
			if !refused && !connection.IsBadRequest(err) && !connection.IsNotFound(err) {
				return nil, err
			}
			if refused && refusal == nil {
				refusal = err
			}
			logSkippedPartition("object storage region", r.Id.Data, region, err)
			continue
		}
		answered = true
		for _, rec := range perRegion[i].value {
			if rec.Region == "" {
				rec.Region = region
			}
			s, err := newResource[*mqlOvhcloudCloudProjectBucket](r.MqlRuntime, ResourceOvhcloudCloudProjectBucket, map[string]*llx.RawData{
				"__id":             llx.StringData("storage/" + r.Id.Data + "/" + rec.Region + "/" + rec.Name),
				"name":             llx.StringData(rec.Name),
				"region":           llx.StringData(rec.Region),
				"virtualHost":      llx.StringData(rec.VirtualHost),
				"objectCount":      llx.IntData(rec.ObjectsCount),
				"objectsSizeBytes": llx.IntData(rec.ObjectsSize),
				"createdAt":        rec.CreatedAt.data(),
			})
			if err != nil {
				return nil, err
			}
			s.projectID = r.Id.Data
			s.ownerID = rec.OwnerID
			res = append(res, s)
		}
	}
	if !answered && refusal != nil {
		// No region with object storage could be read, so an empty list would
		// claim that the project has no containers.
		return nil, refusal
	}
	return res, nil
}

// result is one outcome of forEachConcurrent.
type result[T any] struct {
	value T
	err   error
}

// forEachConcurrent calls fn for every item with at most limit calls in
// flight and returns the outcomes in the order of items.
func forEachConcurrent[T any](items []string, limit int, fn func(string) (T, error)) []result[T] {
	out := make([]result[T], len(items))
	var wg sync.WaitGroup
	sem := make(chan struct{}, limit)
	for i := range items {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			out[i].value, out[i].err = fn(items[i])
		}(i)
	}
	wg.Wait()
	return out
}

func (r *mqlOvhcloudCloudProjectBucket) fetchDetail() (*storageDetailRecord, error) {
	r.detailLock.Lock()
	defer r.detailLock.Unlock()
	if r.detail != nil {
		return r.detail, nil
	}
	var rec storageDetailRecord
	path := "/cloud/project/" + esc(r.projectID) + "/region/" + esc(r.Region.Data) + "/storage/" + esc(r.Name.Data)
	if err := apiGet(r.MqlRuntime, path, "publicCloudProject:apiovh:region/storage/get", &rec); err != nil {
		return nil, err
	}
	r.detail = &rec
	return r.detail, nil
}

func (r *mqlOvhcloudCloudProjectBucket) encryption() (string, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.Encryption == nil {
		setNull(&r.Encryption)
		return "", nil
	}
	return d.Encryption.SSEAlgorithm, nil
}

func (r *mqlOvhcloudCloudProjectBucket) versioning() (string, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.Versioning == nil {
		setNull(&r.Versioning)
		return "", nil
	}
	return d.Versioning.Status, nil
}

func (r *mqlOvhcloudCloudProjectBucket) objectLockStatus() (string, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.ObjectLock == nil {
		setNull(&r.ObjectLockStatus)
		return "", nil
	}
	return d.ObjectLock.Status, nil
}

func (r *mqlOvhcloudCloudProjectBucket) objectLockRule() (any, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	if d.ObjectLock == nil || d.ObjectLock.Rule == nil {
		setNull(&r.ObjectLockRule)
		return nil, nil
	}
	return toDict(d.ObjectLock.Rule)
}

func (r *mqlOvhcloudCloudProjectBucket) replicationRules() ([]any, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	if d.Replication == nil {
		return []any{}, nil
	}
	return toDictList(d.Replication.Rules)
}

// lifecycleRules are the rules of the container's lifecycle configuration
// (cloud.storage.LifecycleRule). A container without one has no rules.
func (r *mqlOvhcloudCloudProjectBucket) lifecycleRules() ([]any, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	if d.Lifecycle == nil {
		return []any{}, nil
	}
	return toDictList(d.Lifecycle.Rules)
}

func (r *mqlOvhcloudCloudProjectBucket) tags() (map[string]any, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return strMap(d.Tags), nil
}

func (r *mqlOvhcloudCloudProjectBucket) owner() (*mqlOvhcloudCloudProjectUser, error) {
	p, err := projectByID(r.MqlRuntime, r.projectID)
	if err != nil {
		return nil, err
	}
	users := p.GetUsers()
	if users.Error != nil {
		return nil, users.Error
	}
	for _, x := range users.Data {
		u := x.(*mqlOvhcloudCloudProjectUser)
		if u.Id.Data == r.ownerID {
			return u, nil
		}
	}
	setNull(&r.Owner)
	return nil, nil
}
