// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// storageRoutes adds the S3 routes to cloudRoutes. GRA11 and SBG5 are
// compute regions without object storage and answer 400.
// Synthetic: from https://eu.api.ovh.com/1.0/cloud.json
// (cloud.StorageContainerList, cloud.StorageContainer,
// cloud.storage.LifecycleRule); no target showed this.
func storageRoutes() map[string]apiRoute {
	r := cloudRoutes()
	p := "/cloud/project/" + testProject
	r[p+"/region/GRA11/storage"] = status(400, `{"class":"Client::BadRequest","message":"Object storage is not available in region GRA11"}`)
	r[p+"/region/SBG5/storage"] = status(400, `{"class":"Client::BadRequest","message":"Object storage is not available in region SBG5"}`)
	r[p+"/region/GRA/storage"] = ok(`[
		{"name":"logs","region":"GRA","virtualHost":"logs.s3.gra.io.cloud.ovh.net","objectsCount":5,"objectsSize":1000,
		 "ownerId":101,"arn":"arn:aws:s3:::logs","createdAt":"2024-01-01T00:00:00Z","objects":[]},
		{"name":"scratch","region":"GRA","virtualHost":"scratch.s3.gra.io.cloud.ovh.net","objectsCount":0,"objectsSize":0,
		 "ownerId":999,"createdAt":"2024-01-02T00:00:00Z"}]`)
	r[p+"/region/GRA/storage/logs"] = ok(`{"name":"logs","region":"GRA",
		"encryption":{"sseAlgorithm":"AES256"},
		"versioning":{"status":"enabled"},
		"objectLock":{"status":"enabled","rule":{"mode":"compliance","period":"P30D"}},
		"replication":{"rules":[{"id":"rep-1","status":"enabled","priority":1,"deleteMarkerReplication":"disabled",
			"destination":{"name":"logs-copy","region":"SBG","storageClass":"STANDARD"},"filter":{"prefix":"app/"}}]},
		"lifecycle":{"rules":[
			{"id":"expire-tmp","status":"enabled","filter":{"prefix":"tmp/"},"expiration":{"days":30}},
			{"id":"archive","status":"disabled","transitions":[{"days":90,"storageClass":"STANDARD_IA"}],
			 "abortIncompleteMultipartUpload":{"daysAfterInitiation":7}}]},
		"tags":{"owner":"platform"}}`)
	r[p+"/region/GRA/storage/scratch"] = ok(`{"name":"scratch","region":"GRA","encryption":{"sseAlgorithm":"plaintext"},
		"versioning":null,"objectLock":null,"replication":null,"lifecycle":null,"tags":null}`)
	return r
}

func TestBucketsSkipRegionsWithoutObjectStorage(t *testing.T) {
	runtime, api := newTestRuntime(t, storageRoutes())
	buckets := newProject(t, runtime).GetBuckets()
	require.NoError(t, buckets.Error)
	require.Len(t, buckets.Data, 2)
	assert.Equal(t, 1, api.hitCount("/cloud/project/"+testProject+"/region/GRA11/storage"))

	logs := buckets.Data[0].(*mqlOvhcloudCloudProjectBucket)
	assert.Equal(t, "logs", logs.Name.Data)
	assert.Equal(t, int64(5), logs.ObjectCount.Data)
}

// Synthetic: the refusals and failures of a region's storage list; no target
// showed this.
func TestBucketsRefusedAndFailedRegions(t *testing.T) {
	path := func(region string) string {
		return "/cloud/project/" + testProject + "/region/" + region + "/storage"
	}
	forbidden := status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)

	t.Run("one region refuses, another answers", func(t *testing.T) {
		routes := storageRoutes()
		routes[path("SBG5")] = forbidden
		runtime, _ := newTestRuntime(t, routes)
		buckets := newProject(t, runtime).GetBuckets()
		require.NoError(t, buckets.Error)
		assert.Len(t, buckets.Data, 2)
	})

	t.Run("the only region with object storage refuses", func(t *testing.T) {
		routes := storageRoutes()
		routes[path("GRA")] = forbidden
		runtime, _ := newTestRuntime(t, routes)
		buckets := newProject(t, runtime).GetBuckets()
		assert.ErrorIs(t, buckets.Error, llx.ErrForbidden, "an empty list would claim there are no containers")
	})

	t.Run("no region offers object storage", func(t *testing.T) {
		routes := storageRoutes()
		routes[path("GRA")] = status(404, `{"class":"Client::NotFound","message":"not found"}`)
		runtime, _ := newTestRuntime(t, routes)
		buckets := newProject(t, runtime).GetBuckets()
		require.NoError(t, buckets.Error)
		assert.Empty(t, buckets.Data)
	})

	t.Run("a failed region fails the list", func(t *testing.T) {
		routes := storageRoutes()
		routes[path("SBG5")] = status(401, `{"class":"Client::Unauthorized","message":"expired"}`)
		runtime, _ := newTestRuntime(t, routes)
		buckets := newProject(t, runtime).GetBuckets()
		assert.ErrorIs(t, buckets.Error, llx.ErrUnauthenticated)
	})
}

func TestStorageDetail(t *testing.T) {
	runtime, api := newTestRuntime(t, storageRoutes())
	buckets := newProject(t, runtime).GetBuckets()
	require.NoError(t, buckets.Error)
	logs := buckets.Data[0].(*mqlOvhcloudCloudProjectBucket)

	enc := logs.GetEncryption()
	require.NoError(t, enc.Error)
	assert.Equal(t, "AES256", enc.Data)
	ver := logs.GetVersioning()
	require.NoError(t, ver.Error)
	assert.Equal(t, "enabled", ver.Data)
	lock := logs.GetObjectLockStatus()
	require.NoError(t, lock.Error)
	assert.Equal(t, "enabled", lock.Data)
	rule := logs.GetObjectLockRule()
	require.NoError(t, rule.Error)
	assert.Equal(t, map[string]any{"mode": "compliance", "period": "P30D"}, rule.Data)
	rep := logs.GetReplicationRules()
	require.NoError(t, rep.Error)
	require.Len(t, rep.Data, 1)
	assert.Equal(t, "rep-1", rep.Data[0].(map[string]any)["id"])
	life := logs.GetLifecycleRules()
	require.NoError(t, life.Error)
	require.Len(t, life.Data, 2)
	assert.Equal(t, map[string]any{
		"id": "expire-tmp", "status": "enabled",
		"filter": map[string]any{"prefix": "tmp/"}, "expiration": map[string]any{"days": float64(30)},
	}, life.Data[0])
	assert.Equal(t, "disabled", life.Data[1].(map[string]any)["status"])
	tags := logs.GetTags()
	require.NoError(t, tags.Error)
	assert.Equal(t, map[string]any{"owner": "platform"}, tags.Data)

	// Seven fields, one detail read.
	assert.Equal(t, 1, api.hitCount("/cloud/project/"+testProject+"/region/GRA/storage/logs"))
}

func TestStorageDetailAbsentSettingsAreNull(t *testing.T) {
	runtime, _ := newTestRuntime(t, storageRoutes())
	buckets := newProject(t, runtime).GetBuckets()
	require.NoError(t, buckets.Error)
	scratch := buckets.Data[1].(*mqlOvhcloudCloudProjectBucket)

	enc := scratch.GetEncryption()
	require.NoError(t, enc.Error)
	assert.Equal(t, "plaintext", enc.Data)

	ver := scratch.GetVersioning()
	require.NoError(t, ver.Error)
	assert.True(t, scratch.Versioning.IsNull())
	lock := scratch.GetObjectLockRule()
	require.NoError(t, lock.Error)
	assert.True(t, scratch.ObjectLockRule.IsNull())
	rep := scratch.GetReplicationRules()
	require.NoError(t, rep.Error)
	assert.Empty(t, rep.Data)
	life := scratch.GetLifecycleRules()
	require.NoError(t, life.Error)
	assert.Empty(t, life.Data)
	assert.False(t, scratch.LifecycleRules.IsNull(), "no lifecycle configuration is no rules, as for replication")
}

func TestStorageOwner(t *testing.T) {
	runtime, _ := newTestRuntime(t, storageRoutes())
	buckets := newProject(t, runtime).GetBuckets()
	require.NoError(t, buckets.Error)

	owner := buckets.Data[0].(*mqlOvhcloudCloudProjectBucket).GetOwner()
	require.NoError(t, owner.Error)
	require.NotNil(t, owner.Data)
	assert.Equal(t, "user-AbCd", owner.Data.Username.Data)

	// An owner id no listed user has (a deleted user) reads as null.
	scratch := buckets.Data[1].(*mqlOvhcloudCloudProjectBucket)
	gone := scratch.GetOwner()
	require.NoError(t, gone.Error)
	assert.Nil(t, gone.Data)
	assert.True(t, scratch.Owner.IsNull())
}

func TestForEachConcurrentKeepsOrderAndBound(t *testing.T) {
	// Synthetic: per-region reads finish out of order; no target showed this.
	items := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"}
	var mu sync.Mutex
	inFlight, peak := 0, 0
	out := forEachConcurrent(items, 3, func(s string) (string, error) {
		mu.Lock()
		inFlight++
		if inFlight > peak {
			peak = inFlight
		}
		mu.Unlock()
		time.Sleep(time.Duration(len(items)-strings.Index("abcdefghij", s)) * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		if s == "c" {
			return "", errors.New("region down")
		}
		return strings.ToUpper(s), nil
	})
	require.Len(t, out, len(items))
	for i, s := range items {
		if s == "c" {
			assert.Error(t, out[i].err)
			continue
		}
		assert.Equal(t, strings.ToUpper(s), out[i].value)
	}
	assert.LessOrEqual(t, peak, 3)
}
