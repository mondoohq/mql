// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"cloud.google.com/go/memcache/apiv1/memcachepb"
	"github.com/stretchr/testify/assert"
)

func TestMemcacheVersionName(t *testing.T) {
	assert.Equal(t, "MEMCACHE_VERSION_UNSPECIFIED", memcacheVersionName(memcachepb.MemcacheVersion_MEMCACHE_VERSION_UNSPECIFIED))
	assert.Equal(t, "MEMCACHE_1_5", memcacheVersionName(memcachepb.MemcacheVersion_MEMCACHE_1_5))
	// Measured: a Memcached 1.6.15 instance, 2026-12-21. The API returned
	// enum value 2, which the SDK does not define.
	assert.Equal(t, "MEMCACHE_1_6_15", memcacheVersionName(memcachepb.MemcacheVersion(2)))
	// Synthetic: a value neither the SDK nor the table knows keeps String().
	assert.Equal(t, "99", memcacheVersionName(memcachepb.MemcacheVersion(99)))
}
