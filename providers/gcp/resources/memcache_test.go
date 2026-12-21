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
	assert.Equal(t, "MEMCACHE_1_6_15", memcacheVersionName(memcachepb.MemcacheVersion(2)))
	assert.Equal(t, "99", memcacheVersionName(memcachepb.MemcacheVersion(99)))
}
