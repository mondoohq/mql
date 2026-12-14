// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	memorydb_types "github.com/aws/aws-sdk-go-v2/service/memorydb/types"
	"github.com/stretchr/testify/assert"
)

func TestMemorydbParameterMap(t *testing.T) {
	// Synthetic: a nameless parameter is dropped, a valueless one maps to "".
	got := memorydbParameterMap([]memorydb_types.Parameter{
		{Name: aws.String("search-enabled"), Value: aws.String("yes")},
		{Name: aws.String("maxmemory-policy"), Value: aws.String("noeviction")},
		{Name: aws.String("notify-keyspace-events"), Value: nil},
		{Name: nil, Value: aws.String("orphan")},
	})
	assert.Equal(t, map[string]any{
		"search-enabled":         "yes",
		"maxmemory-policy":       "noeviction",
		"notify-keyspace-events": "",
	}, got)
}

func TestMemorydbSearchEnabled(t *testing.T) {
	tests := []struct {
		name        string
		params      map[string]any
		wantEnabled bool
		wantOk      bool
	}{
		// Measured: default.memorydb-valkey7.search in us-east-1, 2026-12-08.
		{"yes enables", map[string]any{"search-enabled": "yes"}, true, true},
		// Measured: default.memorydb-valkey7 and default.memorydb-redis7 in us-east-1, 2026-12-08.
		{"no disables", map[string]any{"search-enabled": "no"}, false, true},
		// Synthetic: a family without the parameter is unknown, not disabled.
		{"absent is unknown", map[string]any{"maxmemory-policy": "noeviction"}, false, false},
		// Synthetic: an empty group is unknown.
		{"empty is unknown", map[string]any{}, false, false},
		// Synthetic: a non-string value is unknown.
		{"non-string is unknown", map[string]any{"search-enabled": true}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			enabled, ok := memorydbSearchEnabled(tt.params)
			assert.Equal(t, tt.wantEnabled, enabled)
			assert.Equal(t, tt.wantOk, ok)
		})
	}
}

func TestMemorydbMultiRegionMembers(t *testing.T) {
	// Synthetic: two regional clusters, one Region reported twice, one member without an ARN.
	regions, arns := memorydbMultiRegionMembers([]memorydb_types.RegionalCluster{
		{Region: aws.String("us-east-1"), ARN: aws.String("arn:aws:memorydb:us-east-1:123456789012:cluster/a")},
		{Region: aws.String("eu-west-1"), ARN: aws.String("arn:aws:memorydb:eu-west-1:123456789012:cluster/b")},
		{Region: aws.String("us-east-1"), ARN: nil},
	})
	assert.Equal(t, []any{"us-east-1", "eu-west-1"}, regions)
	assert.Equal(t, []string{
		"arn:aws:memorydb:us-east-1:123456789012:cluster/a",
		"arn:aws:memorydb:eu-west-1:123456789012:cluster/b",
	}, arns)

	// Synthetic: no members reported is an empty Region list, not null.
	regions, arns = memorydbMultiRegionMembers(nil)
	assert.Equal(t, []any{}, regions)
	assert.Empty(t, arns)
}

func TestMemorydbServiceUpdateID(t *testing.T) {
	// Synthetic: the same update on two clusters must not share an id, or the
	// second cluster's status would be reported from the first one's row.
	a := memorydbServiceUpdateID("us-east-1", "memorydb-7-1-sec-patch", "cluster-a")
	b := memorydbServiceUpdateID("us-east-1", "memorydb-7-1-sec-patch", "cluster-b")
	c := memorydbServiceUpdateID("eu-west-1", "memorydb-7-1-sec-patch", "cluster-a")
	assert.NotEqual(t, a, b)
	assert.NotEqual(t, a, c)
}
