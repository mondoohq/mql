// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	polardb "github.com/alibabacloud-go/polardb-20170801/v10/client"
	tea "github.com/alibabacloud-go/tea/tea"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPolardbWhitelistEntries(t *testing.T) {
	// Synthetic: shaped after the SDK's documented example; no live cluster
	// with a project whitelist was available.
	body := &polardb.DescribeDBClusterAccessWhitelistResponseBody{
		Items: &polardb.DescribeDBClusterAccessWhitelistResponseBodyItems{
			DBClusterIPArray: []*polardb.DescribeDBClusterAccessWhitelistResponseBodyItemsDBClusterIPArray{
				{SecurityIps: tea.String("10.0.0.0/8, 192.168.1.1")},
				nil,
				{SecurityIps: nil},
			},
		},
		ProjectItems: &polardb.DescribeDBClusterAccessWhitelistResponseBodyProjectItems{
			DBClusterProjectIPArray: []*polardb.DescribeDBClusterAccessWhitelistResponseBodyProjectItemsDBClusterProjectIPArray{
				{ProjectId: tea.String("proj-a"), SecurityIps: tea.String("192.168.2.0/24")},
				{ProjectId: tea.String("proj-b"), SecurityIps: tea.String("0.0.0.0/0,")},
			},
		},
	}
	cluster, project := polardbWhitelistEntries(body)
	assert.Equal(t, []any{"10.0.0.0/8", "192.168.1.1"}, cluster)
	assert.Equal(t, []any{"192.168.2.0/24", "0.0.0.0/0"}, project)

	// Synthetic: a response without project whitelists.
	cluster, project = polardbWhitelistEntries(&polardb.DescribeDBClusterAccessWhitelistResponseBody{})
	assert.Empty(t, cluster)
	assert.Empty(t, project)

	cluster, project = polardbWhitelistEntries(nil)
	assert.Empty(t, cluster)
	assert.Empty(t, project)
}

// TestPolardbOnOff covers the two spellings DescribeDBClusterTDE uses for its
// settings. An omitted or unrecognised value stays nil, because each setting is
// returned for some engines only.
func TestPolardbOnOff(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value *string
		want  *bool
	}{
		// Synthetic: spellings from the DescribeDBClusterTDE API reference.
		{"AutomaticRotation on", new("Enabled"), new(true)},
		{"AutomaticRotation off", new("Disabled"), new(false)},
		{"EncryptNewTables on", new("ON"), new(true)},
		{"EncryptNewTables off", new("OFF"), new(false)},
		{"lowercase and space", new(" on "), new(true)},
		{"nil is unknown", nil, nil},
		{"empty is unknown", new(""), nil},
		{"unrecognised is unknown", new("Pending"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, polardbOnOff(tc.value))
		})
	}
}

// TestPolardbTDEDecode decodes DescribeDBClusterTDE responses through the SDK's
// JSON tags and reads them the way the TDE accessors do.
func TestPolardbTDEDecode(t *testing.T) {
	decode := func(t *testing.T, raw string) *polardb.DescribeDBClusterTDEResponseBody {
		var body polardb.DescribeDBClusterTDEResponseBody
		require.NoError(t, json.Unmarshal([]byte(raw), &body))
		return &body
	}

	t.Run("MySQL-compatible cluster with a key in another region", func(t *testing.T) {
		// Synthetic: shape from the DescribeDBClusterTDE API reference; no live
		// cluster was available.
		body := decode(t, `{"DBClusterId":"pc-bp1x","TDEStatus":"Enabled",
			"EncryptionKey":"2a4f4ac2-1111-2222-3333-444455556666","EncryptionKeyStatus":"Enabled",
			"TDERegion":"cn-beijing","EncryptNewTables":"ON"}`)
		region, key := polardbTDEKeyLocation(body, "cn-hangzhou")
		assert.Equal(t, "cn-beijing", region)
		assert.Equal(t, "2a4f4ac2-1111-2222-3333-444455556666", key)
		assert.Equal(t, new(true), polardbOnOff(body.EncryptNewTables))
		assert.Nil(t, polardbOnOff(body.AutomaticRotation))
	})

	t.Run("PostgreSQL-compatible cluster without TDERegion uses the cluster region", func(t *testing.T) {
		// Synthetic: PostgreSQL-compatible clusters report AutomaticRotation
		// and RotationInterval instead of EncryptNewTables.
		body := decode(t, `{"TDEStatus":"Enabled","EncryptionKey":"key-1",
			"AutomaticRotation":"Disabled","RotationInterval":"0s"}`)
		region, key := polardbTDEKeyLocation(body, "cn-hangzhou")
		assert.Equal(t, "cn-hangzhou", region)
		assert.Equal(t, "key-1", key)
		assert.Equal(t, new(false), polardbOnOff(body.AutomaticRotation))
		assert.Nil(t, polardbOnOff(body.EncryptNewTables))
	})

	t.Run("TDE disabled reports no key", func(t *testing.T) {
		// Synthetic: a stale EncryptionKey must not be resolved while TDE is off.
		body := decode(t, `{"TDEStatus":"Disabled","EncryptionKey":"key-1"}`)
		_, key := polardbTDEKeyLocation(body, "cn-hangzhou")
		assert.Empty(t, key)
	})

	t.Run("TDE enabled with no key reported", func(t *testing.T) {
		// Synthetic: no EncryptionKey in the response, and no response at all.
		body := decode(t, `{"TDEStatus":"Enabled"}`)
		_, key := polardbTDEKeyLocation(body, "cn-hangzhou")
		assert.Empty(t, key)
		_, key = polardbTDEKeyLocation(nil, "cn-hangzhou")
		assert.Empty(t, key)
	})
}
