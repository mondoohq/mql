// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/nutanix/connection"
	"go.mondoo.com/mql/types"
)

func TestParseCLIDiscover(t *testing.T) {
	tests := []struct {
		name  string
		flags map[string]*llx.Primitive
		want  []string
	}{
		{
			name: "discover flag sets the targets",
			flags: map[string]*llx.Primitive{
				"endpoint": llx.StringPrimitive("pc.example.com"),
				"discover": llx.ArrayPrimitive([]*llx.Primitive{
					llx.StringPrimitive(connection.DiscoveryClusters),
					llx.StringPrimitive(connection.DiscoveryNodes),
				}, types.String),
			},
			want: []string{connection.DiscoveryClusters, connection.DiscoveryNodes},
		},
		{
			name: "no discover flag defaults to auto",
			flags: map[string]*llx.Primitive{
				"endpoint": llx.StringPrimitive("pc.example.com"),
			},
			want: []string{connection.DiscoveryAuto},
		},
		{
			name: "empty discover flag defaults to auto",
			flags: map[string]*llx.Primitive{
				"endpoint": llx.StringPrimitive("pc.example.com"),
				"discover": llx.ArrayPrimitive([]*llx.Primitive{}, types.String),
			},
			want: []string{connection.DiscoveryAuto},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Init().ParseCLI(&plugin.ParseCLIReq{Connector: "nutanix", Flags: tc.flags})
			require.NoError(t, err)
			require.Len(t, res.Asset.Connections, 1)
			conf := res.Asset.Connections[0]
			require.NotNil(t, conf.Discover)
			assert.Equal(t, tc.want, conf.Discover.Targets)
			assert.Equal(t, "pc.example.com", conf.Host)
		})
	}
}
