// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	vpcclient "github.com/alibabacloud-go/vpc-20160428/v7/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewVpnConnectionIpv6AndAdminDecode(t *testing.T) {
	// Synthetic: field names and example values from the
	// DescribeVpnConnections reference; no target showed this.
	body := `{"VpnConnectionId":"vco-1","AdminStatus":"Disabled","AutoRecoverAfter":1791540000000,"TunnelInsideIpVersion":"ipv6","LocalIpv6Subnet":"2001:db8::/64","RemoteIpv6Subnet":"2001:db8:1::/64,2001:db8:2::/64"}`
	var c vpcclient.DescribeVpnConnectionsResponseBodyVpnConnectionsVpnConnection
	require.NoError(t, json.Unmarshal([]byte(body), &c))

	conn, err := newVpnConnection(testTunnelRuntime(), "cn-hangzhou", &c)
	require.NoError(t, err)
	assert.Equal(t, "Disabled", conn.AdminStatus.Data)
	require.NotNil(t, conn.AutoRecoverTime.Data)
	assert.Equal(t, time.UnixMilli(1791540000000).UTC(), *conn.AutoRecoverTime.Data)
	assert.Equal(t, "ipv6", conn.TunnelInsideIpVersion.Data)
	assert.Equal(t, "2001:db8::/64", conn.LocalIpv6Subnet.Data)
	assert.Equal(t, "2001:db8:1::/64,2001:db8:2::/64", conn.RemoteIpv6Subnet.Data)
}

func TestNewVpnConnectionNoAutoRecover(t *testing.T) {
	// Synthetic: AutoRecoverAfter is left out when no recovery is scheduled;
	// it must read null, not 1970. No target showed this.
	var c vpcclient.DescribeVpnConnectionsResponseBodyVpnConnectionsVpnConnection
	require.NoError(t, json.Unmarshal([]byte(`{"VpnConnectionId":"vco-2","AdminStatus":"Enabled"}`), &c))
	conn, err := newVpnConnection(testTunnelRuntime(), "cn-hangzhou", &c)
	require.NoError(t, err)
	assert.Nil(t, conn.AutoRecoverTime.Data)
	assert.True(t, conn.TunnelInsideIpVersion.IsNull())
}
