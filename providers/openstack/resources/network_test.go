// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/groups"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/ports"
	"github.com/gophercloud/gophercloud/v2/pagination"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPortExtDecodesPortSecurity(t *testing.T) {
	// Synthetic: a port list as Neutron returns it, with the port-security
	// extension reporting the setting on two ports and omitting it on the
	// third, as a cloud without the extension does.
	raw := `{"ports": [
		{"id": "p-on", "port_security_enabled": true},
		{"id": "p-off", "port_security_enabled": false},
		{"id": "p-unreported"}
	]}`
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	page := ports.PortPage{LinkedPageBase: pagination.LinkedPageBase{
		PageResult: pagination.PageResult{Result: gophercloud.Result{Body: body}},
	}}

	var items []portExt
	require.NoError(t, ports.ExtractPortsInto(page, &items))
	require.Len(t, items, 3)

	assert.Equal(t, "p-on", items[0].ID, "the base port still decodes")
	require.NotNil(t, items[0].PortSecurityEnabled)
	assert.True(t, *items[0].PortSecurityEnabled)
	require.NotNil(t, items[1].PortSecurityEnabled)
	assert.False(t, *items[1].PortSecurityEnabled)
	assert.Nil(t, items[2].PortSecurityEnabled, "an omitted setting stays unset, not false")
}

func TestDeviceOwnerIsRouter(t *testing.T) {
	tests := []struct {
		name        string
		deviceOwner string
		want        bool
	}{
		{"empty", "", false},
		{"legacy router interface", "network:router_interface", true},
		{"distributed router interface", "network:router_interface_distributed", true},
		{"HA/DVR replicated interface", "network:ha_router_replicated_interface", true},
		{"external gateway", "network:router_gateway", true},
		{"HA keepalived interface", "network:router_ha_interface", true},
		{"centralized SNAT", "network:router_centralized_snat", true},
		{"DHCP agent port is not a router", "network:dhcp", false},
		{"floating IP port is not a router", "network:floatingip", false},
		{"floating IP agent gateway is not a router", "network:floatingip_agent_gateway", false},
		{"compute port is not a router", "compute:nova", false},
		{"load balancer port is not a router", "Octavia", false},
		{"unowned port", "network:", false},
		{"bare router word without namespace", "router_interface", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, deviceOwnerIsRouter(tt.deviceOwner))
		})
	}
}

func TestParseSegmentationID(t *testing.T) {
	t.Run("empty string returns 0", func(t *testing.T) {
		assert.Equal(t, int64(0), parseSegmentationID(""))
	})
	t.Run("decimal digits parse normally", func(t *testing.T) {
		assert.Equal(t, int64(0), parseSegmentationID("0"))
		assert.Equal(t, int64(1), parseSegmentationID("1"))
		assert.Equal(t, int64(100), parseSegmentationID("100"))
		assert.Equal(t, int64(4094), parseSegmentationID("4094"))
		assert.Equal(t, int64(16777215), parseSegmentationID("16777215"))
	})
	t.Run("non-digit characters return 0", func(t *testing.T) {
		assert.Equal(t, int64(0), parseSegmentationID("vlan-100"))
		assert.Equal(t, int64(0), parseSegmentationID("100x"))
		assert.Equal(t, int64(0), parseSegmentationID("+100"))
		assert.Equal(t, int64(0), parseSegmentationID("-100"))
		assert.Equal(t, int64(0), parseSegmentationID(" 100"))
	})
}

func TestSecurityGroupSharedByID(t *testing.T) {
	// Synthetic: a security group list as Neutron returns it, one group shared
	// through RBAC, one not, and one from a cloud that omits the attribute.
	raw := `{"security_groups": [
		{"id": "sg-shared", "name": "web", "shared": true},
		{"id": "sg-own", "name": "db", "shared": false},
		{"id": "sg-old", "name": "legacy"}
	]}`
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	page := groups.SecGroupPage{LinkedPageBase: pagination.LinkedPageBase{
		PageResult: pagination.PageResult{Result: gophercloud.Result{Body: body}},
	}}

	shared, err := securityGroupSharedByID(page)
	require.NoError(t, err)
	require.NotNil(t, shared["sg-shared"])
	assert.True(t, *shared["sg-shared"])
	require.NotNil(t, shared["sg-own"])
	assert.False(t, *shared["sg-own"])
	v, ok := shared["sg-old"]
	assert.True(t, ok)
	assert.Nil(t, v, "an omitted attribute stays unset, not false")
}

func TestGetSecurityGroupDecodesShared(t *testing.T) {
	// Synthetic: a single security group as Neutron's GET returns it.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/security-groups/sg-1", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"security_group": {"id": "sg-1", "name": "web", "project_id": "p-1", "shared": true, "created_at": "2026-01-02T03:04:05Z"}}`))
	}))
	defer srv.Close()
	client := &gophercloud.ServiceClient{ProviderClient: &gophercloud.ProviderClient{}, Endpoint: srv.URL + "/"}

	sg, shared, err := getSecurityGroup(client, "sg-1")
	require.NoError(t, err)
	assert.Equal(t, "web", sg.Name)
	assert.Equal(t, "p-1", sg.ProjectID)
	require.NotNil(t, shared)
	assert.True(t, *shared)
}
