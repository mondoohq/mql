// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"google.golang.org/api/compute/v1"
)

func TestParseRegionalInstanceTemplateURL(t *testing.T) {
	project, region, name, ok := parseRegionalInstanceTemplateURL("https://www.googleapis.com/compute/v1/projects/my-project/regions/us-central1/instanceTemplates/gke-pool-1")
	assert.True(t, ok)
	assert.Equal(t, "my-project", project)
	assert.Equal(t, "us-central1", region)
	assert.Equal(t, "gke-pool-1", name)

	_, _, _, ok = parseRegionalInstanceTemplateURL("https://compute.googleapis.com/compute/v1/projects/my-project/regions/us-central1/instanceTemplates/gke-pool-1")
	assert.True(t, ok)

	project, region, name, ok = parseRegionalInstanceTemplateURL("https://compute.googleapis.com/compute/beta/projects/my-project/regions/us-central1/instanceTemplates/gke-pool-1")
	assert.True(t, ok)
	assert.Equal(t, []string{"my-project", "us-central1", "gke-pool-1"}, []string{project, region, name})

	_, _, _, ok = parseRegionalInstanceTemplateURL("projects/my-project/regions/us-central1/instanceTemplates/gke-pool-1")
	assert.True(t, ok)

	_, _, _, ok = parseRegionalInstanceTemplateURL("https://www.googleapis.com/compute/v1/projects/my-project/global/instanceTemplates/tmpl-1")
	assert.False(t, ok)

	_, _, _, ok = parseRegionalInstanceTemplateURL("")
	assert.False(t, ok)
}

// templateProps builds the properties resource of a template from its network
// interfaces, service accounts and metadata, the three inputs the predicates
// read. No target was available, so every case below is synthetic.
func templateProps(nics []any, serviceAccounts []any, metadata map[string]any) *mqlGcpProjectComputeServiceInstanceTemplateInstanceProperties {
	return &mqlGcpProjectComputeServiceInstanceTemplateInstanceProperties{
		Nics:            plugin.TValue[[]any]{Data: nics, State: plugin.StateIsSet},
		ServiceAccounts: plugin.TValue[[]any]{Data: serviceAccounts, State: plugin.StateIsSet},
		Metadata:        plugin.TValue[map[string]any]{Data: metadata, State: plugin.StateIsSet},
	}
}

func templateNic(network, subnetwork string, v4, v6 []*compute.AccessConfig) *mqlGcpProjectComputeServiceInstanceNetworkInterface {
	nic := &mqlGcpProjectComputeServiceInstanceNetworkInterface{}
	nic.cacheNetworkUrl = network
	nic.cacheSubnetworkUrl = subnetwork
	nic.cacheAccessConfigs = v4
	nic.cacheIpv6AccessConfigs = v6
	return nic
}

func templateServiceAccount(email string, scopes ...any) *mqlGcpProjectComputeServiceServiceaccount {
	return &mqlGcpProjectComputeServiceServiceaccount{
		Email:  plugin.TValue[string]{Data: email, State: plugin.StateIsSet},
		Scopes: plugin.TValue[[]any]{Data: scopes, State: plugin.StateIsSet},
	}
}

func TestInstanceTemplateHasPublicIp(t *testing.T) {
	// Synthetic: an ephemeral external IPv4 address. A template carries the
	// access config without a natIP, which Compute Engine assigns per VM.
	ephemeral := []*compute.AccessConfig{{Name: "External NAT", Type: "ONE_TO_ONE_NAT"}}

	p := templateProps([]any{templateNic("", "", ephemeral, nil)}, nil, nil)
	got, err := p.hasPublicIp()
	assert.NoError(t, err)
	assert.True(t, got)
	assert.False(t, p.HasPublicIp.IsNull())

	// Synthetic: the external address is IPv6 only, on the second interface.
	p = templateProps([]any{
		templateNic("", "", nil, nil),
		templateNic("", "", nil, []*compute.AccessConfig{{Type: "DIRECT_IPV6"}}),
	}, nil, nil)
	got, err = p.hasPublicIp()
	assert.NoError(t, err)
	assert.True(t, got)

	// Synthetic: interfaces without any access config are a measured "no".
	p = templateProps([]any{templateNic("", "", nil, nil), templateNic("", "", []*compute.AccessConfig{nil}, nil)}, nil, nil)
	got, err = p.hasPublicIp()
	assert.NoError(t, err)
	assert.False(t, got)
	assert.False(t, p.HasPublicIp.IsNull(), "interfaces without an external address are false, not null")

	// Synthetic: a template without any interface is null, never false.
	p = templateProps([]any{}, nil, nil)
	_, err = p.hasPublicIp()
	assert.NoError(t, err)
	assert.True(t, p.HasPublicIp.IsNull(), "no interface to judge must not read as no external address")
}

func TestTemplateUsesDefaultServiceAccount(t *testing.T) {
	// Synthetic: the alias a template may store in place of the account.
	assert.True(t, templateUsesDefaultServiceAccount("default"))
	// Synthetic: the default account written out, with an invented project number.
	assert.True(t, templateUsesDefaultServiceAccount("123456789012-compute@developer.gserviceaccount.com"))
	// Synthetic: a user-managed account, and names that only contain the alias.
	assert.False(t, templateUsesDefaultServiceAccount("app@my-project.iam.gserviceaccount.com"))
	assert.False(t, templateUsesDefaultServiceAccount("default@my-project.iam.gserviceaccount.com"))
	assert.False(t, templateUsesDefaultServiceAccount("Default"))
	assert.False(t, templateUsesDefaultServiceAccount(""))
}

func TestInstanceTemplateServiceAccountPredicates(t *testing.T) {
	const readOnly = "https://www.googleapis.com/auth/devstorage.read_only"

	// Synthetic: the default account by alias with the full scope, listed
	// after a user-managed account with a narrow one.
	p := templateProps(nil, []any{
		templateServiceAccount("app@my-project.iam.gserviceaccount.com", readOnly),
		templateServiceAccount("default", readOnly, "https://www.googleapis.com/auth/cloud-platform"),
	}, nil)
	usesDefault, err := p.usesDefaultServiceAccount()
	assert.NoError(t, err)
	assert.True(t, usesDefault)
	fullScope, err := p.hasFullCloudPlatformScope()
	assert.NoError(t, err)
	assert.True(t, fullScope)

	// Synthetic: a user-managed account with a narrow scope. The read-only
	// variant of the broad scope is not the broad scope.
	p = templateProps(nil, []any{
		templateServiceAccount("app@my-project.iam.gserviceaccount.com", readOnly, "https://www.googleapis.com/auth/cloud-platform.read-only"),
	}, nil)
	usesDefault, err = p.usesDefaultServiceAccount()
	assert.NoError(t, err)
	assert.False(t, usesDefault)
	fullScope, err = p.hasFullCloudPlatformScope()
	assert.NoError(t, err)
	assert.False(t, fullScope)

	// Synthetic: no service account. The VMs run without one, so both are a
	// plain false.
	p = templateProps(nil, []any{}, nil)
	usesDefault, err = p.usesDefaultServiceAccount()
	assert.NoError(t, err)
	assert.False(t, usesDefault)
	fullScope, err = p.hasFullCloudPlatformScope()
	assert.NoError(t, err)
	assert.False(t, fullScope)
}

func TestInstanceTemplateMetadataPredicates(t *testing.T) {
	// Synthetic: the template sets all three keys, so no project is read.
	p := templateProps(nil, nil, map[string]any{
		"enable-oslogin":         "TRUE",
		"block-project-ssh-keys": "true",
		"serial-port-enable":     "1",
	})
	osLogin, err := p.osLoginEnabled()
	assert.NoError(t, err)
	assert.True(t, osLogin)
	blocked, err := p.blockProjectSshKeysEnabled()
	assert.NoError(t, err)
	assert.True(t, blocked)
	serial, err := p.serialPortEnabled()
	assert.NoError(t, err)
	assert.True(t, serial)

	// Synthetic: the template switches the keys off. Its own value wins, and
	// an explicit off is false, not null, even with no project to fall back on.
	p = templateProps(nil, nil, map[string]any{
		"enable-oslogin":     "false",
		"serial-port-enable": "0",
	})
	osLogin, err = p.osLoginEnabled()
	assert.NoError(t, err)
	assert.False(t, osLogin)
	assert.False(t, p.OsLoginEnabled.IsNull())
	serial, err = p.serialPortEnabled()
	assert.NoError(t, err)
	assert.False(t, serial)
	assert.False(t, p.SerialPortEnabled.IsNull())

	// Synthetic: the keys are absent and the project is unknown. The inherited
	// settings are null, while block-project-ssh-keys, which is not inherited,
	// is false.
	p = templateProps(nil, nil, map[string]any{"startup-script": "#!/bin/sh"})
	_, err = p.osLoginEnabled()
	assert.NoError(t, err)
	assert.True(t, p.OsLoginEnabled.IsNull())
	_, err = p.serialPortEnabled()
	assert.NoError(t, err)
	assert.True(t, p.SerialPortEnabled.IsNull(), "an unread serial console setting must not read as off")
	blocked, err = p.blockProjectSshKeysEnabled()
	assert.NoError(t, err)
	assert.False(t, blocked)
}

func TestDistinctRefs(t *testing.T) {
	const net1 = "https://www.googleapis.com/compute/v1/projects/p1/global/networks/n1"
	const sub1 = "https://www.googleapis.com/compute/v1/projects/p1/regions/us-central1/subnetworks/s1"
	// Synthetic: two interfaces on the same network, written with each host,
	// a third on another network, and only the first naming a subnetwork.
	nics := []*mqlGcpProjectComputeServiceInstanceNetworkInterface{
		templateNic(net1, sub1, nil, nil),
		templateNic("https://compute.googleapis.com/compute/v1/projects/p1/global/networks/n1", "", nil, nil),
		templateNic("https://www.googleapis.com/compute/v1/projects/host/global/networks/shared", "", nil, nil),
	}
	network := func(n *mqlGcpProjectComputeServiceInstanceNetworkInterface) string { return n.cacheNetworkUrl }
	subnetwork := func(n *mqlGcpProjectComputeServiceInstanceNetworkInterface) string { return n.cacheSubnetworkUrl }

	assert.Equal(t, []string{net1, "https://www.googleapis.com/compute/v1/projects/host/global/networks/shared"}, distinctRefs(nics, network))
	assert.Equal(t, []string{sub1}, distinctRefs(nics, subnetwork))
	assert.Empty(t, distinctRefs(nil, network))
}
