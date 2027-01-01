// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestListDefaultSecurityGroupRules(t *testing.T) {
	// Synthetic: no cloud was read. The rules are the ones in the list sample
	// of the Neutron API reference (the stock templates plus an SSH rule), with
	// the attribute names of the extension definition in Neutron; a remote IP
	// prefix is added to the last rule. The split into two pages is made up to
	// cover the page links.
	const first = `{
	  "default_security_group_rules": [
	    {"direction": "egress", "ethertype": "IPv6", "id": "3c0e45ff-adaf-4124-b083-bf390e5482ff",
	     "port_range_max": null, "port_range_min": null, "protocol": null, "remote_group_id": null,
	     "remote_ip_prefix": null, "remote_address_group_id": null,
	     "used_in_default_sg": true, "used_in_non_default_sg": true, "description": ""},
	    {"direction": "ingress", "ethertype": "IPv4", "id": "91eff177-4e20-4407-a7ac-843c625316e3",
	     "port_range_max": null, "port_range_min": null, "protocol": null, "remote_group_id": "PARENT",
	     "remote_ip_prefix": null, "remote_address_group_id": null,
	     "used_in_default_sg": true, "used_in_non_default_sg": false, "description": ""}
	  ],
	  "default_security_group_rules_links": [{"rel": "next", "href": "%s/default-security-group-rules?marker=91eff177-4e20-4407-a7ac-843c625316e3"}]
	}`
	const second = `{
	  "default_security_group_rules": [
	    {"direction": "ingress", "ethertype": "IPv4", "id": "03315f60-52dd-40e0-a769-04360cb3e6c1",
	     "port_range_max": 22, "port_range_min": 22, "protocol": "tcp", "remote_group_id": null,
	     "remote_ip_prefix": "0.0.0.0/0", "remote_address_group_id": "ag-1",
	     "used_in_default_sg": false, "used_in_non_default_sg": true,
	     "description": "Allow SSH connections over IPv4"}
	  ]
	}`
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/default-security-group-rules", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("marker") == "" {
			_, _ = fmt.Fprintf(w, first, srv.URL)
			return
		}
		_, _ = w.Write([]byte(second))
	}))
	defer srv.Close()
	client := &gophercloud.ServiceClient{ProviderClient: &gophercloud.ProviderClient{}, Endpoint: srv.URL + "/"}

	rules, err := listDefaultSecurityGroupRules(client)
	require.NoError(t, err)
	require.Len(t, rules, 3, "the rule on the second page must be read too")

	egress := rules[0]
	assert.Equal(t, "3c0e45ff-adaf-4124-b083-bf390e5482ff", egress.ID)
	assert.Equal(t, "egress", egress.Direction)
	assert.Equal(t, "IPv6", egress.EtherType)
	assert.Empty(t, egress.Protocol)
	assert.Nil(t, egress.PortRangeMin, "an unset port range stays unset, not 0")
	assert.Nil(t, egress.PortRangeMax)
	assert.Empty(t, egress.RemoteIPPrefix)
	assert.Empty(t, egress.RemoteAddressGroupID)
	assert.False(t, egress.matchesOwnGroup())
	assert.Empty(t, egress.namedRemoteGroupID())
	require.NotNil(t, egress.UsedInDefaultSG)
	assert.True(t, *egress.UsedInDefaultSG)
	require.NotNil(t, egress.UsedInNonDefaultSG)
	assert.True(t, *egress.UsedInNonDefaultSG)

	parent := rules[1]
	assert.True(t, parent.matchesOwnGroup())
	assert.Empty(t, parent.namedRemoteGroupID(), "the placeholder is not a security group id")
	require.NotNil(t, parent.UsedInNonDefaultSG)
	assert.False(t, *parent.UsedInNonDefaultSG)

	ssh := rules[2]
	assert.Equal(t, "tcp", ssh.Protocol)
	require.NotNil(t, ssh.PortRangeMin)
	assert.Equal(t, 22, *ssh.PortRangeMin)
	require.NotNil(t, ssh.PortRangeMax)
	assert.Equal(t, 22, *ssh.PortRangeMax)
	assert.Equal(t, "0.0.0.0/0", ssh.RemoteIPPrefix)
	assert.Equal(t, "ag-1", ssh.RemoteAddressGroupID)
	assert.Equal(t, "Allow SSH connections over IPv4", ssh.Description)
	require.NotNil(t, ssh.UsedInDefaultSG)
	assert.False(t, *ssh.UsedInDefaultSG)
}

func TestListDefaultSecurityGroupRulesOptionalAttributes(t *testing.T) {
	// Synthetic: a cloud that leaves out the two usage flags, and a template
	// that names another security group by id; no cloud showed either.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"default_security_group_rules": [
			{"id": "r-1", "direction": "ingress", "ethertype": "IPv4", "remote_group_id": "sg-7"}
		]}`))
	}))
	defer srv.Close()
	client := &gophercloud.ServiceClient{ProviderClient: &gophercloud.ProviderClient{}, Endpoint: srv.URL + "/"}

	rules, err := listDefaultSecurityGroupRules(client)
	require.NoError(t, err)
	require.Len(t, rules, 1)
	assert.Nil(t, rules[0].UsedInDefaultSG, "an omitted flag stays unset, not false")
	assert.Nil(t, rules[0].UsedInNonDefaultSG)
	assert.False(t, rules[0].matchesOwnGroup())
	assert.Equal(t, "sg-7", rules[0].namedRemoteGroupID())
}

func TestListDefaultSecurityGroupRulesEmpty(t *testing.T) {
	// Synthetic: an operator removed every template.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"default_security_group_rules": []}`))
	}))
	defer srv.Close()
	client := &gophercloud.ServiceClient{ProviderClient: &gophercloud.ProviderClient{}, Endpoint: srv.URL + "/"}

	rules, err := listDefaultSecurityGroupRules(client)
	require.NoError(t, err)
	assert.Empty(t, rules)
}

func TestListDefaultSecurityGroupRulesWithoutExtension(t *testing.T) {
	// Synthetic: Neutron answers 404 for a collection it does not serve, which
	// is what a release before 2023.2 does for this one. A 500 is a failure and
	// must not read as "no templates".
	tests := []struct {
		status    int
		emptyList bool
	}{
		{http.StatusNotFound, true},
		{http.StatusInternalServerError, false},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
			}))
			defer srv.Close()
			client := &gophercloud.ServiceClient{ProviderClient: &gophercloud.ProviderClient{}, Endpoint: srv.URL + "/"}

			_, err := listDefaultSecurityGroupRules(client)
			require.Error(t, err)
			assert.Equal(t, tt.emptyList, translateOpenstackError(err) == nil)
		})
	}
}

func TestPrefixAdmitsInternet(t *testing.T) {
	// Synthetic: remote IP prefixes as Neutron normalizes them, and two values
	// Neutron would not store, to cover the unreadable case.
	tests := []struct {
		prefix string
		public bool
		known  bool
	}{
		{"0.0.0.0/0", true, true},
		{"::/0", true, true},
		{"0.0.0.0/1", true, true},
		{"10.0.0.0/8", false, true},
		{"203.0.113.5/32", false, true},
		{"not-a-cidr", false, false},
		{"10.0.0.0/33", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.prefix, func(t *testing.T) {
			public, known := prefixAdmitsInternet(tt.prefix)
			assert.Equal(t, tt.public, public)
			assert.Equal(t, tt.known, known)
		})
	}
}

func TestSecurityGroupDefaultRuleIncludesPublicSource(t *testing.T) {
	// Synthetic: one case for each way a template scopes its remote endpoint.
	tests := []struct {
		name          string
		prefix        string
		ownGroup      bool
		remoteGroupID string
		want          bool
		wantNull      bool
	}{
		{name: "unscoped matches any source", want: true},
		{name: "open prefix", prefix: "0.0.0.0/0", want: true},
		{name: "private prefix", prefix: "10.0.0.0/8", want: false},
		{name: "own group", ownGroup: true, want: false},
		{name: "named remote group", remoteGroupID: "sg-7", want: false},
		{name: "unreadable prefix", prefix: "not-a-cidr", wantNull: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &mqlOpenstackSecurityGroupDefaultRule{}
			r.RemoteIpPrefix = plugin.TValue[string]{Data: tt.prefix, State: plugin.StateIsSet}
			r.MatchesOwnGroup = plugin.TValue[bool]{Data: tt.ownGroup, State: plugin.StateIsSet}
			r.cacheRemoteGroupID = tt.remoteGroupID

			got, err := r.includesPublicSource()
			require.NoError(t, err)
			assert.Equal(t, tt.wantNull, r.IncludesPublicSource.IsNull())
			if !tt.wantNull {
				assert.Equal(t, tt.want, got)
			}
		})
	}
}
