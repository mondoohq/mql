// Copyright Mondoo, Inc. 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNetworkEvidenceRoundTrip(t *testing.T) {
	cases := []struct {
		host      string
		port      int
		transport string
		want      string
	}{
		{"www.example.com", 443, "tcp", "www.example.com:443/tcp"},
		{"203.0.113.7", 22, "", "203.0.113.7:22/tcp"},
		{"2001:db8::7", 161, "UDP", "[2001:db8::7]:161/udp"},
	}
	for _, c := range cases {
		e := NewNetworkEvidence(c.host, c.port, c.transport)
		assert.Equal(t, EvidenceType_EVIDENCE_TYPE_NETWORK, e.Type)
		assert.Equal(t, c.want, e.Value)

		s, err := ParseNetworkEvidence(e.Value)
		require.NoError(t, err, c.want)
		assert.Equal(t, c.host, s.Host)
		assert.Equal(t, c.port, s.Port)
		assert.Equal(t, e.Value, s.String())
	}
}

func TestParseNetworkEvidence(t *testing.T) {
	s, err := ParseNetworkEvidence("example.com:8443")
	require.NoError(t, err)
	assert.Equal(t, NetworkService{Host: "example.com", Port: 8443, Transport: "tcp"}, s)

	for _, bad := range []string{"", "example.com", "example.com:0/tcp", "example.com:65536/tcp",
		"example.com:443/sctp", ":443/tcp", "2001:db8::7:443/tcp"} {
		_, err := ParseNetworkEvidence(bad)
		assert.Error(t, err, bad)
	}
}

func TestPackageNetworkServices(t *testing.T) {
	p := &Package{EvidenceList: []*Evidence{
		{Type: EvidenceType_EVIDENCE_TYPE_FILE, Value: "/usr/sbin/sshd"},
		NewNetworkEvidence("203.0.113.7", 22, "tcp"),
		{Type: EvidenceType_EVIDENCE_TYPE_NETWORK, Value: "not a service"},
		NewNetworkEvidence("www.example.com", 443, "tcp"),
	}}
	assert.Equal(t, []NetworkService{
		{Host: "203.0.113.7", Port: 22, Transport: "tcp"},
		{Host: "www.example.com", Port: 443, Transport: "tcp"},
	}, p.NetworkServices())
}
