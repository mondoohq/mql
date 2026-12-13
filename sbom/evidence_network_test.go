// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: documentation addresses (RFC 5737, RFC 3849) on the ports and
// transports a port scan reports; no scanned service is behind them.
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
		{"203.0.113.7", 3868, "sctp", "203.0.113.7:3868/sctp"},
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

// Synthetic: the accepted shorthand and malformed values.
func TestParseNetworkEvidence(t *testing.T) {
	s, err := ParseNetworkEvidence("example.com:8443")
	require.NoError(t, err)
	assert.Equal(t, NetworkService{Host: "example.com", Port: 8443, Transport: "tcp"}, s)

	for _, bad := range []string{"", "example.com", "example.com:0/tcp", "example.com:65536/tcp",
		"example.com:443/quic", ":443/tcp", "2001:db8::7:443/tcp"} {
		_, err := ParseNetworkEvidence(bad)
		assert.Error(t, err, bad)
	}
}

// Synthetic: network evidence mixed with file evidence and a malformed value.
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

// networkEvidenceSbom is a package seen on two services. Synthetic.
func networkEvidenceSbom() *Sbom {
	return &Sbom{
		Asset: &Asset{Name: "www.example.com", Platform: &Platform{Name: "host"}},
		Packages: []*Package{{
			Name:    "nginx",
			Version: "1.18.0",
			Purl:    "pkg:generic/nginx@1.18.0",
			Type:    "generic",
			EvidenceList: []*Evidence{
				NewNetworkEvidence("www.example.com", 443, "tcp"),
				NewNetworkEvidence("2001:db8::7", 8443, "tcp"),
			},
		}},
	}
}

// Network evidence leaves CycloneDX as properties, never as an occurrence: an
// occurrence location is a file path to every other reader.
func TestCycloneDXNetworkEvidence(t *testing.T) {
	cdx := NewCycloneDX(FormatCycloneDxJSON)
	cdx.ApplyOptions(WithEvidence())
	var buf bytes.Buffer
	require.NoError(t, cdx.Render(&buf, networkEvidenceSbom()))
	assert.NotContains(t, buf.String(), `"occurrences"`)
	assert.Contains(t, buf.String(), `"mondoo:evidence:network"`)

	out, err := cdx.Parse(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)
	var nginx *Package
	for _, p := range out.Packages {
		if p.Name == "nginx" {
			nginx = p
		}
	}
	require.NotNil(t, nginx)
	assert.Equal(t, []NetworkService{
		{Host: "www.example.com", Port: 443, Transport: "tcp"},
		{Host: "2001:db8::7", Port: 8443, Transport: "tcp"},
	}, nginx.NetworkServices())
	for _, e := range nginx.GetEvidenceList() {
		assert.Equal(t, EvidenceType_EVIDENCE_TYPE_NETWORK, e.GetType())
	}
}

func TestCycloneDXNetworkEvidenceNeedsEvidenceOption(t *testing.T) {
	cdx := NewCycloneDX(FormatCycloneDxJSON)
	var buf bytes.Buffer
	require.NoError(t, cdx.Render(&buf, networkEvidenceSbom()))
	assert.NotContains(t, buf.String(), "mondoo:evidence:network")
}

func TestSpdxPackageCommentNetworkEvidence(t *testing.T) {
	pkg := networkEvidenceSbom().Packages[0]
	assert.Equal(t, strings.Join([]string{
		"mondoo:evidence:network: www.example.com:443/tcp",
		"mondoo:evidence:network: [2001:db8::7]:8443/tcp",
	}, "\n"), spdxPackageComment(pkg, true))
	// Network services are evidence: without the evidence option they are
	// not written, as in CycloneDX.
	assert.Empty(t, spdxPackageComment(pkg, false))
}

// Network evidence leaves SPDX as package comment lines and is read back from
// them, only when evidence is included.
func TestSpdxNetworkEvidence(t *testing.T) {
	render := func(t *testing.T, opts ...renderOption) string {
		t.Helper()
		s := NewSPDX(FormatSpdxJSON)
		s.ApplyOptions(opts...)
		var buf bytes.Buffer
		require.NoError(t, s.Render(&buf, networkEvidenceSbom()))
		return buf.String()
	}
	nginxOf := func(t *testing.T, doc string, opts ...renderOption) *Package {
		t.Helper()
		s := NewSPDX(FormatSpdxJSON)
		s.ApplyOptions(opts...)
		out, err := s.Parse(strings.NewReader(doc))
		require.NoError(t, err)
		for _, p := range out.Packages {
			if p.Name == "nginx" {
				return p
			}
		}
		require.FailNow(t, "nginx is not in the parsed document")
		return nil
	}

	t.Run("with evidence", func(t *testing.T) {
		doc := render(t, WithEvidence())
		assert.Contains(t, doc, "mondoo:evidence:network: www.example.com:443/tcp")
		assert.Equal(t, []NetworkService{
			{Host: "www.example.com", Port: 443, Transport: "tcp"},
			{Host: "2001:db8::7", Port: 8443, Transport: "tcp"},
		}, nginxOf(t, doc, WithEvidence()).NetworkServices())
	})

	t.Run("without evidence", func(t *testing.T) {
		assert.NotContains(t, render(t), "mondoo:evidence:network")
		// A document that states the services is not read into evidence
		// unless evidence is asked for.
		assert.Empty(t, nginxOf(t, render(t, WithEvidence())).NetworkServices())
	})
}
