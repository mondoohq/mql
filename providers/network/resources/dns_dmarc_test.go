// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/resources/dnsshake"
	"go.mondoo.com/mql/utils/syncx"
)

// fakeZone answers lookups from a map and notes what was asked. A name that is
// not in the map does not exist.
type fakeZone struct {
	records map[string]dnsshake.DnsRecord
	asked   []string
}

func (z *fakeZone) query(name string, recordType string) (map[string]dnsshake.DnsRecord, error) {
	z.asked = append(z.asked, recordType+" "+name)
	rec, ok := z.records[name]
	if !ok {
		return map[string]dnsshake.DnsRecord{recordType: {Type: recordType, RCode: "NXDOMAIN"}}, nil
	}
	if rec.RCode == "NOERROR" && len(rec.RData) == 0 {
		return map[string]dnsshake.DnsRecord{}, nil
	}
	return map[string]dnsshake.DnsRecord{recordType: rec}, nil
}

func txt(records ...string) dnsshake.DnsRecord {
	return dnsshake.DnsRecord{Type: "TXT", RCode: "NOERROR", RData: records}
}

func TestDiscoverDmarc(t *testing.T) {
	// Synthetic: the discovery rules of RFC 9989 sections 4.7 and 4.10; no
	// target showed these.
	type zone = map[string]dnsshake.DnsRecord
	exists := dnsshake.DnsRecord{RCode: "NOERROR"}

	tests := []struct {
		name   string
		fqdn   string
		zone   zone
		domain string // empty when DMARC does not apply
		policy string
	}{
		{
			"own record uses p, not sp", "example.com",
			zone{"_dmarc.example.com": txt("v=DMARC1; p=reject; sp=none; np=none")},
			"example.com", "reject",
		},
		{
			"own record of a subdomain wins over the parent", "mail.example.com",
			zone{"_dmarc.mail.example.com": txt("v=DMARC1; p=none"), "_dmarc.example.com": txt("v=DMARC1; p=reject")},
			"mail.example.com", "none",
		},
		{
			"inherited without sp uses p", "mail.example.com",
			zone{"_dmarc.example.com": txt("v=DMARC1; p=reject")},
			"example.com", "reject",
		},
		{
			"inherited sp weaker than p", "mail.example.com",
			zone{"_dmarc.example.com": txt("v=DMARC1; p=reject; sp=none")},
			"example.com", "none",
		},
		{
			"np applies to a name that does not exist", "gone.example.com",
			zone{"_dmarc.example.com": txt("v=DMARC1; p=none; sp=quarantine; np=reject")},
			"example.com", "reject",
		},
		{
			"np does not apply to a name that exists", "mail.example.com",
			zone{"_dmarc.example.com": txt("v=DMARC1; p=none; sp=quarantine; np=reject"), "mail.example.com": exists},
			"example.com", "quarantine",
		},
		{
			"the organizational domain wins over a record in between", "a.mail.example.com",
			zone{"_dmarc.mail.example.com": txt("v=DMARC1; p=none"), "_dmarc.example.com": txt("v=DMARC1; p=reject")},
			"example.com", "reject",
		},
		{
			"psd=n ends the walk", "a.mail.example.com",
			zone{"_dmarc.mail.example.com": txt("v=DMARC1; p=quarantine; psd=n"), "_dmarc.example.com": txt("v=DMARC1; p=reject")},
			"mail.example.com", "quarantine",
		},
		{
			"psd=y leaves the policy to the organizational domain", "a.giant.bank.example",
			zone{"_dmarc.giant.bank.example": txt("v=DMARC1; p=quarantine"), "_dmarc.bank.example": txt("v=DMARC1; p=reject; psd=y")},
			"giant.bank.example", "quarantine",
		},
		{
			"psd=y applies when the organizational domain has no record", "a.giant.bank.example",
			zone{"_dmarc.bank.example": txt("v=DMARC1; p=reject; sp=quarantine; psd=y")},
			"bank.example", "quarantine",
		},
		{
			"a record below the organizational domain does not count under psd=y", "a.b.giant.bank.example",
			zone{"_dmarc.b.giant.bank.example": txt("v=DMARC1; p=none"), "_dmarc.bank.example": txt("v=DMARC1; p=reject; psd=y")},
			"bank.example", "reject",
		},
		{
			"psd=u is the default", "a.mail.example.com",
			zone{"_dmarc.mail.example.com": txt("v=DMARC1; p=none; psd=u"), "_dmarc.example.com": txt("v=DMARC1; p=reject")},
			"example.com", "reject",
		},
		{
			"two records count as none", "example.com",
			zone{"_dmarc.example.com": txt("v=DMARC1; p=reject", "v=DMARC1; p=none")},
			"", "",
		},
		{
			"two own records fall back to the parent", "mail.example.com",
			zone{"_dmarc.mail.example.com": txt("v=DMARC1; p=none", "v=DMARC1; p=none"), "_dmarc.example.com": txt("v=DMARC1; p=reject")},
			"example.com", "reject",
		},
		{
			"other TXT records are dropped", "example.com",
			zone{"_dmarc.example.com": txt("site-verification=x", "v=DMARC1; p=reject")},
			"example.com", "reject",
		},
		{
			"the version is case-sensitive", "example.com",
			zone{"_dmarc.example.com": txt("v=dmarc1; p=reject")},
			"", "",
		},
		{
			"the version must come first", "example.com",
			zone{"_dmarc.example.com": txt("p=reject; v=DMARC1")},
			"", "",
		},
		{
			"another version", "example.com",
			zone{"_dmarc.example.com": txt("v=DMARC10; p=reject")},
			"", "",
		},
		{
			"spaces around the version", "example.com",
			zone{"_dmarc.example.com": txt("v = DMARC1 ; p = Reject")},
			"example.com", "reject",
		},
		{
			"no p tag, but reports", "example.com",
			zone{"_dmarc.example.com": txt("v=DMARC1; rua=mailto:d@example.com")},
			"example.com", "none",
		},
		{
			"an invalid sp tag counts as p=none", "example.com",
			zone{"_dmarc.example.com": txt("v=DMARC1; p=reject; sp=rejct; rua=mailto:d@example.com")},
			"example.com", "none",
		},
		{
			"an invalid np tag counts as p=none", "example.com",
			zone{"_dmarc.example.com": txt("v=DMARC1; p=reject; np=; rua=mailto:d@example.com")},
			"example.com", "none",
		},
		{
			"an invalid p tag without reports", "example.com",
			zone{"_dmarc.example.com": txt("v=DMARC1; p=rejct")},
			"", "",
		},
		{
			"a report address without a scheme is no address", "example.com",
			zone{"_dmarc.example.com": txt("v=DMARC1; p=rejct; rua=d@example.com")},
			"", "",
		},
		{
			"a repeated p tag is not valid", "example.com",
			zone{"_dmarc.example.com": txt("v=DMARC1; p=none; p=reject; rua=mailto:d@example.com")},
			"example.com", "none",
		},
		{"no record anywhere", "mail.example.com", zone{}, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			z := &fakeZone{records: tc.zone}
			got, err := discoverDmarc(z.query, tc.fqdn)
			require.NoError(t, err)
			if tc.domain == "" {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tc.domain, got.domain)
			assert.Equal(t, tc.policy, got.policy)
		})
	}
}

func TestDiscoverDmarcQueries(t *testing.T) {
	// Synthetic: the example of RFC 9989 section 4.10.
	z := &fakeZone{}
	got, err := discoverDmarc(z.query, "a.b.c.d.e.f.g.h.i.j.mail.example.com")
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.Equal(t, []string{
		"TXT _dmarc.a.b.c.d.e.f.g.h.i.j.mail.example.com",
		"TXT _dmarc.g.h.i.j.mail.example.com",
		"TXT _dmarc.h.i.j.mail.example.com",
		"TXT _dmarc.i.j.mail.example.com",
		"TXT _dmarc.j.mail.example.com",
		"TXT _dmarc.mail.example.com",
		"TXT _dmarc.example.com",
		"TXT _dmarc.com",
	}, z.asked)

	// Synthetic: with exactly eight labels the walk goes on at the parent.
	z = &fakeZone{}
	_, err = discoverDmarc(z.query, "a.b.c.d.e.mail.example.com")
	require.NoError(t, err)
	require.Len(t, z.asked, 8)
	assert.Equal(t, "TXT _dmarc.b.c.d.e.mail.example.com", z.asked[1])

	// Synthetic: an own record needs no walk, and np no lookup of the name.
	z = &fakeZone{records: map[string]dnsshake.DnsRecord{"_dmarc.example.com": txt("v=DMARC1; p=none; np=reject")}}
	_, err = discoverDmarc(z.query, "example.com")
	require.NoError(t, err)
	assert.Equal(t, []string{"TXT _dmarc.example.com"}, z.asked)
}

func TestDiscoverDmarcLookupFailure(t *testing.T) {
	// Synthetic: a lookup that fails at each step of the discovery.
	failures := map[string]dnsshake.DnsRecord{
		"timeout":  {ErrorMessage: "read udp: i/o timeout"},
		"servfail": {RCode: "SERVFAIL"},
		"refused":  {RCode: "REFUSED"},
	}
	for name, failure := range failures {
		for _, failing := range []string{"_dmarc.a.mail.example.com", "_dmarc.mail.example.com", "_dmarc.com", "a.mail.example.com"} {
			t.Run(name+" at "+failing, func(t *testing.T) {
				z := &fakeZone{records: map[string]dnsshake.DnsRecord{
					"_dmarc.example.com": txt("v=DMARC1; p=reject; np=none"),
					failing:              failure,
				}}
				got, err := discoverDmarc(z.query, "a.mail.example.com")
				assert.Nil(t, got)
				assert.ErrorIs(t, err, llx.ErrTargetUnavailable)
				assert.ErrorContains(t, err, " of "+failing+": ")
			})
		}
	}
}

func TestNewDmarcRecord(t *testing.T) {
	// Synthetic: the tags RFC 9989 added.
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	rec, err := newDmarcRecord(runtime, "a", "v=DMARC1; p=reject; np=quarantine; t=y; psd=n")
	require.NoError(t, err)
	assert.Equal(t, "quarantine", rec.NonexistentSubdomainPolicy.Data)
	assert.True(t, rec.TestModeEnabled.Data)
	assert.Equal(t, "n", rec.PublicSuffixDomain.Data)

	rec, err = newDmarcRecord(runtime, "b", "v=DMARC1; p=reject; t=n")
	require.NoError(t, err)
	assert.False(t, rec.TestModeEnabled.Data)
	assert.Empty(t, rec.NonexistentSubdomainPolicy.Data)
	assert.Empty(t, rec.PublicSuffixDomain.Data)
	assert.Equal(t, int64(100), rec.Percentage.Data)
}
