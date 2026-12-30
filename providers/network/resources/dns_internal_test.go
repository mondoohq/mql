// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/connection"
	"go.mondoo.com/mql/utils/syncx"
)

func TestParseSPF(t *testing.T) {
	cases := []struct {
		name             string
		txt              string
		wantVersion      string
		wantMechanisms   []string
		wantAllQualifier string
	}{
		{
			name:             "softfail all",
			txt:              "v=spf1 include:_spf.google.com ip4:192.0.2.0/24 ~all",
			wantVersion:      "spf1",
			wantMechanisms:   []string{"include:_spf.google.com", "ip4:192.0.2.0/24", "~all"},
			wantAllQualifier: "~",
		},
		{
			name:             "hard fail all",
			txt:              "v=spf1 a mx -all",
			wantVersion:      "spf1",
			wantMechanisms:   []string{"a", "mx", "-all"},
			wantAllQualifier: "-",
		},
		{
			name:             "bare all defaults to pass qualifier",
			txt:              "v=spf1 a all",
			wantVersion:      "spf1",
			wantMechanisms:   []string{"a", "all"},
			wantAllQualifier: "+",
		},
		{
			name:             "no all mechanism",
			txt:              "v=spf1 include:_spf.example.com",
			wantVersion:      "spf1",
			wantMechanisms:   []string{"include:_spf.example.com"},
			wantAllQualifier: "",
		},
		{
			name:             "all substring in include is not the all mechanism",
			txt:              "v=spf1 include:spf.recall.example -all",
			wantVersion:      "spf1",
			wantMechanisms:   []string{"include:spf.recall.example", "-all"},
			wantAllQualifier: "-",
		},
		{
			name:             "first all wins when multiple are present",
			txt:              "v=spf1 ~all -all",
			wantVersion:      "spf1",
			wantMechanisms:   []string{"~all", "-all"},
			wantAllQualifier: "~",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			version, mechanisms, allQualifier := parseSPF(tc.txt)
			assert.Equal(t, tc.wantVersion, version)
			assert.Equal(t, tc.wantMechanisms, mechanisms)
			assert.Equal(t, tc.wantAllQualifier, allQualifier)
		})
	}
}

func TestParseDMARC(t *testing.T) {
	tags := parseDMARC("v=DMARC1; p=reject; sp=quarantine; rua=mailto:agg@example.com; ruf=mailto:f1@example.com, mailto:f2@example.com; pct=50; aspf=s; adkim=r")
	assert.Equal(t, "DMARC1", tags["v"])
	assert.Equal(t, "reject", tags["p"])
	assert.Equal(t, "quarantine", tags["sp"])
	assert.Equal(t, "s", tags["aspf"])
	assert.Equal(t, "r", tags["adkim"])
	assert.Equal(t, "50", tags["pct"])

	// case-insensitive keys, whitespace tolerant
	assert.Equal(t, "DMARC1", parseDMARC(" V=DMARC1 ; P=none ")["v"])
	assert.Equal(t, "none", parseDMARC(" V=DMARC1 ; P=none ")["p"])
}

// Synthetic: TXT record sets at a _dmarc name.
func TestDmarcRecords(t *testing.T) {
	reject := "v=DMARC1; p=reject"
	none := "v=DMARC1; p=none"

	assert.Equal(t, []string{reject}, dmarcRecords([]string{" " + reject + " "}))
	assert.Equal(t, []string{reject}, dmarcRecords([]string{"v=spf1 -all", reject, "some-verification=1"}),
		"other TXT records do not count")
	assert.Equal(t, []string{reject, none}, dmarcRecords([]string{reject, none}))
	assert.Empty(t, dmarcRecords([]string{"v=spf1 -all"}))
}

func TestEffectiveDmarcRecord(t *testing.T) {
	reject := "v=DMARC1; p=reject"
	none := "v=DMARC1; p=none"

	assert.Equal(t, reject, effectiveDmarcRecord("_dmarc.example.com", []string{"v=spf1 -all", reject}))
	assert.Empty(t, effectiveDmarcRecord("_dmarc.example.com", nil))
	// RFC 7489 section 6.6.3: with several records DMARC is not applied,
	// whichever of them the resolver returns first.
	assert.Empty(t, effectiveDmarcRecord("_dmarc.example.com", []string{reject, none}))
	assert.Empty(t, effectiveDmarcRecord("_dmarc.example.com", []string{none, reject}))
}

func TestDmarcUris(t *testing.T) {
	assert.Equal(t, []any{"mailto:a@x.com", "mailto:b@y.com"}, dmarcUris("mailto:a@x.com, mailto:b@y.com"))
	assert.Equal(t, []any{}, dmarcUris(""))
	assert.Equal(t, []any{"mailto:a@x.com"}, dmarcUris("mailto:a@x.com"))
}

// TestDictTTL guards the JsonToDict key/type contract for a record's TTL: the
// map comes from json.Marshal/Unmarshal of dnsshake.DnsRecord, so the key is the
// json tag "ttl" (not "TTL") and the number is float64 (not int64). Reading the
// wrong key silently dropped the TTL; asserting .(int64) would panic.
func TestDictTTL(t *testing.T) {
	t.Run("reads the lowercase json-tag key as float64", func(t *testing.T) {
		got, ok := dictTTL(map[string]any{"ttl": float64(3600)})
		assert.True(t, ok)
		assert.Equal(t, int64(3600), got)
	})
	t.Run("uppercase TTL key is absent (the original bug)", func(t *testing.T) {
		_, ok := dictTTL(map[string]any{"TTL": float64(3600)})
		assert.False(t, ok)
	})
	t.Run("missing key", func(t *testing.T) {
		_, ok := dictTTL(map[string]any{"name": "example.com."})
		assert.False(t, ok)
	})
	t.Run("does not panic on an int64 value (wrong type)", func(t *testing.T) {
		assert.NotPanics(t, func() {
			_, ok := dictTTL(map[string]any{"ttl": int64(3600)})
			assert.False(t, ok)
		})
	})
}

func TestSpfAndDkimReportAFailedTXTLookup(t *testing.T) {
	d := &mqlDns{Fqdn: plugin.TValue[string]{Data: "example.com", State: plugin.StateIsSet}}
	failures := map[string]map[string]any{
		"transport": {"TXT": map[string]any{
			"type":         "TXT",
			"rCode":        "",
			"errorMessage": "the TXT answer for example.com did not fit in a datagram, and the TCP retry failed",
		}},
		// Measured: 8.8.8.8 answered the TXT lookup of dnssec-failed.org
		// with SERVFAIL, 2026-12-04.
		"servfail": {"TXT": map[string]any{"type": "TXT", "rCode": "SERVFAIL"}},
	}

	for failure, params := range failures {
		for name, read := range map[string]func(any) ([]any, error){"spf": d.spfFromParams, "dkim": d.dkim} {
			t.Run(name+" "+failure+" structured errors", func(t *testing.T) {
				withStructuredErrors(t, true)
				_, err := read(params)
				require.Error(t, err)
				assert.ErrorIs(t, err, llx.ErrTargetUnavailable)
				assert.Contains(t, err.Error(), "the TXT records of example.com")
			})

			t.Run(name+" "+failure+" v13", func(t *testing.T) {
				withStructuredErrors(t, false)
				entries, err := read(params)
				require.NoError(t, err)
				assert.Empty(t, entries)
			})
		}
	}
}

func TestRecordsArePartialWhenATypeLookupFailed(t *testing.T) {
	d := &mqlDns{Fqdn: plugin.TValue[string]{Data: "example.com", State: plugin.StateIsSet}}
	params := map[string]any{
		"TXT":  map[string]any{"type": "TXT", "rCode": "", "errorMessage": "the TXT answer for example.com did not fit in a datagram, and the TCP retry failed"},
		"CAA":  map[string]any{"type": "CAA", "rCode": "", "errorMessage": "read udp: i/o timeout"},
		"AAAA": map[string]any{"type": "AAAA", "rCode": "NXDOMAIN"},
		// Measured: 8.8.8.8 answered SERVFAIL for the A, TXT, MX and CNAME
		// lookups of dnssec-failed.org (broken DNSSEC), 2026-12-04. A
		// SERVFAIL is a resolver that could not answer, not a name without
		// CNAME records.
		"CNAME": map[string]any{"type": "CNAME", "rCode": "SERVFAIL"},
	}

	// Not behind the structured-errors flag: the gaps ride beside the value,
	// which a consumer that does not read them sees exactly as before.
	for _, on := range []bool{true, false} {
		withStructuredErrors(t, on)
		res, err := d.records(params)
		assert.Empty(t, res)

		gaps, partial := llx.CoverageGapsOf(err)
		require.True(t, partial, "a failed type lookup makes the list partial, not failed")
		require.Len(t, gaps, 3)
		for i, typ := range []string{"CAA", "CNAME", "TXT"} {
			assert.ErrorIs(t, gaps[i], llx.ErrTargetUnavailable)
			assert.Equal(t, llx.ErrorScope_ERROR_SCOPE_PARTITION, gaps[i].Scope)
			assert.Equal(t, typ, gaps[i].ScopeID)
			assert.Contains(t, gaps[i].Error(), "the "+typ+" records of example.com")
		}
	}

	// A name that answered every type, with records or without, is complete.
	res, err := d.records(map[string]any{"AAAA": map[string]any{"type": "AAAA", "rCode": "NXDOMAIN"}})
	assert.NoError(t, err)
	assert.Empty(t, res)

	// Measured, 2026-12-04, for mondoo.com, github.com and wikipedia.org:
	// Quad9 (9.9.9.9) answered SERVFAIL for MAILA, MAILB, NSEC3, OPT, RRSIG,
	// TKEY and TSIG, and 1.1.1.1 and 8.8.8.8 for MAILA, MAILB, RRSIG, TKEY
	// and TSIG; 1.1.1.1 answered ANY with NOTIMP; Cloudflare's and AWS's
	// nameservers answered RRSIG with REFUSED, and FORMERR for OPT, TKEY,
	// TSIG, MAILA and MAILB. Those answers come back for every name, so they
	// are no gap, or every list on these resolvers would be partial.
	policy := map[string]any{
		"A":     map[string]any{"type": "A", "rCode": "NXDOMAIN"},
		"ANY":   map[string]any{"type": "ANY", "rCode": "NOTIMP"},
		"OPT":   map[string]any{"type": "OPT", "rCode": "FORMERR"},
		"RRSIG": map[string]any{"type": "RRSIG", "rCode": "REFUSED"},
	}
	for _, typ := range []string{"MAILA", "MAILB", "NSEC3", "RRSIG", "TKEY", "TSIG"} {
		policy[typ] = map[string]any{"type": typ, "rCode": "SERVFAIL"}
	}
	res, err = d.records(policy)
	assert.NoError(t, err)
	assert.Empty(t, res)
}

// records and authoritativeRecords answer the same name, class and type, and
// differ in the TTL: the resolver's remaining cache time against the value the
// zone configures. Resources are cached by id, so the two must not share one,
// or whichever field a query reads first supplies the TTL for both.
func TestAuthoritativeRecordsKeepTheirOwnTTL(t *testing.T) {
	answer := func(ttl float64) map[string]any {
		return map[string]any{"A": map[string]any{
			"name": "example.com.", "class": "IN", "type": "A", "rCode": "NOERROR",
			"ttl": ttl, "rData": []any{"192.0.2.1"},
		}}
	}
	cached, configured := answer(5), answer(300)

	ttlOf := func(t *testing.T, recs []any) int64 {
		t.Helper()
		require.Len(t, recs, 1)
		return recs[0].(*mqlDnsRecord).Ttl.Data
	}

	for name, authoritativeFirst := range map[string]bool{"records first": false, "authoritative first": true} {
		t.Run(name, func(t *testing.T) {
			d := &mqlDns{
				MqlRuntime: &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}},
				Fqdn:       plugin.TValue[string]{Data: "example.com", State: plugin.StateIsSet},
			}

			var recs, auth []any
			var err error
			if authoritativeFirst {
				auth, err = d.authoritativeRecords(configured)
				require.NoError(t, err)
				recs, err = d.records(cached)
				require.NoError(t, err)
			} else {
				recs, err = d.records(cached)
				require.NoError(t, err)
				auth, err = d.authoritativeRecords(configured)
				require.NoError(t, err)
			}

			assert.Equal(t, int64(5), ttlOf(t, recs))
			assert.Equal(t, int64(300), ttlOf(t, auth))
		})
	}
}

// A failed MX lookup leaves the entry without data. Read as an empty list, it
// passed every check over the domain's mail exchangers without one being read.
func TestMxReportsAFailedLookup(t *testing.T) {
	d := &mqlDns{Fqdn: plugin.TValue[string]{Data: "example.com", State: plugin.StateIsSet}}
	failures := map[string]map[string]any{
		"transport": {"MX": map[string]any{
			"type":         "MX",
			"rCode":        "",
			"errorMessage": "read udp: i/o timeout",
		}},
		// Measured: 8.8.8.8 answered the MX lookup of dnssec-failed.org with
		// SERVFAIL, 2026-12-04.
		"servfail": {"MX": map[string]any{"type": "MX", "rCode": "SERVFAIL"}},
	}

	for failure, params := range failures {
		t.Run(failure+" structured errors", func(t *testing.T) {
			withStructuredErrors(t, true)
			_, err := d.mx(params)
			require.Error(t, err)
			assert.ErrorIs(t, err, llx.ErrTargetUnavailable)
			assert.Contains(t, err.Error(), "the MX records of example.com")
		})

		t.Run(failure+" v13", func(t *testing.T) {
			withStructuredErrors(t, false)
			entries, err := d.mx(params)
			require.NoError(t, err)
			assert.Empty(t, entries)
		})
	}

	// A name that answered MX with NXDOMAIN has no mail exchangers.
	withStructuredErrors(t, true)
	entries, err := d.mx(map[string]any{"MX": map[string]any{"type": "MX", "rCode": "NXDOMAIN"}})
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestMxRecordSmtp(t *testing.T) {
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = connection.NewHostConnection(1, &inventory.Asset{}, &inventory.Config{Host: "example.com"})

	mx := func(exchange string) *mqlDnsMxRecord {
		return &mqlDnsMxRecord{
			MqlRuntime: runtime,
			Name:       plugin.TValue[string]{Data: "example.com", State: plugin.StateIsSet},
			DomainName: plugin.TValue[string]{Data: exchange, State: plugin.StateIsSet},
		}
	}

	// Measured: the MX exchange of gmail.com as the resolver returns it, with
	// the trailing dot, 2026-12-20.
	s, err := mx("gmail-smtp-in.l.google.com.").smtp()
	require.NoError(t, err)
	require.NotNil(t, s)
	sock := s.Socket.Data
	assert.Equal(t, "gmail-smtp-in.l.google.com", sock.Address.Data)
	assert.Equal(t, int64(25), sock.Port.Data)
	assert.Equal(t, "tcp", sock.Protocol.Data)

	// Synthetic: a null MX (RFC 7505) names no server.
	rec := mx(".")
	s, err = rec.smtp()
	require.NoError(t, err)
	assert.Nil(t, s)
	assert.True(t, rec.Smtp.IsNull())
}

func withStructuredErrors(t *testing.T, on bool) {
	t.Helper()
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
	if on {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	} else {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
	}
}

// Synthetic: record forms RFC 6376 sections 3.2 and 3.6.1 allow, next to other
// TXT records that also use tag=value lists.
func TestDkimRecordSelection(t *testing.T) {
	const key = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
	const selector = "sel._domainkey.example.com"

	tests := map[string]struct {
		fqdn  string
		txt   string
		found bool
		valid bool
	}{
		"versioned":                            {selector, "v=DKIM1; k=ed25519; p=" + key, true, true},
		"versioned outside of _domainkey":      {"example.com", "v=DKIM1; k=ed25519; p=" + key, true, true},
		"whitespace around the separators":     {selector, "v = DKIM1 ; k = ed25519 ; p = " + key, true, true},
		"escaped tab":                          {selector, `v=DKIM1\009;\009k=ed25519; p=11qYAYKxCrfVS/7TyWQH\009Og7hcvPapiMlrwIaaPcHURo=`, true, true},
		"no version":                           {selector, "k=ed25519; p=" + key, true, true},
		"no version, trailing dot, upper case": {"SEL._DomainKey.example.com.", "k=ed25519; p=" + key, true, true},
		"no version, revoked":                  {selector, "p=", true, false},
		"no version outside of _domainkey":     {"example.com", "k=ed25519; p=" + key, false, false},
		"no version and no key":                {selector, "t=y; o=~", false, false},
		"version not first":                    {selector, "p=" + key + "; v=DKIM1", false, false},
		"other version":                        {selector, "v=DKIM2; p=" + key, false, false},
		"spf":                                  {selector, "v=spf1 include:example.net -all", false, false},
		"dmarc":                                {selector, "v=DMARC1; p=reject", false, false},
		"verification token":                   {selector, "example-site-verification=abc123", false, false},
		"free text":                            {selector, "see p=1; thanks", false, false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			d := &mqlDns{
				MqlRuntime: &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}},
				Fqdn:       plugin.TValue[string]{Data: tc.fqdn, State: plugin.StateIsSet},
			}
			records, err := d.dkim(map[string]any{"TXT": map[string]any{
				"name": tc.fqdn, "rCode": "NOERROR", "rData": []any{tc.txt},
			}})
			require.NoError(t, err)
			if !tc.found {
				assert.Empty(t, records)
				return
			}
			require.Len(t, records, 1)
			record := records[0].(*mqlDnsDkimRecord)
			assert.Equal(t, tc.txt, record.DnsTxt.Data)
			valid, err := record.valid()
			require.NoError(t, err)
			assert.Equal(t, tc.valid, valid)
		})
	}
}
