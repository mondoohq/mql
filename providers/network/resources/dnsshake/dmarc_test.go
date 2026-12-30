// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package dnsshake

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseDmarcTags(t *testing.T) {
	tags := ParseDmarcTags("v=DMARC1; p=reject; sp=quarantine; rua=mailto:agg@example.com; ruf=mailto:f1@example.com, mailto:f2@example.com; pct=50; aspf=s; adkim=r")
	assert.Equal(t, "DMARC1", tags["v"])
	assert.Equal(t, "reject", tags["p"])
	assert.Equal(t, "quarantine", tags["sp"])
	assert.Equal(t, "s", tags["aspf"])
	assert.Equal(t, "r", tags["adkim"])
	assert.Equal(t, "50", tags["pct"])

	// case-insensitive keys, whitespace tolerant
	assert.Equal(t, "DMARC1", ParseDmarcTags(" V=DMARC1 ; P=none ")["v"])
	assert.Equal(t, "none", ParseDmarcTags(" V=DMARC1 ; P=none ")["p"])
}

func TestParseDmarc(t *testing.T) {
	rec := ParseDmarc(" v=DMARC1; p=reject; sp=none; rua=mailto:agg@example.com, mailto:b@example.net; pct=50; aspf=s; adkim=r ")
	assert.Equal(t, DmarcRecord{
		Raw:                 "v=DMARC1; p=reject; sp=none; rua=mailto:agg@example.com, mailto:b@example.net; pct=50; aspf=s; adkim=r",
		Version:             "DMARC1",
		Policy:              "reject",
		SubdomainPolicy:     "none",
		Percentage:          50,
		AggregateReportUris: []string{"mailto:agg@example.com", "mailto:b@example.net"},
		ForensicReportUris:  []string{},
		SpfAlignment:        "s",
		DkimAlignment:       "r",
	}, rec)

	// pct defaults to 100, also when it is not a number
	assert.Equal(t, int64(100), ParseDmarc("v=DMARC1; p=none").Percentage)
	assert.Equal(t, int64(100), ParseDmarc("v=DMARC1; p=none; pct=x").Percentage)
}

// Synthetic: TXT record sets at a _dmarc name.
func TestDmarcRecords(t *testing.T) {
	reject := "v=DMARC1; p=reject"
	none := "v=DMARC1; p=none"

	assert.Equal(t, []string{reject}, DmarcRecords([]string{" " + reject + " "}))
	assert.Equal(t, []string{reject}, DmarcRecords([]string{"v=spf1 -all", reject, "some-verification=1"}),
		"other TXT records do not count")
	assert.Equal(t, []string{reject, none}, DmarcRecords([]string{reject, none}))
	assert.Empty(t, DmarcRecords([]string{"v=spf1 -all"}))
	assert.True(t, IsDmarcRecord("V=dmarc1; p=none"))
	assert.False(t, IsDmarcRecord("v=spf1 -all"))
}

func TestEffectiveDmarcRecord(t *testing.T) {
	reject := "v=DMARC1; p=reject"
	none := "v=DMARC1; p=none"

	rec, n := EffectiveDmarcRecord([]string{"v=spf1 -all", reject})
	assert.Equal(t, reject, rec)
	assert.Equal(t, 1, n)

	rec, n = EffectiveDmarcRecord(nil)
	assert.Empty(t, rec)
	assert.Equal(t, 0, n)

	// RFC 7489 section 6.6.3: with several records DMARC is not applied,
	// whichever of them the resolver returns first.
	for _, txts := range [][]string{{reject, none}, {none, reject}} {
		rec, n = EffectiveDmarcRecord(txts)
		assert.Empty(t, rec)
		assert.Equal(t, 2, n)
	}
}

func TestDmarcUris(t *testing.T) {
	assert.Equal(t, []string{"mailto:a@x.com", "mailto:b@y.com"}, dmarcUris("mailto:a@x.com, mailto:b@y.com"))
	assert.Equal(t, []string{}, dmarcUris(""))
	assert.Equal(t, []string{"mailto:a@x.com"}, dmarcUris("mailto:a@x.com"))
}
