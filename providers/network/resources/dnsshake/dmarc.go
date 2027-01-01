// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package dnsshake

import (
	"strconv"
	"strings"
)

// DmarcRecord is a parsed DMARC record (RFC 7489 section 6.3).
type DmarcRecord struct {
	// Raw is the TXT record as published, without surrounding whitespace.
	Raw             string
	Version         string
	Policy          string
	SubdomainPolicy string
	// Percentage is the pct tag, 100 when it is absent or not a number.
	Percentage          int64
	AggregateReportUris []string
	ForensicReportUris  []string
	SpfAlignment        string
	DkimAlignment       string
}

// IsDmarcRecord reports whether a TXT record is a DMARC record: one that starts
// with the DMARC1 version tag (RFC 7489 section 6.6.3).
func IsDmarcRecord(txt string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=dmarc1")
}

// DmarcRecords returns the DMARC records among the TXT records of a name.
func DmarcRecords(txts []string) []string {
	res := []string{}
	for _, entry := range txts {
		if IsDmarcRecord(entry) {
			res = append(res, strings.TrimSpace(entry))
		}
	}
	return res
}

// EffectiveDmarcRecord returns the DMARC record that receivers apply among the
// TXT records of a _dmarc name, and how many DMARC records the name publishes.
// RFC 7489 section 6.6.3: a name with several records is treated like a name
// without one, so record is "" unless count is 1. Picking one of several would
// show a policy that is not in effect, chosen by the order of the answer.
func EffectiveDmarcRecord(txts []string) (record string, count int) {
	records := DmarcRecords(txts)
	if len(records) != 1 {
		return "", len(records)
	}
	return records[0], 1
}

// ParseDmarcTags splits a DMARC record into its tags, keyed by lowercase name.
func ParseDmarcTags(txt string) map[string]string {
	tags := map[string]string{}
	for part := range strings.SplitSeq(txt, ";") {
		name, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		tags[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
	}
	return tags
}

// ParseDmarc parses a DMARC record.
func ParseDmarc(txt string) DmarcRecord {
	txt = strings.TrimSpace(txt)
	tags := ParseDmarcTags(txt)
	percentage := int64(100) // DMARC defaults pct to 100 when the tag is absent
	if pct, ok := tags["pct"]; ok {
		if n, err := strconv.ParseInt(pct, 10, 64); err == nil {
			percentage = n
		}
	}
	return DmarcRecord{
		Raw:                 txt,
		Version:             tags["v"],
		Policy:              tags["p"],
		SubdomainPolicy:     tags["sp"],
		Percentage:          percentage,
		AggregateReportUris: dmarcUris(tags["rua"]),
		ForensicReportUris:  dmarcUris(tags["ruf"]),
		SpfAlignment:        tags["aspf"],
		DkimAlignment:       tags["adkim"],
	}
}

// dmarcUris splits a comma-separated rua or ruf tag value.
func dmarcUris(raw string) []string {
	uris := []string{}
	for u := range strings.SplitSeq(raw, ",") {
		if u = strings.TrimSpace(u); u != "" {
			uris = append(uris, u)
		}
	}
	return uris
}
