// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/url"
	"regexp"
	"strings"

	"github.com/miekg/dns"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/resources/dnsshake"
)

// dmarcWalkLabels is the longest parent name the tree walk of RFC 9989 section
// 4.10 asks for. With the name itself this makes at most eight queries.
const dmarcWalkLabels = 7

// reDmarcVersion is dmarc-version of RFC 9989 section 4.8. It must come first,
// and its value is case-sensitive.
var reDmarcVersion = regexp.MustCompile(`^[vV][ \t]*=[ \t]*DMARC1[ \t]*(;|$)`)

// dnsQuery looks up one record type of a name. Tests replace it.
type dnsQuery func(name string, recordType string) (map[string]dnsshake.DnsRecord, error)

func queryDns(name string, recordType string) (map[string]dnsshake.DnsRecord, error) {
	shaker, err := dnsshake.New(name)
	if err != nil {
		return nil, err
	}
	return shaker.Query(recordType)
}

// answered runs a query and reports whether the name exists. Only a success or
// NXDOMAIN answers the question. Everything else, a refusal included, is an
// error, because it would otherwise read as a domain without a policy.
func (query dnsQuery) answered(name string, recordType string) (rdata []string, exists bool, err error) {
	records, err := query(name, recordType)
	if err != nil {
		return nil, false, err
	}
	rec, ok := records[recordType]
	if !ok {
		return nil, true, nil // a success without records of the type
	}
	if err := unansweredLookup(name, recordType, rec); err != nil {
		return nil, false, err
	}
	return rec.RData, rec.RCode == dns.RcodeToString[dns.RcodeSuccess], nil
}

// unansweredLookup returns an Unavailable error unless the lookup of a record
// type got an answer: a success, or NXDOMAIN for a name that does not exist.
func unansweredLookup(name string, recordType string, rec dnsshake.DnsRecord) error {
	reason := rec.ErrorMessage
	if reason == "" {
		switch rec.RCode {
		case dns.RcodeToString[dns.RcodeSuccess], dns.RcodeToString[dns.RcodeNameError]:
			return nil
		}
		reason = "the resolver answered " + rec.RCode
	}
	return llx.Unavailable(errors.New("cannot read the " + recordType + " records of " + name + ": " + reason))
}

// dmarcRecordAt returns the DMARC record of a domain, or an empty string. More
// than one record counts as none (RFC 9989 section 4.10, step 2).
func (query dnsQuery) dmarcRecordAt(domain string) (string, error) {
	txts, _, err := query.answered("_dmarc."+domain, "TXT")
	if err != nil {
		return "", err
	}
	found := ""
	for _, txt := range txts {
		if !reDmarcVersion.MatchString(txt) {
			continue
		}
		if found != "" {
			return "", nil
		}
		found = txt
	}
	return found, nil
}

type effectiveDmarc struct {
	domain string
	txt    string
	policy string
}

// discoverDmarc finds the policy that applies to a name (RFC 9989 section
// 4.10.1). It returns nil when DMARC does not apply to the name.
func discoverDmarc(query dnsQuery, name string) (*effectiveDmarc, error) {
	txt, err := query.dmarcRecordAt(name)
	if err != nil {
		return nil, err
	}
	if txt != "" {
		if policies := parseDmarcPolicies(txt); policies != nil {
			return &effectiveDmarc{domain: name, txt: txt, policy: policies.own}, nil
		}
		return nil, nil
	}

	domain, txt, err := inheritedDmarcRecord(query, name)
	if err != nil || txt == "" {
		return nil, err
	}
	policies := parseDmarcPolicies(txt)
	if policies == nil {
		return nil, nil
	}

	policy := policies.subdomain
	if policies.nonexistent != policies.subdomain {
		// Section 3.2.13: a name does not exist when a query for it answers
		// NXDOMAIN. CNAME is the one type a resolver does not follow, so the
		// answer is about this name and not about the target of an alias.
		_, exists, err := query.answered(name, "CNAME")
		if err != nil {
			return nil, err
		}
		if !exists {
			policy = policies.nonexistent
		}
	}
	return &effectiveDmarc{domain: domain, txt: txt, policy: policy}, nil
}

// inheritedDmarcRecord walks the parents of a name and returns the record of
// its organizational domain, or else the one of its public suffix. The record
// is empty when neither has one.
func inheritedDmarcRecord(query dnsQuery, name string) (domain string, txt string, err error) {
	labels := strings.Split(name, ".")
	labels = labels[1:]
	if len(labels) > dmarcWalkLabels {
		labels = labels[len(labels)-dmarcWalkLabels:]
	}

	for ; len(labels) > 0; labels = labels[1:] {
		target := strings.Join(labels, ".")
		found, err := query.dmarcRecordAt(target)
		if err != nil {
			return "", "", err
		}
		if found == "" {
			continue
		}
		switch strings.ToLower(dmarcTag(found, "psd")) {
		case "n":
			return target, found, nil
		case "y":
			// The organizational domain is one label below the public suffix.
			// A record further down belongs to neither and does not count.
			if _, parent, _ := strings.Cut(domain, "."); parent == target {
				return domain, txt, nil
			}
			return target, found, nil
		}
		// without a psd tag, the record with the fewest labels wins
		domain, txt = target, found
	}
	return domain, txt, nil
}

type dmarcPolicies struct {
	own         string // p
	subdomain   string // sp, for names that exist
	nonexistent string // np, for names that do not
}

// parseDmarcPolicies reads the policies of a record. RFC 9989 section 4.10.1:
// with an invalid policy tag, a record that asks for aggregate reports counts
// as p=none, and any other as no DMARC at all (nil).
func parseDmarcPolicies(txt string) *dmarcPolicies {
	tags := parseDMARC(txt)
	policies := &dmarcPolicies{own: strings.ToLower(dmarcTag(txt, "p"))}
	valid := isDmarcPolicy(policies.own)

	policies.subdomain = policies.own
	if _, ok := tags["sp"]; ok {
		policies.subdomain = strings.ToLower(dmarcTag(txt, "sp"))
		valid = valid && isDmarcPolicy(policies.subdomain)
	}
	policies.nonexistent = policies.subdomain
	if _, ok := tags["np"]; ok {
		policies.nonexistent = strings.ToLower(dmarcTag(txt, "np"))
		valid = valid && isDmarcPolicy(policies.nonexistent)
	}
	if valid {
		return policies
	}

	for _, uri := range dmarcUris(tags["rua"]) {
		if u, err := url.Parse(uri.(string)); err == nil && u.Scheme != "" && (u.Opaque != "" || u.Host != "") {
			return &dmarcPolicies{own: "none", subdomain: "none", nonexistent: "none"}
		}
	}
	return nil
}

// dmarcTag returns the value of a tag, and an empty string when the tag is
// repeated. RFC 6376 section 3.2, which defines the format, forbids repeated
// tags, so receivers do not agree on which value counts.
func dmarcTag(txt string, name string) string {
	value := ""
	count := 0
	for part := range strings.SplitSeq(txt, ";") {
		if v, ok := parseDMARC(part)[name]; ok {
			value = v
			count++
		}
	}
	if count != 1 {
		return ""
	}
	return value
}

func isDmarcPolicy(value string) bool {
	return value == "none" || value == "quarantine" || value == "reject"
}

func (d *mqlDns) effectiveDmarc() (*mqlDnsEffectiveDmarcPolicy, error) {
	name := strings.ToLower(strings.TrimSuffix(d.Fqdn.Data, "."))
	if name == "" {
		d.EffectiveDmarc.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	found, err := discoverDmarc(queryDns, name)
	if err != nil {
		return nil, err
	}
	if found == nil {
		d.EffectiveDmarc.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	// Not the id of the `dmarc` field: that one also accepts records that
	// receivers discard, so the two can hold different records of one domain.
	record, err := newDmarcRecord(d.MqlRuntime, "dns.effectiveDmarc/_dmarc."+found.domain, found.txt)
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(d.MqlRuntime, "dns.effectiveDmarcPolicy", map[string]*llx.RawData{
		"__id":   llx.StringData("dns.effectiveDmarcPolicy/" + name),
		"domain": llx.StringData(found.domain),
		"policy": llx.StringData(found.policy),
		"record": llx.ResourceData(record, "dns.dmarcRecord"),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlDnsEffectiveDmarcPolicy), nil
}
