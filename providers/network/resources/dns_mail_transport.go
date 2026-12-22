// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/resources/dnsshake"
	"go.mondoo.com/mql/types"
)

const (
	mtaStsVersion       = "STSv1"
	tlsReportingVersion = "TLSRPTv1"

	// RFC 8461 section 3.3 suggests both limits for senders.
	mtaStsFetchTimeout = time.Minute
	mtaStsMaxPolicy    = 64 * 1024

	// RFC 8461 section 3.2: one year is the largest max_age.
	mtaStsMaxAge = 31557600
)

// reMtaStsID is sts-id of RFC 8461 section 3.1.
var reMtaStsID = regexp.MustCompile(`^[A-Za-z0-9]{1,32}$`)

// txtLookupFailure returns an Unavailable error when the TXT lookup of name
// went unanswered, and nil when it was answered, including with no records.
func txtLookupFailure(name string, records map[string]dnsshake.DnsRecord) error {
	rec, ok := records["TXT"]
	if !ok {
		return nil
	}
	reason := rec.ErrorMessage
	if reason == "" && rec.RCode == dns.RcodeToString[dns.RcodeServerFailure] {
		reason = "the resolver answered SERVFAIL"
	}
	if reason == "" {
		return nil
	}
	return llx.Unavailable(errors.New("cannot read the TXT records of " + name + ": " + reason))
}

// queryTxt returns the TXT records of name. A name without any is an empty
// list, a lookup that went unanswered is an error.
func queryTxt(name string) ([]string, error) {
	shaker, err := dnsshake.New(name)
	if err != nil {
		return nil, err
	}
	records, err := shaker.Query("TXT")
	if err != nil {
		return nil, err
	}
	if err := txtLookupFailure(name, records); err != nil {
		return nil, err
	}
	rec, ok := records["TXT"]
	if !ok || rec.RCode != dns.RcodeToString[dns.RcodeSuccess] {
		return nil, nil
	}
	return rec.RData, nil
}

// singleVersionedRecord picks the record senders act on: RFC 8461 section 3.1
// and RFC 8460 section 3 both drop the records that do not start with the
// version tag, and treat anything but exactly one remaining record as none.
// The version tag is case-sensitive in both.
func singleVersionedRecord(txts []string, version string) (string, bool) {
	found := ""
	count := 0
	for _, txt := range txts {
		rest, ok := strings.CutPrefix(txt, "v="+version)
		if !ok || !strings.HasPrefix(strings.TrimLeft(rest, " \t"), ";") {
			continue
		}
		found = txt
		count++
	}
	return found, count == 1
}

// recordField returns the value of one `name=value` field of a record. Field
// names are case-sensitive in both RFCs. The first field of a name wins.
func recordField(txt string, name string) string {
	for part := range strings.SplitSeq(txt, ";") {
		key, value, ok := strings.Cut(strings.Trim(part, " \t"), "=")
		if ok && key == name {
			return value
		}
	}
	return ""
}

func (d *mqlDns) mtaSts() (*mqlDnsMtaStsRecord, error) {
	if d.Fqdn.Data == "" {
		d.MtaSts.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	name := "_mta-sts." + d.Fqdn.Data
	txts, err := queryTxt(name)
	if err != nil {
		return nil, err
	}

	txt, ok := singleVersionedRecord(txts, mtaStsVersion)
	id := recordField(txt, "id")
	if !ok || !reMtaStsID.MatchString(id) {
		d.MtaSts.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	res, err := CreateResource(d.MqlRuntime, "dns.mtaStsRecord", map[string]*llx.RawData{
		"__id":     llx.StringData("dns.mtaSts/" + name),
		"dnsTxt":   llx.StringData(txt),
		"version":  llx.StringData(mtaStsVersion),
		"policyId": llx.StringData(id),
	})
	if err != nil {
		return nil, err
	}
	record := res.(*mqlDnsMtaStsRecord)
	record.policyDomain = d.Fqdn.Data
	return record, nil
}

func (d *mqlDns) tlsReporting() (*mqlDnsTlsReportingRecord, error) {
	if d.Fqdn.Data == "" {
		d.TlsReporting.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	name := "_smtp._tls." + d.Fqdn.Data
	txts, err := queryTxt(name)
	if err != nil {
		return nil, err
	}

	txt, ok := singleVersionedRecord(txts, tlsReportingVersion)
	uris := dmarcUris(recordField(txt, "rua"))
	// a record must name at least one destination
	if !ok || len(uris) == 0 {
		d.TlsReporting.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	res, err := CreateResource(d.MqlRuntime, "dns.tlsReportingRecord", map[string]*llx.RawData{
		"__id":       llx.StringData("dns.tlsReporting/" + name),
		"dnsTxt":     llx.StringData(txt),
		"version":    llx.StringData(tlsReportingVersion),
		"reportUris": llx.ArrayData(uris, types.String),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlDnsTlsReportingRecord), nil
}

type mqlDnsMtaStsRecordInternal struct {
	policyDomain string
}

func (r *mqlDnsMtaStsRecord) policy() (*mqlDnsMtaStsPolicyFile, error) {
	host := "mta-sts." + strings.TrimSuffix(r.policyDomain, ".")
	url := "https://" + host + "/.well-known/mta-sts.txt"

	// Ask for the host first. Behind an HTTP proxy, the proxy resolves it, and
	// a missing host comes back as a gateway error like any other failure.
	shaker, err := dnsshake.New(host)
	if err != nil {
		return nil, err
	}
	if records, err := shaker.Query("A", "AAAA"); err == nil && hasNoAddress(records) {
		r.Policy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	raw, err := fetchMtaStsPolicy(newMtaStsClient(), url)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		r.Policy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	policy, err := parseMtaStsPolicy(string(raw))
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("cannot parse the MTA-STS policy at %s: %w", url, err))
	}

	res, err := CreateResource(r.MqlRuntime, "dns.mtaStsPolicyFile", map[string]*llx.RawData{
		"__id":          llx.StringData("dns.mtaStsPolicyFile/" + url),
		"url":           llx.StringData(url),
		"version":       llx.StringData(policy.version),
		"mode":          llx.StringData(policy.mode),
		"maxAgeSeconds": llx.IntData(policy.maxAge),
		"mxPatterns":    llx.ArrayData(llx.TArr2Raw(policy.mx), types.String),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlDnsMtaStsPolicyFile), nil
}

// hasNoAddress reports whether the A and AAAA lookups of a host were both
// answered and neither holds an address. A lookup that went unanswered says
// nothing about the host.
func hasNoAddress(records map[string]dnsshake.DnsRecord) bool {
	for _, t := range []string{"A", "AAAA"} {
		rec, ok := records[t]
		if !ok {
			continue // an answer without records of the type
		}
		if len(rec.RData) > 0 || rec.ErrorMessage != "" {
			return false
		}
		if rec.RCode != dns.RcodeToString[dns.RcodeNameError] && rec.RCode != dns.RcodeToString[dns.RcodeSuccess] {
			return false
		}
	}
	return true
}

// newMtaStsClient returns a client that does not follow redirects: RFC 8461
// section 3.3 forbids it, so a policy behind one does not count.
func newMtaStsClient() *http.Client {
	return &http.Client{
		Timeout: mtaStsFetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// fetchMtaStsPolicy reads the policy file. It returns nil without an error
// when the policy host does not exist or answers that it serves no policy,
// and an error when the question could not be answered.
func fetchMtaStsPolicy(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		if dnsErr, ok := errors.AsType[*net.DNSError](err); ok && dnsErr.IsNotFound {
			return nil, nil
		}
		if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
			return nil, llx.Unavailable(err)
		}
		if _, ok := errors.AsType[*net.OpError](err); ok {
			return nil, llx.Unavailable(err)
		}
		// an invalid certificate ends up here
		return nil, err
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, llx.TooManyRequests(fmt.Errorf("%s answered with status %d", url, resp.StatusCode))
	case resp.StatusCode >= 500:
		return nil, llx.Unavailable(fmt.Errorf("%s answered with status %d", url, resp.StatusCode))
	default:
		return nil, nil
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, mtaStsMaxPolicy+1))
	if err != nil {
		return nil, llx.Unavailable(err)
	}
	if len(raw) > mtaStsMaxPolicy {
		return nil, llx.MalformedData(fmt.Errorf("the MTA-STS policy at %s is larger than %d bytes", url, mtaStsMaxPolicy))
	}
	return raw, nil
}

type mtaStsPolicy struct {
	version string
	mode    string
	maxAge  int64
	mx      []string
}

// parseMtaStsPolicy parses a policy file (RFC 8461 section 3.2). Unknown keys
// are ignored, and of a repeated key other than mx only the first counts.
func parseMtaStsPolicy(raw string) (*mtaStsPolicy, error) {
	policy := &mtaStsPolicy{mx: []string{}}
	seen := map[string]string{}
	for line := range strings.SplitSeq(raw, "\n") {
		key, value, ok := strings.Cut(strings.TrimRight(line, " \t\r"), ":")
		if !ok {
			continue
		}
		value = strings.TrimLeft(value, " \t")
		if key == "mx" {
			if value != "" {
				policy.mx = append(policy.mx, value)
			}
			continue
		}
		if _, repeated := seen[key]; !repeated {
			seen[key] = value
		}
	}

	policy.version = seen["version"]
	if policy.version != mtaStsVersion {
		return nil, fmt.Errorf("unsupported version %q", policy.version)
	}
	policy.mode = seen["mode"]
	switch policy.mode {
	case "enforce", "testing":
		if len(policy.mx) == 0 {
			return nil, fmt.Errorf("mode %q without an mx entry", policy.mode)
		}
	case "none":
	default:
		return nil, fmt.Errorf("unknown mode %q", policy.mode)
	}
	maxAge, err := strconv.ParseInt(seen["max_age"], 10, 64)
	if err != nil || maxAge < 0 || maxAge > mtaStsMaxAge {
		return nil, fmt.Errorf("invalid max_age %q", seen["max_age"])
	}
	policy.maxAge = maxAge
	return policy, nil
}
