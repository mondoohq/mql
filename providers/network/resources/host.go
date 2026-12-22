// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net"

	"github.com/miekg/dns"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/connection"
	"go.mondoo.com/mql/providers/network/resources/dnsshake"
)

// network.host is the asset this provider connects to (ADR 031). Before it
// existed the connected host was only reachable through resources that quietly
// defaulted their target to it - `dns.records` meaning *this* host's records -
// which left nothing for a query to be rooted at.
func (r *mqlNetworkHost) id() (string, error) {
	return "network.host/" + r.MqlRuntime.Connection.(*connection.HostConnection).FQDN(), nil
}

func (r *mqlNetworkHost) fqdn() (string, error) {
	return r.MqlRuntime.Connection.(*connection.HostConnection).FQDN(), nil
}

// scheme is what the target was given with. The connection stores it as the
// runtime, and leaves it empty when the target carried none - which it then
// reads as HTTPS.
func (r *mqlNetworkHost) scheme() (string, error) {
	conn := r.MqlRuntime.Connection.(*connection.HostConnection)
	if conn.Conf == nil {
		return "", nil
	}
	return conn.Conf.Runtime, nil
}

// The three aspects below are the same resources reached standalone with an
// explicit target - `dns("example.com")` - built here against the connected
// host instead. Each init already falls back to the connection when it gets no
// target, so passing none is what asks for *this* host.
//
// They are fields rather than aliases so `_{*}` and autocomplete can see them:
// glob expansion skips an implicit resource whose init takes an argument, having
// no way to know the argument is optional in practice.
func (r *mqlNetworkHost) domainName() (*mqlDomainName, error) {
	o, err := NewResource(r.MqlRuntime, "domainName", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return o.(*mqlDomainName), nil
}

func (r *mqlNetworkHost) dns() (*mqlDns, error) {
	o, err := NewResource(r.MqlRuntime, "dns", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return o.(*mqlDns), nil
}

func (r *mqlNetworkHost) tls() (*mqlTls, error) {
	o, err := NewResource(r.MqlRuntime, "tls", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return o.(*mqlTls), nil
}

func (r *mqlNetworkHost) smtp() (*mqlSmtp, error) {
	o, err := NewResource(r.MqlRuntime, "smtp", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return o.(*mqlSmtp), nil
}

// reverseRecords looks up the PTR record of the address the connection
// targets. dns.reverseRecords cannot: it starts from a name, and the dns
// resource of an address has none.
func (r *mqlNetworkHost) reverseRecords() ([]any, error) {
	address := r.MqlRuntime.Connection.(*connection.HostConnection).FQDN()
	if net.ParseIP(address) == nil {
		r.ReverseRecords.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	arpa, err := dns.ReverseAddr(address)
	if err != nil {
		return nil, err
	}
	shaker, err := dnsshake.New(arpa)
	if err != nil {
		return nil, err
	}
	records, err := shaker.Query("PTR")
	if err != nil {
		return nil, err
	}
	ptr, err := ptrAnswer(address, records)
	if err != nil {
		return nil, err
	}
	if ptr == nil {
		return []any{}, nil
	}
	record, err := newPtrRecord(r.MqlRuntime, *ptr)
	if err != nil {
		return nil, err
	}
	return []any{record}, nil
}

// ptrAnswer is the PTR record in the answer for an address, nil when the
// address has none. A lookup that got no answer, or that the resolver could not
// complete, is an error: it does not say the address has no name.
func ptrAnswer(address string, records map[string]dnsshake.DnsRecord) (*dnsshake.DnsRecord, error) {
	ptr, ok := records["PTR"]
	if !ok {
		// The name exists without a PTR record.
		return nil, nil
	}
	if ptr.Error != nil {
		return nil, llx.Unavailable(errors.New("cannot read the PTR record of " + address + ": " + ptr.Error.Error()))
	}
	switch ptr.RCode {
	case dns.RcodeToString[dns.RcodeSuccess]:
		return &ptr, nil
	case dns.RcodeToString[dns.RcodeNameError]:
		return nil, nil
	default:
		return nil, llx.Unavailable(errors.New("cannot read the PTR record of " + address + ": the resolver answered " + ptr.RCode))
	}
}
