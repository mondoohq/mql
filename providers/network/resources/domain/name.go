// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package domain

import (
	"net"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Domain Names https://datatracker.ietf.org/doc/html/rfc1035
// Public Suffix List https://publicsuffix.org
// Reserved Top-Level Domains https://datatracker.ietf.org/doc/html/rfc2606

// Domain embeds net/url and adds extra fields on top
type Name struct {
	Host                string
	Port                int
	EffectiveTLDPlusOne string
	TLD                 string
	IcannManagedTLD     bool
	Labels              []string
}

// Parse mirrors net/url.Parse except instead it returns
// a tld.URL, which contains extra fields.
//
// An IP address has no domain: Parse returns it as the Host, with the port when
// one is given, and leaves the domain fields empty.
func Parse(fqdn string) (Name, error) {
	// A bare IPv6 address is not a valid URL host: its last group would be
	// read as a port.
	if ip := net.ParseIP(strings.TrimSuffix(strings.TrimPrefix(fqdn, "["), "]")); ip != nil {
		return Name{Host: ip.String()}, nil
	}

	// check if fqdn has a scheme otherwise go does not parse the host properly
	if !strings.Contains(fqdn, "//") {
		fqdn = "//" + fqdn
	}

	url, err := url.Parse(fqdn)
	if err != nil {
		return Name{}, err
	}
	if url.Host == "" {
		return Name{}, nil
	}
	host, port := SplitHostPort(url.Host)
	if ip := net.ParseIP(host); ip != nil {
		return Name{Host: ip.String(), Port: port}, nil
	}

	// effective top-level domain + one label
	etldplusone, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return Name{}, err
	}

	suffix, icann := publicsuffix.PublicSuffix(strings.ToLower(host))
	if err != nil {
		return Name{}, err
	}

	return Name{
		Host:                host,
		Port:                port,
		EffectiveTLDPlusOne: etldplusone,
		TLD:                 suffix,
		IcannManagedTLD:     icann,
		Labels:              strings.Split(host, "."),
	}, nil
}

// SplitHostPort separates host and port. If the port is not valid, it returns
// the entire input as host, and it doesn't check the validity of the host.
// Unlike net.SplitHostPort, but per RFC 3986, it requires ports to be numeric.
// NOTE: method is copied from go package url under BSD license
func SplitHostPort(hostPort string) (host string, port int) {
	host = hostPort

	colon := strings.LastIndexByte(host, ':')
	if colon != -1 && validOptionalPort(host[colon:]) {
		var sPort string
		host, sPort = host[:colon], host[colon+1:]
		port, _ = strconv.Atoi(sPort)
	}

	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}

	return
}

// validOptionalPort reports whether port is either an empty string
// or matches /^:\d*$/
// NOTE: method is copied from go package url under BSD license
func validOptionalPort(port string) bool {
	if port == "" {
		return true
	}
	if port[0] != ':' {
		return false
	}
	for _, b := range port[1:] {
		if b < '0' || b > '9' {
			return false
		}
	}
	return true
}
