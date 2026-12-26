// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package netdb parses the files the C library's name resolution reads on
// Unix: hosts(5), services(5), protocols(5) and resolv.conf(5). Each parser
// keeps what the resolver would use and skips what it would ignore, so the
// result is the table that actually resolves.
package netdb

import (
	"bufio"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// Default paths of the files on Unix.
const (
	HostsPath      = "/etc/hosts"
	ServicesPath   = "/etc/services"
	ProtocolsPath  = "/etc/protocols"
	ResolvConfPath = "/etc/resolv.conf"
)

// record is one line that holds data: its 1-based line number and its
// fields, with the comment removed.
type record struct {
	Line   int
	Fields []string
}

// records reads the data lines of a file in which `#` starts a comment that
// runs to the end of the line.
func records(r io.Reader) ([]record, error) {
	var res []record
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	line := 0
	for scanner.Scan() {
		line++
		text := scanner.Text()
		if i := strings.IndexByte(text, '#'); i >= 0 {
			text = text[:i]
		}
		fields := strings.Fields(text)
		if len(fields) == 0 {
			continue
		}
		res = append(res, record{Line: line, Fields: fields})
	}
	return res, scanner.Err()
}

// Host is one line of the hosts file: an address and the names that resolve
// to it, the first being the canonical one.
type Host struct {
	Line    int
	IP      string
	Name    string
	Aliases []string
}

// ParseHosts parses a hosts file. A line whose first field is not an address,
// or that names no host, is ignored, as the resolver ignores it. An IPv6
// address may carry a zone (fe80::1%eth0).
func ParseHosts(r io.Reader) ([]Host, error) {
	recs, err := records(r)
	if err != nil {
		return nil, err
	}
	res := []Host{}
	for _, rec := range recs {
		if len(rec.Fields) < 2 {
			continue
		}
		if _, err := netip.ParseAddr(rec.Fields[0]); err != nil {
			continue
		}
		res = append(res, Host{Line: rec.Line, IP: rec.Fields[0], Name: rec.Fields[1], Aliases: rec.Fields[2:]})
	}
	return res, nil
}

// Service is one line of the services file: a service name, the port and
// transport protocol it is registered for, and its aliases.
type Service struct {
	Line     int
	Name     string
	Port     int64
	Protocol string
	Aliases  []string
}

// ParseServices parses a services file. A line without a port/protocol pair,
// or with a port outside 0 to 65535, is ignored.
func ParseServices(r io.Reader) ([]Service, error) {
	recs, err := records(r)
	if err != nil {
		return nil, err
	}
	res := []Service{}
	for _, rec := range recs {
		if len(rec.Fields) < 2 {
			continue
		}
		portStr, protocol, ok := strings.Cut(rec.Fields[1], "/")
		if !ok || protocol == "" {
			continue
		}
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			continue
		}
		res = append(res, Service{Line: rec.Line, Name: rec.Fields[0], Port: int64(port), Protocol: protocol, Aliases: rec.Fields[2:]})
	}
	return res, nil
}

// Protocol is one line of the protocols file: a protocol name, its IP
// protocol number and its aliases.
type Protocol struct {
	Line    int
	Name    string
	Number  int64
	Aliases []string
}

// ParseProtocols parses a protocols file. A line without a non-negative
// number is ignored. The number is not capped at 255: Linux lists mptcp as
// 262 (IPPROTO_MPTCP), a socket protocol that never appears on the wire.
func ParseProtocols(r io.Reader) ([]Protocol, error) {
	recs, err := records(r)
	if err != nil {
		return nil, err
	}
	res := []Protocol{}
	for _, rec := range recs {
		if len(rec.Fields) < 2 {
			continue
		}
		number, err := strconv.ParseUint(rec.Fields[1], 10, 31)
		if err != nil {
			continue
		}
		res = append(res, Protocol{Line: rec.Line, Name: rec.Fields[0], Number: int64(number), Aliases: rec.Fields[2:]})
	}
	return res, nil
}

// ResolvConf is the resolver configuration in resolv.conf.
type ResolvConf struct {
	// Nameservers in the order they are listed. The C libraries use the
	// first three (MAXNS); the rest are kept so a check can see them.
	Nameservers []string
	// SearchDomains from the last `search` or `domain` line: the two
	// replace each other, and the last one wins.
	SearchDomains []string
	// Options from every `options` line, later ones overriding earlier
	// ones. A flag such as `rotate` maps to an empty value, `ndots:5` maps
	// ndots to 5.
	Options map[string]string
	// Sortlist entries, address[/netmask].
	Sortlist []string
}

// ParseResolvConf parses resolv.conf. Unlike the other files, a comment
// starts only at the beginning of a line, with `#` or `;`, so it is not read
// with records. Ignored, as the resolver ignores them: unknown keywords, a keyword
// that does not start in the first column, and a nameserver that is no address.
func ParseResolvConf(r io.Reader) (*ResolvConf, error) {
	res := &ResolvConf{Nameservers: []string{}, SearchDomains: []string{}, Options: map[string]string{}, Sortlist: []string{}}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		text := scanner.Text()
		fields := strings.Fields(text)
		if len(fields) == 0 || !strings.HasPrefix(text, fields[0]) || text[0] == '#' || text[0] == ';' {
			continue
		}
		switch fields[0] {
		case "nameserver":
			if len(fields) > 1 {
				if _, err := netip.ParseAddr(fields[1]); err == nil {
					res.Nameservers = append(res.Nameservers, fields[1])
				}
			}
		case "search", "domain":
			if len(fields) > 1 {
				if fields[0] == "domain" {
					fields = fields[:2]
				}
				res.SearchDomains = append([]string{}, fields[1:]...)
			}
		case "options":
			for _, opt := range fields[1:] {
				k, v, _ := strings.Cut(opt, ":")
				res.Options[k] = v
			}
		case "sortlist":
			res.Sortlist = append(res.Sortlist, fields[1:]...)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return res, nil
}
