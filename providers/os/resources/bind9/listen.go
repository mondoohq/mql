// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package bind9

import "strings"

// Listener is one listen-on or listen-on-v6 statement of the options block:
//
//	listen-on port 853 tls local-tls { any; };
//	listen-on-v6 port 443 tls local-tls http local-http { any; };
//
// BIND 9.18 and later accept several of them, one per port and transport, so
// a server answering plain DNS on 53 and DNS over TLS on 853 declares two.
type Listener struct {
	// IPv6 is true for listen-on-v6.
	IPv6 bool
	// Port is the port modifier, 0 when the statement sets none.
	Port int64
	// TLS names the tls statement the listener uses, "ephemeral" for the
	// built-in self-signed configuration, "none" or empty for plain DNS.
	TLS string
	// HTTP names the http statement of a DNS over HTTPS listener.
	HTTP string
	// Proxy is the PROXYv2 mode, "plain" or "encrypted" (BIND 9.20).
	Proxy string
	// Addresses are the entries of the address-match list.
	Addresses []string
}

// Listeners returns every listen-on and listen-on-v6 statement of a block, in
// the order written.
func Listeners(stmts []Statement) []Listener {
	var out []Listener
	for i := range stmts {
		s := stmts[i]
		name := strings.ToLower(s.Name)
		if name != "listen-on" && name != "listen-on-v6" {
			continue
		}
		l := Listener{
			IPv6:  name == "listen-on-v6",
			Port:  ParseCount(s.ArgValue("port")),
			TLS:   s.ArgValue("tls"),
			HTTP:  s.ArgValue("http"),
			Proxy: s.ArgValue("proxy"),
		}
		l.Addresses = make([]string, 0, len(s.Block))
		for j := range s.Block {
			entry := s.Block[j].Name
			if args := s.Block[j].Args; len(args) > 0 {
				entry = entry + " " + strings.Join(args, " ")
			}
			l.Addresses = append(l.Addresses, entry)
		}
		out = append(out, l)
	}
	return out
}
