// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package wireguard parses WireGuard interface state as `wg show all` prints
// it and wg-quick configuration files. Private and preshared keys are
// never kept, only whether a peer has a preshared key.
package wireguard

import (
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// Interface is a WireGuard interface.
type Interface struct {
	Name string
	// PublicKey is empty when it is not known: a configuration without a
	// PrivateKey, or a running interface without a private key.
	PublicKey string
	// ListenPort is 0 when none is set.
	ListenPort int64
	Peers      []Peer
}

// Peer is a peer of a WireGuard interface.
type Peer struct {
	PublicKey       string
	HasPresharedKey bool
	// Endpoint is empty when the peer has none.
	Endpoint   string
	AllowedIPs []string
}

const none = "(none)"

// ansiEscape matches the color codes wg prints to a terminal.
var ansiEscape = regexp.MustCompile("\x1b\\[[0-9;]*m")

// ParseShow parses the output of `wg show all` run with WG_HIDE_KEYS other
// than "never", which prints "(hidden)" in place of every private and
// preshared key. Per interface:
//
//	interface: wg0
//	  public key: <key>
//	  private key: (hidden)
//	  listening port: 51820
//
//	peer: <key>
//	  preshared key: (hidden)
//	  endpoint: 192.0.2.1:51820
//	  allowed ips: 10.0.0.2/32
//
// wg leaves out the listening port when there is none, the preshared key
// line when the peer has none, and the endpoint when it is not set (wg's
// show.c, pretty_print).
func ParseShow(output string) ([]Interface, error) {
	var res []Interface
	var peer *Peer
	for n, raw := range strings.Split(ansiEscape.ReplaceAllString(output, ""), "\n") {
		text := strings.TrimSpace(raw)
		if text == "" {
			continue
		}
		key, value, ok := strings.Cut(text, ":")
		if !ok {
			return nil, fmt.Errorf("wg show all line %d: expected key: value", n+1)
		}
		value = strings.TrimSpace(value)
		switch key {
		case "interface":
			res = append(res, Interface{Name: value})
			peer = nil
			continue
		case "peer":
			if len(res) == 0 {
				return nil, fmt.Errorf("wg show all line %d: peer before any interface", n+1)
			}
			iface := &res[len(res)-1]
			iface.Peers = append(iface.Peers, Peer{PublicKey: value, AllowedIPs: []string{}})
			peer = &iface.Peers[len(iface.Peers)-1]
			continue
		}
		if len(res) == 0 {
			return nil, fmt.Errorf("wg show all line %d: %s before any interface", n+1, key)
		}
		if peer == nil {
			iface := &res[len(res)-1]
			switch key {
			case "public key":
				iface.PublicKey = value
			case "listening port":
				port, err := strconv.ParseInt(value, 10, 64)
				if err != nil {
					return nil, fmt.Errorf("wg show all line %d: listening port %q is not a number", n+1, value)
				}
				iface.ListenPort = port
			}
			continue
		}
		switch key {
		case "preshared key":
			// wg prints this line only for a key that is not all zeros.
			peer.HasPresharedKey = true
		case "endpoint":
			peer.Endpoint = value
		case "allowed ips":
			if value != none {
				peer.AllowedIPs = splitList(value)
			}
		}
	}
	return res, nil
}

// ParseConfig parses a wg-quick configuration file: an [Interface] section
// and one [Peer] section per peer, keys without case, # comments, and
// AllowedIPs that add up over several lines (wg(8), wg-quick(8)). The
// interface's public key is derived from its PrivateKey.
func ParseConfig(name string, content string) (Interface, error) {
	iface := Interface{Name: name}
	var peer *Peer
	section := ""
	for n, raw := range strings.Split(content, "\n") {
		text, _, _ := strings.Cut(raw, "#")
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") {
			section = strings.ToLower(strings.TrimSpace(text[1 : len(text)-1]))
			if section == "peer" {
				iface.Peers = append(iface.Peers, Peer{AllowedIPs: []string{}})
				peer = &iface.Peers[len(iface.Peers)-1]
			}
			continue
		}
		key, value, ok := strings.Cut(text, "=")
		if !ok {
			return Interface{}, fmt.Errorf("%s line %d: expected key = value", name, n+1)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				iface.PublicKey = publicKeyOf(value)
			case "listenport":
				port, err := strconv.ParseInt(value, 10, 64)
				if err != nil {
					return Interface{}, fmt.Errorf("%s line %d: ListenPort %q is not a number", name, n+1, value)
				}
				iface.ListenPort = port
			}
		case "peer":
			switch key {
			case "publickey":
				peer.PublicKey = value
			case "presharedkey":
				peer.HasPresharedKey = isPresharedKey(value)
			case "endpoint":
				peer.Endpoint = value
			case "allowedips":
				peer.AllowedIPs = append(peer.AllowedIPs, splitList(value)...)
			}
		}
	}
	return iface, nil
}

// isPresharedKey reports whether a usable preshared key is set. wg treats a
// key of 32 zero bytes as no preshared key, and refuses a value that is not
// a base64 key of 32 bytes.
func isPresharedKey(value string) bool {
	if value == "" {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(b) != 32 {
		return false
	}
	return subtle.ConstantTimeCompare(b, make([]byte, 32)) == 0
}

// publicKeyOf derives the Curve25519 public key of a base64 private key, as
// `wg pubkey` does. It returns "" for a value that is not a key.
func publicKeyOf(private string) string {
	b, err := base64.StdEncoding.DecodeString(private)
	if err != nil || len(b) != 32 {
		return ""
	}
	pub, err := curve25519.X25519(b, curve25519.Basepoint)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(pub)
}

func splitList(s string) []string {
	out := []string{}
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// IsWireguardUevent reports whether the uevent file of a Linux network device
// (/sys/class/net/<name>/uevent) names the WireGuard device type.
func IsWireguardUevent(uevent string) bool {
	for _, line := range strings.Split(uevent, "\n") {
		if strings.TrimSpace(line) == "DEVTYPE=wireguard" {
			return true
		}
	}
	return false
}
