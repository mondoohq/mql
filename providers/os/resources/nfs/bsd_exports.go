// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package nfs

import (
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
)

// parseBSDExports parses /etc/exports in the syntax used by the
// FreeBSD and macOS NFS servers. A line is
//
//	path1 [path2 ...] [-flag ...] [host ...]
//
// where paths come first (each starts with `/`), flags start with
// `-` and may take a value via `=` (FreeBSD) or as a separate token
// (macOS, e.g. `-network 192.168.1.0`), and any remaining tokens are
// hosts. The same set of flags and hosts applies to each path; one
// [ExportEntry] is emitted per (path, host) pair. A line without hosts
// is exported to the network of its `-network` flag, and to `*` when it
// has none. Lines beginning with `V4:` declare the
// NFSv4 root and are skipped.
func parseBSDExports(r io.Reader) ([]ExportEntry, error) {
	var entries []ExportEntry
	err := scanExportLines(r, func(line string) error {
		if strings.HasPrefix(line, "V4:") {
			return nil
		}
		paths, options, hosts := splitBSDLine(line)
		if len(paths) == 0 {
			return nil
		}
		if len(hosts) == 0 {
			hosts = []string{bsdNetworkClient(options)}
		}
		ro := bsdReadOnly(options)
		nrs := bsdNoRootSquash(options)
		for _, p := range paths {
			for _, h := range hosts {
				entries = append(entries, ExportEntry{
					Path:         p,
					Client:       h,
					Options:      options,
					ReadOnly:     ro,
					NoRootSquash: nrs,
				})
			}
		}
		return nil
	})
	return entries, err
}

// bsdValueFlags lists flag names that consume a following token as
// their value when the flag is given without an `=`. The set comes
// from the FreeBSD and macOS exports(5) man pages.
var bsdValueFlags = map[string]bool{
	"-network": true,
	"-mask":    true,
	"-index":   true,
	"-sec":     true,
	"-maproot": true,
	"-mapall":  true,
	"-r":       true,
}

// splitBSDLine classifies a tokenized export line into paths, flags
// (with their values), and host entries. Path tokens (starting with
// `/`) may only appear before any flag or host. Flag tokens (starting
// with `-`) accumulate values either via `=` or by consuming the next
// token when the flag name is listed in [bsdValueFlags]. Several flags
// can share one token, separated by commas (`-ro,maproot=root`).
func splitBSDLine(line string) (paths, options, hosts []string) {
	tokens := strings.Fields(line)
	pathPhase := true
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		switch {
		case pathPhase && strings.HasPrefix(tok, "/"):
			paths = append(paths, tok)
		case strings.HasPrefix(tok, "-"):
			pathPhase = false
			for flag := range strings.SplitSeq(strings.TrimPrefix(tok, "-"), ",") {
				flag = "-" + flag
				if bsdValueFlags[flag] && i+1 < len(tokens) {
					i++
					flag += "=" + tokens[i]
				}
				options = append(options, flag)
			}
		default:
			pathPhase = false
			hosts = append(hosts, tok)
		}
	}
	return paths, options, hosts
}

// bsdReadOnly reports whether the flags export read-only. `-o` is the
// older spelling of `-ro`, and `-webnfs` implies it.
func bsdReadOnly(options []string) bool {
	return slices.Contains(options, "-ro") || slices.Contains(options, "-o") ||
		slices.Contains(options, "-webnfs")
}

// bsdNoRootSquash reports whether a flag maps remote root to local root:
// `-maproot`, its older spelling `-r`, or `-mapall`, which maps every user.
func bsdNoRootSquash(options []string) bool {
	for _, o := range options {
		flag, cred, ok := strings.Cut(o, "=")
		if !ok || (flag != "-maproot" && flag != "-r" && flag != "-mapall") {
			continue
		}
		// root, 0, 0:0, 0:wheel
		if user, _, _ := strings.Cut(cred, ":"); user == "root" || user == "0" {
			return true
		}
	}
	return false
}

// bsdNetworkClient returns the network a line without hosts is exported to,
// in CIDR notation, or `*` when it names none. mountd(8) accepts a network
// with a prefix length (`192.0.2/24`, trailing zeros optional) or with a
// separate `-mask`. A network with neither is returned as written.
func bsdNetworkClient(options []string) string {
	var network, mask string
	for _, o := range options {
		if v, ok := strings.CutPrefix(o, "-network="); ok {
			network = v
		} else if v, ok := strings.CutPrefix(o, "-mask="); ok {
			mask = v
		}
	}
	if network == "" {
		return "*"
	}

	address, prefix, _ := strings.Cut(network, "/")
	if !strings.Contains(address, ":") {
		for strings.Count(address, ".") < 3 {
			address += ".0"
		}
	}
	if net.ParseIP(address) == nil {
		// a name from networks(5)
		return network
	}
	if ip := net.ParseIP(mask); prefix == "" && ip != nil {
		bits := net.IPMask(ip)
		if v4 := ip.To4(); v4 != nil {
			bits = net.IPMask(v4)
		}
		if ones, size := bits.Size(); size > 0 {
			prefix = strconv.Itoa(ones)
		}
	}
	if prefix == "" {
		return address
	}
	return address + "/" + prefix
}

// cutOnce is strings.Cut with explicit naming for readability.
func cutOnce(s, sep string) (before, after string, found bool) {
	return strings.Cut(s, sep)
}
