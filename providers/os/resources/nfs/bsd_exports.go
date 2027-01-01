// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package nfs

import (
	"io"
	"net"
	"regexp"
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
// from the FreeBSD and macOS exports(5) man pages and the option
// parser of FreeBSD's mountd, which also accepts the short names.
var bsdValueFlags = map[string]bool{
	"-network": true,
	"-n":       true,
	"-mask":    true,
	"-m":       true,
	"-index":   true,
	"-sec":     true,
	"-maproot": true,
	"-root":    true,
	"-r":       true,
	"-mapall":  true,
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
			paths = append(paths, unvisOctal(tok))
		case strings.HasPrefix(tok, "-"):
			pathPhase = false
			for flag := range strings.SplitSeq(strings.TrimPrefix(tok, "-"), ",") {
				options = append(options, "-"+flag)
			}
			// a flag never takes another flag as its value
			last := len(options) - 1
			if bsdValueFlags[options[last]] && i+1 < len(tokens) && !strings.HasPrefix(tokens[i+1], "-") {
				i++
				options[last] += "=" + tokens[i]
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
// `-maproot`, its older spellings `-root` and `-r`, or `-mapall`, which maps
// every user.
func bsdNoRootSquash(options []string) bool {
	for _, o := range options {
		flag, cred, ok := strings.Cut(o, "=")
		if !ok || !slices.Contains([]string{"-maproot", "-root", "-r", "-mapall"}, flag) {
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
// in CIDR notation, or `*` when it names none or one that holds every address.
// mountd(8) accepts a network with a prefix length (`192.0.2/24`, trailing
// zeros optional) or with a separate `-mask`, and uses the mask of the address
// class (A, B or C) for an IPv4 network with neither. A network that is not an
// address, such as a name from networks(5), is returned as written.
func bsdNetworkClient(options []string) string {
	var network, mask string
	for _, o := range options {
		flag, value, _ := strings.Cut(o, "=")
		switch flag {
		case "-network", "-n":
			network = value
		case "-mask", "-m":
			mask = value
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
	// a scoped address (fe80::%em0) keeps its zone
	bare, _, _ := strings.Cut(address, "%")
	ip := net.ParseIP(bare)
	if ip == nil {
		return network
	}

	if prefix == "" {
		bits := ip.DefaultMask()
		if mask != "" {
			bits = parseNetmask(mask)
		}
		ones, size := bits.Size()
		switch {
		case size > 0:
			prefix = strconv.Itoa(ones)
		case mask != "":
			// a mask that is no prefix length still limits the clients
			return address + "/" + mask
		default:
			return address
		}
	}
	if prefix == "0" {
		return "*"
	}
	return address + "/" + prefix
}

// parseNetmask parses a netmask in address notation, or returns nil.
func parseNetmask(s string) net.IPMask {
	ip := net.ParseIP(s)
	if v4 := ip.To4(); v4 != nil {
		return net.IPMask(v4)
	}
	return net.IPMask(ip)
}

// octalEscape matches a character encoded by vis(3) with VIS_OCTAL.
var octalEscape = regexp.MustCompile(`\\[0-3][0-7]{2}`)

// unvisOctal decodes the characters a path cannot hold as they are, such as a
// blank written as `\040`.
func unvisOctal(path string) string {
	return octalEscape.ReplaceAllStringFunc(path, func(m string) string {
		n, _ := strconv.ParseUint(m[1:], 8, 8)
		return string([]byte{byte(n)})
	})
}

// cutOnce is strings.Cut with explicit naming for readability.
func cutOnce(s, sep string) (before, after string, found bool) {
	return strings.Cut(s, sep)
}
