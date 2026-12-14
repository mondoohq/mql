// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package haproxy

import (
	"regexp"
	"strconv"
	"strings"
)

// BuildInfo is what `haproxy -vv` reports about a build.
type BuildInfo struct {
	// Version is the haproxy version, such as "3.2.28-4a1fa39".
	Version string
	// Features maps each name of the "Feature list" line to whether it is
	// enabled (+NAME) or disabled (-NAME). Nil when the output has no
	// feature list (haproxy 2.3 and older).
	Features map[string]bool
	// BuildSSLLibrary is the SSL library haproxy was compiled against, as
	// printed ("OpenSSL 3.5.9 29 Sep 2026"). Empty for a build without SSL.
	BuildSSLLibrary string
	// RunningSSLLibrary is the SSL library loaded at run time, as printed.
	RunningSSLLibrary string
}

var (
	reVVVersion = regexp.MustCompile(`(?m)^(?:HA-Proxy|HAProxy) version (\S+)`)
	// haproxy 2.8 and older say "OpenSSL version", 2.9 and later "SSL
	// library version".
	reVVBuildSSL   = regexp.MustCompile(`(?m)^Built with (?:OpenSSL|SSL library) version : (.+?)\s*$`)
	reVVRunningSSL = regexp.MustCompile(`(?m)^Running on (?:OpenSSL|SSL library) version : (.+?)\s*$`)
	reVVFeatures   = regexp.MustCompile(`(?m)^Feature list : (.*)$`)
)

// ParseBuildInfo reads the output of `haproxy -vv`. It returns nil when the
// output does not come from haproxy.
func ParseBuildInfo(out string) *BuildInfo {
	m := reVVVersion.FindStringSubmatch(out)
	if m == nil {
		return nil
	}
	b := &BuildInfo{Version: m[1]}
	if m := reVVBuildSSL.FindStringSubmatch(out); m != nil {
		b.BuildSSLLibrary = m[1]
	}
	if m := reVVRunningSSL.FindStringSubmatch(out); m != nil {
		b.RunningSSLLibrary = m[1]
	}
	if m := reVVFeatures.FindStringSubmatch(out); m != nil {
		b.Features = map[string]bool{}
		for f := range strings.FieldsSeq(m[1]) {
			switch f[0] {
			case '+':
				b.Features[f[1:]] = true
			case '-':
				b.Features[f[1:]] = false
			}
		}
	}
	return b
}

var reOpenSSLLibrary = regexp.MustCompile(`^OpenSSL ([0-9]+)\.([0-9]+)\.([0-9]+)([a-z]*)\b`)

// openSSLVersionNumber returns OPENSSL_VERSION_NUMBER for the OpenSSL
// release haproxy was built against: 0xMNNFFPPS before OpenSSL 3, and
// 0xMNN00PP0 from OpenSSL 3 on. It reports false for another library
// (LibreSSL, AWS-LC, wolfSSL), whose constant is not derived from the
// printed version.
func (b *BuildInfo) openSSLVersionNumber() (uint32, bool) {
	m := reOpenSSLLibrary.FindStringSubmatch(b.BuildSSLLibrary)
	if m == nil {
		return 0, false
	}
	major, _ := strconv.ParseUint(m[1], 10, 32)
	minor, _ := strconv.ParseUint(m[2], 10, 32)
	patch, _ := strconv.ParseUint(m[3], 10, 32)
	if major >= 3 {
		return uint32(major<<28 | minor<<20 | patch<<4), true
	}
	// The patch letters count from 1 (a) and add up past z (0.9.8zh is
	// 0x21), as in OpenSSL's own numbering.
	letters := uint64(0)
	if m[4] != "" {
		letters = 1
		for _, c := range m[4] {
			letters += uint64(c - 'a')
		}
	}
	return uint32(major<<28 | minor<<20 | patch<<12 | letters<<4 | 0xf), true
}

// compareOpenSSLVersion compares the OpenSSL release haproxy was built
// against with a version, as openssl_compare_current_version() does: -1
// when the version is older, 0 when equal, 1 when newer, -2 for a build
// without SSL and -3 when the version cannot be parsed. It reports false
// when the result cannot be worked out from the -vv output.
func (b *BuildInfo) compareOpenSSLVersion(version string) (int, bool) {
	if b.BuildSSLLibrary == "" {
		return -2, true
	}
	current, ok := b.openSSLVersionNumber()
	if !ok {
		return 0, false
	}
	want := parseOpenSSLVersionArg(version)
	if want == 0 {
		return -3, true
	}
	switch {
	case want < current:
		return -1, true
	case want > current:
		return 1, true
	}
	return 0, true
}

// parseOpenSSLVersionArg turns the argument of openssl_version_atleast()
// into a number the way openssl_version_parser() does. Note that it always
// uses the pre-3.0 layout (the fix number in bits 12-19), which is what
// haproxy compares against OPENSSL_VERSION_NUMBER. It returns 0 for an
// argument that does not parse.
func parseOpenSSLVersionArg(v string) uint32 {
	major, rest, ok := strtoul(v)
	if !ok || major > 0xf || !strings.HasPrefix(rest, ".") {
		return 0
	}
	minor, rest, ok := strtoul(rest[1:])
	if !ok || minor > 0xff || !strings.HasPrefix(rest, ".") {
		return 0
	}
	fix, rest, ok := strtoul(rest[1:])
	if !ok || fix > 0xff {
		return 0
	}
	var patch, status uint64
	switch {
	case rest == "":
		status = 0xf
	case rest[0] == '-':
		if after, found := strings.CutPrefix(rest[1:], "beta"); found {
			status, _, _ = strtoul(after)
			if status > 14 {
				return 0
			}
		}
	default:
		patch = 1
		for i := 0; i < len(rest); i++ {
			patch += uint64(rest[i]&^0x20) - 'A'
		}
		status = 0xf
	}
	if patch > 0xff {
		return 0
	}
	return uint32(major<<28 | minor<<20 | fix<<12 | patch<<4 | status)
}

// strtoul parses leading decimal digits (none give 0, as strtol does).
func strtoul(s string) (uint64, string, bool) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	n, err := strconv.ParseUint(s[:i], 10, 64)
	if i > 0 && err != nil {
		return 0, s, false
	}
	return n, s[i:], true
}
