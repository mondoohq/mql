// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/purl"
)

const (
	SolarisPkgFormat = "ips"
)

var (
	SOLARIS_PKG_REGEX = regexp.MustCompile(`^(.*)\s+([\w\-]+)$`)
	// FMRI format: pkg://publisher/name@version[,-]branch:timestamp
	// Branch is optional - some packages go directly from version to timestamp
	// A publisher prefix may contain periods and hyphens (my-repo.example.com),
	// not only word characters.
	// Note: hyphen must be at end of character class to be literal, not a range operator
	SOLARIS_FMRI_REGEX = regexp.MustCompile(`^pkg:\/\/([\w.-]+)/(.*)@([^,:-]+)(?:[,-]([^:]+))?:(.*)$`)
)

type SolarisPackage struct {
	Publisher string
	Name      string
	Version   string
	Branch    string
	Timestamp string
	// ListVersion is the version as `pkg list` prints it: the component
	// version and, when there is one, the branch (16.2.3-11.4.42.0.0.111.0).
	// The build release of an 11.0/11.1 FMRI (the 5.11 in 1.26,5.11-0.175.1)
	// is left out, as pkg list leaves it out.
	ListVersion string
}

// parses a FMRI (Fault Managed Resource Indicator) like:
// pkg://solaris/diagnostic/wireshark@1.4.2,5.11-0.174:20110128T0635Z
// Publisher: solaris
// Package name: diagnostic/wireshark
// Component version: 1.4.2
// Build version: 5.11
// Branch version: 0.174
// Package timestamp: 20110128T0635Z
func ParseSolarisFmri(frmi string) (*SolarisPackage, error) {
	m := SOLARIS_FMRI_REGEX.FindStringSubmatch(frmi)
	if len(m) != 6 {
		return nil, fmt.Errorf("could not parse solaris package name: %s", frmi)
	}

	return &SolarisPackage{
		Publisher:   m[1],
		Name:        m[2],
		Version:     m[3],
		Branch:      m[4],
		Timestamp:   m[5],
		ListVersion: ipsListVersion(m[3], m[4]),
	}, nil
}

// ipsListVersion joins an FMRI's component version and branch the way
// `pkg list` does. Oracle ships the fixes of each SRU in the branch, mostly
// without changing the component version: system/kernel is 11.4 on every
// SRU, 11.4-11.4.81.0.1.195.2 on SRU 81 and 11.4-11.4.86.0.1.201.2 on SRU 86.
// The rest is the 11.0/11.1 form, where the build release comes first and
// is followed by the branch after a hyphen (5.11-0.175.1.0.0.24.0), or
// stands alone without a branch (5.11).
func ipsListVersion(version, rest string) string {
	if rest == "" {
		return version
	}
	if strings.Contains(rest, "-") {
		_, branch, _ := strings.Cut(rest, "-")
		return version + "-" + branch
	}
	// 11.4 FMRIs have no build release, so rest is the branch, unless it
	// is the bare build release of an 11.0/11.1 FMRI, which is always 5.11
	// or 5.12.
	if rest == "5.11" || rest == "5.12" {
		return version
	}
	return version + "-" + rest
}

// parse solaris package list
// see https://docs.oracle.com/cd/E23824_01/html/E21802/gkoic.html
// see https://www.oracle.com/technetwork/server-storage/solaris11/documentation/ips-one-liners-032011-337775.pdf
//
// Each line is an FMRI and the IFO flags: i installed, f frozen (`pkg
// freeze`), o obsolete or r renamed.
//
// purl has no IPS type, so the generic type carries the package. The namespace
// is the publisher: two publishers can offer different software under one name,
// and only Oracle's packages come from the publisher "solaris". The name keeps
// its IPS categories, so its slashes are percent-encoded
// (pkg:generic/solaris/compress%2Fgzip).
func ParseSolarisPackages(pf *inventory.Platform, input io.Reader) []Package {
	pkgs := []Package{}
	for _, l := range parseIpsList(input) {
		pkgs = append(pkgs, Package{
			Name:    l.pkg.Name,
			Version: l.pkg.ListVersion,
			Format:  SolarisPkgFormat,
			Pinned:  l.frozen(),
			PUrl: purl.NewPackageURL(pf, purl.TypeGeneric, l.pkg.Name, l.pkg.ListVersion,
				purl.WithNamespace(l.pkg.Publisher),
			).String(),
		})
	}
	return pkgs
}

type ipsListLine struct {
	pkg   *SolarisPackage
	flags string
}

// frozen reports the F column of the IFO flags
func (l ipsListLine) frozen() bool {
	return len(l.flags) >= 2 && l.flags[1] == 'f'
}

// parseIpsList reads `pkg list -Hv` output. Lines that are not an FMRI, such
// as the header of a run without -H, are skipped.
func parseIpsList(input io.Reader) []ipsListLine {
	res := []ipsListLine{}
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		m := SOLARIS_PKG_REGEX.FindStringSubmatch(strings.TrimSpace(scanner.Text()))
		if m == nil {
			continue
		}
		spkg, err := ParseSolarisFmri(strings.TrimSpace(m[1]))
		if err != nil {
			continue
		}
		res = append(res, ipsListLine{pkg: spkg, flags: m[2]})
	}
	return res
}

type SolarisPkgManager struct {
	conn     shared.Connection
	platform *inventory.Platform
}

func (s *SolarisPkgManager) Name() string {
	return "Solaris Package Manager"
}

func (script *SolarisPkgManager) Format() string {
	return SolarisPkgFormat
}

func (s *SolarisPkgManager) List() ([]Package, error) {
	cmd, err := s.conn.RunCommand("pkg list -Hv")
	if err != nil {
		return nil, fmt.Errorf("could not read solaris package list")
	}
	// without this an unavailable or failing pkg reports an empty package list
	// as if the system genuinely had no packages installed
	if cmd.ExitStatus != 0 {
		stderr, _ := io.ReadAll(cmd.Stderr)
		return nil, fmt.Errorf("pkg list failed with exit code %d: %s",
			cmd.ExitStatus, strings.TrimSpace(string(stderr)))
	}

	return ParseSolarisPackages(s.platform, cmd.Stdout), nil
}

// pkg is Python and translates its messages, and Available reads one of them
const ipsCLocale = "env LANGUAGE= LC_ALL=C LANG=C "

// ipsNoUpdates is what `pkg list -u` prints, with exit status 1, when no
// installed package has a newer version in the publishers' catalogs
const ipsNoUpdates = "no packages have newer versions available"

// Available reports the newest version the configured publishers offer for
// every installed package that has a newer one. `pkg list -u` names those
// packages, with the installed version, and `pkg list -n` gives the newest
// version of each. Both read the catalogs pkg has cached on the host; they
// do not refresh them.
func (s *SolarisPkgManager) Available() (map[string]PackageUpdate, error) {
	cmd, err := s.conn.RunCommand(ipsCLocale + "pkg list -Huv")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUpdateCheckFailed, err)
	}
	stdout := readCommandOutput(cmd.Stdout)
	if cmd.ExitStatus != 0 {
		stderr := strings.TrimSpace(readCommandOutput(cmd.Stderr))
		if cmd.ExitStatus == 1 && strings.TrimSpace(stdout) == "" && strings.Contains(stderr, ipsNoUpdates) {
			return map[string]PackageUpdate{}, nil
		}
		return nil, fmt.Errorf("%w: pkg list -u exited with status %d: %s", ErrUpdateCheckFailed, cmd.ExitStatus, stderr)
	}
	installed := parseIpsList(strings.NewReader(stdout))
	if len(installed) == 0 {
		return map[string]PackageUpdate{}, nil
	}

	names := make([]string, 0, len(installed))
	for _, l := range installed {
		names = append(names, shellQuote(l.pkg.Name))
	}
	sort.Strings(names)
	cmd, err = s.conn.RunCommand(ipsCLocale + "pkg list -Hnv " + strings.Join(names, " "))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUpdateCheckFailed, err)
	}
	updates := ipsUpdates(installed, parseIpsList(cmd.Stdout))
	if cmd.ExitStatus != 0 {
		return updates, fmt.Errorf("%w: pkg list -n exited with status %d: %s", ErrUpdateCheckFailed,
			cmd.ExitStatus, strings.TrimSpace(readCommandOutput(cmd.Stderr)))
	}
	return updates, nil
}

// ipsUpdates pairs the installed packages `pkg list -u` named with the newest
// versions `pkg list -n` printed for them. A name can be offered by more than
// one publisher; the installed package's publisher is the one that counts.
func ipsUpdates(installed []ipsListLine, newest []ipsListLine) map[string]PackageUpdate {
	byPub := make(map[string]*SolarisPackage, len(newest))
	byName := make(map[string]*SolarisPackage, len(newest))
	for _, l := range newest {
		byPub[l.pkg.Publisher+"/"+l.pkg.Name] = l.pkg
		byName[l.pkg.Name] = l.pkg
	}
	updates := make(map[string]PackageUpdate, len(installed))
	for _, l := range installed {
		n, ok := byPub[l.pkg.Publisher+"/"+l.pkg.Name]
		if !ok {
			n, ok = byName[l.pkg.Name]
		}
		if !ok || n.ListVersion == l.pkg.ListVersion {
			continue
		}
		updates[l.pkg.Name] = PackageUpdate{
			Name:      l.pkg.Name,
			Version:   l.pkg.ListVersion,
			Available: n.ListVersion,
			Repo:      n.Publisher,
		}
	}
	return updates
}

func (s *SolarisPkgManager) Files(name string, version string, arch string) ([]FileRecord, error) {
	// not yet implemented
	return nil, nil
}
