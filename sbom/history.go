// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/rs/zerolog/log"
)

// Lockfile history has no home in CycloneDX, so it travels as namespaced
// properties, like the other fields the schema cannot hold:
//
//   - mondoo:sbom:history-coverage, on the document's metadata, once per
//     Sbom.history_coverage entry, in order.
//   - mondoo:package:presence-interval, on a component, once per
//     Package.presence_intervals entry, in order.
//   - mondoo:sbom:historical-package, on the document's metadata, once per
//     Sbom.historical_packages entry, in order.
//
// Each value is one entry as a compact JSON object whose keys are the proto
// field's JSON names (lockfile, branch, requestedSince, since, commits,
// truncated, truncatedReason, shallow, unparsedCommits for coverage; lockfile,
// branch, firstCommit, firstSeen, atWalkStart, lastCommit, lastSeen, open for
// an interval). A field that is empty or false is left out of the object, so
// an empty since or lastCommit -- "not established" -- is written as a missing
// key, never as a key with a made-up value. One property per entry keeps the
// fields of one interval together, which numbered property names would not.
//
// A historical package is a version that is in the history walked but not
// installed now. It is deliberately not written as a component. CycloneDX 1.6
// has no component state for "was installed, has been removed": the
// lifecycle phases describe the whole BOM, and scope "excluded" still means
// the component is part of the inventory, only not reachable at runtime, so
// tools that match advisories against components would report it as present.
// As a metadata property it is invisible to a consumer that does not know the
// name, which is the meaning wanted ("not installed"), and the value holds the
// whole entry, so the round trip loses nothing. Its value is an object with
// name, version, purl, type and presenceIntervals, the last an array of
// interval objects as above.
//
// The SPDX renderer states the same values in its comments, one
// `<property name>: <value>` line per entry: the document comment for
// coverage and historical packages, the package comment for intervals. A
// historical package is not written as an SPDX package either, for the same
// reason.
//
// A reader drops a value that does not parse, that is not an object, that
// names no lockfile or that carries a negative count, and keeps the rest of
// the document. A historical package is dropped when it names no package or
// version or keeps no well-formed interval; its malformed intervals are
// dropped on their own. Keys it does not know are ignored.
const (
	propHistoryCoverage         = "mondoo:sbom:history-coverage"
	propPackagePresenceInterval = "mondoo:package:presence-interval"
	propHistoricalPackage       = "mondoo:sbom:historical-package"
)

type historyCoverageValue struct {
	Lockfile        string `json:"lockfile,omitempty"`
	Branch          string `json:"branch,omitempty"`
	RequestedSince  string `json:"requestedSince,omitempty"`
	Since           string `json:"since,omitempty"`
	Commits         int32  `json:"commits,omitempty"`
	Truncated       bool   `json:"truncated,omitempty"`
	TruncatedReason string `json:"truncatedReason,omitempty"`
	Shallow         bool   `json:"shallow,omitempty"`
	UnparsedCommits int32  `json:"unparsedCommits,omitempty"`
}

type presenceIntervalValue struct {
	Lockfile    string `json:"lockfile,omitempty"`
	Branch      string `json:"branch,omitempty"`
	FirstCommit string `json:"firstCommit,omitempty"`
	FirstSeen   string `json:"firstSeen,omitempty"`
	AtWalkStart bool   `json:"atWalkStart,omitempty"`
	LastCommit  string `json:"lastCommit,omitempty"`
	LastSeen    string `json:"lastSeen,omitempty"`
	Open        bool   `json:"open,omitempty"`
}

type historicalPackageValue struct {
	Name              string                  `json:"name,omitempty"`
	Version           string                  `json:"version,omitempty"`
	Purl              string                  `json:"purl,omitempty"`
	Type              string                  `json:"type,omitempty"`
	PresenceIntervals []presenceIntervalValue `json:"presenceIntervals,omitempty"`
}

// historicalPackageWire is how a historical package value is read: each
// interval is kept raw, so one that does not decode is dropped without the
// package.
type historicalPackageWire struct {
	Name              string            `json:"name"`
	Version           string            `json:"version"`
	Purl              string            `json:"purl"`
	Type              string            `json:"type"`
	PresenceIntervals []json.RawMessage `json:"presenceIntervals"`
}

// historyValue encodes one entry. The struct encodes in field order, so the
// same entry always renders the same value. The structs hold only strings,
// numbers and booleans, so encoding cannot fail; if it ever does, the entry is
// left out (appendProp drops an empty value) and the failure is logged rather
// than written as a value no reader can parse.
func historyValue(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		log.Warn().Err(err).Msg("sbom: cannot encode a lockfile history entry, leaving it out")
		return ""
	}
	return string(b)
}

// decodeHistoryValue reads one entry, reporting whether it is an object.
// `null` decodes without an error into nothing, so it is refused here.
func decodeHistoryValue(value string, v any) bool {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "{") {
		return false
	}
	return json.NewDecoder(bytes.NewReader([]byte(value))).Decode(v) == nil
}

// historyCoverageProperties renders the BOM's history coverage, or nil when no
// history was read.
func historyCoverageProperties(bom *Sbom) []cyclonedx.Property {
	var props []cyclonedx.Property
	for _, c := range bom.GetHistoryCoverage() {
		if c == nil {
			continue
		}
		value := historyValue(historyCoverageValue{
			Lockfile:        c.GetLockfile(),
			Branch:          c.GetBranch(),
			RequestedSince:  c.GetRequestedSince(),
			Since:           c.GetSince(),
			Commits:         c.GetCommits(),
			Truncated:       c.GetTruncated(),
			TruncatedReason: c.GetTruncatedReason(),
			Shallow:         c.GetShallow(),
			UnparsedCommits: c.GetUnparsedCommits(),
		})
		props = appendProp(props, propHistoryCoverage, value)
	}
	return props
}

// presenceIntervalProperties renders a package's presence intervals, or nil
// when it has none.
func presenceIntervalProperties(pkg *Package) []cyclonedx.Property {
	var props []cyclonedx.Property
	for _, v := range presenceIntervalValues(pkg.GetPresenceIntervals()) {
		props = appendProp(props, propPackagePresenceInterval, historyValue(v))
	}
	return props
}

func presenceIntervalValues(intervals []*PresenceInterval) []presenceIntervalValue {
	var out []presenceIntervalValue
	for _, i := range intervals {
		if i == nil {
			continue
		}
		out = append(out, presenceIntervalValue{
			Lockfile:    i.GetLockfile(),
			Branch:      i.GetBranch(),
			FirstCommit: i.GetFirstCommit(),
			FirstSeen:   i.GetFirstSeen(),
			AtWalkStart: i.GetAtWalkStart(),
			LastCommit:  i.GetLastCommit(),
			LastSeen:    i.GetLastSeen(),
			Open:        i.GetOpen(),
		})
	}
	return out
}

// historicalPackageProperties renders the BOM's historical packages, or nil
// when it has none.
func historicalPackageProperties(bom *Sbom) []cyclonedx.Property {
	var props []cyclonedx.Property
	for _, h := range bom.GetHistoricalPackages() {
		if h == nil {
			continue
		}
		value := historyValue(historicalPackageValue{
			Name:              h.GetName(),
			Version:           h.GetVersion(),
			Purl:              h.GetPurl(),
			Type:              h.GetType(),
			PresenceIntervals: presenceIntervalValues(h.GetPresenceIntervals()),
		})
		props = appendProp(props, propHistoricalPackage, value)
	}
	return props
}

// documentHistoryProperties is what the document itself carries of the
// lockfile history: coverage, then historical packages.
func documentHistoryProperties(bom *Sbom) []cyclonedx.Property {
	return append(historyCoverageProperties(bom), historicalPackageProperties(bom)...)
}

// parseHistoryCoverage reads one history-coverage value, or nil when it is
// malformed.
func parseHistoryCoverage(value string) *HistoryCoverage {
	var v historyCoverageValue
	if !decodeHistoryValue(value, &v) || v.Lockfile == "" || v.Commits < 0 || v.UnparsedCommits < 0 {
		return nil
	}
	return &HistoryCoverage{
		Lockfile:        v.Lockfile,
		Branch:          v.Branch,
		RequestedSince:  v.RequestedSince,
		Since:           v.Since,
		Commits:         v.Commits,
		Truncated:       v.Truncated,
		TruncatedReason: v.TruncatedReason,
		Shallow:         v.Shallow,
		UnparsedCommits: v.UnparsedCommits,
	}
}

// parsePresenceInterval reads one presence-interval value, or nil when it is
// malformed.
func parsePresenceInterval(value string) *PresenceInterval {
	var v presenceIntervalValue
	if !decodeHistoryValue(value, &v) || v.Lockfile == "" {
		return nil
	}
	return &PresenceInterval{
		Lockfile:    v.Lockfile,
		Branch:      v.Branch,
		FirstCommit: v.FirstCommit,
		FirstSeen:   v.FirstSeen,
		AtWalkStart: v.AtWalkStart,
		LastCommit:  v.LastCommit,
		LastSeen:    v.LastSeen,
		Open:        v.Open,
	}
}

// historyCoverageFromProperties restores what historyCoverageProperties
// carried, dropping malformed values. It takes a plain slice so the CycloneDX
// reader (see cdxProperties) and the SPDX comment reader share it.
func historyCoverageFromProperties(props []cyclonedx.Property) []*HistoryCoverage {
	var out []*HistoryCoverage
	for _, prop := range props {
		if prop.Name != propHistoryCoverage {
			continue
		}
		if c := parseHistoryCoverage(prop.Value); c != nil {
			out = append(out, c)
		}
	}
	return out
}

// parseHistoricalPackage reads one historical-package value, or nil when it
// is malformed.
func parseHistoricalPackage(value string) *HistoricalPackage {
	var v historicalPackageWire
	if !decodeHistoryValue(value, &v) || v.Name == "" || v.Version == "" {
		return nil
	}
	h := &HistoricalPackage{Name: v.Name, Version: v.Version, Purl: v.Purl, Type: v.Type}
	for _, raw := range v.PresenceIntervals {
		if i := parsePresenceInterval(string(raw)); i != nil {
			h.PresenceIntervals = append(h.PresenceIntervals, i)
		}
	}
	if len(h.PresenceIntervals) == 0 {
		return nil
	}
	return h
}

// historicalPackagesFromProperties restores what historicalPackageProperties
// carried, dropping malformed values.
func historicalPackagesFromProperties(props []cyclonedx.Property) []*HistoricalPackage {
	var out []*HistoricalPackage
	for _, prop := range props {
		if prop.Name != propHistoricalPackage {
			continue
		}
		if h := parseHistoricalPackage(prop.Value); h != nil {
			out = append(out, h)
		}
	}
	return out
}

// presenceIntervalsFromProperties restores what presenceIntervalProperties
// carried, dropping malformed values.
func presenceIntervalsFromProperties(props []cyclonedx.Property) []*PresenceInterval {
	var out []*PresenceInterval
	for _, prop := range props {
		if prop.Name != propPackagePresenceInterval {
			continue
		}
		if i := parsePresenceInterval(prop.Value); i != nil {
			out = append(out, i)
		}
	}
	return out
}

// historyCommentLines states properties as SPDX comment lines.
func historyCommentLines(props []cyclonedx.Property) []string {
	lines := make([]string, 0, len(props))
	for _, p := range props {
		lines = append(lines, p.Name+": "+p.Value)
	}
	return lines
}

// commentProperties reads the `<name>: <value>` lines of an SPDX comment that
// carry the named property.
func commentProperties(comment, name string) []cyclonedx.Property {
	var props []cyclonedx.Property
	for line := range strings.SplitSeq(comment, "\n") {
		n, value, ok := strings.Cut(line, ": ")
		if ok && strings.TrimSpace(n) == name {
			props = append(props, cyclonedx.Property{Name: name, Value: strings.TrimSpace(value)})
		}
	}
	return props
}

// historyCoverageFromComment restores the coverage an SPDX document comment
// states. Other lines are left alone.
func historyCoverageFromComment(comment string) []*HistoryCoverage {
	return historyCoverageFromProperties(commentProperties(comment, propHistoryCoverage))
}

// historicalPackagesFromComment restores the historical packages an SPDX
// document comment states. Other lines are left alone.
func historicalPackagesFromComment(comment string) []*HistoricalPackage {
	return historicalPackagesFromProperties(commentProperties(comment, propHistoricalPackage))
}

// presenceIntervalsFromComment restores the intervals an SPDX package comment
// states. Other lines are left alone.
func presenceIntervalsFromComment(comment string) []*PresenceInterval {
	return presenceIntervalsFromProperties(commentProperties(comment, propPackagePresenceInterval))
}

// cdxProperties returns the properties a CycloneDX element holds, nil-safe.
func cdxProperties(props *[]cyclonedx.Property) []cyclonedx.Property {
	if props == nil {
		return nil
	}
	return *props
}
