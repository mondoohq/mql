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
// The SPDX renderer states the same values in its comments, one
// `<property name>: <value>` line per entry: the document comment for
// coverage, the package comment for intervals.
//
// A reader drops a value that does not parse, that is not an object, that
// names no lockfile or that carries a negative count, and keeps the rest of
// the document. Keys it does not know are ignored.
const (
	propHistoryCoverage         = "mondoo:sbom:history-coverage"
	propPackagePresenceInterval = "mondoo:package:presence-interval"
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
	for _, i := range pkg.GetPresenceIntervals() {
		if i == nil {
			continue
		}
		value := historyValue(presenceIntervalValue{
			Lockfile:    i.GetLockfile(),
			Branch:      i.GetBranch(),
			FirstCommit: i.GetFirstCommit(),
			FirstSeen:   i.GetFirstSeen(),
			AtWalkStart: i.GetAtWalkStart(),
			LastCommit:  i.GetLastCommit(),
			LastSeen:    i.GetLastSeen(),
			Open:        i.GetOpen(),
		})
		props = appendProp(props, propPackagePresenceInterval, value)
	}
	return props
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
