// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// findingExchangeCategories are the FindingDetail.Category names of the
// public FEX types (providers-sdk/v1/upstream/fex/fex.proto), lowercase and
// without the CATEGORY_ prefix. CATEGORY_UNSPECIFIED is the empty string.
var findingExchangeCategories = []string{
	"security", "vulnerability", "advisory", "threat", "malware", "informational", "secret",
}

// findingExchangeSeverities are the SeverityRating names of the public FEX
// types, lowercase and without the SEVERITY_RATING_ prefix.
// SEVERITY_RATING_UNSPECIFIED is the empty string.
var findingExchangeSeverities = []string{
	"critical", "high", "medium", "low", "none",
}

// findingExchangeDerivedIDLength is the number of hex characters of the
// SHA-256 digest used as a derived finding id.
const findingExchangeDerivedIDLength = 16

// id validates and normalises the finding, fills every optional field that
// was not given with its empty value, derives the finding id when it is
// empty, and returns the cache key. The generated create function calls it
// on both the NewResource and the CreateResource path, so the key and the
// normalised fields are the same however the resource is built.
func (f *mqlFindingExchange) id() (string, error) {
	source, err := requiredFindingString(&f.Source, "source")
	if err != nil {
		return "", err
	}
	source = strings.ToLower(source)
	f.Source = plugin.TValue[string]{Data: source, State: plugin.StateIsSet}

	ref, err := requiredFindingString(&f.Ref, "ref")
	if err != nil {
		return "", err
	}
	f.Ref = plugin.TValue[string]{Data: ref, State: plugin.StateIsSet}

	defaultFindingString(&f.Id)
	defaultFindingString(&f.Summary)
	defaultFindingString(&f.Description)
	defaultFindingString(&f.FilePath)
	defaultFindingString(&f.Category)
	defaultFindingString(&f.Severity)
	defaultFindingString(&f.FileSha256)

	if f.Category.Error == nil {
		category, err := normalizeFindingCategory(f.Category.Data)
		if err != nil {
			return "", err
		}
		f.Category.Data = category
	}
	if f.Severity.Error == nil {
		severity, err := normalizeFindingSeverity(f.Severity.Data)
		if err != nil {
			return "", err
		}
		f.Severity.Data = severity
	}
	if f.FileSha256.Error == nil {
		f.FileSha256.Data = strings.ToLower(strings.TrimSpace(f.FileSha256.Data))
	}

	if f.References.Error == nil {
		f.References = plugin.TValue[[]any]{Data: compactFindingReferences(f.References.Data), State: plugin.StateIsSet}
	}
	if f.Properties.Error == nil && (!f.Properties.IsSet() || f.Properties.IsNull() || f.Properties.Data == nil) {
		f.Properties = plugin.TValue[map[string]any]{Data: map[string]any{}, State: plugin.StateIsSet}
	}

	if f.Id.Error == nil && f.Id.Data == "" {
		f.Id.Data = deriveFindingExchangeID(ref, f.FilePath.Data, f.FileSha256.Data)
	}

	return findingExchangeKey(source, ref, f.Id.Data), nil
}

// requiredFindingString returns the trimmed value of a mandatory argument,
// or an error naming it when it is missing, null, empty, or failed.
func requiredFindingString(v *plugin.TValue[string], name string) (string, error) {
	if v.Error != nil {
		return "", v.Error
	}
	s := strings.TrimSpace(v.Data)
	if !v.IsSet() || v.IsNull() || s == "" {
		return "", errors.New("finding.exchange requires a non-empty '" + name + "'")
	}
	return s, nil
}

// defaultFindingString turns an optional string argument that was not given,
// or was given as null, into an empty string. A value that carries an error
// is kept, so reading the field reports that error.
func defaultFindingString(v *plugin.TValue[string]) {
	if v.Error != nil {
		return
	}
	if !v.IsSet() || v.IsNull() {
		*v = plugin.TValue[string]{Data: "", State: plugin.StateIsSet}
	}
}

// normalizeFindingCategory lowercases and trims a category and checks it
// against the FEX category names. The empty string means not given.
func normalizeFindingCategory(category string) (string, error) {
	return normalizeFindingEnum("category", category, findingExchangeCategories)
}

// normalizeFindingSeverity lowercases and trims a severity and checks it
// against the FEX severity rating names. The empty string means unknown.
// Many rule formats call the lowest level "info" or "informational"; FEX
// calls it "none", so those two words are read as none.
func normalizeFindingSeverity(severity string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "info", "informational":
		return "none", nil
	}
	return normalizeFindingEnum("severity", severity, findingExchangeSeverities)
}

func normalizeFindingEnum(name string, value string, allowed []string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" || slices.Contains(allowed, v) {
		return v, nil
	}
	return "", fmt.Errorf("finding.exchange %s %q is not supported, use one of: %s", name, value, strings.Join(allowed, ", "))
}

// compactFindingReferences drops null and empty entries from a references
// list, so `references: [reference]` with an unset reference reads as an
// empty list. The result is never nil.
func compactFindingReferences(refs []any) []any {
	res := make([]any, 0, len(refs))
	for _, r := range refs {
		s, ok := r.(string)
		if !ok {
			continue
		}
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		res = append(res, s)
	}
	return res
}

// deriveFindingExchangeID returns a stable id for a finding that has none:
// the first 16 hex characters of the SHA-256 digest of ref, file path, and
// file digest, separated by NUL so that one part cannot run into the next
// (ref "ab" with path "c" differs from ref "a" with path "bc").
func deriveFindingExchangeID(ref string, filePath string, fileSha256 string) string {
	sum := sha256.Sum256([]byte(ref + "\x00" + filePath + "\x00" + fileSha256))
	return hex.EncodeToString(sum[:])[:findingExchangeDerivedIDLength]
}

// findingExchangeKey is the resource cache key. It includes the source and
// the ref besides the id, so the same id from two sources, or for two rules,
// does not collapse into one resource. Source and ref are length-prefixed,
// so a "/" inside either cannot make two different triples produce the same
// key.
func findingExchangeKey(source string, ref string, id string) string {
	return strconv.Itoa(len(source)) + ":" + source + "/" + strconv.Itoa(len(ref)) + ":" + ref + "/" + id
}
