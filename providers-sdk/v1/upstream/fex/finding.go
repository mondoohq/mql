// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package fex

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// The vocabulary and identity rules a finding shares, whether a query states it
// with the core `finding.exchange` resource or a provider streams it to the
// host. Both routes call these functions, so the same match yields the same id
// and the same category and severity names on either route.

// DerivedFindingIDLength is the number of hex characters of the SHA-256 digest
// that DeriveFindingID returns.
const DerivedFindingIDLength = 16

// findingCategories are the FindingDetail.Category names, lowercase and without
// the CATEGORY_ prefix. CATEGORY_UNSPECIFIED is the empty string.
var findingCategories = []string{
	"security", "vulnerability", "advisory", "threat", "malware", "informational", "secret",
}

// findingSeverities are the SeverityRating names, lowercase and without the
// SEVERITY_RATING_ prefix. SEVERITY_RATING_UNSPECIFIED is the empty string.
var findingSeverities = []string{
	"critical", "high", "medium", "low", "none",
}

// FindingCategories returns the category names a finding may carry, in the
// order of the FindingDetail.Category enum. The caller owns the slice.
func FindingCategories() []string {
	return slices.Clone(findingCategories)
}

// FindingSeverities returns the severity names a finding may carry, in the
// order of the SeverityRating enum. The caller owns the slice.
func FindingSeverities() []string {
	return slices.Clone(findingSeverities)
}

// UnsupportedValueError is returned for a category or severity outside the
// FEX vocabulary. Its message names the allowed values.
type UnsupportedValueError struct {
	// Field is "category" or "severity".
	Field string
	// Value is the value as given, before normalisation.
	Value   string
	Allowed []string
}

func (e *UnsupportedValueError) Error() string {
	return fmt.Sprintf("%s %q is not supported, use one of: %s", e.Field, e.Value, strings.Join(e.Allowed, ", "))
}

// NormalizeFindingCategory trims and lowercases a category and checks it
// against the FEX category names. The empty string means not given and is
// returned as is.
func NormalizeFindingCategory(category string) (string, error) {
	return normalizeFindingEnum("category", category, findingCategories)
}

// NormalizeFindingSeverity trims and lowercases a severity and checks it
// against the FEX severity rating names. The empty string means unknown. Many
// rule formats call the lowest level "info" or "informational"; FEX calls it
// "none", so those two words are read as none.
func NormalizeFindingSeverity(severity string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "info", "informational":
		return "none", nil
	}
	return normalizeFindingEnum("severity", severity, findingSeverities)
}

func normalizeFindingEnum(field string, value string, allowed []string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" || slices.Contains(allowed, v) {
		return v, nil
	}
	return "", &UnsupportedValueError{Field: field, Value: value, Allowed: slices.Clone(allowed)}
}

// FindingCategoryValue maps a category name, as NormalizeFindingCategory
// returns it, onto the enum. The empty string and any unknown name map onto
// CATEGORY_UNSPECIFIED.
func FindingCategoryValue(name string) FindingDetail_Category {
	if name == "" {
		return FindingDetail_CATEGORY_UNSPECIFIED
	}
	v, ok := FindingDetail_Category_value["CATEGORY_"+strings.ToUpper(name)]
	if !ok {
		return FindingDetail_CATEGORY_UNSPECIFIED
	}
	return FindingDetail_Category(v)
}

// SeverityRatingValue maps a severity name, as NormalizeFindingSeverity returns
// it, onto the enum. The empty string and any unknown name map onto
// SEVERITY_RATING_UNSPECIFIED.
func SeverityRatingValue(name string) SeverityRating {
	if name == "" {
		return SeverityRating_SEVERITY_RATING_UNSPECIFIED
	}
	v, ok := SeverityRating_value["SEVERITY_RATING_"+strings.ToUpper(name)]
	if !ok {
		return SeverityRating_SEVERITY_RATING_UNSPECIFIED
	}
	return SeverityRating(v)
}

// DeriveFindingID returns a stable id for a finding that has none: the first
// 16 hex characters of the SHA-256 digest of ref, file path and file digest,
// separated by NUL so that one part cannot run into the next (ref "ab" with
// path "c" differs from ref "a" with path "bc"). The same rule matching the
// same file yields the same id in every scan.
//
// Pass the values normalised the way a finding carries them: ref trimmed,
// fileSha256 trimmed and lowercased.
func DeriveFindingID(ref string, filePath string, fileSha256 string) string {
	sum := sha256.Sum256([]byte(ref + "\x00" + filePath + "\x00" + fileSha256))
	return hex.EncodeToString(sum[:])[:DerivedFindingIDLength]
}
