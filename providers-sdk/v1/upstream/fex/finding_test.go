// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package fex

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeriveFindingID(t *testing.T) {
	// Synthetic: the documented rule, computed here on its own.
	sum := sha256.Sum256([]byte("EICAR_Test_File\x00/tmp/eicar.com\x00abc"))
	assert.Equal(t, hex.EncodeToString(sum[:])[:16], DeriveFindingID("EICAR_Test_File", "/tmp/eicar.com", "abc"))
	assert.Len(t, DeriveFindingID("", "", ""), DerivedFindingIDLength)

	// Synthetic: the NUL separator keeps parts from running into each other.
	assert.NotEqual(t, DeriveFindingID("ab", "c", ""), DeriveFindingID("a", "bc", ""))
}

func TestNormalizeFindingSeverity(t *testing.T) {
	for in, want := range map[string]string{
		"":              "",
		" HIGH ":        "high",
		"critical":      "critical",
		"None":          "none",
		"info":          "none",
		"Informational": "none",
	} {
		got, err := NormalizeFindingSeverity(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}

	_, err := NormalizeFindingSeverity("urgent")
	var unsupported *UnsupportedValueError
	require.True(t, errors.As(err, &unsupported))
	assert.Equal(t, `severity "urgent" is not supported, use one of: critical, high, medium, low, none`, err.Error())
}

func TestNormalizeFindingCategory(t *testing.T) {
	got, err := NormalizeFindingCategory(" Malware")
	require.NoError(t, err)
	assert.Equal(t, "malware", got)

	got, err = NormalizeFindingCategory("")
	require.NoError(t, err)
	assert.Equal(t, "", got)

	// "info" is a severity alias, not a category.
	_, err = NormalizeFindingCategory("info")
	assert.EqualError(t, err, `category "info" is not supported, use one of: security, vulnerability, advisory, threat, malware, informational, secret`)
}

func TestFindingVocabularyMatchesEnums(t *testing.T) {
	// Every name maps onto its own enum value, and nothing maps onto
	// UNSPECIFIED except the empty or unknown name.
	for _, name := range FindingCategories() {
		assert.NotEqual(t, FindingDetail_CATEGORY_UNSPECIFIED, FindingCategoryValue(name), name)
	}
	assert.Equal(t, FindingDetail_CATEGORY_MALWARE, FindingCategoryValue("malware"))
	assert.Equal(t, FindingDetail_CATEGORY_UNSPECIFIED, FindingCategoryValue(""))
	assert.Equal(t, FindingDetail_CATEGORY_UNSPECIFIED, FindingCategoryValue("misconfiguration"))

	for _, name := range FindingSeverities() {
		assert.NotEqual(t, SeverityRating_SEVERITY_RATING_UNSPECIFIED, SeverityRatingValue(name), name)
	}
	assert.Equal(t, SeverityRating_SEVERITY_RATING_NONE, SeverityRatingValue("none"))
	assert.Equal(t, SeverityRating_SEVERITY_RATING_UNSPECIFIED, SeverityRatingValue("info"),
		"aliases are resolved by NormalizeFindingSeverity, not here")

	// The enum has exactly one value per name plus UNSPECIFIED, so a value
	// added to fex.proto without a name here fails.
	assert.Len(t, FindingDetail_Category_name, len(FindingCategories())+1)
	assert.Len(t, SeverityRating_name, len(FindingSeverities())+1)
}

func TestFindingVocabularyIsACopy(t *testing.T) {
	c := FindingCategories()
	c[0] = "changed"
	assert.Equal(t, "security", FindingCategories()[0])
}
