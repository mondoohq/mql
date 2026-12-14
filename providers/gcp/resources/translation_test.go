// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/googleapi"
	translate "google.golang.org/api/translate/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestTranslationGlossaryUnidirectionalDecode(t *testing.T) {
	// Synthetic: a unidirectional glossary shaped after the v3 discovery
	// document; no target showed this.
	body := `{
		"name": "projects/p/locations/us-central1/glossaries/g1",
		"displayName": "legal terms",
		"languagePair": {"sourceLanguageCode": "en", "targetLanguageCode": "de"},
		"inputConfig": {"gcsSource": {"inputUri": "gs://glossary-bucket/legal/terms.csv"}},
		"entryCount": 42,
		"submitTime": "2026-11-01T10:00:00Z",
		"endTime": "2026-11-01T10:05:00Z"
	}`
	var g translate.Glossary
	require.NoError(t, json.Unmarshal([]byte(body), &g))

	assert.Equal(t, "UNIDIRECTIONAL", translationGlossaryType(&g))
	source, target := translationLanguagePair(&g)
	assert.Equal(t, "en", source)
	assert.Equal(t, "de", target)
	assert.Equal(t, []any{}, translationLanguageCodes(&g))
	assert.Equal(t, "gs://glossary-bucket/legal/terms.csv", translationGlossaryInputUri(&g))
	assert.Equal(t, "glossary-bucket", gcsBucketFromURI(translationGlossaryInputUri(&g)))
	assert.Equal(t, int64(42), g.EntryCount)
	require.NotNil(t, parseTime(g.EndTime))
	assert.Equal(t, "us-central1", parseLocationFromPath(g.Name))
}

func TestTranslationGlossaryEquivalentTermsDecode(t *testing.T) {
	// Synthetic: an equivalent term set glossary.
	body := `{
		"name": "projects/p/locations/us-central1/glossaries/g2",
		"languageCodesSet": {"languageCodes": ["en", "fr", "es"]}
	}`
	var g translate.Glossary
	require.NoError(t, json.Unmarshal([]byte(body), &g))

	assert.Equal(t, "EQUIVALENT_TERMS_SET", translationGlossaryType(&g))
	source, target := translationLanguagePair(&g)
	assert.Empty(t, source)
	assert.Empty(t, target)
	assert.Equal(t, []any{"en", "fr", "es"}, translationLanguageCodes(&g))
	assert.Empty(t, translationGlossaryInputUri(&g))
	assert.Nil(t, parseTime(g.SubmitTime))
}

func TestTranslationGlossaryTypeAbsent(t *testing.T) {
	// Synthetic: a glossary with neither language setting reports no type.
	assert.Equal(t, "", translationGlossaryType(&translate.Glossary{}))
	assert.Empty(t, translationGlossaryInputUri(&translate.Glossary{InputConfig: &translate.GlossaryInputConfig{}}))
}

func TestTranslationModelDecode(t *testing.T) {
	// Synthetic: a custom model referencing its dataset by project number.
	body := `{
		"name": "projects/p/locations/us-central1/models/m1",
		"dataset": "projects/123/locations/us-central1/datasets/d1",
		"sourceLanguageCode": "en",
		"targetLanguageCode": "ja",
		"trainExampleCount": 9000,
		"validateExampleCount": 500,
		"testExampleCount": 500
	}`
	var m translate.Model
	require.NoError(t, json.Unmarshal([]byte(body), &m))
	assert.Equal(t, int64(9000), m.TrainExampleCount)
	assert.Equal(t, int64(500), m.ValidateExampleCount)

	number := func() string { return "123" }
	assert.True(t, sameLocationScopedName(m.Dataset, "projects/p/locations/us-central1/datasets/d1", "p", number))
	assert.Equal(t, "p", projectOfResourceName(m.Dataset, "datasets", "p", number))
	assert.False(t, sameLocationScopedName(m.Dataset, "projects/p/locations/us-central1/datasets/d2", "p", number))
}

func TestTranslationLocationResult(t *testing.T) {
	// Synthetic: a location that does not offer the resource answers
	// FailedPrecondition or 400; a refusal and any other error pass through.
	items, err := translationLocationResult([]any{"x"}, status.Error(codes.FailedPrecondition, "location not supported"))
	assert.NoError(t, err)
	assert.Nil(t, items)

	boom := errors.New("connection reset")
	_, err = translationLocationResult(nil, boom)
	assert.ErrorIs(t, err, boom)

	items, err = translationLocationResult(nil, &googleapi.Error{Code: 400, Message: "Unsupported location"})
	assert.NoError(t, err)
	assert.Nil(t, items)

	denied := &googleapi.Error{Code: 403, Message: "Permission 'cloudtranslate.glossaries.list' denied"}
	_, err = translationLocationResult(nil, denied)
	assert.ErrorIs(t, err, denied)

	items, err = translationLocationResult([]any{"x"}, nil)
	assert.NoError(t, err)
	assert.Equal(t, []any{"x"}, items)
}
