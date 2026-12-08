// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"cloud.google.com/go/speech/apiv2/speechpb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/iterator"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestSpeechEndpoint(t *testing.T) {
	// Synthetic: global uses the global endpoint, multi-regions and regions their own.
	for loc, want := range map[string]string{
		"global":       "speech.googleapis.com:443",
		"us":           "us-speech.googleapis.com:443",
		"eu":           "eu-speech.googleapis.com:443",
		"europe-west4": "europe-west4-speech.googleapis.com:443",
	} {
		got, err := speechEndpoint(loc)
		require.NoError(t, err, loc)
		assert.Equal(t, want, got, loc)
	}

	// Synthetic: anything else never reaches a host name.
	for _, bad := range []string{"", "evil.com/", "us.attacker.example", "us-central1:443", "EU", "../global"} {
		_, err := speechEndpoint(bad)
		assert.Error(t, err, bad)
	}
}

func TestSpeechLocationsOrDefault(t *testing.T) {
	// Synthetic: listed locations are de-duplicated and sorted, empty and malformed IDs dropped.
	assert.Equal(t, []string{"eu", "global"}, speechLocationsOrDefault([]string{"global", "eu", "", "evil.example/", "global"}))
	// Synthetic: nothing listed falls back to the built-in list.
	assert.Equal(t, speechLocations, speechLocationsOrDefault(nil))
}

type fakeSpeechIterator struct {
	items []int
	err   error
}

func (f *fakeSpeechIterator) Next() (int, error) {
	if len(f.items) > 0 {
		item := f.items[0]
		f.items = f.items[1:]
		return item, nil
	}
	if f.err != nil {
		return 0, f.err
	}
	return 0, iterator.Done
}

func TestCollectSpeechPages(t *testing.T) {
	// Synthetic: every item up to Done is collected.
	got, err := collectSpeechPages((&fakeSpeechIterator{items: []int{1, 2, 3}}).Next)
	require.NoError(t, err)
	assert.Equal(t, []int{1, 2, 3}, got)
	// Synthetic: an error mid-listing fails the listing rather than returning a short list.
	got, err = collectSpeechPages((&fakeSpeechIterator{items: []int{1}, err: errors.New("boom")}).Next)
	assert.Error(t, err)
	assert.Nil(t, got)
}

func TestSpeechAcrossLocations(t *testing.T) {
	svc := &mqlGcpProjectSpeechService{}
	svc.locationsOnce.Do(func() { svc.locations = []string{"global", "us", "eu"} })

	// Synthetic: a refused location is skipped and the others are still reported.
	got, err := svc.acrossLocations("recognizers", func(l string) ([]any, error) {
		switch l {
		case "us":
			return nil, status.Error(codes.PermissionDenied, "denied")
		case "eu":
			return nil, status.Error(codes.InvalidArgument, "location not supported")
		}
		return []any{l}, nil
	})
	require.NoError(t, err)
	assert.Equal(t, []any{"global"}, got)

	// Synthetic: every location refuses, so the refusal is returned rather than an empty list.
	_, err = svc.acrossLocations("recognizers", func(string) ([]any, error) {
		return nil, status.Error(codes.PermissionDenied, "denied")
	})
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

func TestSpeechRecognizerPostureOf(t *testing.T) {
	// Synthetic: the default recognition config carries model, languages, features, and adaptation.
	p := speechRecognizerPostureOf(&speechpb.Recognizer{
		Model: "latest_long", //nolint:staticcheck
		DefaultRecognitionConfig: &speechpb.RecognitionConfig{
			Model:         "chirp_2",
			LanguageCodes: []string{"en-US", "de-DE"},
			Features: &speechpb.RecognitionFeatures{
				MultiChannelMode:  speechpb.RecognitionFeatures_SEPARATE_RECOGNITION_PER_CHANNEL,
				DiarizationConfig: &speechpb.SpeakerDiarizationConfig{MinSpeakerCount: 2, MaxSpeakerCount: 4},
			},
			Adaptation: &speechpb.SpeechAdaptation{
				PhraseSets: []*speechpb.SpeechAdaptation_AdaptationPhraseSet{
					{Value: &speechpb.SpeechAdaptation_AdaptationPhraseSet_PhraseSet{PhraseSet: "projects/p/locations/global/phraseSets/products"}},
					{Value: &speechpb.SpeechAdaptation_AdaptationPhraseSet_InlinePhraseSet{InlinePhraseSet: &speechpb.PhraseSet{}}},
				},
				CustomClasses: []*speechpb.CustomClass{{}, {}},
			},
		},
	})
	assert.Equal(t, "chirp_2", p.model)
	assert.Equal(t, []string{"en-US", "de-DE"}, p.languageCodes)
	assert.Equal(t, "SEPARATE_RECOGNITION_PER_CHANNEL", p.multiChannelMode)
	assert.True(t, p.diarizationEnabled)
	assert.Equal(t, []string{"projects/p/locations/global/phraseSets/products"}, p.phraseSets)
	assert.Equal(t, 1, p.inlinePhraseSetCount)
	assert.Equal(t, 2, p.inlineCustomClassCount)

	// Synthetic: an older recognizer carries model and languages only on the deprecated fields.
	p = speechRecognizerPostureOf(&speechpb.Recognizer{Model: "latest_long", LanguageCodes: []string{"en-GB"}}) //nolint:staticcheck
	assert.Equal(t, "latest_long", p.model)
	assert.Equal(t, []string{"en-GB"}, p.languageCodes)
	assert.Equal(t, "", p.multiChannelMode)
	assert.False(t, p.diarizationEnabled)
	assert.Empty(t, p.phraseSets)
}

func TestKmsCryptoKeyOfVersion(t *testing.T) {
	// Synthetic: a crypto key version name yields its key.
	assert.Equal(t, "projects/p/locations/us/keyRings/r/cryptoKeys/k",
		kmsCryptoKeyOfVersion("projects/p/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/3"))
	// Synthetic: anything else yields nothing.
	assert.Equal(t, "", kmsCryptoKeyOfVersion(""))
	assert.Equal(t, "", kmsCryptoKeyOfVersion("projects/p/locations/us/keyRings/r/cryptoKeys/k"))
	assert.Equal(t, "", kmsCryptoKeyOfVersion("projects/p/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/"))
	assert.Equal(t, "", kmsCryptoKeyOfVersion("projects/p/secrets/s/cryptoKeyVersions/1"))
}
