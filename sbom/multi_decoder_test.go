// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"bytes"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMultiDecoder(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		f, err := os.Open("./testdata/alpine-319.cyclone.json")
		require.NoError(t, err)
		cnquery := New(FormatJson)
		cycloneDx := NewCycloneDX(FormatCycloneDxJSON)
		spdxJson := NewSPDX(FormatSpdxJSON)
		spdxTag := NewSPDX(FormatSpdxTagValue)
		decoders := []Decoder{
			cnquery,
			spdxJson,
			spdxTag,
			cycloneDx,
		}
		mh := NewMultiDecoder(decoders...)
		bom2, err := mh.Parse(f)
		require.NoError(t, err)
		assert.NotNil(t, bom2)
	})

	t.Run("missing the correct decoder", func(t *testing.T) {
		f, err := os.Open("./testdata/alpine-319.cyclone.json")
		require.NoError(t, err)
		cnquery := New(FormatJson)
		spdxJson := NewSPDX(FormatSpdxJSON)
		spdxTag := NewSPDX(FormatSpdxTagValue)
		decoders := []Decoder{
			cnquery,
			spdxJson,
			spdxTag,
		}
		mh := NewMultiDecoder(decoders...)
		bom2, err := mh.Parse(f)
		require.Error(t, err)
		assert.Nil(t, bom2)
	})
}

func TestDecoderForFormat(t *testing.T) {
	data, err := os.ReadFile("./testdata/alpine-319.cyclone.json")
	require.NoError(t, err)

	t.Run("empty auto-detects", func(t *testing.T) {
		d, err := DecoderForFormat("")
		require.NoError(t, err)
		_, ok := d.(MultiDecoder)
		assert.True(t, ok)
	})

	t.Run("forced format parses its own documents", func(t *testing.T) {
		d, err := DecoderForFormat(" CycloneDX-JSON ")
		require.NoError(t, err)
		bom, err := d.Parse(bytes.NewReader(data))
		require.NoError(t, err)
		assert.NotEmpty(t, bom.Packages)
	})

	t.Run("forced format does not fall back to auto-detection", func(t *testing.T) {
		d, err := DecoderForFormat(FormatSpdxJSON)
		require.NoError(t, err)
		_, err = d.Parse(bytes.NewReader(data))
		assert.Error(t, err)
	})

	for _, bad := range []string{"cyclonedx", "table", "list", "xml"} {
		t.Run("rejects "+bad, func(t *testing.T) {
			_, err := DecoderForFormat(bad)
			require.Error(t, err)
			assert.Contains(t, err.Error(), FormatCycloneDxJSON)
		})
	}
}
