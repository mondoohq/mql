// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mvd

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlatformEolInfoEolTime(t *testing.T) {
	t.Run("known release with an EOL date", func(t *testing.T) {
		// Measured: IsEol answer for opensuse-leap 16.0, 2026-12-05.
		info := &PlatformEolInfo{
			Platform:    &Platform{Name: "opensuse-leap", Release: "16.0"},
			ReleaseDate: "2025-10-01T00:00:00Z",
			EolDate:     "2027-10-31T00:00:00Z",
		}
		got, err := info.EolTime()
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.True(t, got.Equal(time.Date(2027, 10, 31, 0, 0, 0, 0, time.UTC)))
	})

	for _, p := range []*Platform{
		// Measured: IsEol answers on 2026-12-05. opensuse-leap 16.1 is a
		// released distribution the platform has no data for yet; the others
		// do not exist. All four echo the request and carry nothing else.
		{Name: "opensuse-leap", Release: "16.1"},
		{Name: "opensuse-leap", Release: "99.9"},
		{Name: "sles", Release: "99.9"},
		{Name: "nosuchdistro", Release: "1"},
	} {
		t.Run("no lifecycle data for "+p.Name+" "+p.Release, func(t *testing.T) {
			got, err := (&PlatformEolInfo{Platform: p}).EolTime()
			assert.ErrorIs(t, err, ErrNoEolInformation)
			assert.Nil(t, got)
		})
	}

	t.Run("known release without an EOL date", func(t *testing.T) {
		// Synthetic: a release with lifecycle data and no announced end; no
		// answer on 2026-12-05 had this shape.
		got, err := (&PlatformEolInfo{
			Platform:    &Platform{Name: "debian", Release: "13"},
			ReleaseDate: "2025-08-09T00:00:00Z",
		}).EolTime()
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("tracked release without an EOL date, as the platform answers", func(t *testing.T) {
		// The platform's answer for a release it tracks with no announced end
		// (macOS 27 on 2026-12-11): EolTracked set, no date, no URLs. It
		// leaves ReleaseDate empty for such a release (IsEol in
		// mvd/service/eol.go of the server).
		got, err := (&PlatformEolInfo{
			Platform:   &Platform{Name: "macos", Release: "27.2.1"},
			EolTracked: true,
		}).EolTime()
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("no answer", func(t *testing.T) {
		// Synthetic: a nil answer.
		var info *PlatformEolInfo
		_, err := info.EolTime()
		assert.ErrorIs(t, err, ErrNoEolInformation)
	})

	t.Run("malformed date", func(t *testing.T) {
		// Synthetic: no answer carried a non-RFC 3339 date.
		_, err := (&PlatformEolInfo{ReleaseDate: "2025-08-09T00:00:00Z", EolDate: "2030-06-30"}).EolTime()
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrNoEolInformation)
	})
}
