// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/upstream/mvd"
)

// fakeEolScanner answers IsEol with the given dates. With neither set it
// answers the way the platform does for a release it has no lifecycle data
// for: the requested platform echoed back, nothing else.
type fakeEolScanner struct {
	mvd.AdvisoryScanner
	releaseDate string
	eolDate     string
	asked       []*mvd.Platform
}

func (f *fakeEolScanner) IsEol(_ context.Context, p *mvd.Platform) (*mvd.PlatformEolInfo, error) {
	f.asked = append(f.asked, p)
	return &mvd.PlatformEolInfo{Platform: p, ReleaseDate: f.releaseDate, EolDate: f.eolDate}, nil
}

func newMondooEol(t *testing.T, scanner *fakeEolScanner, product, version string) *mqlMondooEol {
	srv := httptest.NewServer(mvd.NewAdvisoryScannerServer(scanner))
	t.Cleanup(srv.Close)
	return &mqlMondooEol{
		MqlRuntime: &plugin.Runtime{Upstream: &upstream.UpstreamClient{
			ApiEndpoint: srv.URL,
			HttpClient:  srv.Client(),
		}},
		Product: plugin.TValue[string]{Data: product, State: plugin.StateIsSet},
		Version: plugin.TValue[string]{Data: version, State: plugin.StateIsSet},
	}
}

func TestMondooEolDate(t *testing.T) {
	t.Run("empty product is an error, not Never", func(t *testing.T) {
		scanner := &fakeEolScanner{}
		_, err := newMondooEol(t, scanner, "", "").date()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "product")
		assert.Empty(t, scanner.asked, "an unnamed product must not be looked up")
	})

	t.Run("empty version is an error, not Never", func(t *testing.T) {
		scanner := &fakeEolScanner{}
		_, err := newMondooEol(t, scanner, "debian", "").date()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "version")
		assert.Empty(t, scanner.asked)
	})

	t.Run("release without lifecycle data is an error, not Never", func(t *testing.T) {
		// Measured: the platform's IsEol answer for opensuse-leap 16.1 (and
		// for sles 99.9, nosuchdistro 1) on 2026-12-05 echoes the request
		// and carries no dates.
		scanner := &fakeEolScanner{}
		d, err := newMondooEol(t, scanner, "opensuse-leap", "16.1").date()
		require.ErrorIs(t, err, mvd.ErrNoEolInformation)
		assert.Nil(t, d)
		require.Len(t, scanner.asked, 1)
		assert.Equal(t, "opensuse-leap", scanner.asked[0].Name)
		assert.Equal(t, "16.1", scanner.asked[0].Release)
	})

	t.Run("known release without an EOL date is Never", func(t *testing.T) {
		// Synthetic: a release with lifecycle data and no announced end; no
		// answer on 2026-12-05 had this shape.
		scanner := &fakeEolScanner{releaseDate: "2025-08-09T00:00:00Z"}
		d, err := newMondooEol(t, scanner, "debian", "13").date()
		require.NoError(t, err)
		require.NotNil(t, d)
		assert.True(t, d.Equal(llx.NeverFutureTime))
	})

	t.Run("product with an EOL date", func(t *testing.T) {
		// Synthetic: dates of the shape the platform returns.
		scanner := &fakeEolScanner{releaseDate: "2017-06-17T00:00:00Z", eolDate: "2022-06-30T00:00:00Z"}
		d, err := newMondooEol(t, scanner, "debian", "9").date()
		require.NoError(t, err)
		require.NotNil(t, d)
		assert.True(t, d.Equal(time.Date(2022, 6, 30, 0, 0, 0, 0, time.UTC)))
	})
}
