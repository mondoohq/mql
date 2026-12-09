// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/google/go-github/v93/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPagesCertificateExpiration(t *testing.T) {
	// Measured: https_certificate.expires_at of a public Pages site with a
	// custom domain, GET /repos/{owner}/{repo}/pages on 2026-12-09.
	got := pagesCertificateExpiration(&github.PagesHTTPSCertificate{ExpiresAt: new("2027-01-24")})
	require.NotNil(t, got)
	assert.True(t, got.Equal(time.Date(2027, 1, 24, 0, 0, 0, 0, time.UTC)))

	// Synthetic: no certificate, no date, and an unexpected format read null.
	assert.Nil(t, pagesCertificateExpiration(nil))
	assert.Nil(t, pagesCertificateExpiration(&github.PagesHTTPSCertificate{}))
	assert.Nil(t, pagesCertificateExpiration(&github.PagesHTTPSCertificate{ExpiresAt: new("")}))
	assert.Nil(t, pagesCertificateExpiration(&github.PagesHTTPSCertificate{ExpiresAt: new("2027-03-04T00:00:00Z")}))
}
