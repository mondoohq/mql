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

func TestPagesArgs(t *testing.T) {
	t.Run("site without a custom domain", func(t *testing.T) {
		// Measured: mondoohq/mondoo-operator, 2026-12-10. GET /pages answers
		// cname null and https_certificate null for a github.io site, and the
		// site is built from a workflow (no source block).
		args := pagesArgs("mondoohq", "mondoo-operator", &github.Pages{
			Status:        new("built"),
			BuildType:     new("workflow"),
			HTTPSEnforced: new(true),
		})
		for _, k := range []string{
			"httpsCertificateState", "httpsCertificateDescription", "httpsCertificateDomains",
			"httpsCertificateExpiresAt", "httpsCertificateExpiration", "sourceBranch", "sourcePath",
		} {
			require.Contains(t, args, k, "every field must be set, null or not")
			assert.Nil(t, args[k].Value, k)
		}
		assert.Equal(t, true, args["httpsEnforced"].Value)
	})

	t.Run("site with a certificate and a branch source", func(t *testing.T) {
		// Synthetic: a custom domain with an approved certificate.
		args := pagesArgs("o", "r", &github.Pages{
			CNAME: new("docs.example.com"),
			HTTPSCertificate: &github.PagesHTTPSCertificate{
				State:     new("approved"),
				Domains:   []string{"docs.example.com"},
				ExpiresAt: new("2027-03-01"),
			},
			Source: &github.PagesSource{Branch: new("gh-pages"), Path: new("/")},
		})
		assert.Equal(t, "approved", args["httpsCertificateState"].Value)
		assert.Equal(t, []any{"docs.example.com"}, args["httpsCertificateDomains"].Value)
		assert.Equal(t, "2027-03-01", args["httpsCertificateExpiresAt"].Value)
		assert.NotNil(t, args["httpsCertificateExpiration"].Value)
		assert.Equal(t, "gh-pages", args["sourceBranch"].Value)
	})
}
