// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
)

func TestPagesDomainCertificate(t *testing.T) {
	// Synthetic: Pages domain certificates as the Pages domains API documents
	// them; no target was read.
	t.Run("no certificate reads as null, not as unexpired", func(t *testing.T) {
		subject, expiresAt, expired := pagesDomainCertificate(gitlab.PagesDomainCertificate{})
		assert.Nil(t, subject.Value)
		assert.Nil(t, expiresAt.Value)
		assert.Nil(t, expired.Value)
	})

	t.Run("a certificate reports its subject and expiry", func(t *testing.T) {
		expiry := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
		subject, expiresAt, expired := pagesDomainCertificate(gitlab.PagesDomainCertificate{
			Subject:    "/CN=www.example.com",
			Expiration: &expiry,
			Expired:    true,
		})
		assert.Equal(t, "/CN=www.example.com", subject.Value)
		assert.Equal(t, &expiry, expiresAt.Value)
		assert.Equal(t, true, expired.Value)
	})

	t.Run("project listing without expiration reads the expiry from the PEM", func(t *testing.T) {
		// Measured: gitlab.com, 2026-12-09. GET /projects/:id/pages/domains
		// serialized the certificate as subject, expired, certificate (the
		// whole uploaded chain) and certificate_text, with no expiration.
		// The certificate is generated here.
		notAfter := time.Date(2027, 3, 4, 5, 6, 7, 0, time.UTC)
		certPEM := testCertificatePEM(t, notAfter)
		body, err := json.Marshal([]map[string]any{{
			"domain":   "www.example.com",
			"verified": true,
			"certificate": map[string]any{
				"subject":          "/CN=www.example.com",
				"expired":          false,
				"certificate":      certPEM,
				"certificate_text": "Certificate: ...",
			},
		}})
		require.NoError(t, err)
		var domains []*gitlab.PagesDomain
		require.NoError(t, json.Unmarshal(body, &domains))
		require.Len(t, domains, 1)
		require.Nil(t, domains[0].Certificate.Expiration)

		subject, expiresAt, expired := pagesDomainCertificate(domains[0].Certificate)
		assert.Equal(t, "/CN=www.example.com", subject.Value)
		require.NotNil(t, expiresAt.Value)
		assert.True(t, notAfter.Equal(*expiresAt.Value.(*time.Time)))
		assert.Equal(t, false, expired.Value)
	})

	t.Run("an unparseable certificate reads a null expiry", func(t *testing.T) {
		// Synthetic: a certificate field that holds no PEM certificate.
		_, expiresAt, _ := pagesDomainCertificate(gitlab.PagesDomainCertificate{
			Subject:     "/CN=www.example.com",
			Certificate: "not a certificate",
		})
		assert.Nil(t, expiresAt.Value)
	})
}

func TestPemCertificateNotAfter(t *testing.T) {
	// Synthetic: generated certificates.
	leafExpiry := time.Date(2027, 3, 4, 5, 6, 7, 0, time.UTC)
	caExpiry := time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)
	keyBlock := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{1}}))

	t.Run("the first certificate of a chain wins", func(t *testing.T) {
		got := pemCertificateNotAfter(testCertificatePEM(t, leafExpiry) + testCertificatePEM(t, caExpiry))
		require.NotNil(t, got)
		assert.True(t, leafExpiry.Equal(*got))
	})

	t.Run("blocks before the certificate are skipped", func(t *testing.T) {
		got := pemCertificateNotAfter(keyBlock + testCertificatePEM(t, leafExpiry))
		require.NotNil(t, got)
		assert.True(t, leafExpiry.Equal(*got))
	})

	t.Run("no certificate", func(t *testing.T) {
		assert.Nil(t, pemCertificateNotAfter(""))
		assert.Nil(t, pemCertificateNotAfter(keyBlock))
		assert.Nil(t, pemCertificateNotAfter(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("garbage")}))))
	})
}

// testCertificatePEM returns a self-signed certificate that expires at notAfter.
func testCertificatePEM(t *testing.T, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "www.example.com"},
		NotBefore:    notAfter.Add(-24 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestDependencyIDDistinguishesDeclarations(t *testing.T) {
	// Synthetic: the dependency list has no id, so the key is built from the
	// fields that tell two entries apart.
	base := &gitlab.Dependency{Name: "lodash", Version: "4.17.21", PackageManager: "npm", DependencyFilePath: "package-lock.json"}
	otherVersion := &gitlab.Dependency{Name: "lodash", Version: "4.17.20", PackageManager: "npm", DependencyFilePath: "package-lock.json"}
	otherFile := &gitlab.Dependency{Name: "lodash", Version: "4.17.21", PackageManager: "npm", DependencyFilePath: "web/package-lock.json"}
	otherManager := &gitlab.Dependency{Name: "lodash", Version: "4.17.21", PackageManager: "yarn", DependencyFilePath: "package-lock.json"}

	assert.NotEqual(t, dependencyID(1, base), dependencyID(2, base), "the same package in two projects")
	assert.NotEqual(t, dependencyID(1, base), dependencyID(1, otherVersion))
	assert.NotEqual(t, dependencyID(1, base), dependencyID(1, otherFile))
	assert.NotEqual(t, dependencyID(1, base), dependencyID(1, otherManager))
	assert.Equal(t, dependencyID(1, base), dependencyID(1, &gitlab.Dependency{Name: "lodash", Version: "4.17.21", PackageManager: "npm", DependencyFilePath: "package-lock.json"}))
}

func TestDependencyLicenseNames(t *testing.T) {
	// Synthetic: license entries including the empty and nil cases.
	names := dependencyLicenseNames([]*gitlab.DependencyLicense{
		{Name: "MIT", URL: "https://spdx.org/licenses/MIT.html"},
		nil,
		{Name: ""},
		{Name: "Apache-2.0"},
	})
	assert.Equal(t, []any{"MIT", "Apache-2.0"}, names)
	assert.NotNil(t, dependencyLicenseNames(nil), "no licenses is an empty list, not null")
}

func TestVulnerabilityGID(t *testing.T) {
	// Synthetic: GraphQL global id format GitLab uses for vulnerabilities.
	assert.Equal(t, "gid://gitlab/Vulnerability/42", vulnerabilityGID(42))
}

func TestPagesDeploymentArgs(t *testing.T) {
	// Synthetic: a deployment whose created_at is absent; no target showed this.
	t.Run("absent created_at reads as null, not year 1", func(t *testing.T) {
		var d gitlab.PagesDeployment
		require.NoError(t, json.Unmarshal([]byte(`{"url": "https://ns.gitlab.io/site", "path_prefix": "", "root_directory": "public"}`), &d))
		args := pagesDeploymentArgs(1, &d)
		assert.Nil(t, args["createdAt"].Value)
		assert.Equal(t, "public", args["rootDirectory"].Value)
	})

	// Synthetic: a deployment with every field set; no target was read.
	t.Run("created_at is reported", func(t *testing.T) {
		created := time.Date(2026, 11, 2, 10, 11, 12, 0, time.UTC)
		args := pagesDeploymentArgs(1, &gitlab.PagesDeployment{CreatedAt: created, URL: "https://ns.gitlab.io/site", PathPrefix: "", RootDirectory: "public"})
		assert.Equal(t, &created, args["createdAt"].Value)
		assert.Equal(t, "https://ns.gitlab.io/site", args["url"].Value)
		assert.Equal(t, "", args["pathPrefix"].Value)
	})

	// Synthetic: parallel deployments of one site, and the same site path in
	// two projects; no target was read.
	t.Run("ids differ across path prefixes and projects", func(t *testing.T) {
		root := pagesDeploymentArgs(1, &gitlab.PagesDeployment{URL: "https://ns.gitlab.io/site", PathPrefix: ""})
		staging := pagesDeploymentArgs(1, &gitlab.PagesDeployment{URL: "https://ns.gitlab.io/site", PathPrefix: "staging"})
		otherProject := pagesDeploymentArgs(2, &gitlab.PagesDeployment{URL: "https://ns.gitlab.io/site", PathPrefix: ""})
		assert.NotEqual(t, root["__id"].Value, staging["__id"].Value)
		assert.NotEqual(t, root["__id"].Value, otherProject["__id"].Value)
	})
}
