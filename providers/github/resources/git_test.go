// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"encoding/pem"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/google/go-github/v93/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCommitAuthorDate(t *testing.T) {
	// Measured: author date of mondoohq/mql commit 5ea251258b, read with
	// `git log --format=%aI` on 2026-12-09.
	var dated github.Commit
	require.NoError(t, json.Unmarshal([]byte(`{
		"author": {"name": "a", "email": "a@example.com", "date": "2026-12-09T11:35:41-08:00"}
	}`), &dated))
	got := commitAuthorDate(dated.GetAuthor())
	require.NotNil(t, got)
	assert.True(t, got.Equal(time.Date(2026, 12, 9, 19, 35, 41, 0, time.UTC)))

	// Synthetic: an identity without a date; no target showed this.
	var undated github.Commit
	require.NoError(t, json.Unmarshal([]byte(`{
		"author": {"name": "a", "email": "a@example.com"}
	}`), &undated))
	assert.Nil(t, commitAuthorDate(undated.GetAuthor()), "an absent date is null, not year 1")

	// Synthetic: a commit without a committer identity; no target showed this.
	assert.Nil(t, commitAuthorDate(undated.GetCommitter()), "an absent identity has no date")

	// Synthetic: a zero timestamp; no target showed this.
	assert.Nil(t, commitAuthorDate(&github.CommitAuthor{Date: &github.Timestamp{}}))
}

func TestSignatureFormat(t *testing.T) {
	// Measured: armor headers of commit verification signatures returned by
	// GET /repos/{owner}/{repo}/commits for public repositories on 2026-12-09
	// (GPG, SSH and gitsign S/MIME signatures side by side in one repository).
	assert.Equal(t, "gpg", signatureFormat("-----BEGIN PGP SIGNATURE-----\n\nwsFcBAABCAAQ\n-----END PGP SIGNATURE-----\n"))
	assert.Equal(t, "x509", signatureFormat("-----BEGIN SIGNED MESSAGE-----\nMIIM9wYJKoZIhvcNAQcC\n-----END SIGNED MESSAGE-----\n"))
	assert.Equal(t, "ssh", signatureFormat("-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----"))

	// Synthetic: the older PGP armor git also accepts; no target showed this.
	assert.Equal(t, "gpg", signatureFormat("\n-----BEGIN PGP MESSAGE-----\n"))

	// Synthetic: unsigned commits and unknown headers have no format.
	assert.Equal(t, "", signatureFormat(""))
	assert.Equal(t, "", signatureFormat("-----BEGIN CERTIFICATE-----"))
}

// Synthetic: an S/MIME signature built with the same PKCS#7 SignedData layout
// as the gitsign signatures measured above (one signer certificate, detached
// content); a real signature carries a contributor's identity, so none is
// pinned here.
func TestSmimeCertificatesPEM(t *testing.T) {
	signer, key := testCertificate(t, "signer")
	chain, _ := testCertificate(t, "intermediate")

	sd, err := pkcs7.NewSignedData([]byte("tree 1234\n"))
	require.NoError(t, err)
	sd.AddCertificate(chain)
	require.NoError(t, sd.AddSigner(signer, key, pkcs7.SignerInfoConfig{}))
	sd.Detach()
	der, err := sd.Finish()
	require.NoError(t, err)
	sig := string(pem.EncodeToMemory(&pem.Block{Type: "SIGNED MESSAGE", Bytes: der}))

	bundle, err := smimeCertificatesPEM(sig)
	require.NoError(t, err)
	assert.Equal(t, []string{"signer", "intermediate"}, pemCommonNames(t, bundle), "signer first, then the chain")

	bundle, err = smimeCertificatesPEM("-----BEGIN PGP SIGNATURE-----\nwsFc\n-----END PGP SIGNATURE-----")
	require.NoError(t, err)
	assert.Empty(t, bundle, "a GPG signature carries no certificate")

	bundle, err = smimeCertificatesPEM("")
	require.NoError(t, err)
	assert.Empty(t, bundle)

	_, err = smimeCertificatesPEM("-----BEGIN SIGNED MESSAGE-----\nAAAA\n-----END SIGNED MESSAGE-----\n")
	assert.Error(t, err, "a malformed S/MIME signature is an error, not an empty list")
}
