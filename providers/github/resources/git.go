// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/pem"
	"errors"
	"strings"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/google/go-github/v93/github"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func (g *mqlGitGpgSignature) id() (string, error) {
	return "git.gpgSignature/" + g.Sha.Data, nil
}

func newMqlGitGpgSignature(runtime *plugin.Runtime, sha string, a *github.SignatureVerification) (any, error) {
	return CreateResource(runtime, "git.gpgSignature", map[string]*llx.RawData{
		"sha":       llx.StringData(sha),
		"reason":    llx.StringData(a.GetReason()),
		"verified":  llx.BoolData(a.GetVerified()),
		"payload":   llx.StringData(a.GetPayload()),
		"signature": llx.StringData(a.GetSignature()),
	})
}

// signatureFormat names the format of a commit signature from its armor
// header: gpg, ssh or x509. It is empty for an unsigned commit and for a
// header git does not know.
func signatureFormat(signature string) string {
	s := strings.TrimSpace(signature)
	switch {
	case s == "":
		return ""
	case strings.HasPrefix(s, "-----BEGIN PGP SIGNATURE-----"), strings.HasPrefix(s, "-----BEGIN PGP MESSAGE-----"):
		return "gpg"
	case strings.HasPrefix(s, "-----BEGIN SSH SIGNATURE-----"):
		return "ssh"
	case strings.HasPrefix(s, "-----BEGIN SIGNED MESSAGE-----"):
		return "x509"
	}
	return ""
}

func (g *mqlGitGpgSignature) format() (string, error) {
	if g.Signature.Error != nil {
		return "", g.Signature.Error
	}
	return signatureFormat(g.Signature.Data), nil
}

// smimeCertificatesPEM returns the certificates embedded in an S/MIME commit
// signature as a PEM bundle, the signer first. A signature in another format
// returns an empty bundle.
func smimeCertificatesPEM(signature string) (string, error) {
	if signatureFormat(signature) != "x509" {
		return "", nil
	}
	block, _ := pem.Decode([]byte(strings.TrimSpace(signature)))
	if block == nil {
		return "", errors.New("S/MIME commit signature is not valid PEM")
	}
	p7, err := pkcs7.Parse(block.Bytes)
	if err != nil {
		return "", err
	}
	signer := p7.GetOnlySigner()
	ders := make([][]byte, 0, len(p7.Certificates))
	if signer != nil {
		ders = append(ders, signer.Raw)
	}
	for _, c := range p7.Certificates {
		if c == nil || c == signer {
			continue
		}
		ders = append(ders, c.Raw)
	}
	return derToPEM(ders...), nil
}

func (g *mqlGitGpgSignature) certificates() ([]any, error) {
	if g.Signature.Error != nil {
		return nil, g.Signature.Error
	}
	bundle, err := smimeCertificatesPEM(g.Signature.Data)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	if bundle == "" {
		return []any{}, nil
	}
	return networkCertificates(g.MqlRuntime, bundle)
}

func (g *mqlGitCommitAuthor) id() (string, error) {
	return "git.commitAuthor/" + g.Sha.Data, nil
}

// commitAuthorID keys a commit identity by both the commit sha and the role it
// plays on that commit. A commit carries two identities (author and committer)
// which frequently differ; keying on the sha alone made the second one collide
// with the first in the resource cache, so every committer resolved to the
// commit's author.
func commitAuthorID(sha, role string) string {
	return "git.commitAuthor/" + sha + "/" + role
}

// commitAuthorDate returns the date of a commit identity, or nil when the
// identity or its date is absent, so a missing date reads as null, not year 1.
func commitAuthorDate(a *github.CommitAuthor) *time.Time {
	if a == nil {
		return nil
	}
	return githubTime(a.Date)
}

func newMqlGitAuthor(runtime *plugin.Runtime, sha string, role string, a *github.CommitAuthor) (any, error) {
	return CreateResource(runtime, "git.commitAuthor", map[string]*llx.RawData{
		"__id":  llx.StringData(commitAuthorID(sha, role)),
		"sha":   llx.StringData(sha),
		"name":  llx.StringData(a.GetName()),
		"email": llx.StringData(a.GetEmail()),
		"date":  llx.TimeDataPtr(commitAuthorDate(a)),
	})
}

func (g *mqlGitCommit) id() (string, error) {
	return "git.commit/" + g.Sha.Data, nil
}

func newMqlGitCommit(runtime *plugin.Runtime, sha string, c *github.Commit) (any, error) {
	// we have to pass-in the sha because the sha is often not set c.GetSHA()
	author, err := newMqlGitAuthor(runtime, sha, "author", c.GetAuthor())
	if err != nil {
		return nil, err
	}

	committer, err := newMqlGitAuthor(runtime, sha, "committer", c.GetCommitter())
	if err != nil {
		return nil, err
	}

	signatureVerification, err := newMqlGitGpgSignature(runtime, sha, c.GetVerification())
	if err != nil {
		return nil, err
	}

	return CreateResource(runtime, "git.commit", map[string]*llx.RawData{
		"sha":                   llx.StringData(sha),
		"message":               llx.StringData(c.GetMessage()),
		"author":                llx.AnyData(author),
		"committer":             llx.AnyData(committer),
		"signatureVerification": llx.AnyData(signatureVerification),
	})
}
