// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package selfupdate

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"strings"
	"sync"

	"github.com/cockroachdb/errors"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/sigstore"
)

// ReleaseSigner is the GitHub workflow that signs the releases of a binary. The
// release has a checksums file, and next to it <checksums file>.sigstore.json,
// a Sigstore bundle that signs it (cosign sign-blob --new-bundle-format).
//
// The release manifest comes from the same server as the archive, so its
// checksum does not help against a compromised server. The signature does.
type ReleaseSigner struct {
	// Repository is the GitHub repository, "owner/name".
	Repository string
	// Workflow is the path of the workflow, ".github/workflows/release.yml". It
	// has to run on the tag v<version>, so the signature of one version is not
	// accepted for another.
	Workflow string
	// Checksums is the name of the checksums file. "{version}" in it stands for
	// the version of the release.
	Checksums string
	// ReportOnly logs a warning instead of refusing the release.
	ReportOnly bool
}

const (
	signatureSuffix = ".sigstore.json"
	// maxSignatureFileSize is more than a checksums file or a bundle needs.
	maxSignatureFileSize = 1 << 20
)

// trustedRootJSON is targets/trusted_root.json of github.com/sigstore/root-signing
// at targets version trustedRootVersion. The workflow update-sigstore-root.yaml
// keeps both current with trust/gen.
//
//go:embed trust/sigstore_trusted_root.json
var trustedRootJSON []byte

// embeddedTrust is the trust root in this binary. It needs no network.
var embeddedTrust = sync.OnceValues(func() (*sigstore.TrustRoot, error) {
	return sigstore.LoadTrustRoot(context.Background(), sigstore.TrustOptions{PrivateRoot: trustedRootJSON})
})

// checkSignature is applySignature for the signer of cfg, if it has one.
func (c Config) checkSignature(ctx context.Context, release *Release) error {
	if c.Signer == nil {
		return nil
	}
	err := c.Signer.applySignature(ctx, release, c.BinaryName)
	if err == nil {
		log.Debug().Str("version", release.Version).Msg("self-update: the release signature is valid")
		return nil
	}
	if c.Signer.ReportOnly {
		log.Warn().Err(err).Str("version", release.Version).
			Msg("self-update: cannot verify the release signature, installing anyway; a future version will refuse this update")
		return nil
	}
	return errors.Wrapf(err, "refusing %s %s, cannot verify its signature", c.BinaryName, release.Version)
}

// applySignature verifies the signed checksums of the release and puts the one of
// this platform's archive into the manifest, which the download is checked against.
func (s *ReleaseSigner) applySignature(ctx context.Context, release *Release, binaryName string) error {
	file := getPlatformFile(release, binaryName)
	if file == nil {
		return errors.New("the release has no archive for this platform")
	}
	name := strings.ReplaceAll(s.Checksums, "{version}", release.Version)
	checksums, err := fetchReleaseFile(ctx, release, name)
	if err != nil {
		return err
	}
	bundle, err := fetchReleaseFile(ctx, release, name+signatureSuffix)
	if err != nil {
		return err
	}
	if err := verifyChecksums(ctx, checksums, bundle, s, release.Version); err != nil {
		return err
	}

	archive := archiveName(binaryName, release.Version)
	signed, ok := findChecksum(checksums, archive)
	if !ok {
		return errors.Newf("%s is not in the signed checksums", archive)
	}
	if file.Hash != "" && !strings.EqualFold(file.Hash, signed) {
		return errors.Newf("the release manifest has another checksum for %s than the signed one", archive)
	}
	file.Hash = signed
	return nil
}

func (s *ReleaseSigner) policy(version string) (sigstore.Policy, error) {
	repo := "https://github.com/" + s.Repository
	signer := sigstore.ExactKeyless(sigstore.GitHubActionsIssuer, repo+"/"+s.Workflow+"@refs/tags/v"+version)
	signer.Repository = regexp.QuoteMeta(repo)
	return sigstore.NewPolicy(signer)
}

// verifyChecksums checks that s signed checksums for version. It is a variable
// for tests, which cannot sign as a GitHub workflow.
var verifyChecksums = func(ctx context.Context, checksums, bundle []byte, s *ReleaseSigner, version string) error {
	policy, err := s.policy(version)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(checksums)
	digest := "sha256:" + hex.EncodeToString(sum[:])

	trust, err := embeddedTrust()
	if err != nil {
		return err
	}
	res, err := sigstore.VerifyBlob(ctx, digest, bundle, policy, sigstore.WithTrustRoot(trust))
	if err != nil {
		return err
	}
	if !res.SignatureValid && !res.SubjectMismatch {
		// Sigstore may have changed its keys after this binary was built. Loaded
		// every time, because a long-running process must get over a failure.
		current, err := sigstore.LoadTrustRoot(ctx, sigstore.TrustOptions{
			Embedded: trustedRootJSON, EmbeddedVersion: trustedRootVersion,
		})
		if err != nil {
			log.Debug().Err(err).Msg("self-update: cannot load the current Sigstore trust root")
		} else if r, err := sigstore.VerifyBlob(ctx, digest, bundle, policy, sigstore.WithTrustRoot(current)); err == nil {
			res = r
		}
	}
	switch {
	case res.SubjectMismatch:
		return errors.New("the signature is for other checksums")
	case !res.SignatureValid:
		return errors.New("the signature is not valid: " + res.Reason)
	case !res.Verified:
		return errors.Newf("it is signed by %s, not by %s", res.SAN, policy.Accept[0].Name)
	}
	return nil
}

// fetchReleaseFile downloads a small file that the manifest lists.
func fetchReleaseFile(ctx context.Context, release *Release, name string) ([]byte, error) {
	for i := range release.Files {
		// Filename is a plain name or a URL, see ReleaseFile.
		if path.Base(release.Files[i].Filename) != name {
			continue
		}
		client, err := httpClientWithRetry()
		if err != nil {
			return nil, err
		}
		target := release.Files[i].downloadTarget()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, errors.Wrap(err, "failed to download "+name)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, errors.Newf("unexpected status code %d from %s", resp.StatusCode, target)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxSignatureFileSize+1))
		if err != nil {
			return nil, errors.Wrap(err, "failed to download "+name)
		}
		if len(data) > maxSignatureFileSize {
			return nil, fmt.Errorf("%s is too large", name)
		}
		return data, nil
	}
	return nil, errors.New("the release has no " + name)
}

// findChecksum finds file in the output of sha256sum, "<hex>  <file>" or
// "<hex> *<file>" per line.
func findChecksum(checksums []byte, file string) (string, bool) {
	for line := range strings.Lines(string(checksums)) {
		sum, name, _ := strings.Cut(strings.TrimSpace(line), " ")
		if strings.TrimPrefix(strings.TrimSpace(name), "*") == file && len(sum) == hex.EncodedLen(sha256.Size) {
			return sum, true
		}
	}
	return "", false
}
