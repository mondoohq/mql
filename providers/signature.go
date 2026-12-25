// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/cockroachdb/errors"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/cli/config"
	"go.mondoo.com/mql/providers-sdk/v1/sigstore"
)

// A signed provider has two more files next to its binary and JSON files:
// <name>.sha256 with the checksums of those files in the format of sha256sum,
// and <name>.sigstore.json with a Sigstore bundle that signs <name>.sha256.
// scripts/provider_bundler.sh writes them.
const (
	checksumsSuffix = ".sha256"
	signatureSuffix = ".sigstore.json"
)

// maxSignatureFileSize is more than either of the two files needs.
const maxSignatureFileSize = 1 << 20

// ErrProviderNotSigned is the cause of every refusal because of the
// SignedProvidersOnly feature.
var ErrProviderNotSigned = errors.New("the feature " + mql.SignedProvidersOnly.String() + " only allows providers signed by Mondoo")

// providerSigners are the identities that release providers: the release
// workflow on main and on the branches of older major versions. GitHub vouches
// for the workflow and the branch, so there is no signing key to keep.
var providerSigners = sync.OnceValues(func() (sigstore.Policy, error) {
	const repo = `https://github\.com/mondoohq/mql`
	return sigstore.NewPolicy(sigstore.Signer{
		Name:       "the release workflow of mondoohq/mql",
		Issuer:     sigstore.GitHubActionsIssuer,
		SANRegexp:  repo + `/\.github/workflows/providers\.yaml@refs/heads/(main|v[0-9]+)`,
		Repository: repo,
	})
})

// trustedRootJSON is targets/trusted_root.json of github.com/sigstore/root-signing
// at targets version trustedRootVersion.
//
//go:embed trust/sigstore_trusted_root.json
var trustedRootJSON []byte

const trustedRootVersion = 14

// embeddedTrust is the trust root in this binary. It needs no network.
var embeddedTrust = sync.OnceValues(func() (*sigstore.TrustRoot, error) {
	return sigstore.LoadTrustRoot(context.Background(), sigstore.TrustOptions{PrivateRoot: trustedRootJSON})
})

// currentTrust is the published trust root. It is for signatures that were made
// after Sigstore changed its keys, which the embedded root does not know.
var currentTrust = sync.OnceValues(func() (*sigstore.TrustRoot, error) {
	return sigstore.LoadTrustRoot(context.Background(), sigstore.TrustOptions{
		Embedded: trustedRootJSON, EmbeddedVersion: trustedRootVersion,
	})
})

// verifyChecksums checks that signers signed checksums. It is a variable for
// tests, which cannot sign as the release workflow.
var verifyChecksums = func(checksums, bundle []byte) error {
	signers, err := providerSigners()
	if err != nil {
		return err
	}
	return verifySignature(checksums, bundle, signers)
}

func verifySignature(data, bundle []byte, signers sigstore.Policy) error {
	sum := sha256.Sum256(data)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	verify := func(load func() (*sigstore.TrustRoot, error)) (sigstore.Result, error) {
		trust, err := load()
		if err != nil {
			return sigstore.Result{}, err
		}
		return sigstore.VerifyBlob(context.Background(), digest, bundle, signers, sigstore.WithTrustRoot(trust))
	}

	res, err := verify(embeddedTrust)
	if err != nil {
		return err
	}
	if !res.SignatureValid && !res.SubjectMismatch {
		if current, err := verify(currentTrust); err == nil {
			res = current
		}
	}
	switch {
	case res.SubjectMismatch:
		return errors.New("the signature is for other checksums")
	case !res.SignatureValid:
		return errors.New("the signature is not valid: " + res.Reason)
	case !res.Verified:
		return errors.New("it is signed by " + res.SAN)
	}
	return nil
}

// checkProviderSignature returns an error if the SignedProvidersOnly feature is
// on and the files in dir, given by name, are not all signed. The name of the
// provider's files without a suffix is name.
func checkProviderSignature(dir, name string, files ...string) error {
	if !config.GetFeatures().IsActive(mql.SignedProvidersOnly) {
		return nil
	}
	if err := verifyProviderFiles(dir, name, files...); err != nil {
		return fmt.Errorf("refusing provider '%s' in %s: %w: %w", name, dir, ErrProviderNotSigned, err)
	}
	return nil
}

func verifyProviderFiles(dir, name string, files ...string) error {
	checksums, err := readSignatureFile(filepath.Join(dir, name+checksumsSuffix))
	if err != nil {
		return err
	}
	bundle, err := readSignatureFile(filepath.Join(dir, name+signatureSuffix))
	if err != nil {
		return err
	}
	if err := verifyChecksums(checksums, bundle); err != nil {
		return err
	}

	signed := parseChecksums(checksums)
	for _, file := range files {
		want, ok := signed[file]
		if !ok {
			return errors.New(file + " is not in the signed checksums")
		}
		got, err := fileChecksum(filepath.Join(dir, file))
		if err != nil {
			return err
		}
		if got != want {
			return errors.New(file + " does not match its signed checksum")
		}
	}
	return nil
}

func readSignatureFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, errors.New("it has no " + filepath.Base(path))
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSignatureFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSignatureFileSize {
		return nil, errors.New(filepath.Base(path) + " is too large")
	}
	return data, nil
}

// parseChecksums reads the output of sha256sum, "<hex>  <file>" or
// "<hex> *<file>" per line.
func parseChecksums(data []byte) map[string]string {
	res := map[string]string{}
	lines := bufio.NewScanner(bytes.NewReader(data))
	for lines.Scan() {
		sum, file, ok := strings.Cut(strings.TrimSpace(lines.Text()), " ")
		if ok && len(sum) == hex.EncodedLen(sha256.Size) {
			res[strings.TrimPrefix(strings.TrimSpace(file), "*")] = strings.ToLower(sum)
		}
	}
	return res
}

func fileChecksum(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}
