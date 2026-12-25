// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/sigstore"
)

func setSignedProvidersOnly(t *testing.T, on bool) {
	t.Helper()
	before := viper.Get("features")
	t.Cleanup(func() { viper.Set("features", before) })
	features := []string{}
	if on {
		features = append(features, "SignedProvidersOnly")
	}
	viper.Set("features", features)
}

// Measured: checksums.txt and its bundle from the GoReleaser v2.13.3 release,
// which its GitHub release workflow signed with cosign the way providers.yaml
// signs providers.
func TestVerifySignature_PublicRelease(t *testing.T) {
	data, err := os.ReadFile("testdata/signature/goreleaser-checksums.txt")
	require.NoError(t, err)
	bundle, err := os.ReadFile("testdata/signature/goreleaser-checksums.txt.sigstore.json")
	require.NoError(t, err)
	goreleaser, err := sigstore.NewPolicy(sigstore.ExactKeyless(sigstore.GitHubActionsIssuer,
		"https://github.com/goreleaser/goreleaser/.github/workflows/release.yml@refs/tags/v2.13.3"))
	require.NoError(t, err)

	assert.NoError(t, verifySignature(data, bundle, goreleaser), "with the trust root in the binary")
	assert.ErrorContains(t, verifySignature(append(data, '\n'), bundle, goreleaser), "for other checksums")
	assert.ErrorContains(t, verifyChecksums(data, bundle), "it is signed by https://github.com/goreleaser/goreleaser/")
	assert.Error(t, verifyChecksums(data, []byte("{}")))
}

// Synthetic: identities put together by hand.
func TestProviderSigners(t *testing.T) {
	signers, err := providerSigners()
	require.NoError(t, err)
	const repo = "https://github.com/mondoohq/mql"
	for name, test := range map[string]struct {
		san, repo, issuer string
		want              bool
	}{
		"main":                         {repo + "/.github/workflows/providers.yaml@refs/heads/main", repo, sigstore.GitHubActionsIssuer, true},
		"v13":                          {repo + "/.github/workflows/providers.yaml@refs/heads/v13", repo, sigstore.GitHubActionsIssuer, true},
		"other branch":                 {repo + "/.github/workflows/providers.yaml@refs/heads/main-2", repo, sigstore.GitHubActionsIssuer, false},
		"pull request":                 {repo + "/.github/workflows/providers.yaml@refs/pull/1/merge", repo, sigstore.GitHubActionsIssuer, false},
		"other workflow":               {repo + "/.github/workflows/test.yaml@refs/heads/main", repo, sigstore.GitHubActionsIssuer, false},
		"fork":                         {"https://github.com/someone/mql/.github/workflows/providers.yaml@refs/heads/main", "https://github.com/someone/mql", sigstore.GitHubActionsIssuer, false},
		"called by another repository": {repo + "/.github/workflows/providers.yaml@refs/heads/main", "https://github.com/someone/mql", sigstore.GitHubActionsIssuer, false},
		"other issuer":                 {repo + "/.github/workflows/providers.yaml@refs/heads/main", repo, "https://example.com", false},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, test.want, signers.Accepts(sigstore.Result{
				SignatureValid: true, SignerKind: sigstore.SignerKeyless,
				Issuer: test.issuer, SAN: test.san, SignerRepository: test.repo, SignerWorkflowRef: test.san,
			}))
		})
	}
}

// signedPackage returns the files of a provider package. The bundle is a
// placeholder: acceptTestBundle takes it for a signature of these checksums.
func signedPackage(t *testing.T, name, binary string) map[string][]byte {
	t.Helper()
	bin := name
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	files := map[string][]byte{
		bin:                      []byte(binary),
		name + ".json":           []byte(`{"Name":"` + name + `","ID":"test/` + name + `","Version":"1.0.0"}`),
		name + ".resources.json": []byte(`{"resources":{}}`),
	}
	dir := t.TempDir()
	var sums bytes.Buffer
	for file, content := range files {
		path := filepath.Join(dir, file)
		require.NoError(t, os.WriteFile(path, content, 0o600))
		sum, err := fileChecksum(path)
		require.NoError(t, err)
		sums.WriteString(sum + "  " + file + "\n")
	}
	files[name+checksumsSuffix] = sums.Bytes()
	files[name+signatureSuffix] = append([]byte("signed:"), sums.Bytes()...)
	return files
}

func acceptTestBundle(t *testing.T) {
	t.Helper()
	before := verifyChecksums
	t.Cleanup(func() { verifyChecksums = before })
	verifyChecksums = func(checksums, bundle []byte) error {
		if !bytes.Equal(bundle, append([]byte("signed:"), checksums...)) {
			return errors.New("the signature is not valid")
		}
		return nil
	}
}

func installPackage(t *testing.T, dst string, files map[string][]byte) error {
	t.Helper()
	archive, err := buildTarXz(files)
	require.NoError(t, err)
	_, err = InstallIO(io.NopCloser(bytes.NewReader(archive)), InstallConf{Dst: dst})
	return err
}

// Synthetic: small packages with a stand-in for the signature.
func TestInstallIO_SignedProvidersOnly(t *testing.T) {
	acceptTestBundle(t)

	for name, change := range map[string]func(map[string][]byte){
		"no signature":      func(f map[string][]byte) { delete(f, "x.sigstore.json") },
		"no checksums":      func(f map[string][]byte) { delete(f, "x.sha256") },
		"changed config":    func(f map[string][]byte) { f["x.json"] = append(f["x.json"], ' ') },
		"changed schema":    func(f map[string][]byte) { f["x.resources.json"] = []byte("{}") },
		"changed checksums": func(f map[string][]byte) { f["x.sha256"] = append(f["x.sha256"], '\n') },
		"package of another one": func(f map[string][]byte) {
			other := signedPackage(t, "y", "binary")
			f["x.sha256"], f["x.sigstore.json"] = other["y.sha256"], other["y.sigstore.json"]
		},
	} {
		t.Run(name, func(t *testing.T) {
			dst := t.TempDir()
			files := signedPackage(t, "x", "binary")
			change(files)

			setSignedProvidersOnly(t, true)
			err := installPackage(t, dst, files)
			assert.ErrorIs(t, err, ErrProviderNotSigned)
			assert.NoDirExists(t, filepath.Join(dst, "x"), "nothing is installed")

			setSignedProvidersOnly(t, false)
			assert.NoError(t, installPackage(t, dst, files))
		})
	}

	t.Run("signed", func(t *testing.T) {
		setSignedProvidersOnly(t, true)
		dst := t.TempDir()
		require.NoError(t, installPackage(t, dst, signedPackage(t, "x", "binary")))
		assert.FileExists(t, filepath.Join(dst, "x", "x.sigstore.json"))

		files := signedPackage(t, "x", "newer")
		delete(files, "x.sha256")
		delete(files, "x.sigstore.json")
		setSignedProvidersOnly(t, false)
		require.NoError(t, installPackage(t, dst, files))
		assert.NoFileExists(t, filepath.Join(dst, "x", "x.sigstore.json"), "the signature of the replaced version")
		assert.NoFileExists(t, filepath.Join(dst, "x", "x.sha256"))
	})
}

// Synthetic: the provider is a file that cannot run. What matters is whether
// the coordinator tries to.
func TestStartProvider_SignedProvidersOnly(t *testing.T) {
	acceptTestBundle(t)
	dst := t.TempDir()
	setSignedProvidersOnly(t, false)
	files := signedPackage(t, "x", "binary")
	require.NoError(t, installPackage(t, dst, files))

	start := func() error {
		provider, err := readProviderDir(filepath.Join(dst, "x"))
		require.NoError(t, err)
		require.NoError(t, provider.LoadJSON())
		c := newCoordinator()
		c.SetProviders(Providers{provider.ID: provider})
		_, err = c.unsafeStartProvider(provider.ID, UpdateProvidersConfig{})
		return err
	}

	setSignedProvidersOnly(t, true)
	err := start()
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrProviderNotSigned, "a signed provider is started")

	bin := filepath.Join(dst, "x", "x")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	require.NoError(t, os.WriteFile(bin, []byte("changed"), 0o755))
	assert.ErrorIs(t, start(), ErrProviderNotSigned)
}
