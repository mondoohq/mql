// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package selfupdate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/sigstore"
)

// Measured: checksums.txt and its bundle from the GoReleaser v2.13.3 release,
// signed by its GitHub release workflow with cosign.
func TestVerifyChecksums(t *testing.T) {
	data, err := os.ReadFile("testdata/goreleaser-checksums.txt")
	require.NoError(t, err)
	bundle, err := os.ReadFile("testdata/goreleaser-checksums.txt.sigstore.json")
	require.NoError(t, err)
	signer := ReleaseSigner{Repository: "goreleaser/goreleaser", Workflow: ".github/workflows/release.yml"}
	ctx := context.Background()

	assert.NoError(t, verifyChecksums(ctx, data, bundle, &signer, "2.13.3"))
	assert.ErrorContains(t, verifyChecksums(ctx, append(bytes.Clone(data), '\n'), bundle, &signer, "2.13.3"), "for other checksums")
	assert.ErrorContains(t, verifyChecksums(ctx, data, bundle, &signer, "2.13.4"), "it is signed by", "an old release offered as a new one")
	assert.Error(t, verifyChecksums(ctx, data, []byte("{}"), &signer, "2.13.3"))

	other := signer
	other.Workflow = ".github/workflows/build.yml"
	assert.ErrorContains(t, verifyChecksums(ctx, data, bundle, &other, "2.13.3"), "it is signed by")
	other = signer
	other.Repository = "example/goreleaser"
	assert.ErrorContains(t, verifyChecksums(ctx, data, bundle, &other, "2.13.3"), "it is signed by")
}

// Synthetic: identities put together by hand.
func TestReleaseSignerPolicy(t *testing.T) {
	signer := ReleaseSigner{Repository: "acme/tool", Workflow: ".github/workflows/release.yml"}
	policy, err := signer.policy("1.1.0")
	require.NoError(t, err)
	const repo = "https://github.com/acme/tool"
	const san = repo + "/.github/workflows/release.yml@refs/tags/v1.1.0"
	for name, tc := range map[string]struct {
		san, repo, issuer string
		want              bool
	}{
		"release":                      {san, repo, sigstore.GitHubActionsIssuer, true},
		"branch":                       {repo + "/.github/workflows/release.yml@refs/heads/v1.1.0", repo, sigstore.GitHubActionsIssuer, false},
		"pre-release tag":              {san + "-rc.1", repo, sigstore.GitHubActionsIssuer, false},
		"dot is not a wildcard":        {strings.Replace(san, "v1.1.0", "v1x1.0", 1), repo, sigstore.GitHubActionsIssuer, false},
		"called by another repository": {san, "https://github.com/other/tool", sigstore.GitHubActionsIssuer, false},
		"other issuer":                 {san, repo, "https://example.com", false},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, policy.Accepts(sigstore.Result{
				SignatureValid: true, SignerKind: sigstore.SignerKeyless,
				Issuer: tc.issuer, SAN: tc.san, SignerRepository: tc.repo, SignerWorkflowRef: tc.san,
			}))
		})
	}
}

// signedServer adds signed checksums to the release of stageServer. change edits
// the files of the release and the manifest before they are served. The bundle
// "signed" stands for a valid signature.
func signedServer(t *testing.T, change func(files map[string]string, release *Release)) (Config, *int) {
	t.Helper()
	cfg, downloads := stageServer(t, "1.1.0", script("1.1.0"))
	release, err := getLatestRelease(context.Background(), cfg.ReleaseURL)
	require.NoError(t, err)
	archive := &release.Files[0]
	files := map[string]string{
		"tool_1.1.0_SUMS":               archive.Hash + "  " + archive.Filename + "\n",
		"tool_1.1.0_SUMS.sigstore.json": "signed",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest.json" {
			_ = json.NewEncoder(w).Encode(release)
			return
		}
		_, _ = w.Write([]byte(files[strings.TrimPrefix(r.URL.Path, "/")]))
	}))
	t.Cleanup(srv.Close)
	if change != nil {
		change(files, release)
	}
	for name := range files {
		release.Files = append(release.Files, ReleaseFile{Filename: name, Url: srv.URL + "/" + name})
	}
	cfg.ReleaseURL = srv.URL + "/latest.json"
	cfg.Signer = &ReleaseSigner{Repository: "acme/tool", Workflow: "release.yml", Checksums: "tool_{version}_SUMS"}

	verify := verifyChecksums
	t.Cleanup(func() { verifyChecksums = verify })
	verifyChecksums = func(_ context.Context, _, bundle []byte, _ *ReleaseSigner, version string) error {
		if string(bundle) != "signed" || version != "1.1.0" {
			return errors.New("bad signature")
		}
		return nil
	}
	return cfg, downloads
}

func TestStageChecksTheSignature(t *testing.T) {
	const sums, sig = "tool_1.1.0_SUMS", "tool_1.1.0_SUMS.sigstore.json"
	zero := strings.Repeat("0", 64)
	for name, tc := range map[string]struct {
		change func(files map[string]string, release *Release)
		want   string
	}{
		"signed":                      {nil, ""},
		"no checksum in the manifest": {func(_ map[string]string, r *Release) { r.Files[0].Hash = "" }, ""},
		"no bundle":                   {func(f map[string]string, _ *Release) { delete(f, sig) }, "has no " + sig},
		"no checksums":                {func(f map[string]string, _ *Release) { delete(f, sums) }, "has no " + sums},
		"bad signature":               {func(f map[string]string, _ *Release) { f[sig] = "other" }, "bad signature"},
		"archive not signed":          {func(f map[string]string, _ *Release) { f[sums] = zero + "  tool_1.0.0_other.tar.gz\n" }, "is not in the signed checksums"},
		"manifest has another":        {func(_ map[string]string, r *Release) { r.Files[0].Hash = zero }, "another checksum"},
		"checksums file is too large": {func(f map[string]string, _ *Release) { f[sums] = strings.Repeat("x", maxSignatureFileSize+1) }, "too large"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, downloads := signedServer(t, tc.change)
			staged, err := Stage(context.Background(), cfg, nil)
			if tc.want == "" {
				require.NoError(t, err)
				assert.Equal(t, "1.1.0", staged.Version)
				return
			}
			require.ErrorContains(t, err, tc.want)
			assert.Nil(t, staged)
			assert.Zero(t, *downloads, "refused before the download")
		})
	}

	t.Run("archive differs from the signed checksum", func(t *testing.T) {
		cfg, _ := signedServer(t, func(f map[string]string, r *Release) {
			f[sums] = zero + " *" + r.Files[0].Filename + "\n"
			r.Files[0].Hash = ""
		})
		_, err := Stage(context.Background(), cfg, nil)
		require.ErrorContains(t, err, "checksum mismatch")
	})
}

func TestSignatureReportOnly(t *testing.T) {
	cfg, _ := signedServer(t, func(f map[string]string, _ *Release) { delete(f, "tool_1.1.0_SUMS.sigstore.json") })
	cfg.Signer.ReportOnly = true
	var logged bytes.Buffer
	logger := log.Logger
	log.Logger = zerolog.New(&logged)
	t.Cleanup(func() { log.Logger = logger })

	staged, err := Stage(context.Background(), cfg, nil)
	require.NoError(t, err)
	assert.Equal(t, "1.1.0", staged.Version)
	assert.Contains(t, logged.String(), `"level":"warn"`)
	assert.Contains(t, logged.String(), "cannot verify the release signature")
}

func TestCheckAndUpdateChecksTheSignature(t *testing.T) {
	cfg, _ := signedServer(t, func(f map[string]string, r *Release) {
		f["tool_1.1.0_SUMS.sigstore.json"] = "other"
		// Without the check the update would be started in place of this process,
		// which go test takes for a success. So there is nothing to download.
		r.Files[0].Url = "http://127.0.0.1:0/"
	})
	updated, err := CheckAndUpdate(cfg)
	require.ErrorContains(t, err, "bad signature")
	assert.False(t, updated)
}
