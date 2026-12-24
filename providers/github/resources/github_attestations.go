// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/google/go-github/v94/github"
	"github.com/klauspost/compress/snappy"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/github/connection"
)

type mqlGithubReleaseAssetInternal struct {
	cacheOwner string
	cacheRepo  string
}

type mqlGithubAttestationInternal struct {
	cacheCertificatePEM string
}

// ghAttestation is one entry of the repository attestations listing. GitHub
// returns the Sigstore bundle either inline or, as it does now, behind a
// pre-signed `bundle_url` that serves the bundle snappy-compressed.
type ghAttestation struct {
	RepositoryID int64           `json:"repository_id"`
	BundleURL    string          `json:"bundle_url"`
	Initiator    string          `json:"initiator"`
	Bundle       json.RawMessage `json:"bundle"`
}

type ghAttestationsResponse struct {
	Attestations []*ghAttestation `json:"attestations"`
}

type sigstoreRawBytes struct {
	RawBytes []byte `json:"rawBytes"`
}

// sigstoreBundle holds the parts of a Sigstore bundle
// (https://github.com/sigstore/protobuf-specs, sigstore_bundle.proto) that the
// attestation resource reports.
type sigstoreBundle struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		Certificate          *sigstoreRawBytes `json:"certificate"`
		X509CertificateChain *struct {
			Certificates []sigstoreRawBytes `json:"certificates"`
		} `json:"x509CertificateChain"`
		TlogEntries []struct {
			IntegratedTime json.Number `json:"integratedTime"`
		} `json:"tlogEntries"`
	} `json:"verificationMaterial"`
	DsseEnvelope *struct {
		Payload     []byte `json:"payload"`
		PayloadType string `json:"payloadType"`
	} `json:"dsseEnvelope"`
}

type inTotoStatement struct {
	PredicateType string `json:"predicateType"`
}

// attestationBundleInfo is what one Sigstore bundle contributes to a
// github.attestation.
type attestationBundleInfo struct {
	mediaType      string
	predicateType  string
	certificatePEM string
	integratedAt   *time.Time
}

// parseSigstoreBundle reads the media type, the in-toto predicate type, the
// signing certificate and the transparency log time from a Sigstore bundle.
// Bundles v0.3 carry the leaf certificate alone, earlier versions a chain whose
// first certificate is the leaf.
func parseSigstoreBundle(data []byte) (*attestationBundleInfo, error) {
	var b sigstoreBundle
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("invalid sigstore bundle: %w", err)
	}
	info := &attestationBundleInfo{mediaType: b.MediaType}

	vm := b.VerificationMaterial
	switch {
	case vm.Certificate != nil && len(vm.Certificate.RawBytes) > 0:
		info.certificatePEM = derToPEM(vm.Certificate.RawBytes)
	case vm.X509CertificateChain != nil && len(vm.X509CertificateChain.Certificates) > 0:
		info.certificatePEM = derToPEM(vm.X509CertificateChain.Certificates[0].RawBytes)
	}

	for _, e := range vm.TlogEntries {
		secs, err := strconv.ParseInt(e.IntegratedTime.String(), 10, 64)
		if err != nil || secs <= 0 {
			continue
		}
		t := time.Unix(secs, 0).UTC()
		info.integratedAt = &t
		break
	}

	if b.DsseEnvelope != nil && len(b.DsseEnvelope.Payload) > 0 {
		var st inTotoStatement
		if err := json.Unmarshal(b.DsseEnvelope.Payload, &st); err == nil {
			info.predicateType = st.PredicateType
		}
	}
	return info, nil
}

// maxAttestationBundleSize bounds a downloaded bundle; real bundles are a few
// tens of kilobytes.
const maxAttestationBundleSize = 16 << 20

// decodeAttestationBundle returns the JSON of a downloaded bundle, which GitHub
// serves snappy-compressed. A body that already is JSON is returned unchanged.
func decodeAttestationBundle(body []byte) ([]byte, error) {
	if json.Valid(body) {
		return body, nil
	}
	n, err := snappy.DecodedLen(body)
	if err != nil {
		return nil, fmt.Errorf("attestation bundle is neither JSON nor snappy: %w", err)
	}
	if n > maxAttestationBundleSize {
		return nil, fmt.Errorf("attestation bundle too large: %d bytes", n)
	}
	return snappy.Decode(nil, body)
}

// storageHTTPClient downloads files from GitHub's pre-signed storage URLs. It
// is deliberately not the API client, which would send the GitHub credential to
// the storage host. It follows only https redirects, at most five.
var storageHTTPClient = &http.Client{
	Timeout: 60 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return checkPresignedURL(req.URL)
	},
}

// checkPresignedURL accepts only an https URL with a host and no user info. The
// URL comes from the API's answer; a GitHub Enterprise Server serves files from
// its own host, so no host list is enforced. The error names the host only: the
// query of a pre-signed URL is a credential.
func checkPresignedURL(u *url.URL) error {
	if u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("not an https URL on host %q", u.Host)
	}
	return nil
}

// withoutURL drops the request URL that net/http and net/url put in their
// errors, because the query of a pre-signed URL is a credential.
func withoutURL(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

// downloadPresigned reads the file behind a pre-signed storage URL, up to
// maxSize bytes. what names the file in errors.
func downloadPresigned(ctx context.Context, what, rawURL string, maxSize int64) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%s URL: %w", what, withoutURL(err))
	}
	if err := checkPresignedURL(u); err != nil {
		return nil, fmt.Errorf("%s URL: %w", what, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("%s download: %w", what, withoutURL(err))
	}
	resp, err := storageHTTPClient.Do(req)
	if err != nil {
		return nil, llx.Unavailable(fmt.Errorf("%s download: %w", what, withoutURL(err)))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("%s download failed: %s", what, resp.Status)
		if resp.StatusCode >= 500 {
			return nil, llx.Unavailable(err)
		}
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("%s download: %w", what, withoutURL(err))
	}
	if int64(len(body)) > maxSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", what, maxSize)
	}
	return body, nil
}

func fetchAttestationBundle(ctx context.Context, bundleURL string) ([]byte, error) {
	body, err := downloadPresigned(ctx, "attestation bundle", bundleURL, maxAttestationBundleSize)
	if err != nil {
		return nil, err
	}
	return decodeAttestationBundle(body)
}

// attestationsPath is the listing URL for one subject digest.
func attestationsPath(owner, repo, digest, after string) string {
	u := fmt.Sprintf("repos/%s/%s/attestations/%s?per_page=%d",
		url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(digest), paginationPerPage)
	if after != "" {
		u += "&after=" + url.QueryEscape(after)
	}
	return u
}

func (a *mqlGithubReleaseAsset) attestations() ([]any, error) {
	if a.Digest.Error != nil {
		return nil, a.Digest.Error
	}
	digest := a.Digest.Data
	if digest == "" || a.cacheOwner == "" || a.cacheRepo == "" {
		return []any{}, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.GithubConnection)

	items, err := collectCursorPages(func(after string) ([]*ghAttestation, *github.Response, error) {
		var page ghAttestationsResponse
		resp, err := doRawJSON(conn.Context(), conn.Client(), attestationsPath(a.cacheOwner, a.cacheRepo, digest, after), &page)
		return page.Attestations, resp, err
	})
	if err != nil {
		switch {
		case githubForbidden(err):
			return nil, llx.Forbidden(err)
		case githubNotAvailable(err):
			// GitHub Enterprise Server versions without artifact attestations.
			return []any{}, nil
		}
		return nil, err
	}

	res := make([]any, 0, len(items))
	for _, item := range items {
		if item == nil {
			continue
		}
		data := []byte(item.Bundle)
		if len(data) == 0 || string(data) == "null" {
			if item.BundleURL == "" {
				continue
			}
			data, err = fetchAttestationBundle(conn.Context(), item.BundleURL)
			if err != nil {
				return nil, err
			}
		}
		info, err := parseSigstoreBundle(data)
		if err != nil {
			return nil, llx.MalformedData(err)
		}
		sum := sha256.Sum256(data)
		r, err := CreateResource(a.MqlRuntime, "github.attestation", map[string]*llx.RawData{
			"__id":                        llx.StringData("github.attestation/" + hex.EncodeToString(sum[:])),
			"bundleMediaType":             llx.StringData(info.mediaType),
			"predicateType":               llx.StringData(info.predicateType),
			"initiator":                   llx.StringData(item.Initiator),
			"transparencyLogIntegratedAt": llx.TimeDataPtr(info.integratedAt),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlGithubAttestation).cacheCertificatePEM = info.certificatePEM
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlGithubAttestation) id() (string, error) {
	return a.__id, nil
}

func (a *mqlGithubAttestation) certificate() (plugin.Resource, error) {
	return firstNetworkCertificate(a.MqlRuntime, a.cacheCertificatePEM, &a.Certificate)
}
