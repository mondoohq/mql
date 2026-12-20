// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	tsclient "tailscale.com/client/tailscale/v2"
)

// tokenExchangePath is the Tailscale endpoint that trades a workload's OIDC
// identity token for a short-lived API access token.
// See https://tailscale.com/docs/features/workload-identity-federation
const tokenExchangePath = "/api/v2/oauth/token-exchange"

// readIdentityTokenFile returns a func that reads the OIDC identity token from
// path on every call. CI systems and Kubernetes rotate the file, so the content
// is never cached here.
func readIdentityTokenFile(path string) func() (string, error) {
	return func() (string, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("unable to read identity token file: %w", err)
		}
		token := strings.TrimSpace(string(data))
		if token == "" {
			return "", fmt.Errorf("identity token file %s is empty", path)
		}
		return token, nil
	}
}

// newIdentityFederationAuth builds the workload identity federation auth from
// conf. It needs the client id of a federated identity and refuses any static
// credential next to the identity token file, so it is never unclear which one
// authenticated the scan.
func newIdentityFederationAuth(conf *inventory.Config) (*identityFederationAuth, error) {
	path, _ := GetIdentityTokenFile(conf)

	_, hasSecret := GetClientSecret(conf)
	_, hasToken := GetToken(conf)
	if hasSecret || hasToken {
		return nil, fmt.Errorf("--%s cannot be combined with an API access token or an OAuth client secret. "+
			"Remove --%s, --%s and the %s and %s environment variables, or drop --%s",
			OPTION_IDENTITY_TOKEN_FILE,
			OPTION_TOKEN, OPTION_CLIENT_SECRET,
			TAILSCALE_API_KEY_VAR, TAILSCALE_OAUTH_CLIENT_SECRET_VAR,
			OPTION_IDENTITY_TOKEN_FILE,
		)
	}

	clientID, ok := GetClientID(conf)
	if !ok {
		return nil, fmt.Errorf("missing client id for workload identity federation. "+
			"Pass the client ID of the federated identity with the --%s flag or the %s environment variable",
			OPTION_CLIENT_ID, TAILSCALE_OAUTH_CLIENT_ID_VAR,
		)
	}

	return &identityFederationAuth{clientID: clientID, idTokenFunc: readIdentityTokenFile(path)}, nil
}

// identityFederationAuth authenticates with Tailscale workload identity
// federation. The SDK's IdentityFederation does the exchange and refreshes the
// API token shortly before it expires. On top of that this type:
//
//   - classifies a refused exchange (ADR 046), since the SDK only returns a
//     formatted string, and
//   - exchanges once more when the API answers 401 to a token it still
//     considers valid (revoked or rotated server side), then retries the request.
type identityFederationAuth struct {
	clientID    string
	idTokenFunc func() (string, error)
}

var _ tsclient.Auth = &identityFederationAuth{}

func (a *identityFederationAuth) HTTPClient(orig *http.Client, baseURL string) *http.Client {
	base := orig.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	exchangeClient := &http.Client{
		Transport:     &exchangeErrorTransport{base: base},
		CheckRedirect: orig.CheckRedirect,
		Jar:           orig.Jar,
		Timeout:       orig.Timeout,
	}
	build := func() http.RoundTripper {
		fed := &tsclient.IdentityFederation{ClientID: a.clientID, IDTokenFunc: a.idTokenFunc}
		// Every call builds a fresh token source, so the next request exchanges
		// again instead of reusing the cached API token.
		return fed.HTTPClient(exchangeClient, baseURL).Transport
	}

	return &http.Client{
		Transport:     &reauthTransport{build: build, current: build()},
		CheckRedirect: orig.CheckRedirect,
		Jar:           orig.Jar,
		Timeout:       orig.Timeout,
	}
}

// exchangeErrorTransport turns a refused token exchange into a classified
// error. Any other response passes through untouched.
type exchangeErrorTransport struct {
	base http.RoundTripper
}

func (t *exchangeErrorTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil || !strings.HasSuffix(req.URL.Path, tokenExchangePath) {
		return resp, err
	}
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		return resp, nil
	}

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	return nil, classifyExchangeFailure(resp.StatusCode, body)
}

// classifyExchangeFailure wraps the message Tailscale returned for a refused
// exchange. A 401 means the identity token or the client id was rejected; a 403
// means the federated identity's policy refused it.
func classifyExchangeFailure(status int, body []byte) error {
	msg := strings.TrimSpace(string(body))
	var apiErr struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &apiErr) == nil && apiErr.Message != "" {
		msg = apiErr.Message
	}
	err := fmt.Errorf("tailscale workload identity federation: token exchange failed with status %d: %s "+
		"(the trust credential's page in the Tailscale admin console shows the detailed reason)", status, msg)

	switch status {
	case http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case http.StatusForbidden:
		return llx.Forbidden(err)
	default:
		return err
	}
}

// reauthTransport retries a request once with a freshly exchanged token when
// the API answers 401.
type reauthTransport struct {
	build func() http.RoundTripper

	mu      sync.Mutex
	current http.RoundTripper
}

func (t *reauthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	rt := t.current
	t.mu.Unlock()

	resp, err := rt.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}

	// Only retry when the request can be sent again.
	retry := req.Clone(req.Context())
	if req.Body != nil && req.Body != http.NoBody {
		if req.GetBody == nil {
			return resp, nil
		}
		body, gerr := req.GetBody()
		if gerr != nil {
			return resp, nil
		}
		retry.Body = body
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	t.mu.Lock()
	// Another request may have already replaced the token source.
	if t.current == rt {
		t.current = t.build()
	}
	rt = t.current
	t.mu.Unlock()

	return rt.RoundTrip(retry)
}
