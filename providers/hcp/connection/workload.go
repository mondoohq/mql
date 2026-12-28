// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/hcp-sdk-go/auth"
	"github.com/hashicorp/hcp-sdk-go/auth/workload"
	hcpconf "github.com/hashicorp/hcp-sdk-go/config"
	"github.com/hashicorp/hcp-sdk-go/config/geography"
	"go.mondoo.com/mql/llx"
	"golang.org/x/oauth2"
)

const (
	// OptionCredentialFile is the path to an HCP credential file
	// (cred_file.json), as written by `hcp iam workload-identity-providers
	// create-cred-file` or `hcp iam service-principals keys create`.
	OptionCredentialFile = "credential-file"
	// OptionWorkloadIdentityProvider is the resource name of an HCP workload
	// identity provider: iam/project/<id>/service-principal/<name>/workload-identity-provider/<name>.
	OptionWorkloadIdentityProvider = "workload-identity-provider"
	// OptionIdentityTokenFile is the path to the external OIDC token that is
	// exchanged with the workload identity provider.
	OptionIdentityTokenFile = "identity-token-file"

	// EnvCredentialFile is the HCP SDK's own environment variable for a
	// credential file path.
	EnvCredentialFile = auth.EnvHCPCredFile

	// OptionGeography selects the HCP geography (us or eu): the auth, API and
	// portal hosts the connection talks to.
	OptionGeography = "geography"
	// EnvGeography is the HCP SDK's environment variable for the geography.
	// The SDK only reads it when it builds its own config, which this
	// provider never lets it do, so the connection reads it here.
	EnvGeography = "HCP_GEOGRAPHY"

	// workloadRefreshMargin is how long before expiry an exchanged token is
	// replaced, so a request never leaves with a token about to lapse.
	workloadRefreshMargin = 2 * time.Minute
)

// authMode is the credential kind a connection config asks for.
type authMode int

const (
	authClientCredentials authMode = iota
	authCredentialFile
	authWorkloadIdentity
	authAccessToken
)

// authSettings holds the credential inputs of a connection config.
type authSettings struct {
	mode           authMode
	clientID       string
	clientSecret   string
	accessToken    string
	credentialFile string
	providerName   string
	tokenFile      string
	// geography is a validated HCP geography, or empty for the SDK default (us).
	geography string
}

// authFromConf reads the credential options of a connection and checks that
// exactly one way to authenticate was chosen.
func authFromConf(options map[string]string, clientSecret, accessToken string) (authSettings, error) {
	geo, err := geographyFrom(options, os.Getenv)
	if err != nil {
		return authSettings{}, err
	}

	s := authSettings{
		geography:      geo,
		clientID:       options[OptionClientID],
		clientSecret:   clientSecret,
		accessToken:    accessToken,
		credentialFile: strings.TrimSpace(options[OptionCredentialFile]),
		providerName:   strings.TrimSpace(options[OptionWorkloadIdentityProvider]),
		tokenFile:      strings.TrimSpace(options[OptionIdentityTokenFile]),
	}

	federated := s.credentialFile != "" || s.providerName != "" || s.tokenFile != ""
	if s.accessToken != "" && (federated || s.clientSecret != "") {
		return s, errors.New("--access-token cannot be combined with --client-secret, --credential-file, --workload-identity-provider or --identity-token-file; choose one way to authenticate")
	}
	if federated && s.clientSecret != "" {
		return s, errors.New("--client-secret cannot be combined with --credential-file, --workload-identity-provider or --identity-token-file; choose one way to authenticate")
	}
	if s.credentialFile != "" && (s.providerName != "" || s.tokenFile != "") {
		return s, errors.New("--credential-file cannot be combined with --workload-identity-provider or --identity-token-file; the credential file already names the provider and the token source")
	}

	switch {
	case s.accessToken != "":
		s.mode = authAccessToken
	case s.credentialFile != "":
		s.mode = authCredentialFile
	case s.providerName != "" || s.tokenFile != "":
		if s.providerName == "" || s.tokenFile == "" {
			return s, errors.New("workload identity federation needs both --workload-identity-provider and --identity-token-file")
		}
		if err := validateProviderResourceName(s.providerName); err != nil {
			return s, err
		}
		s.mode = authWorkloadIdentity
	default:
		if s.clientID == "" || s.clientSecret == "" {
			return s, errors.New("HCP credentials required: set --client-id and --client-secret (service principal), --credential-file, --access-token, or --workload-identity-provider with --identity-token-file")
		}
		s.mode = authClientCredentials
	}
	return s, nil
}

// geographyFrom picks the HCP geography: the geography option first, then
// HCP_GEOGRAPHY, else empty for the SDK default (us). An unknown value is an
// error, so a typo never silently scans the wrong geography.
func geographyFrom(options map[string]string, getenv func(string) string) (string, error) {
	geo := strings.ToLower(strings.TrimSpace(options[OptionGeography]))
	source := "--" + OptionGeography
	if geo == "" {
		geo = strings.ToLower(strings.TrimSpace(getenv(EnvGeography)))
		source = EnvGeography
	}
	if geo == "" {
		return "", nil
	}
	if !geography.ValidateGeo(geography.Geo(geo)) {
		return "", fmt.Errorf("%s %q is not an HCP geography, supported: %v", source, geo, geography.Geographies)
	}
	return geo, nil
}

// validateProviderResourceName catches a provider id or URL passed where the
// resource name belongs. The exchange endpoint is built from this name, so a
// wrong shape only fails later with an unhelpful 404.
func validateProviderResourceName(name string) error {
	if !strings.HasPrefix(name, "iam/project/") || !strings.Contains(name, "/workload-identity-provider/") {
		return fmt.Errorf("--workload-identity-provider must be a resource name like iam/project/<project-id>/service-principal/<name>/workload-identity-provider/<name>, got %q", name)
	}
	return nil
}

// workloadConfig returns the SDK identity provider config for the settings, or
// nil when the settings authenticate without workload identity (client
// credentials, an access token, or a credential file holding a service
// principal key).
func (s authSettings) workloadConfig() (*workload.IdentityProviderConfig, *auth.CredentialFile, error) {
	switch s.mode {
	case authWorkloadIdentity:
		return &workload.IdentityProviderConfig{
			ProviderResourceName: s.providerName,
			// The SDK reads the file on every exchange and trims whitespace,
			// so a token rotated by CI or Kubernetes is picked up.
			File: &workload.FileCredentialSource{Path: s.tokenFile},
		}, nil, nil
	case authCredentialFile:
		cf, err := auth.ReadCredentialFile(s.credentialFile)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid HCP credential file %s: %w", s.credentialFile, err)
		}
		switch cf.Scheme {
		case auth.CredentialFileSchemeWorkload:
			return cf.Workload, nil, nil
		default:
			return nil, cf, nil
		}
	default:
		return nil, nil, nil
	}
}

// hcpConfigFor builds the HCP SDK config for the settings. For workload
// identity it returns the token source too, so the transport can drop a token
// the API rejected.
func hcpConfigFor(s authSettings, extra ...hcpconf.HCPConfigOption) (hcpconf.HCPConfig, *workloadTokenSource, error) {
	opts := []hcpconf.HCPConfigOption{hcpconf.WithoutBrowserLogin()}
	// The geography sets the auth, API and portal hosts together, so it goes
	// first: options after it (tests point the API at a local server) win.
	if s.geography != "" {
		opts = append(opts, hcpconf.WithGeography(s.geography))
	}

	wl, cf, err := s.workloadConfig()
	if err != nil {
		return nil, nil, err
	}

	switch {
	case wl != nil:
		provider, err := workload.New(wl)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid HCP workload identity configuration: %w", err)
		}
		src := newWorkloadTokenSource(provider.ResourceName(), provider.Token)
		// A custom token source keeps exchanged tokens in memory only; the
		// SDK's own workload path would write them to ~/.config/hcp.
		opts = append(opts, hcpconf.WithTokenSource(src))
		opts = append(opts, extra...)
		cfg, err := hcpconf.NewHCPConfig(opts...)
		if err != nil {
			return nil, nil, err
		}
		// The exchange goes to the configured API address.
		provider.SetAPI(cfg)
		return cfg, src, nil
	case cf != nil:
		opts = append(opts, hcpconf.WithCredentialFile(cf))
	case s.mode == authAccessToken:
		// Nothing here can renew the token: once it expires, HCP answers 401.
		opts = append(opts, hcpconf.WithTokenSource(oauth2.StaticTokenSource(&oauth2.Token{AccessToken: s.accessToken})))
	default:
		opts = append(opts, hcpconf.WithClientCredentials(s.clientID, s.clientSecret))
	}

	opts = append(opts, extra...)
	cfg, err := hcpconf.NewHCPConfig(opts...)
	return cfg, nil, err
}

// workloadTokenSource caches the HCP access token obtained by exchanging the
// workload's identity token, and exchanges again shortly before it expires or
// after the API rejected it.
type workloadTokenSource struct {
	providerName string
	exchange     func() (*oauth2.Token, error)
	now          func() time.Time

	mu    sync.Mutex
	token *oauth2.Token
}

func newWorkloadTokenSource(providerName string, exchange func() (*oauth2.Token, error)) *workloadTokenSource {
	return &workloadTokenSource{
		providerName: providerName,
		exchange:     exchange,
		now:          time.Now,
	}
}

// Token returns the cached access token, exchanging a new one when there is
// none or it is about to expire.
func (w *workloadTokenSource) Token() (*oauth2.Token, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.token != nil && w.token.AccessToken != "" &&
		(w.token.Expiry.IsZero() || w.now().Add(workloadRefreshMargin).Before(w.token.Expiry)) {
		return w.token, nil
	}

	tok, err := w.exchange()
	if err != nil {
		return nil, classifyExchangeError(w.providerName, err)
	}
	if tok == nil || tok.AccessToken == "" {
		return nil, fmt.Errorf("HCP workload identity exchange with %s returned no access token", w.providerName)
	}
	w.token = tok
	return tok, nil
}

// invalidate drops the cached token if it is still the one that was rejected,
// so the next Token call exchanges again. A token another request already
// replaced stays.
func (w *workloadTokenSource) invalidate(rejected string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.token != nil && subtle.ConstantTimeCompare([]byte(w.token.AccessToken), []byte(rejected)) == 1 {
		w.token = nil
	}
}

// exchangeStatus matches the status the HCP SDK puts into a failed exchange:
// "exchange token status code <code>: <body>". The SDK returns no typed error,
// so the status is only available from this message.
var exchangeStatus = regexp.MustCompile(`exchange token status code (\d{3}):`)

// classifyExchangeError gives a failed exchange its ADR 046 kind. HCP refusing
// the identity token is Unauthenticated, a refusal by the provider's
// conditional access or permissions is Forbidden. Everything else (a missing
// token file, a transport error) stays unclassified.
func classifyExchangeError(providerName string, err error) error {
	wrapped := fmt.Errorf("HCP workload identity exchange with %s failed: %w", providerName, err)
	m := exchangeStatus.FindStringSubmatch(err.Error())
	if m == nil {
		return wrapped
	}
	code, _ := strconv.Atoi(m[1])
	switch code {
	case http.StatusUnauthorized:
		return llx.Unauthenticated(wrapped)
	case http.StatusForbidden:
		return llx.Forbidden(wrapped)
	default:
		return wrapped
	}
}

// reauthTransport retries a request once with a freshly exchanged token when
// the API answers 401, which happens when HCP revokes a token before its
// stated expiry.
type reauthTransport struct {
	base http.RoundTripper
	src  *workloadTokenSource
}

func (t *reauthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// The base transport asks the same source for its token, so this is the
	// token the request goes out with (barring a concurrent refresh).
	used, err := t.src.Token()
	if err != nil {
		return nil, err
	}

	resp, err := t.base.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}

	retry := req.Clone(req.Context())
	if req.Body != nil && req.Body != http.NoBody {
		if req.GetBody == nil {
			return resp, nil
		}
		body, err := req.GetBody()
		if err != nil {
			return resp, nil
		}
		retry.Body = body
	}

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()

	t.src.invalidate(used.AccessToken)
	return t.base.RoundTrip(retry)
}
