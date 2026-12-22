// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ollama/ollama/api"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const (
	// EnvAPIKey is the ollama.com API key variable Ollama's docs and client
	// libraries use.
	EnvAPIKey = "OLLAMA_API_KEY"
	// EnvDeprecatedToken is a name only this provider reads. It is removed in Mondoo 16.
	EnvDeprecatedToken = "OLLAMA_API_TOKEN"
)

var deprecatedTokenWarning sync.Once

// TokenFromEnv returns the API key from OLLAMA_API_KEY, then from the
// deprecated OLLAMA_API_TOKEN, or the empty string. It logs a deprecation
// warning once per process when the key comes from OLLAMA_API_TOKEN.
func TokenFromEnv() string {
	token, name := tokenFromEnv(os.Getenv)
	if name == EnvDeprecatedToken {
		deprecatedTokenWarning.Do(func() {
			log.Warn().Msgf("%s is deprecated and will be removed in Mondoo 16, use %s instead", EnvDeprecatedToken, EnvAPIKey)
		})
	}
	if name != "" {
		log.Debug().Str("source", name).Msg("ollama> using API key from environment")
	}
	return token
}

// tokenFromEnv returns the first non-empty API key variable and its name.
func tokenFromEnv(getenv func(string) string) (string, string) {
	for _, name := range []string{EnvAPIKey, EnvDeprecatedToken} {
		if token := strings.TrimSpace(getenv(name)); token != "" {
			return token, name
		}
	}
	return "", ""
}

const (
	HostOption  = "host"
	TokenOption = "token"
)

// DefaultHost is the instance queried when neither the host option nor
// OLLAMA_HOST is set.
const DefaultHost = "http://localhost:11434"

// defaultPort is the port Ollama listens on when OLLAMA_HOST names none.
const defaultPort = "11434"

// probeTimeout bounds the unauthenticated probe. It is a single request against
// an instance we already talk to, so a short budget is enough and keeps a
// wedged server from stalling the query.
const probeTimeout = 10 * time.Second

type OllamaConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	client *api.Client
	// baseURL is the parsed host, kept so the scheme and hostname can be
	// inspected without re-parsing and so probes can build their own requests.
	baseURL *url.URL
	// bindAll records that the configured host was an unspecified bind
	// address (0.0.0.0, ::, or a port with no host). The client then talks to
	// loopback, but the server listens on every interface.
	bindAll bool
	// baseTransport carries the TLS settings but never the API token, so an
	// unauthenticated probe can reuse it without leaking credentials.
	baseTransport http.RoundTripper
	// authTransport is what the API client itself sends through, so it carries
	// the API token when one is configured. A probe that has to be answered the
	// way an ordinary call would be reuses it, and every request through it goes
	// to the configured host exactly as the client's own calls do.
	authTransport http.RoundTripper
	// tlsRecorder is the bottom of both transports and keeps the TLS state of
	// the first HTTPS handshake.
	tlsRecorder *tlsRecorder

	versionOnce sync.Once
	version     string
	versionErr  error
}

func NewOllamaConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*OllamaConnection, error) {
	host := conf.Options[HostOption]
	if host == "" {
		host = os.Getenv("OLLAMA_HOST")
	}
	if host == "" {
		host = DefaultHost
	}

	token := conf.Options[TokenOption]
	if token == "" {
		token = TokenFromEnv()
	}

	parsed, err := parseHost(host)
	if err != nil {
		return nil, err
	}
	if token != "" {
		if err := checkTokenTransport(parsed); err != nil {
			return nil, err
		}
	}
	baseURL, bindAll := parsed.url, parsed.bindAll

	recorder := &tlsRecorder{}
	if conf.Insecure {
		recorder.base = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
		}
	}
	var baseTransport http.RoundTripper = recorder

	httpClient := &http.Client{Transport: baseTransport}
	if token != "" {
		httpClient.Transport = &tokenTransport{
			token:  token,
			target: baseURL,
			base:   baseTransport,
		}
	}

	client := api.NewClient(baseURL, httpClient)

	conn := &OllamaConnection{
		Connection:    plugin.NewConnection(id, asset),
		Conf:          conf,
		asset:         asset,
		client:        client,
		baseURL:       baseURL,
		bindAll:       bindAll,
		baseTransport: baseTransport,
		authTransport: httpClient.Transport,
		tlsRecorder:   recorder,
	}

	return conn, nil
}

// hostSpec is a parsed host option or OLLAMA_HOST value.
type hostSpec struct {
	url *url.URL
	// bindAll reports that the value was an unspecified bind address, which
	// was replaced by the matching loopback address.
	bindAll bool
	// schemeGiven reports that the value named its scheme, as opposed to the
	// scheme being filled in.
	schemeGiven bool
}

// parseHost turns a host option or OLLAMA_HOST value into the URL a client
// connects to. It accepts what the Ollama CLI accepts (envconfig.Host and
// envconfig.ConnectableHost): a full URL, a bare host, host:port, or :port.
// Without a scheme it uses http, except for ollama.com and its subdomains,
// which use https in any form (ollama.com:443, OLLAMA.COM, api.ollama.com).
// Without a port it uses 11434, or the scheme's port when the scheme is
// explicit (80 for http://, 443 for https://). An invalid port falls back to
// that default. Anything after the first slash is kept as a path, for an
// instance behind a reverse proxy.
//
// An unspecified bind address (0.0.0.0, ::, or no host at all) is valid for a
// server to listen on but not for a client to connect to, so it is replaced
// by the matching loopback address and bindAll reports that it was.
//
// Unlike Ollama, the scheme is matched case-insensitively and a port equal
// to the scheme's own is left out of the URL, so https://host stays as given.
func parseHost(raw string) (hostSpec, error) {
	var bindAll bool
	s := strings.TrimSpace(strings.Trim(strings.TrimSpace(raw), "\"'"))

	port := defaultPort
	scheme, hostport, ok := strings.Cut(s, "://")
	scheme = strings.ToLower(scheme)
	switch {
	case !ok:
		scheme, hostport = "http", s
		if isOllamaCloud(s) {
			scheme, port = "https", "443"
		}
	case scheme == "http":
		port = "80"
	case scheme == "https":
		port = "443"
	}

	hostport, path, _ := strings.Cut(hostport, "/")
	host, hostPort, splitErr := net.SplitHostPort(hostport)
	if splitErr != nil {
		host, hostPort = "127.0.0.1", port
		if ip := net.ParseIP(strings.Trim(hostport, "[]")); ip != nil {
			host = ip.String()
		} else if hostport != "" {
			host = hostport
		}
	}
	if n, perr := strconv.ParseInt(hostPort, 10, 32); perr != nil || n < 0 || n > 65535 {
		log.Warn().Str("port", hostPort).Str("default", port).Msg("ollama> invalid port, using default")
		hostPort = port
	}

	if host == "" {
		host, bindAll = "127.0.0.1", true
	} else if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		bindAll = true
		if ip.To4() != nil {
			host = "127.0.0.1"
		} else {
			host = "::1"
		}
	}

	hostAndPort := net.JoinHostPort(host, hostPort)
	if (scheme == "http" && hostPort == "80") || (scheme == "https" && hostPort == "443") {
		hostAndPort = host
		if strings.Contains(host, ":") {
			hostAndPort = "[" + host + "]"
		}
	}

	u := &url.URL{Scheme: scheme, Host: hostAndPort}
	if path != "" {
		u.Path = "/" + path
	}

	// Round-trip through the parser so a value no client could use fails here
	// rather than on the first request.
	parsed, err := url.Parse(u.String())
	if err != nil {
		return hostSpec{}, fmt.Errorf("invalid Ollama host %q: %w", raw, err)
	}
	return hostSpec{url: parsed, bindAll: bindAll, schemeGiven: ok}, nil
}

// isOllamaCloud reports whether a scheme-less host value names ollama.com or
// one of its subdomains, whatever its port, path or letter case.
func isOllamaCloud(value string) bool {
	hostport, _, _ := strings.Cut(value, "/")
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return host == "ollama.com" || strings.HasSuffix(host, ".ollama.com")
}

// checkTokenTransport decides whether the API token may be sent to the host.
// Over https, or to a loopback address, the token never crosses the network in
// cleartext. Over http to another host it would. When the http scheme was only
// filled in, the user never chose cleartext, so the connection is refused.
// When they wrote http:// themselves, that is a deliberate choice (an instance
// on a trusted network, or one this provider already reached that way), so
// the token is sent and a warning names the risk.
func checkTokenTransport(h hostSpec) error {
	if !strings.EqualFold(h.url.Scheme, "http") || isLoopbackAddress(h.url.Hostname()) {
		return nil
	}
	if !h.schemeGiven {
		return fmt.Errorf("ollama: refusing to send the API token in cleartext to %s; use an https:// URL for the host, or http://%s to send it unencrypted", h.url.Host, h.url.Host)
	}
	log.Warn().Str("host", h.url.Host).Msg("ollama> sending the API token over unencrypted http")
	return nil
}

// isLoopbackAddress reports whether hostname is a literal loopback IP or
// exactly localhost. It decides whether the token may go out over http, so it
// trusts no other name: a *.localhost name is only loopback if the resolver
// on this machine follows RFC 6761, and nothing guarantees that.
func isLoopbackAddress(hostname string) bool {
	if ip := net.ParseIP(hostname); ip != nil {
		return ip.IsLoopback()
	}
	return strings.EqualFold(hostname, "localhost")
}

// isLoopbackHost reports whether hostname is a loopback address or a
// localhost name, including *.localhost. No name resolution is performed.
func isLoopbackHost(hostname string) bool {
	return isLoopbackAddress(hostname) ||
		strings.HasSuffix(strings.ToLower(hostname), ".localhost")
}

func (c *OllamaConnection) Name() string {
	return "ollama"
}

func (c *OllamaConnection) Asset() *inventory.Asset {
	return c.asset
}

func (c *OllamaConnection) Client() *api.Client {
	return c.client
}

func (c *OllamaConnection) Host() string {
	return c.baseURL.String()
}

// TLS reports whether the instance is reached over an encrypted connection.
func (c *OllamaConnection) TLS() bool {
	return strings.EqualFold(c.baseURL.Scheme, "https")
}

// IsLocal reports whether the configured host is a loopback address. It does
// not say where the server listens: one that listens on every address is
// reached over loopback from its own machine as well. Only the
// configured address is inspected; no name resolution is performed, so a
// hostname that happens to resolve to 127.0.0.1 reports false. A configured
// bind-all address (0.0.0.0, ::) reports false even though the client talks to
// loopback, because the server it names listens on every interface.
func (c *OllamaConnection) IsLocal() bool {
	if c.bindAll {
		return false
	}
	return isLoopbackHost(c.baseURL.Hostname())
}

// Version returns the version reported by the instance. The result is fetched
// once and reused, so asset detection and the version field share one call.
func (c *OllamaConnection) Version(ctx context.Context) (string, error) {
	c.versionOnce.Do(func() {
		c.version, c.versionErr = c.client.Version(ctx)
	})
	return c.version, c.versionErr
}

// writeProbeBody is the body of the unauthenticated write probe. It is
// truncated JSON: the object is opened and a key is started, then the bytes
// stop. No JSON decoder can parse it, so no field of a create request, above
// all no model name, can be read out of it. The key names the probe so an
// operator reading their server log can see what sent it.
const writeProbeBody = `{"mondoo_write_auth_probe":`

// AnonymousStatus issues a read-only request with no credentials attached and
// returns the HTTP status code the instance answers with. It deliberately uses
// the model listing endpoint: it is a plain GET that changes nothing, so the
// probe cannot alter the instance it is auditing.
func (c *OllamaConnection) AnonymousStatus(ctx context.Context) (int, error) {
	return c.anonymousStatus(ctx, http.MethodGet, "/api/tags", "")
}

// AnonymousWriteStatus reports the HTTP status an unauthenticated caller gets
// from the model-creation endpoint, which is what decides whether a stranger
// can replace the weights this instance serves.
//
// The probe cannot create, pull, or delete anything. It posts a body that is
// not valid JSON, and /api/create decodes its body before it does anything
// else: a body that fails to decode is answered 400 by the handler's first
// branch, with no model named and no state touched. Deleting and pulling are
// never attempted at all, because both take a model name and there is no
// malformed form of those requests that is safe to send.
//
// A server that gates writes rejects the request before its body is ever
// looked at, so its answer (401, 403, 407) is distinguishable from the 400 a
// server that accepts anonymous writes returns for the unparseable body.
func (c *OllamaConnection) AnonymousWriteStatus(ctx context.Context) (int, error) {
	return c.anonymousStatus(ctx, http.MethodPost, "/api/create", writeProbeBody)
}

// anonymousStatus issues one request with no credentials attached and returns
// the status code the instance answers with.
func (c *OllamaConnection) anonymousStatus(ctx context.Context, method, path, body string) (int, error) {
	var payload io.Reader
	if body != "" {
		payload = strings.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL.JoinPath(path).String(), payload)
	if err != nil {
		return 0, err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}

	// A fresh client, so the token-bearing transport cannot be reached.
	client := &http.Client{Transport: c.baseTransport, Timeout: probeTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("failed to probe %s for anonymous access: %w", c.baseURL.Host, err)
	}
	defer resp.Body.Close()

	return resp.StatusCode, nil
}

// CORSObservation records what the instance answered a cross-origin request
// made on behalf of a web origin it has no relationship with.
type CORSObservation struct {
	// ProbeOrigin is the unrelated web origin the request was made for. It is
	// generated per run, so it cannot coincide with an origin an operator chose
	// to permit.
	ProbeOrigin string
	// AllowOrigin is the Access-Control-Allow-Origin the instance returned for
	// ProbeOrigin, empty when it returned none.
	AllowOrigin string
	// Observed reports whether either answer carried cross-origin headers at
	// all, which is what tells a refusal apart from an instance that does not
	// handle cross-origin requests and therefore says nothing about them.
	Observed bool
}

// corsControlOrigin is a web origin every Ollama build permits: the defaults
// always include an `app://*` pattern, whatever OLLAMA_ORIGINS is set to, since
// the desktop app depends on it. Its answer is the control for the unrelated
// origin's: cross-origin headers here mean the instance handles cross-origin
// requests, so their absence for the unrelated origin is a refusal rather than
// silence.
const corsControlOrigin = "app://mondoo-cors-control"

// CORS asks the instance, once for an unrelated web origin and once for an
// origin it is known to permit, which origin it allows a browser page to use.
// Both are preflight requests, which carry no body and reach no handler, so
// neither can change anything on the instance.
func (c *OllamaConnection) CORS(ctx context.Context) (CORSObservation, error) {
	label, err := randomProbeLabel()
	if err != nil {
		return CORSObservation{}, err
	}
	obs := CORSObservation{ProbeOrigin: "https://" + label + ".example.com"}

	probeAllow, probeObserved, err := c.preflight(ctx, obs.ProbeOrigin)
	if err != nil {
		return CORSObservation{}, err
	}
	obs.AllowOrigin = probeAllow
	obs.Observed = probeObserved

	if obs.Observed {
		return obs, nil
	}

	_, controlObserved, err := c.preflight(ctx, corsControlOrigin)
	if err != nil {
		return CORSObservation{}, err
	}
	obs.Observed = controlObserved

	return obs, nil
}

// preflight sends one cross-origin preflight for the given origin and reports
// the origin the instance allowed along with whether the answer carried any
// cross-origin headers.
func (c *OllamaConnection) preflight(ctx context.Context, origin string) (allowOrigin string, observed bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodOptions, c.baseURL.JoinPath("/").String(), nil)
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Access-Control-Request-Method", http.MethodPost)
	req.Header.Set("Access-Control-Request-Headers", "authorization,content-type")

	// A fresh client, so the token-bearing transport cannot be reached: a
	// preflight is answered before any credential is looked at, and sending one
	// would only risk leaking it.
	client := &http.Client{Transport: c.baseTransport, Timeout: probeTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return "", false, fmt.Errorf("failed to ask %s which web origins it allows: %w", c.baseURL.Host, err)
	}
	defer resp.Body.Close()

	allowOrigin = resp.Header.Get("Access-Control-Allow-Origin")
	observed = allowOrigin != "" ||
		resp.Header.Get("Access-Control-Allow-Methods") != "" ||
		resp.Header.Get("Access-Control-Allow-Headers") != ""
	return allowOrigin, observed, nil
}

// HostHeaderObservation records how the instance answered the same read-only
// request under its own host name and under one it has no relationship with.
type HostHeaderObservation struct {
	// ForeignHost is the unrelated host name the second request claimed. It is
	// generated per run, so it cannot coincide with a name an operator chose to
	// answer to.
	ForeignHost string
	// ControlStatus is the status for the request under the instance's own host
	// name. Anything but 200 means the pair says nothing, because whatever
	// turned the control away would have turned the other one away too.
	ControlStatus int
	// ForeignStatus is the status for the request under ForeignHost.
	ForeignStatus int
}

// ForeignHostStatus asks the instance for its model listing twice, once under
// its own host name and once under an unrelated one, and reports both answers.
// Both are the plain GET the models field already makes, so neither changes
// anything on the instance.
//
// The requests carry the configured API token, because the question is whether
// the host name alone decides the answer: an instance that gates reads would
// turn an unauthenticated pair away for the wrong reason and the control makes
// that visible.
func (c *OllamaConnection) ForeignHostStatus(ctx context.Context) (HostHeaderObservation, error) {
	label, err := randomProbeLabel()
	if err != nil {
		return HostHeaderObservation{}, err
	}
	obs := HostHeaderObservation{ForeignHost: label + ".example.com"}

	obs.ControlStatus, err = c.tagsStatusForHost(ctx, "")
	if err != nil {
		return HostHeaderObservation{}, err
	}
	obs.ForeignStatus, err = c.tagsStatusForHost(ctx, obs.ForeignHost)
	if err != nil {
		return HostHeaderObservation{}, err
	}

	return obs, nil
}

// tagsStatusForHost issues the model listing request and returns the status the
// instance answered with. An empty host leaves the request's own host name in
// place; anything else claims that name instead. The connection still goes to
// the configured address either way, so the token never reaches another server.
func (c *OllamaConnection) tagsStatusForHost(ctx context.Context, host string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL.JoinPath("/api/tags").String(), nil)
	if err != nil {
		return 0, err
	}
	if host != "" {
		req.Host = host
	}

	client := &http.Client{Transport: c.authTransport, Timeout: probeTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("failed to ask %s whether it answers to another host name: %w", c.baseURL.Host, err)
	}
	defer resp.Body.Close()

	return resp.StatusCode, nil
}

// sameOrigin reports whether a and b have the same scheme, host and port, with
// the scheme's default port filled in where a URL leaves it out.
func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil || !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	return strings.EqualFold(originHostPort(a), originHostPort(b))
}

func originHostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// randomProbeLabel returns an unguessable DNS label. Both host and origin
// probes build their name from one, so a probe cannot accidentally name
// something the operator deliberately allowed and report it as a weakness.
func randomProbeLabel() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("failed to generate a probe name: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// tokenTransport adds the API token to requests for the configured instance.
// It sends it only when the request goes to the configured scheme, host and
// port: the HTTP client follows redirects through this transport and strips
// only the headers set on the original request, so a redirect to another host
// or to http would otherwise receive the token.
type tokenTransport struct {
	token  string
	target *url.URL
	base   http.RoundTripper
}

func (t *tokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if sameOrigin(req.URL, t.target) {
		req = req.Clone(req.Context())
		req.Header.Set("Authorization", "Bearer "+t.token)
	}
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}
