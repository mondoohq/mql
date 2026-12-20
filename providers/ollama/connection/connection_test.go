// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ollama/ollama/envconfig"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

func testConnection(t *testing.T, host string, opts ...func(*inventory.Config)) *OllamaConnection {
	t.Helper()
	conf := &inventory.Config{Options: map[string]string{HostOption: host}}
	for _, opt := range opts {
		opt(conf)
	}
	conn, err := NewOllamaConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	return conn
}

func TestTLS(t *testing.T) {
	assert.False(t, testConnection(t, "http://10.0.0.5:11434").TLS())
	assert.True(t, testConnection(t, "https://ollama.example.com").TLS())
	assert.True(t, testConnection(t, "HTTPS://ollama.example.com").TLS(), "the scheme is compared case-insensitively")
}

func TestIsLocal(t *testing.T) {
	local := []string{
		"http://localhost:11434",
		"http://LOCALHOST:11434",
		"http://127.0.0.1:11434",
		"http://127.0.0.53:11434",
		"http://[::1]:11434",
		"http://ollama.localhost:11434",
		"127.0.0.1:11434",
		"localhost",
	}
	for _, host := range local {
		assert.True(t, testConnection(t, host).IsLocal(), host)
	}

	remote := []string{
		// A bind-all address is reached over loopback, but the server it names
		// listens on every interface.
		"http://0.0.0.0:11434",
		"0.0.0.0",
		"[::]:11434",
		":11434",
		"http://10.0.0.5:11434",
		"https://ollama.example.com",
		"http://[2001:db8::1]:11434",
	}
	for _, host := range remote {
		assert.False(t, testConnection(t, host).IsLocal(), host)
	}
}

// Synthetic: the inputs envconfig.Host and envconfig.ConnectableHost accept in
// github.com/ollama/ollama v0.40.22, taken from their tests, plus the cases from
// the bug report and the places this parser deliberately differs from Ollama.
func TestParseHost(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		bindAll bool
	}{
		// What Ollama accepts.
		{in: "1.2.3.4", want: "http://1.2.3.4:11434"},
		{in: "1.2.3.4:1234", want: "http://1.2.3.4:1234"},
		{in: "example.com", want: "http://example.com:11434"},
		{in: "example.com:1234", want: "http://example.com:1234"},
		{in: ":0", want: "http://127.0.0.1:0", bindAll: true},
		{in: ":66000", want: "http://127.0.0.1:11434", bindAll: true},
		{in: ":-1", want: "http://127.0.0.1:11434", bindAll: true},
		{in: "example.com:http", want: "http://example.com:11434"},
		{in: "[::1]", want: "http://[::1]:11434"},
		{in: "::1", want: "http://[::1]:11434"},
		{in: "[::1]:1337", want: "http://[::1]:1337"},
		{in: " 1.2.3.4 ", want: "http://1.2.3.4:11434"},
		{in: `"1.2.3.4"`, want: "http://1.2.3.4:11434"},
		{in: ` " 1.2.3.4 " `, want: "http://1.2.3.4:11434"},
		{in: "'1.2.3.4'", want: "http://1.2.3.4:11434"},
		{in: "http://1.2.3.4:4321", want: "http://1.2.3.4:4321"},
		{in: "https://1.2.3.4:4321", want: "https://1.2.3.4:4321"},
		{in: "ftp://1.2.3.4", want: "ftp://1.2.3.4:11434"},

		// From the bug report.
		{in: "127.0.0.1:11434", want: "http://127.0.0.1:11434"},
		{in: "localhost", want: "http://localhost:11434"},
		{in: "0.0.0.0", want: "http://127.0.0.1:11434", bindAll: true},

		// Bind-all addresses become the matching loopback address.
		{in: "0.0.0.0:1234", want: "http://127.0.0.1:1234", bindAll: true},
		{in: "[::]", want: "http://[::1]:11434", bindAll: true},
		{in: "[::]:1234", want: "http://[::1]:1234", bindAll: true},
		{in: "https://0.0.0.0:4321", want: "https://127.0.0.1:4321", bindAll: true},
		{in: ":1234", want: "http://127.0.0.1:1234", bindAll: true},

		// A port equal to the scheme's own is left out, so a URL that already
		// worked keeps the same string, which the asset identity is built from.
		{in: "http://1.2.3.4", want: "http://1.2.3.4"},
		{in: "https://1.2.3.4", want: "https://1.2.3.4"},
		{in: "https://example.com/ollama", want: "https://example.com/ollama"},
		{in: "https://example.com:443/ollama/", want: "https://example.com/ollama/"},
		{in: "https://[2001:db8::1]", want: "https://[2001:db8::1]"},
		{in: "ollama.com", want: "https://ollama.com"},
		{in: DefaultHost, want: DefaultHost},
		{in: "http://localhost:11434/", want: "http://localhost:11434"},

		// The scheme is matched case-insensitively.
		{in: "HTTPS://ollama.example.com", want: "https://ollama.example.com"},

		// Only ollama.com and its subdomains default to https.
		{in: "notollama.com", want: "http://notollama.com:11434"},
		{in: "ollama.com.example.net", want: "http://ollama.com.example.net:11434"},
	}

	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			h, err := parseHost(tc.in)
			require.NoError(t, err)
			assert.Equal(t, tc.want, h.url.String())
			assert.Equal(t, tc.bindAll, h.bindAll)
		})
	}
}

// Synthetic: scheme-less forms of ollama.com, which must never fall back to
// cleartext http.
func TestParseHostOllamaCloudUsesHTTPS(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{in: "ollama.com:443", want: "https://ollama.com"},
		{in: "ollama.com/", want: "https://ollama.com"},
		{in: "OLLAMA.COM:443", want: "https://OLLAMA.COM"},
		{in: "api.ollama.com", want: "https://api.ollama.com"},
		{in: "API.Ollama.com/v1", want: "https://API.Ollama.com/v1"},
		{in: "ollama.com:8443", want: "https://ollama.com:8443"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			h, err := parseHost(tc.in)
			require.NoError(t, err)
			assert.Equal(t, tc.want, h.url.String())
		})
	}
}

// Synthetic: the API token must not cross the network in cleartext unless the
// user wrote http:// themselves, and then a warning is logged.
func TestNewOllamaConnectionTokenOverHTTP(t *testing.T) {
	tests := []struct {
		name    string
		host    string
		wantErr bool
		// wantWarn is the cleartext warning, logged only for an explicit http://.
		wantWarn bool
	}{
		{name: "scheme-less IP is refused", host: "10.0.0.5:11434", wantErr: true},
		{name: "scheme-less name is refused", host: "ollama.example.com", wantErr: true},
		{name: "scheme-less IPv6 is refused", host: "[2001:db8::1]:11434", wantErr: true},
		{name: "explicit http to a remote host warns", host: "http://10.0.0.5:11434", wantWarn: true},
		{name: "explicit http by name warns", host: "http://ollama.example.com", wantWarn: true},
		// Only a literal loopback IP or exactly localhost is trusted with the
		// token over http; a *.localhost name depends on the resolver.
		{name: "scheme-less *.localhost is refused", host: "ollama.localhost:11434", wantErr: true},
		{name: "explicit http to *.localhost warns", host: "http://ollama.localhost:11434", wantWarn: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			prev := log.Logger
			log.Logger = zerolog.New(&logs)
			t.Cleanup(func() { log.Logger = prev })

			conf := &inventory.Config{Options: map[string]string{HostOption: tc.host, TokenOption: "secret-token"}}
			_, err := NewOllamaConnection(1, &inventory.Asset{}, conf)
			if tc.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "https://")
				assert.NotContains(t, err.Error(), "secret-token")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantWarn, strings.Contains(logs.String(), "unencrypted http"))
		})
	}
}

// Synthetic: a redirect must not carry the API token away from the configured
// instance, neither to another host nor to another port on the same one.
func TestTokenNotSentOnRedirect(t *testing.T) {
	var elsewhereAuth []string
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhereAuth = append(elsewhereAuth, r.Header.Get("Authorization"))
		_ = json.NewEncoder(w).Encode(map[string]string{"version": "0.0.0"})
	}))
	defer elsewhere.Close()

	var ownAuth []string
	own := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ownAuth = append(ownAuth, r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/api/version":
			http.Redirect(w, r, elsewhere.URL+"/api/version", http.StatusFound)
		case "/api/tags":
			// A redirect on the same instance keeps the token.
			http.Redirect(w, r, "/api/tags/", http.StatusFound)
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"models": []any{}})
		}
	}))
	defer own.Close()

	conn := testConnection(t, own.URL, func(c *inventory.Config) { c.Options[TokenOption] = "secret-token" })

	_, err := conn.Version(context.Background())
	require.NoError(t, err)
	require.Len(t, elsewhereAuth, 1, "the redirect was followed")
	assert.Empty(t, elsewhereAuth[0], "the token must not follow a redirect to another host")

	_, err = conn.Client().List(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"Bearer secret-token", "Bearer secret-token", "Bearer secret-token"}, ownAuth)
}

// Synthetic: the token is sent without complaint over https and to loopback,
// where it never crosses the network in cleartext. These guard against the
// refusal above reaching too far.
func TestNewOllamaConnectionTokenAllowed(t *testing.T) {
	for _, host := range []string{
		"https://10.0.0.5:11434",
		"ollama.com",
		"api.ollama.com:443",
		"127.0.0.1:11434",
		"localhost",
		"0.0.0.0",
		"[::1]:11434",
		"http://localhost:11434",
	} {
		t.Run(host, func(t *testing.T) {
			var logs bytes.Buffer
			prev := log.Logger
			log.Logger = zerolog.New(&logs)
			t.Cleanup(func() { log.Logger = prev })

			conf := &inventory.Config{Options: map[string]string{HostOption: host, TokenOption: "secret-token"}}
			_, err := NewOllamaConnection(1, &inventory.Asset{}, conf)
			require.NoError(t, err)
			assert.NotContains(t, logs.String(), "unencrypted http")
		})
	}
}

// Synthetic: without a token there is nothing to leak, so a scheme-less remote
// host is accepted as before.
func TestNewOllamaConnectionNoTokenOverHTTP(t *testing.T) {
	t.Setenv(EnvAPIKey, "")
	t.Setenv(EnvDeprecatedToken, "")
	conn, err := NewOllamaConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{HostOption: "10.0.0.5:11434"}})
	require.NoError(t, err)
	assert.Equal(t, "http://10.0.0.5:11434", conn.Host())
}

// Measured: each input is also handed to envconfig.ConnectableHost from the
// github.com/ollama/ollama module this provider builds against, so the parser
// connects where the Ollama CLI would. The two URLs are compared by scheme,
// address, port and path, because this parser leaves out a port equal to the
// scheme's own. An empty host from Ollama is the loopback address a Go client
// dials for it.
func TestParseHostMatchesOllama(t *testing.T) {
	inputs := []string{
		"1.2.3.4", "1.2.3.4:1234", "example.com", "example.com:1234",
		":0", ":1234", ":66000", ":-1",
		"[::1]", "::1", "[::1]:1337", "[::]", "[::]:1234",
		"0.0.0.0", "0.0.0.0:1234", "127.0.0.1", "127.0.0.1:11434", "localhost",
		" 1.2.3.4 ", `"1.2.3.4"`, "'1.2.3.4'",
		"http://1.2.3.4", "http://1.2.3.4:4321", "https://1.2.3.4", "https://1.2.3.4:4321",
		"https://0.0.0.0:4321", "https://example.com/ollama", "ollama.com",
		"http://localhost:11434",
	}

	portOf := func(u string) (scheme, host, port, path string) {
		parsed, err := url.Parse(u)
		require.NoError(t, err)
		port = parsed.Port()
		if port == "" {
			port = map[string]string{"http": "80", "https": "443"}[parsed.Scheme]
		}
		host = parsed.Hostname()
		if host == "" {
			host = "127.0.0.1"
		}
		return parsed.Scheme, host, port, strings.TrimPrefix(parsed.Path, "/")
	}

	for _, in := range inputs {
		t.Run(in, func(t *testing.T) {
			t.Setenv("OLLAMA_HOST", in)
			upstream := envconfig.ConnectableHost().String()

			h, err := parseHost(in)
			require.NoError(t, err)
			got := h.url

			ws, wh, wp, wpath := portOf(upstream)
			gs, gh, gp, gpath := portOf(got.String())
			assert.Equal(t, []string{ws, wh, wp, wpath}, []string{gs, gh, gp, gpath}, "ollama connects to %s", upstream)
		})
	}
}

func TestAnonymousStatusSendsNoToken(t *testing.T) {
	var gotAuth string
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	conn := testConnection(t, srv.URL, func(conf *inventory.Config) {
		conf.Options[TokenOption] = "super-secret-token"
	})

	code, err := conn.AnonymousStatus(t.Context())
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, code)
	assert.Empty(t, gotAuth, "the probe must not carry the configured API token")
	assert.Equal(t, "/api/tags", gotPath, "the probe must use a read-only endpoint")
}

func TestAnonymousStatusUnauthenticatedInstance(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	code, err := testConnection(t, srv.URL).AnonymousStatus(t.Context())
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
}

func TestVersionIsFetchedOnce(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"version":"0.12.6"}`))
	}))
	defer srv.Close()

	conn := testConnection(t, srv.URL)
	for range 3 {
		version, err := conn.Version(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "0.12.6", version)
	}
	assert.Equal(t, 1, calls, "asset detection and the version field share a single call")
}

func TestAnonymousWriteStatusCannotMutate(t *testing.T) {
	var (
		gotMethod string
		gotPath   string
		gotAuth   string
		gotBody   []byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	conn := testConnection(t, srv.URL, func(c *inventory.Config) {
		c.Options[TokenOption] = "a-token-the-probe-must-not-send"
	})

	code, err := conn.AnonymousWriteStatus(t.Context())
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, code)

	assert.Equal(t, http.MethodPost, gotMethod)
	assert.Equal(t, "/api/create", gotPath,
		"the probe must go to the creation endpoint, never to delete or pull")
	assert.Empty(t, gotAuth, "the probe must be unauthenticated or it proves nothing")

	// The body is what makes the probe safe: it cannot be decoded, so no model
	// name, file, or digest can be read out of it.
	var decoded any
	assert.Error(t, json.Unmarshal(gotBody, &decoded),
		"the probe body must not be valid JSON, or the server could act on it")
	assert.NotContains(t, string(gotBody), "model",
		"the probe body must not name a model under any key")
}

func TestAnonymousWriteStatusGatedInstance(t *testing.T) {
	var reached bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	code, err := testConnection(t, srv.URL).AnonymousWriteStatus(t.Context())
	require.NoError(t, err)
	assert.True(t, reached)
	assert.Equal(t, http.StatusUnauthorized, code)
}

func TestAnonymousWriteStatusUnreachableHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()

	_, err := testConnection(t, url).AnonymousWriteStatus(t.Context())
	assert.Error(t, err, "a transport failure must surface, never read as writes being open")
}

// corsHandler answers a preflight the way gin-contrib/cors v1.7.2 does, which
// is the middleware Ollama v0.34.0 pins and configures in
// server/routes.go GenerateRoutes. Its applyCors aborts an origin it does not
// allow with a bare 403 carrying no cross-origin headers at all, and answers
// one it does allow with 204 plus the preflight header set, naming the request
// origin unless every origin is allowed, in which case it names `*`.
func corsHandler(allow func(origin string) bool, allowOrigin func(origin string) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" || !allow(origin) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,HEAD,OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization,Content-Type")
		w.Header().Set("Access-Control-Allow-Origin", allowOrigin(origin))
		w.WriteHeader(http.StatusNoContent)
	}
}

func allowAny(string) bool { return true }

func TestCORSWildcardInstance(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		corsHandler(allowAny, func(string) string { return "*" })(w, r)
	}))
	defer srv.Close()

	obs, err := testConnection(t, srv.URL).CORS(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "*", obs.AllowOrigin, "OLLAMA_ORIGINS=* names every origin")
	assert.True(t, obs.Observed)
	assert.Equal(t, 1, calls, "an answer for the unrelated origin settles it; the control is not needed")
}

func TestCORSEchoesAnUnrelatedOrigin(t *testing.T) {
	// A wildcard pattern such as `https://*` matches the unrelated origin and
	// gin-contrib/cors echoes it back rather than naming `*`. That is the same
	// exposure and must read the same way.
	srv := httptest.NewServer(corsHandler(
		func(origin string) bool { return strings.HasPrefix(origin, "https://") },
		func(origin string) string { return origin },
	))
	defer srv.Close()

	obs, err := testConnection(t, srv.URL).CORS(t.Context())
	require.NoError(t, err)
	assert.Equal(t, obs.ProbeOrigin, obs.AllowOrigin)
	assert.True(t, obs.Observed)
}

func TestCORSRestrictedInstance(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		corsHandler(
			func(origin string) bool { return strings.HasPrefix(origin, "app://") },
			func(origin string) string { return origin },
		)(w, r)
	}))
	defer srv.Close()

	obs, err := testConnection(t, srv.URL).CORS(t.Context())
	require.NoError(t, err)
	assert.Empty(t, obs.AllowOrigin, "a stock instance allows the unrelated origin nothing")
	assert.True(t, obs.Observed,
		"the control origin is answered with cross-origin headers, so the refusal is a refusal and not silence")
	assert.Equal(t, 2, calls)
}

func TestCORSInstanceWithoutCrossOriginHandling(t *testing.T) {
	// Nothing on this instance looks at Origin, so its answer says nothing
	// about cross-origin access in either direction.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer srv.Close()

	obs, err := testConnection(t, srv.URL).CORS(t.Context())
	require.NoError(t, err)
	assert.Empty(t, obs.AllowOrigin)
	assert.False(t, obs.Observed, "silence must not be reported as a refusal")
}

func TestCORSProbeShape(t *testing.T) {
	var (
		gotMethod string
		gotOrigin string
		gotAuth   string
		gotACRM   string
		gotBody   []byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotOrigin = r.Header.Get("Origin")
		gotAuth = r.Header.Get("Authorization")
		gotACRM = r.Header.Get("Access-Control-Request-Method")
		gotBody, _ = io.ReadAll(r.Body)
		corsHandler(allowAny, func(string) string { return "*" })(w, r)
	}))
	defer srv.Close()

	conn := testConnection(t, srv.URL, func(c *inventory.Config) {
		c.Options[TokenOption] = "a-token-the-probe-must-not-send"
	})

	obs, err := conn.CORS(t.Context())
	require.NoError(t, err)

	assert.Equal(t, http.MethodOptions, gotMethod, "a preflight reaches no handler and so changes nothing")
	assert.Empty(t, gotBody, "a preflight carries no body")
	assert.Equal(t, http.MethodPost, gotACRM, "without this header the request is not a preflight")
	assert.Empty(t, gotAuth, "a preflight is answered before credentials are read, so sending one only risks leaking it")
	assert.Equal(t, obs.ProbeOrigin, gotOrigin)
	assert.True(t, strings.HasSuffix(gotOrigin, ".example.com"),
		"the probe origin must be a reserved name that resolves to nothing an operator owns")
}

func TestCORSProbeOriginDiffersEveryRun(t *testing.T) {
	srv := httptest.NewServer(corsHandler(allowAny, func(string) string { return "*" }))
	defer srv.Close()

	conn := testConnection(t, srv.URL)
	first, err := conn.CORS(t.Context())
	require.NoError(t, err)
	second, err := conn.CORS(t.Context())
	require.NoError(t, err)

	assert.NotEqual(t, first.ProbeOrigin, second.ProbeOrigin,
		"a fixed probe origin could be added to an allowlist and read as a clean result")
}

// hostCheckHandler answers the way allowedHostsMiddleware does in ollama
// v0.34.0 server/routes.go: a host name that is neither an IP the instance
// recognizes nor a local TLD gets a bare 403, anything else reaches the
// handler. The probe's reserved name is neither, so it is refused.
func hostCheckHandler(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.Host, ".example.com") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(body))
	}
}

func TestForeignHostStatusProtectedInstance(t *testing.T) {
	srv := httptest.NewServer(hostCheckHandler(`{"models":[]}`))
	defer srv.Close()

	obs, err := testConnection(t, srv.URL).ForeignHostStatus(t.Context())
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, obs.ControlStatus)
	assert.Equal(t, http.StatusForbidden, obs.ForeignStatus)
	assert.True(t, strings.HasSuffix(obs.ForeignHost, ".example.com"),
		"the claimed host must be a reserved name, and must not end in a suffix ollama treats as local")
}

func TestForeignHostStatusUnprotectedInstance(t *testing.T) {
	var gotHosts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHosts = append(gotHosts, r.Host)
		_, _ = w.Write([]byte(`{"models":[]}`))
	}))
	defer srv.Close()

	obs, err := testConnection(t, srv.URL).ForeignHostStatus(t.Context())
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, obs.ControlStatus)
	assert.Equal(t, http.StatusOK, obs.ForeignStatus)

	require.Len(t, gotHosts, 2)
	assert.Equal(t, srv.Listener.Addr().String(), gotHosts[0], "the control must claim the instance's own host name")
	assert.Equal(t, obs.ForeignHost, gotHosts[1])
}

func TestForeignHostStatusCarriesTheConfiguredToken(t *testing.T) {
	// The question is whether the host name alone decides the answer, so the
	// pair must be authenticated the way an ordinary call is. An unauthenticated
	// pair on a gated instance would be refused for the wrong reason.
	var gotAuth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{"models":[]}`))
	}))
	defer srv.Close()

	conn := testConnection(t, srv.URL, func(c *inventory.Config) {
		c.Options[TokenOption] = "configured-token"
	})
	_, err := conn.ForeignHostStatus(t.Context())
	require.NoError(t, err)

	assert.Equal(t, []string{"Bearer configured-token", "Bearer configured-token"}, gotAuth)
}

func TestForeignHostStatusUnreachableHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()

	_, err := testConnection(t, url).ForeignHostStatus(t.Context())
	assert.Error(t, err, "a transport failure must surface, never read as the host check being absent")
}

func TestTokenFromEnv(t *testing.T) {
	// Synthetic: which variable supplies the key; OLLAMA_API_TOKEN is the one that warns.
	tests := []struct {
		name      string
		env       map[string]string
		wantToken string
		wantName  string
	}{
		{"none set", map[string]string{}, "", ""},
		{"vendor variable wins", map[string]string{EnvAPIKey: "new", EnvDeprecatedToken: "old"}, "new", EnvAPIKey},
		{"deprecated variable", map[string]string{EnvDeprecatedToken: "old"}, "old", EnvDeprecatedToken},
		{"blank vendor variable is unset", map[string]string{EnvAPIKey: " ", EnvDeprecatedToken: "old"}, "old", EnvDeprecatedToken},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, name := tokenFromEnv(func(k string) string { return tt.env[k] })
			assert.Equal(t, tt.wantToken, token)
			assert.Equal(t, tt.wantName, name)
		})
	}
}
