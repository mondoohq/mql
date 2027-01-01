// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/connection"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/syncx"
)

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestDefaultHTTPScheme(t *testing.T) {
	tests := []struct {
		name string
		port int32
		want string
	}{
		// A bare `host <domain>` (no scheme, no port) now inspects HTTPS, so the
		// tls and http policies both target the same endpoint.
		{"bare domain, no port", 0, "https"},
		{"standard https port", 443, "https"},
		// An explicit http port stays plain HTTP.
		{"explicit http port", 80, "http"},
		{"non-standard port", 8080, "http"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, defaultHTTPScheme(tt.port))
		})
	}
}

func TestHttpNotReachable(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		// Connection-level failures against a target that does not speak HTTP:
		// these resolve http.get.header to null so policies skip instead of error.
		{"connection refused", &url.Error{Op: "Get", Err: &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}}, true},
		{"connection reset", &net.OpError{Op: "read", Err: syscall.ECONNRESET}, true},
		{"dns not found", &url.Error{Op: "Get", Err: &net.DNSError{Err: "no such host", IsNotFound: true}}, true},
		{"dial timeout", &url.Error{Op: "Get", Err: timeoutErr{}}, false},
		{"read timeout", &net.OpError{Op: "read", Err: timeoutErr{}}, false},
		// Genuine errors stay errors (not "no HTTP here").
		{"redirect loop", &url.Error{Op: "Get", Err: errors.New("stopped after 10 redirects")}, false},
		{"generic", errors.New("boom"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, httpNotReachable(tt.err))
		})
	}
}

func TestHttpHeaderServer(t *testing.T) {
	t.Run("returns the Server header value", func(t *testing.T) {
		h := &mqlHttpHeader{
			Params: plugin.TValue[map[string]any]{
				Data:  map[string]any{"Server": []any{"nginx"}},
				State: plugin.StateIsSet,
			},
		}
		v, err := h.server()
		require.NoError(t, err)
		assert.Equal(t, "nginx", v)
	})

	t.Run("is null when the Server header is absent", func(t *testing.T) {
		h := &mqlHttpHeader{
			Params: plugin.TValue[map[string]any]{
				Data:  map[string]any{},
				State: plugin.StateIsSet,
			},
		}
		v, err := h.server()
		require.NoError(t, err)
		assert.Equal(t, "", v)
		assert.NotEqual(t, 0, h.Server.State&plugin.StateIsNull)
	})
}

func TestParseXssProtectionDirectives(t *testing.T) {
	t.Run("parses enabled, mode, and report", func(t *testing.T) {
		enabled, mode, report := parseXssProtectionDirectives([]any{"1; mode=block; report=https://example.com/r"})
		assert.Equal(t, llx.BoolTrue, enabled)
		assert.Equal(t, llx.StringData("block"), mode)
		assert.Equal(t, llx.StringData("https://example.com/r"), report)
	})

	t.Run("parses a disabled header", func(t *testing.T) {
		enabled, mode, report := parseXssProtectionDirectives([]any{"0"})
		assert.Equal(t, llx.BoolFalse, enabled)
		assert.Equal(t, llx.NilData, mode)
		assert.Equal(t, llx.NilData, report)
	})

	t.Run("ignores directives that are not part of the header syntax", func(t *testing.T) {
		enabled, _, report := parseXssProtectionDirectives([]any{"1; max-age=99"})
		assert.Equal(t, llx.BoolTrue, enabled)
		assert.Equal(t, llx.NilData, report)
	})

	t.Run("matches directive names case-insensitively", func(t *testing.T) {
		_, mode, report := parseXssProtectionDirectives([]any{"1; Mode=Block; Report=https://example.com/r"})
		assert.Equal(t, llx.StringData("Block"), mode)
		assert.Equal(t, llx.StringData("https://example.com/r"), report)
	})
}

func TestParseStsDirectives(t *testing.T) {
	t.Run("parses max-age, includeSubDomains, and preload", func(t *testing.T) {
		preload, includeSubDomains, maxAge := parseStsDirectives([]any{"max-age=31536000; includeSubDomains; preload"})
		assert.True(t, preload)
		assert.True(t, includeSubDomains)
		assert.Equal(t, llx.TimeData(llx.DurationToTime(31536000)), maxAge)
	})

	t.Run("matches directive names case-insensitively", func(t *testing.T) {
		preload, includeSubDomains, maxAge := parseStsDirectives([]any{"Max-Age=31536000; includeSubdomains; Preload"})
		assert.True(t, preload)
		assert.True(t, includeSubDomains)
		assert.Equal(t, llx.TimeData(llx.DurationToTime(31536000)), maxAge)
	})

	t.Run("reports an invalid max-age value", func(t *testing.T) {
		preload, includeSubDomains, maxAge := parseStsDirectives([]any{"max-age=oops"})
		assert.False(t, preload)
		assert.False(t, includeSubDomains)
		require.Error(t, maxAge.Error)
		assert.Contains(t, maxAge.Error.Error(), "oops")
	})

	t.Run("accepts a quoted max-age value", func(t *testing.T) {
		// RFC 6797 section 6.1.1: the max-age value may be a quoted-string
		_, includeSubDomains, maxAge := parseStsDirectives([]any{`max-age="31536000"; includeSubDomains`})
		assert.True(t, includeSubDomains)
		require.NoError(t, maxAge.Error)
		assert.Equal(t, llx.TimeData(llx.DurationToTime(31536000)), maxAge)
	})

	t.Run("allows whitespace around the equals sign", func(t *testing.T) {
		// RFC 6797 section 6.1.1: maxAge = "max-age" *LWS "=" *LWS delta-seconds
		preload, _, maxAge := parseStsDirectives([]any{"max-age = 31536000 ;preload"})
		assert.True(t, preload)
		require.NoError(t, maxAge.Error)
		assert.Equal(t, llx.TimeData(llx.DurationToTime(31536000)), maxAge)
	})

	// Synthetic: two headers, as an application and the proxy in front of it
	// can each add one.
	t.Run("processes only the first header", func(t *testing.T) {
		// RFC 6797 section 8.1
		preload, includeSubDomains, maxAge := parseStsDirectives([]any{"max-age=0", "max-age=31536000; includeSubDomains; preload"})
		assert.False(t, preload)
		assert.False(t, includeSubDomains)
		assert.Equal(t, llx.TimeData(llx.DurationToTime(0)), maxAge)
	})

	t.Run("leaves absent directives unset", func(t *testing.T) {
		preload, includeSubDomains, maxAge := parseStsDirectives([]any{"max-age=600"})
		assert.False(t, preload)
		assert.False(t, includeSubDomains)
		assert.Equal(t, llx.TimeData(llx.DurationToTime(600)), maxAge)
	})
}

func TestParseContentTypeDirectives(t *testing.T) {
	t.Run("parses the media type and parameters", func(t *testing.T) {
		typ, params := parseContentTypeDirectives([]any{"text/html; charset=UTF-8"})
		assert.Equal(t, llx.StringData("text/html"), typ)
		assert.Equal(t, map[string]any{"charset": "UTF-8"}, params.Value)
	})

	t.Run("normalizes the media type and parameter names, keeps values as sent", func(t *testing.T) {
		typ, params := parseContentTypeDirectives([]any{"Text/HTML; CHARSET=UTF-8"})
		assert.Equal(t, llx.StringData("text/html"), typ)
		assert.Equal(t, map[string]any{"charset": "UTF-8"}, params.Value)
	})

	t.Run("has no parameters when none are sent", func(t *testing.T) {
		typ, params := parseContentTypeDirectives([]any{"application/json"})
		assert.Equal(t, llx.StringData("application/json"), typ)
		assert.Equal(t, llx.NilData, params)
	})
}

func TestParseSetCookieDirectives(t *testing.T) {
	t.Run("parses the cookie name, value, and attributes", func(t *testing.T) {
		name, value, params := parseSetCookieDirectives("sid=abc123; Secure; HttpOnly; Max-Age=100")
		assert.Equal(t, llx.StringData("sid"), name)
		assert.Equal(t, llx.StringData("abc123"), value)
		assert.Equal(t, map[string]any{"secure": "", "httponly": "", "max-age": "100"}, params.Value)
	})

	t.Run("keeps cookie name and value casing, normalizes attribute names", func(t *testing.T) {
		name, value, params := parseSetCookieDirectives("SessionId=AbC123; SECURE; httpOnly")
		assert.Equal(t, llx.StringData("SessionId"), name)
		assert.Equal(t, llx.StringData("AbC123"), value)
		assert.Equal(t, map[string]any{"secure": "", "httponly": ""}, params.Value)
	})

	t.Run("keeps attribute value casing", func(t *testing.T) {
		_, _, params := parseSetCookieDirectives("sid=1; Domain=Example.COM; SameSite=Strict")
		assert.Equal(t, map[string]any{"domain": "Example.COM", "samesite": "Strict"}, params.Value)
	})

	t.Run("names a cookie that is set to an empty value", func(t *testing.T) {
		// Clearing a cookie by setting it to the empty string is ordinary, and
		// the header still names the cookie being cleared. Reading the empty
		// value as "not the name-value pair" promoted the first attribute into
		// the cookie and shifted every attribute after it onto the wrong key.
		name, value, params := parseSetCookieDirectives(
			"ct0=; Max-Age=-1; Path=/; Domain=.example.com; Secure; SameSite=Lax")
		assert.Equal(t, llx.StringData("ct0"), name)
		assert.Equal(t, llx.StringData(""), value)
		assert.Equal(t, map[string]any{
			"max-age":  "-1",
			"path":     "/",
			"domain":   ".example.com",
			"secure":   "",
			"samesite": "Lax",
		}, params.Value)
	})

	t.Run("names a cookie whose only field is an empty value", func(t *testing.T) {
		name, value, params := parseSetCookieDirectives("sid=")
		assert.Equal(t, llx.StringData("sid"), name)
		assert.Equal(t, llx.StringData(""), value)
		assert.Equal(t, llx.NilData, params)
	})

	t.Run("keeps a value that contains its own equals signs", func(t *testing.T) {
		name, value, _ := parseSetCookieDirectives("token=a=b=c; Path=/")
		assert.Equal(t, llx.StringData("token"), name)
		assert.Equal(t, llx.StringData("a=b=c"), value)
	})

	t.Run("sets no cookie when the first field is not a name-value pair", func(t *testing.T) {
		// RFC 6265 section 5.2 step 2: a cookie-string with no "=" in its
		// name-value pair is ignored entirely.
		name, value, _ := parseSetCookieDirectives("justaflag; Path=/")
		assert.Equal(t, llx.NilData, name)
		assert.Equal(t, llx.NilData, value)
	})

	// Synthetic: a trailing semicolon after the last attribute.
	t.Run("a trailing semicolon adds no attribute", func(t *testing.T) {
		_, _, params := parseSetCookieDirectives("a=1; HttpOnly;")
		assert.Equal(t, map[string]any{"httponly": ""}, params.Value)
	})
}

func TestHttpHeaderSetCookie(t *testing.T) {
	t.Run("returns only the first cookie, without absorbing the rest", func(t *testing.T) {
		h := &mqlHttpHeader{
			MqlRuntime: &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}},
			__id:       "https://example.com",
			Params: plugin.TValue[map[string]any]{
				Data: map[string]any{"Set-Cookie": []any{
					"NEXT_LOCALE=en; Path=/; Secure",
					"consent_region=other; Path=/; Secure; HttpOnly",
				}},
				State: plugin.StateIsSet,
			},
		}
		cookie, err := h.setCookie()
		require.NoError(t, err)
		require.NotNil(t, cookie)
		assert.Equal(t, "NEXT_LOCALE", cookie.Name.Data)
		assert.Equal(t, "en", cookie.Value.Data)
		assert.Equal(t, map[string]any{"path": "/", "secure": ""}, cookie.Params.Data)
	})

	t.Run("is null when the response sets no cookies", func(t *testing.T) {
		h := &mqlHttpHeader{
			MqlRuntime: &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}},
			__id:       "https://example.com",
			Params: plugin.TValue[map[string]any]{
				Data:  map[string]any{"Content-Type": []any{"text/html"}},
				State: plugin.StateIsSet,
			},
		}
		cookie, err := h.setCookie()
		require.NoError(t, err)
		assert.Nil(t, cookie)
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, h.SetCookie.State)
	})
}

func TestHttpHeaderSetCookies(t *testing.T) {
	newHeader := func(vals ...any) *mqlHttpHeader {
		return &mqlHttpHeader{
			MqlRuntime: &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}},
			__id:       "https://example.com",
			Params: plugin.TValue[map[string]any]{
				Data:  map[string]any{"Set-Cookie": vals},
				State: plugin.StateIsSet,
			},
		}
	}

	t.Run("returns one entry per Set-Cookie header", func(t *testing.T) {
		cookies, err := newHeader(
			"NEXT_LOCALE=en; Path=/; Secure",
			"consent_region=other; Path=/; Secure; HttpOnly",
		).setCookies()
		require.NoError(t, err)
		require.Len(t, cookies, 2)

		first := cookies[0].(*mqlHttpHeaderSetCookie)
		assert.Equal(t, "NEXT_LOCALE", first.Name.Data)
		assert.Equal(t, "en", first.Value.Data)
		assert.Equal(t, map[string]any{"path": "/", "secure": ""}, first.Params.Data)

		second := cookies[1].(*mqlHttpHeaderSetCookie)
		assert.Equal(t, "consent_region", second.Name.Data)
		assert.Equal(t, "other", second.Value.Data)
		assert.Equal(t, map[string]any{"path": "/", "secure": "", "httponly": ""}, second.Params.Data)
	})

	t.Run("is null when the response sets no cookies", func(t *testing.T) {
		h := &mqlHttpHeader{
			MqlRuntime: &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}},
			__id:       "https://example.com",
			Params: plugin.TValue[map[string]any]{
				Data:  map[string]any{"Content-Type": []any{"text/html"}},
				State: plugin.StateIsSet,
			},
		}
		cookies, err := h.setCookies()
		require.NoError(t, err)
		assert.Nil(t, cookies)
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, h.SetCookies.State)
	})
}

func TestParseCspDirectives(t *testing.T) {
	t.Run("parses directives into a map", func(t *testing.T) {
		m := parseCspDirectives([]any{"default-src 'self'; script-src 'none'"})
		assert.Equal(t, map[string]any{"default-src": "'self'", "script-src": "'none'"}, m)
	})

	t.Run("normalizes directive names, keeps values as sent", func(t *testing.T) {
		m := parseCspDirectives([]any{"Default-Src 'self'; SCRIPT-SRC https://CDN.example.com"})
		assert.Equal(t, map[string]any{"default-src": "'self'", "script-src": "https://CDN.example.com"}, m)
	})

	// Synthetic: a trailing semicolon and a repeated directive, both common in
	// hand-written policies.
	t.Run("a trailing semicolon adds no directive, the first of a repeated one counts", func(t *testing.T) {
		m := parseCspDirectives([]any{"default-src 'self'; script-src 'none'; script-src *;"})
		assert.Equal(t, map[string]any{"default-src": "'self'", "script-src": "'none'"}, m)
	})

	// Synthetic: CSP3 splits a directive on any ASCII whitespace.
	t.Run("collapses whitespace between tokens", func(t *testing.T) {
		m := parseCspDirectives([]any{"default-src  'self'   https://a.example.com;\tscript-src\t'self'\t'unsafe-inline' ; ;upgrade-insecure-requests"})
		assert.Equal(t, map[string]any{
			"default-src":               "'self' https://a.example.com",
			"script-src":                "'self' 'unsafe-inline'",
			"upgrade-insecure-requests": "",
		}, m)
	})

	// Synthetic: several policies, which a browser all enforces.
	policies := map[string]struct {
		first, second string
		want          map[string]any
	}{
		"different directives": {
			"default-src 'self'", "frame-ancestors 'none'",
			map[string]any{"default-src": "'self'", "frame-ancestors": "'none'"},
		},
		"same value": {
			"default-src 'self'; upgrade-insecure-requests", "default-src  'self'; upgrade-insecure-requests",
			map[string]any{"default-src": "'self'", "upgrade-insecure-requests": ""},
		},
		"different values are all reported": {
			"script-src 'self' 'unsafe-inline'", "script-src https://a.example.com",
			map[string]any{"script-src": "'self' 'unsafe-inline', https://a.example.com"},
		},
		"none in the second policy": {
			"object-src *", "object-src 'None'",
			map[string]any{"object-src": "'None'"},
		},
		"none in the first policy": {
			"object-src 'none'", "object-src *",
			map[string]any{"object-src": "'none'"},
		},
		"an empty sandbox allows nothing": {
			"sandbox allow-scripts", "sandbox",
			map[string]any{"sandbox": ""},
		},
		"a repeat counts within its own policy only": {
			"img-src 'self'; img-src *", "img-src https://a.example.com; img-src *",
			map[string]any{"img-src": "'self', https://a.example.com"},
		},
	}
	for name, tc := range policies {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, parseCspDirectives([]any{tc.first, tc.second}), "two headers")
			assert.Equal(t, tc.want, parseCspDirectives([]any{tc.first + ", " + tc.second}), "one header with a list")
		})
	}
}

func TestHttpBodyRejectsOversize(t *testing.T) {
	get := &mqlHttpGet{resp: plugin.TValue[*http.Response]{Data: &http.Response{Body: io.NopCloser(strings.NewReader(strings.Repeat("x", (16<<20)+1)))}, State: plugin.StateIsSet}}
	body, err := get.body()
	require.ErrorContains(t, err, "exceeds")
	require.Empty(t, body)
}

type countedHTTPBody struct {
	io.Reader
	closes int
}

func (b *countedHTTPBody) Close() error {
	b.closes++
	return nil
}

func TestHttpBodyCachedAfterClose(t *testing.T) {
	for _, tc := range []struct {
		name      string
		size      int
		wantError bool
	}{
		{"complete", 7, false},
		{"oversize", (16 << 20) + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &countedHTTPBody{Reader: strings.NewReader(strings.Repeat("x", tc.size))}
			get := &mqlHttpGet{resp: plugin.TValue[*http.Response]{
				Data: &http.Response{Body: body}, State: plugin.StateIsSet,
			}}
			for range 2 {
				got := get.GetBody()
				if tc.wantError {
					require.ErrorContains(t, got.Error, "exceeds")
					require.Empty(t, got.Data)
				} else {
					require.NoError(t, got.Error)
					require.Equal(t, "xxxxxxx", got.Data)
				}
				require.Equal(t, 1, body.closes, "cached access must not reopen or close the response again")
			}
		})
	}
}

func TestHttpBodyReadOnceForConcurrentCalls(t *testing.T) {
	body := &countedHTTPBody{Reader: strings.NewReader("complete")}
	get := &mqlHttpGet{resp: plugin.TValue[*http.Response]{
		Data: &http.Response{Body: body}, State: plugin.StateIsSet,
	}}
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			got, err := get.body()
			assert.NoError(t, err)
			assert.Equal(t, "complete", got)
		})
	}
	workers.Wait()
	require.Equal(t, 1, body.closes)
}

// newTestHttpGet builds an http.get resource the way a query does, through
// its init, against a connection that has no target of its own.
func newTestHttpGet(t *testing.T, rawURL string, followRedirects bool, headers map[string]any) *mqlHttpGet {
	t.Helper()
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = connection.NewHostConnection(1, &inventory.Asset{}, &inventory.Config{})
	args := map[string]*llx.RawData{
		"rawUrl":          llx.StringData(rawURL),
		"followRedirects": llx.BoolData(followRedirects),
	}
	if headers != nil {
		args["requestHeaders"] = llx.MapData(headers, types.String)
	}
	res, err := NewResource(runtime, "http.get", args)
	require.NoError(t, err)
	return res.(*mqlHttpGet)
}

// echoHeaders answers every request with the values it received for the
// named headers and for the Host line, one "name=value" per line.
func echoHeaders(names ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for _, name := range names {
			_, _ = io.WriteString(w, name+"="+r.Header.Get(name)+"\n")
		}
		_, _ = io.WriteString(w, "host="+r.Host+"\n")
	}
}

// Synthetic: all cases use a local httptest server; no target was involved.
func TestHttpGetSendsRequestHeaders(t *testing.T) {
	srv := httptest.NewServer(echoHeaders("X-Vault-Token", "Accept"))
	defer srv.Close()

	t.Run("headers reach the server", func(t *testing.T) {
		get := newTestHttpGet(t, srv.URL, false, map[string]any{
			"X-Vault-Token": "s.test",
			"accept":        "application/json",
		})
		body, err := get.body()
		require.NoError(t, err)
		assert.Contains(t, body, "X-Vault-Token=s.test\n")
		assert.Contains(t, body, "Accept=application/json\n")
		assert.Equal(t, int64(200), get.StatusCode.Data)
	})

	t.Run("no headers by default", func(t *testing.T) {
		get := newTestHttpGet(t, srv.URL, false, nil)
		assert.Empty(t, get.RequestHeaders.Data)
		body, err := get.body()
		require.NoError(t, err)
		assert.Contains(t, body, "X-Vault-Token=\n")
	})

	t.Run("Host header sets the request host", func(t *testing.T) {
		get := newTestHttpGet(t, srv.URL, false, map[string]any{"Host": "vault.internal"})
		body, err := get.body()
		require.NoError(t, err)
		assert.Contains(t, body, "host=vault.internal\n")
	})
}

// Synthetic: two local httptest servers stand in for the target and for the
// host it redirects to. They differ in port, so they are different hosts.
func TestHttpGetRedirectsKeepHeadersOnOrigin(t *testing.T) {
	other := httptest.NewServer(echoHeaders("X-Vault-Token"))
	defer other.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/landed", echoHeaders("X-Vault-Token"))
	mux.HandleFunc("/same-host", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/landed", http.StatusFound)
	})
	mux.HandleFunc("/other-host", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	})
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	})
	origin := httptest.NewServer(mux)
	defer origin.Close()

	headers := map[string]any{"X-Vault-Token": "s.test"}

	t.Run("redirect on the same host keeps the headers", func(t *testing.T) {
		body, err := newTestHttpGet(t, origin.URL+"/same-host", true, headers).body()
		require.NoError(t, err)
		assert.Contains(t, body, "X-Vault-Token=s.test\n")
	})

	t.Run("redirect to another host drops the headers", func(t *testing.T) {
		body, err := newTestHttpGet(t, origin.URL+"/other-host", true, headers).body()
		require.NoError(t, err)
		assert.Contains(t, body, "X-Vault-Token=\n")
	})

	t.Run("redirects are not followed unless asked", func(t *testing.T) {
		get := newTestHttpGet(t, origin.URL+"/other-host", false, headers)
		_, err := get.body()
		require.NoError(t, err)
		assert.Equal(t, int64(http.StatusFound), get.StatusCode.Data)
	})

	t.Run("a redirect loop ends with an error", func(t *testing.T) {
		_, err := newTestHttpGet(t, origin.URL+"/loop", true, headers).body()
		require.ErrorContains(t, err, "stopped after 10 redirects")
	})
}

// Synthetic: ids are computed from the arguments alone, no request is made.
func TestHttpGetIDCoversRequestHeaders(t *testing.T) {
	const target = "https://vault.example.com/v1/sys/health"
	plain := newTestHttpGet(t, target, false, nil).__id
	tokenA := newTestHttpGet(t, target, false, map[string]any{"X-Vault-Token": "s.secret-a"}).__id
	tokenB := newTestHttpGet(t, target, false, map[string]any{"X-Vault-Token": "s.secret-b"}).__id

	assert.Equal(t, "https://vault.example.com/v1/sys/health;false", plain, "an id without headers must stay what it was before headers existed")
	assert.NotEqual(t, plain, tokenA)
	assert.NotEqual(t, tokenA, tokenB, "requests with different header values must not share a cache entry")
	assert.NotContains(t, tokenA, "s.secret-a", "the id is logged and stored, it must not carry a header value")
}

// Synthetic: covers the properties of the checksum the id relies on.
func TestRequestHeadersChecksum(t *testing.T) {
	assert.Empty(t, requestHeadersChecksum(nil))
	assert.Empty(t, requestHeadersChecksum(map[string]string{}))

	sum := requestHeadersChecksum(map[string]string{"X-Vault-Token": "a", "Accept": "b"})
	assert.Equal(t, sum, requestHeadersChecksum(map[string]string{"accept": "b", "x-vault-token": "a"}),
		"header names are case-insensitive")
	assert.NotEqual(t, sum, requestHeadersChecksum(map[string]string{"X-Vault-Token": "b", "Accept": "a"}),
		"swapping the values of two headers is another request")
	assert.NotEqual(t, sum, requestHeadersChecksum(map[string]string{"X-Vault-Token": "a"}))
}

// Synthetic: a value that is not a string cannot come from a query.
func TestRequestHeadersDropsNonStrings(t *testing.T) {
	got := requestHeaders(map[string]any{"Accept": "text/plain", "X-Count": int64(3), "X-Nil": nil})
	assert.Equal(t, map[string]string{"Accept": "text/plain"}, got)
}

// Synthetic: a local httptest server that answers with the path it was asked
// for.
func TestHttpGetKeepsPathEscaping(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.RequestURI)
	}))
	defer srv.Close()

	body, err := newTestHttpGet(t, srv.URL+"/group%2Fproject?ref=a%2Fb", false, nil).body()
	require.NoError(t, err)
	assert.Equal(t, "/group%2Fproject?ref=a%2Fb", body)
}
