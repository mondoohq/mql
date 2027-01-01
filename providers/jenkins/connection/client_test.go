// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func testClient(base string) *Client {
	return NewClient(ClientOptions{BaseURL: base, User: "u", Token: "t"})
}

// Synthetic: the request the client builds. The request URIs of real scans are
// pinned by the recordings in resources/testdata.
func TestClientGetJSONBuildsTheRequest(t *testing.T) {
	var gotURI, gotUser, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURI = r.URL.RequestURI()
		gotUser, gotToken, _ = r.BasicAuth()
		w.Header().Set("X-Jenkins", "2.580.3")
		_, _ = w.Write([]byte(`{"mode":"NORMAL"}`))
	}))
	t.Cleanup(srv.Close)

	var out struct {
		Mode string `json:"mode"`
	}

	// A controller behind a context path, given with a trailing slash.
	header, err := testClient(srv.URL+"/ci/").GetJSON(context.Background(), "/", &out, map[string]string{"tree": "mode,quietingDown"})
	require.NoError(t, err)
	assert.Equal(t, "/ci/api/json?tree=mode%2CquietingDown", gotURI)
	assert.Equal(t, "u", gotUser)
	assert.Equal(t, "t", gotToken)
	assert.Equal(t, "NORMAL", out.Mode)
	assert.Equal(t, "2.580.3", header.Get("X-Jenkins"))

	// An escaped path segment reaches the controller as it was escaped.
	_, err = testClient(srv.URL).GetJSON(context.Background(), "/job/team-a/job/sub%20dir", &out, nil)
	require.NoError(t, err)
	assert.Equal(t, "/job/team-a/job/sub%20dir/api/json", gotURI)
}

// Synthetic: one answer per status. 401, 403 and 404 are also measured, in
// the recordings of resources/testdata.
func TestClientClassifiesTheStatus(t *testing.T) {
	tests := []struct {
		status int
		kind   llx.ErrorKind
	}{
		{http.StatusUnauthorized, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{http.StatusForbidden, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusNotFound, llx.ErrorKind_ERROR_KIND_NOT_FOUND},
		{http.StatusTooManyRequests, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS},
		{http.StatusServiceUnavailable, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		{http.StatusBadGateway, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		// A status with no kind of its own stays unclassified.
		{http.StatusTeapot, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tc := range tests {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(tc.status)
				// The page of a refusal is HTML and must not be decoded.
				_, _ = w.Write([]byte("<html>refused</html>"))
			}))
			t.Cleanup(srv.Close)

			var out struct{}
			_, err := testClient(srv.URL).GetJSON(context.Background(), "/pluginManager", &out, nil)
			require.Error(t, err)
			assert.Equal(t, tc.kind, llx.KindOf(err))
			assert.Equal(t, tc.status == http.StatusNotFound, IsNotFound(err))

			var apiErr *APIError
			require.True(t, errors.As(err, &apiErr))
			assert.Equal(t, tc.status, apiErr.StatusCode)
			assert.Equal(t, "/pluginManager", apiErr.Endpoint)

			var classified *llx.Error
			if errors.As(err, &classified) {
				// Only a rejected login fails every later call the same way.
				wantScope := llx.ErrorScope_ERROR_SCOPE_UNSPECIFIED
				if tc.status == http.StatusUnauthorized {
					wantScope = llx.ErrorScope_ERROR_SCOPE_ASSET
				}
				assert.Equal(t, wantScope, classified.Scope)
				if tc.status == http.StatusTooManyRequests {
					assert.Equal(t, 7*time.Second, classified.RetryAfter)
				}
			}
		})
	}
}

// Synthetic: a success that is not JSON, such as the login page of a proxy in
// front of the controller.
func TestClientReportsAnAnswerItCannotDecode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>sign in</html>"))
	}))
	t.Cleanup(srv.Close)

	var out struct{}
	_, err := testClient(srv.URL).GetJSON(context.Background(), "/", &out, nil)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

// Synthetic: a controller that does not answer at all.
func TestClientReportsAnUnreachableController(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	base := srv.URL
	srv.Close()

	var out struct{}
	_, err := testClient(base).GetJSON(context.Background(), "/", &out, nil)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(err))
}

// Synthetic: a certificate the client cannot verify is refused, and is not
// reported as an unreachable controller. Only the insecure option accepts it.
func TestClientVerifiesTheCertificateUnlessInsecure(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)

	var out struct{}
	_, err := testClient(srv.URL).GetJSON(context.Background(), "/", &out, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "certificate")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))

	insecure := NewClient(ClientOptions{BaseURL: srv.URL, User: "u", Token: "t", Insecure: true})
	_, err = insecure.GetJSON(context.Background(), "/", &out, nil)
	require.NoError(t, err)
}

// Synthetic: the standard client bounds a request, so a controller that
// accepts the connection and never answers cannot hold a scan forever.
func TestClientHasARequestTimeout(t *testing.T) {
	assert.Positive(t, testClient("http://jenkins.example.com").http.Timeout)
}

// Synthetic: a permission is named on a refusal and on nothing else.
func TestWithPermissions(t *testing.T) {
	refused := WithPermissions(llx.Forbidden(&APIError{StatusCode: 403, Endpoint: "/pluginManager"}), "Overall/SystemRead")
	var classified *llx.Error
	require.True(t, errors.As(refused, &classified))
	assert.Equal(t, []string{"Overall/SystemRead"}, classified.Permissions)

	missing := WithPermissions(llx.NotFound(&APIError{StatusCode: 404, Endpoint: "/x"}), "Overall/SystemRead")
	require.True(t, errors.As(missing, &classified))
	assert.Empty(t, classified.Permissions)

	plain := errors.New("plain")
	assert.Same(t, plain, WithPermissions(plain, "Overall/SystemRead"))
	assert.NoError(t, WithPermissions(nil, "Overall/SystemRead"))
}

// Synthetic: a controller that issues a crumb bound to a session cookie, as
// Jenkins 2.580.3 does (measured: a POST to the export without a crumb is 403
// "No valid crumb" on a controller with security disabled).
func TestClientExportConfigurationSendsTheCrumbInItsSession(t *testing.T) {
	var gotMethod, gotCrumb, gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/crumbIssuer/api/json":
			http.SetCookie(w, &http.Cookie{Name: "JSESSIONID.x", Value: "s1", Path: "/"})
			_, _ = w.Write([]byte(`{"crumb":"c1","crumbRequestField":"Jenkins-Crumb"}`))
		case "/manage/configuration-as-code/export":
			gotMethod = r.Method
			gotCrumb = r.Header.Get("Jenkins-Crumb")
			if c, err := r.Cookie("JSESSIONID.x"); err == nil {
				gotCookie = c.Value
			}
			_, _ = w.Write([]byte("jenkins:\n  systemMessage: x\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	body, err := testClient(srv.URL).ExportConfiguration(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "jenkins:\n  systemMessage: x\n", string(body))
	assert.Equal(t, http.MethodPost, gotMethod)
	assert.Equal(t, "c1", gotCrumb)
	assert.Equal(t, "s1", gotCookie)
}

// Synthetic: CSRF protection disabled (no crumb issuer, 404), and the export
// missing because the Configuration as Code plugin is not installed (404,
// measured on a stock 2.580.3 controller).
func TestClientExportConfigurationWithoutCrumbIssuer(t *testing.T) {
	var exported bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/manage/configuration-as-code/export" && r.Header.Get("Jenkins-Crumb") == "" {
			exported = true
			_, _ = w.Write([]byte("jenkins: {}\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)

	_, err := testClient(srv.URL).ExportConfiguration(context.Background())
	require.NoError(t, err)
	assert.True(t, exported)

	missing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(missing.Close)
	_, err = testClient(missing.URL).ExportConfiguration(context.Background())
	assert.True(t, IsNotFound(err))
}

// The answers a request without credentials gets. Measured on 2.580.3: 403
// from a controller where anonymous lacks Overall/Read, 200 with the root
// object where it has it or security is off. Synthetic: the redirects of a
// login-page realm and of a moved controller, a proxy's HTML login page, and a server error.
func TestClientAnonymousReadAllowed(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		allowed bool
		kind    llx.ErrorKind
	}{
		{"read", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"_class":"hudson.model.Hudson","useSecurity":true}`))
		}, true, 0},
		{"forbidden", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }, false, 0},
		{"redirect to login", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/login" {
				_, _ = w.Write([]byte(`{"_class":"looks.like.jenkins"}`))
				return
			}
			http.Redirect(w, r, "/login", http.StatusFound)
		}, false, 0},
		{"redirect that keeps the API path", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/ci/api/json" {
				_, _ = w.Write([]byte(`{"_class":"hudson.model.Hudson"}`))
				return
			}
			http.Redirect(w, r, "/ci/api/json?"+r.URL.RawQuery, http.StatusMovedPermanently)
		}, true, 0},
		{"redirect to a refusing address", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/ci/api/json" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			http.Redirect(w, r, "/ci/api/json", http.StatusMovedPermanently)
		}, false, 0},
		{"proxy login page", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`<html>sign in</html>`))
		}, false, 0},
		{"server error", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }, false, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var sawAuth bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, _, ok := r.BasicAuth(); ok {
					sawAuth = true
				}
				tc.handler(w, r)
			}))
			t.Cleanup(srv.Close)

			allowed, err := testClient(srv.URL).AnonymousReadAllowed(context.Background())
			assert.False(t, sawAuth, "the probe must not send credentials")
			if tc.kind != 0 {
				require.Error(t, err)
				assert.Equal(t, tc.kind, llx.KindOf(err))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.allowed, allowed)
		})
	}
}
