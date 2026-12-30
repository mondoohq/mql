// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

const (
	unspecified     = llx.ErrorKind_ERROR_KIND_UNSPECIFIED
	unauthenticated = llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED
	forbidden       = llx.ErrorKind_ERROR_KIND_FORBIDDEN
	notFound        = llx.ErrorKind_ERROR_KIND_NOT_FOUND
	notApplicable   = llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE
	tooManyRequests = llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS
	unavailable     = llx.ErrorKind_ERROR_KIND_UNAVAILABLE
	malformedData   = llx.ErrorKind_ERROR_KIND_MALFORMED_DATA
)

// Synthetic: what the API leaves out is not applicable to a scan over the API,
// in the fields and in the plugin and theme lists.
func TestKindOfWhatTheAPIDoesNotServe(t *testing.T) {
	f := &fakeSite{prettyPermalinks: true, apppwAvailable: true, user: "alice", password: "pw"}
	conn := connect(t, f, f.user, f.password)
	for _, field := range []string{
		"debugEnabled", "fileEditorEnabled", "tablePrefix", "coreAutoUpdate", "defaultRole",
		"phpDisplayErrorsEnabled", "phpAllowUrlIncludeEnabled",
	} {
		err := fieldErr(t, conn, field)
		assert.Equal(t, notApplicable, llx.KindOf(err), field)
		assert.ErrorIs(t, err, ErrNotServed, field)
	}
	for _, resource := range []string{resourcePlugin, resourceTheme} {
		for _, v := range listed(t, conn, resource, "autoUpdateEnabled") {
			assert.Equal(t, notApplicable, llx.KindOf(v.(error)), resource)
		}
	}
}

// Synthetic: without credentials the fields only an administrator reads say
// that credentials are missing; credentials the site refuses are refused for
// the whole asset.
func TestKindOfMissingAndRefusedCredentials(t *testing.T) {
	anon := connect(t, &fakeSite{user: "alice", password: "x"}, "", "")
	assert.Equal(t, unauthenticated, llx.KindOf(fieldErr(t, anon, "administratorCount")))
	_, err := anon.List(resourcePlugin)
	assert.Equal(t, unauthenticated, llx.KindOf(err))

	refused := connect(t, &fakeSite{prettyPermalinks: true, user: "alice", password: "right"}, "alice", "wrong")
	_, err = refused.List(resourcePlugin)
	detail := llx.ErrorDetailOf(err)
	require.NotNil(t, detail)
	assert.Equal(t, unauthenticated, detail.Kind)
	assert.Equal(t, llx.ErrorScope_ERROR_SCOPE_ASSET, detail.Scope)
	assert.ErrorContains(t, err, "HTTP 401")
}

// Synthetic: what the XML-RPC sign-in fails with. A wrong password is fault
// 403; a status a web server sends without a fault is classified by the
// status, and a 405 from the web server makes no claim.
func TestKindOfAnXMLRPCSignIn(t *testing.T) {
	refused := connect(t, &fakeSite{prettyPermalinks: true, user: "alice", password: "right"}, "alice", "wrong")
	err := fieldErr(t, refused, "xmlrpcEnabled")
	assert.Equal(t, unauthenticated, llx.KindOf(err))
	assert.ErrorContains(t, err, "fault 403")

	for status, kind := range map[int]llx.ErrorKind{
		http.StatusForbidden:           forbidden,
		http.StatusNotFound:            notFound,
		http.StatusServiceUnavailable:  unavailable,
		http.StatusInternalServerError: unspecified,
	} {
		f := &fakeSite{prettyPermalinks: true, xmlrpcStatus: status, user: "alice", password: "pw"}
		assert.Equal(t, kind, llx.KindOf(fieldErr(t, connect(t, f, f.user, f.password), "xmlrpcEnabled")), status)
	}

	f := &fakeSite{prettyPermalinks: true, xmlrpcBlocked: true, user: "alice", password: "pw"}
	assert.Equal(t, unspecified, llx.KindOf(fieldErr(t, connect(t, f, f.user, f.password), "xmlrpcEnabled")))
}

// Synthetic: a network's own settings are not applicable to a site scan.
func TestKindOfMultisiteSettings(t *testing.T) {
	f := &fakeSite{prettyPermalinks: true, multisite: true, user: "alice", password: "pw"}
	conn := connect(t, f, f.user, f.password)
	assert.Equal(t, notApplicable, llx.KindOf(fieldErr(t, conn, "registrationEnabled")))
	assert.Equal(t, notApplicable, llx.KindOf(fieldErr(t, conn, "administratorCount")))
}

// Synthetic: an address that answers, but not as WordPress, is malformed data.
func TestKindOfNotWordPress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>hello</html>"))
	}))
	t.Cleanup(srv.Close)
	conn, err := NewWordpressConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{OptionURL: srv.URL}})
	require.NoError(t, err)
	assert.Equal(t, malformedData, llx.KindOf(fieldErr(t, conn, "version")))
}

// Synthetic: a site that refuses the connection is unavailable, for every
// field and list.
func TestKindOfASiteThatIsDown(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.URL
	srv.Close()
	conn, err := NewWordpressConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{OptionURL: addr}})
	require.NoError(t, err)

	detail := llx.ErrorDetailOf(fieldErr(t, conn, "version"))
	require.NotNil(t, detail)
	assert.Equal(t, unavailable, detail.Kind)
	assert.Equal(t, llx.ErrorScope_ERROR_SCOPE_ASSET, detail.Scope)
	_, err = conn.List(resourceTheme)
	assert.Equal(t, unavailable, llx.KindOf(err))
}

// Synthetic: the kind of each answer a REST route can fail with.
func TestKindOfAnAPIError(t *testing.T) {
	answer := func(status int, body string, header http.Header) *response {
		if header == nil {
			header = http.Header{}
		}
		return &response{status: status, header: header, body: []byte(body), url: &url.URL{}}
	}
	for _, tc := range []struct {
		name string
		res  *response
		want llx.ErrorKind
	}{
		{"401", answer(401, `{"code":"rest_not_logged_in"}`, nil), unauthenticated},
		{"403 not an administrator", answer(403, `{"code":"rest_cannot_view_plugins"}`, nil), forbidden},
		// WordPress before 6.9 has no Abilities API.
		{"404 no route", answer(404, `{"code":"rest_no_route","message":"No route was found matching the URL and request method."}`, nil), notApplicable},
		{"404 other", answer(404, `{"code":"rest_user_invalid_id"}`, nil), notFound},
		{"429", answer(429, ``, http.Header{"Retry-After": {"30"}}), tooManyRequests},
		{"503", answer(503, ``, nil), unavailable},
		{"500", answer(500, `{"code":"internal_server_error"}`, nil), unspecified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, llx.KindOf(apiError("the plugins", tc.res)))
		})
	}
	detail := llx.ErrorDetailOf(apiError("the plugins", answer(429, ``, http.Header{"Retry-After": {"30"}})))
	require.NotNil(t, detail)
	assert.Equal(t, int64(30*time.Second/time.Millisecond), detail.RetryAfterMs)
}

// Synthetic: a name that does not resolve is unavailable; a timeout gives the
// user nothing to act on and stays unclassified.
func TestKindOfNoAnswer(t *testing.T) {
	assert.Equal(t, unavailable, llx.KindOf(unreachable(&url.Error{Op: "Get", URL: "https://wp.example", Err: &net.DNSError{Err: "no such host", Name: "wp.example", IsNotFound: true}})))
	assert.Equal(t, unspecified, llx.KindOf(unreachable(&url.Error{Op: "Get", URL: "https://wp.example", Err: os.ErrDeadlineExceeded})))
}

// unreadableFS refuses to open one file, as a wp-config.php owned by the web
// server's user and readable by nobody else is refused to another user.
type unreadableFS struct {
	afero.Fs
	file string
}

func (u unreadableFS) Open(name string) (afero.File, error) {
	if name == u.file {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return u.Fs.Open(name)
}

// Synthetic: on the host, a missing file is not found and one the scan may not
// read is forbidden, never "missing". A value only PHP can evaluate stays
// unclassified: there is nothing the user can change to read it.
func TestKindOfHostFiles(t *testing.T) {
	values := func(fsys afero.Fs) map[string]error {
		_, errs := fieldValues(hostFields(fsys, "/var/www/html", ""))
		return errs
	}

	missing := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(missing, "/var/www/html/wp-settings.php", []byte("<?php\n"), 0o644))
	errs := values(missing)
	assert.Equal(t, notFound, llx.KindOf(errs["debugEnabled"]))
	assert.Equal(t, notFound, llx.KindOf(errs["phpAllowUrlIncludeEnabled"]))

	locked := unreadableFS{Fs: hostFS(t, readTestdata(t, "wp-cli.php"), officialErrorLogging), file: "/var/www/html/wp-config.php"}
	errs = values(locked)
	assert.Equal(t, forbidden, llx.KindOf(errs["tablePrefix"]))
	assert.ErrorContains(t, errs["tablePrefix"], "/var/www/html/wp-config.php")

	fromCode := hostFS(t, "<?php\ndefine( 'WP_DEBUG', getenv( 'WP_DEBUG' ) );\n", officialErrorLogging)
	errs = values(fromCode)
	require.Error(t, errs["debugEnabled"])
	assert.Equal(t, unspecified, llx.KindOf(errs["debugEnabled"]))
}
