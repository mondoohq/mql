// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// fakeSite answers like WordPress 7.2. The bodies are cut down from what a
// WordPress 7.2 site with PHP 8.3 answered, to the keys the provider reads.
type fakeSite struct {
	multisite        bool
	registration     bool
	xmlrpcDisabled   bool
	xmlrpcBlocked    bool
	xmlrpcStatus     int // a status other than WordPress's own, with no fault
	apppwAvailable   bool
	prettyPermalinks bool
	poweredBy        string
	// poweredByAPI sends X-Powered-By on the REST answers only, as a site
	// whose home page comes from a page cache does.
	poweredByAPI   bool
	adminOnPage2   bool
	linkTo         string // a REST root on another server, advertised instead of the site's
	user, password string
}

func (f *fakeSite) authed(r *http.Request) bool {
	u, p, ok := r.BasicAuth()
	return ok && u == f.user && p == f.password
}

// serve starts the fake site and returns its address.
func (f *fakeSite) serve(t *testing.T) string {
	mux := http.NewServeMux()
	var base string
	rest := func(route string, h http.HandlerFunc) {
		mux.HandleFunc("/wp-json"+route, h)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && r.URL.Query().Has("rest_route") {
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/wp-json" + r.URL.Query().Get("rest_route")
			mux.ServeHTTP(w, r2)
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("feed") == "rss2" {
			_, _ = io.WriteString(w, `<rss><channel><generator>https://wordpress.org/?v=7.2</generator></channel></rss>`)
			return
		}
		if f.poweredBy != "" && !f.poweredByAPI {
			w.Header().Set("X-Powered-By", f.poweredBy)
		}
		if f.linkTo != "" {
			w.Header().Add("Link", fmt.Sprintf(`<%s/wp-json/>; rel="https://api.w.org/"`, f.linkTo))
		} else if f.prettyPermalinks {
			w.Header().Add("Link", fmt.Sprintf(`<%s/wp-json/>; rel="https://api.w.org/"`, base))
		} else {
			w.Header().Add("Link", fmt.Sprintf(`<%s/?rest_route=/>; rel="https://api.w.org/"`, base))
		}
		_, _ = io.WriteString(w, `<html><head><title>wp</title></head><body></body></html>`)
	})
	rest("/", func(w http.ResponseWriter, r *http.Request) {
		if f.poweredBy != "" {
			w.Header().Set("X-Powered-By", f.poweredBy)
		}
		auth := `{}`
		if f.apppwAvailable {
			auth = `{"application-passwords":{"endpoints":{"authorization":"` + base + `/wp-admin/authorize-application.php"}}}`
		}
		fmt.Fprintf(w, `{"name":"wp","url":"%s","home":"%s","namespaces":["oembed/1.0","wp/v2","wp-site-health/v1","wp-abilities/v1"],"authentication":%s}`, base, base, auth)
	})
	needAuth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !f.authed(r) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"code":"rest_not_logged_in","message":"You are not currently logged in.","data":{"status":401}}`)
				return
			}
			h(w, r)
		}
	}
	rest("/wp-abilities/v1/abilities/core/get-site-info/run", needAuth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"name":"wp","url":"%s","wpurl":"%s","charset":"UTF-8","language":"en-US","version":"7.2"}`, base, base)
	}))
	rest("/wp-abilities/v1/abilities/core/get-environment-info/run", needAuth(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"environment":"production","php_version":"8.3.38","db_server_info":"12.3.4-MariaDB-ubu2404","wp_version":"7.2"}`)
	}))
	rest("/wp/v2/plugins", needAuth(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `[{"plugin":"advanced-custom-fields/acf","status":"inactive","name":"Advanced Custom Fields","version":"6.1.5","network_only":false},`+
			`{"plugin":"hello","status":"inactive","name":"Hello Dolly","version":"1.7.2","network_only":false},`+
			`{"plugin":"akismet/akismet","status":"active","name":"Akismet","version":"5.3","network_only":false},`+
			`{"plugin":"network-tool/tool","status":"network-active","name":"Network Tool","version":"1.0","network_only":true}]`)
	}))
	rest("/wp/v2/themes", needAuth(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `[{"stylesheet":"ipsum-child","template":"ipsum","status":"active","name":{"raw":"Ipsum Child","rendered":"Ipsum Child"},"version":"1.0"},`+
			`{"stylesheet":"ipsum","template":"ipsum","status":"inactive","name":{"raw":"Ipsum","rendered":"Ipsum"},"version":"1.0"},`+
			`{"stylesheet":"twentytwentyfive","template":"twentytwentyfive","status":"inactive","name":{"raw":"Twenty Twenty-Five","rendered":"Twenty Twenty-Five"},"version":"1.4"},`+
			`{"stylesheet":"twentyeleven","template":"twentyeleven","status":"inactive","name":{"raw":"Twenty Eleven","rendered":"Twenty Eleven"},"version":"5.0"}]`)
	}))
	rest("/wp/v2/users", needAuth(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("context") != "edit" {
			t.Errorf("users read without context=edit: %s", r.URL)
		}
		if q.Get("roles") == "administrator" {
			w.Header().Set("X-WP-Total", "2")
			_, _ = io.WriteString(w, `[{"id":1,"username":"admin"}]`)
			return
		}
		if q.Get("search") == "admin" && q.Get("search_columns") == "username" {
			if f.adminOnPage2 {
				w.Header().Set("X-WP-TotalPages", "2")
				if q.Get("page") == "2" {
					_, _ = io.WriteString(w, `[{"id":1,"username":"admin"}]`)
				} else {
					_, _ = io.WriteString(w, `[{"id":4,"username":"admin2"},{"id":5,"username":"sysadmin"}]`)
				}
				return
			}
			w.Header().Set("X-WP-TotalPages", "1")
			_, _ = io.WriteString(w, `[{"id":1,"username":"Admin"},{"id":4,"username":"admin2"}]`)
			return
		}
		t.Errorf("unexpected users query: %s", r.URL)
	}))
	mux.HandleFunc("/wp-login.php", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case f.multisite:
			http.Redirect(w, r, base+"/wp-signup.php", http.StatusFound)
		case !f.registration:
			http.Redirect(w, r, base+"/wp-login.php?registration=disabled", http.StatusFound)
		default:
			_, _ = io.WriteString(w, `<form name="registerform" id="registerform" action="" method="post">`)
		}
	})
	mux.HandleFunc("/xmlrpc.php", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), "<string>"+f.user+"</string>") {
			t.Errorf("xmlrpc sign-in without the user: %s", body)
		}
		w.Header().Set("Content-Type", "text/xml; charset=UTF-8")
		if f.xmlrpcStatus != 0 {
			w.WriteHeader(f.xmlrpcStatus)
			_, _ = io.WriteString(w, "<html>refused</html>")
			return
		}
		if !strings.Contains(string(body), "<string>"+f.password+"</string>") {
			// login() answers fault 403, and error() sets HTTP 403 to match.
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><methodResponse><fault><value><struct>
  <member><name>faultCode</name><value><int>403</int></value></member>
  <member><name>faultString</name><value><string>Incorrect username or password.</string></value></member>
</struct></value></fault></methodResponse>`)
			return
		}
		if f.xmlrpcBlocked {
			// A web server rule that refuses the endpoint: 405, and no fault.
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = io.WriteString(w, "<html>Method Not Allowed</html>")
			return
		}
		if f.xmlrpcDisabled {
			// WordPress sets the HTTP status to the fault code when the
			// xmlrpc_enabled filter turns XML-RPC off
			// (wp_xmlrpc_server::error calls status_header( $error->code )).
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><methodResponse><fault><value><struct>
  <member><name>faultCode</name><value><int>405</int></value></member>
  <member><name>faultString</name><value><string>XML-RPC services are disabled on this site.</string></value></member>
</struct></value></fault></methodResponse>`)
			return
		}
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><methodResponse><params><param><value><array><data></data></array></value></param></params></methodResponse>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	base = srv.URL
	return srv.URL
}

// connect connects to the fake site, signing in when a user is given.
func connect(t *testing.T, f *fakeSite, user, password string) *WordpressConnection {
	t.Helper()
	t.Setenv(EnvUser, "")
	t.Setenv(EnvApplicationPassword, "")
	conf := &inventory.Config{Type: "wordpress", Options: map[string]string{OptionURL: f.serve(t)}}
	if user != "" {
		conf.Credentials = []*vault.Credential{{Type: vault.CredentialType_password, User: user, Secret: []byte(password)}}
	}
	conn, err := NewWordpressConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	return conn
}

func value(t *testing.T, conn *WordpressConnection, field string) any {
	t.Helper()
	f, ok := conn.Fields()[field]
	require.True(t, ok, "wordpress.%s has no value", field)
	require.NoError(t, f.Err, "wordpress.%s", field)
	return f.Value
}

func fieldErr(t *testing.T, conn *WordpressConnection, field string) error {
	t.Helper()
	f, ok := conn.Fields()[field]
	require.True(t, ok, "wordpress.%s has no value", field)
	require.Error(t, f.Err, "wordpress.%s should have no value, has %v", field, f.Value)
	return f.Err
}

// listed returns the value of one field of every entry of a list.
func listed(t *testing.T, conn *WordpressConnection, resource, field string) []any {
	t.Helper()
	items, err := conn.List(resource)
	require.NoError(t, err, resource)
	out := make([]any, 0, len(items))
	for _, item := range items {
		f, ok := item[field]
		require.True(t, ok, "%s.%s is missing", resource, field)
		if f.Err != nil {
			out = append(out, f.Err)
			continue
		}
		out = append(out, f.Value)
	}
	return out
}

func TestLiveSiteAsAdministrator(t *testing.T) {
	f := &fakeSite{
		prettyPermalinks: true, apppwAvailable: true,
		poweredBy: "PHP/8.3.38", user: "alice", password: "abcd efgh ijkl mnop qrst uvwx",
	}
	conn := connect(t, f, f.user, f.password)

	assert.Equal(t, "7.2", value(t, conn, "version"))
	assert.Equal(t, false, value(t, conn, "multisite"))
	assert.Equal(t, "production", value(t, conn, "environmentType"))
	assert.Equal(t, false, value(t, conn, "registrationEnabled"))
	assert.Equal(t, true, value(t, conn, "xmlrpcEnabled"))
	assert.Equal(t, true, value(t, conn, "applicationPasswordsEnabled"))
	// The REST API names a plugin by its file without .php.
	assert.Equal(t, []any{"advanced-custom-fields/acf.php", "hello.php", "akismet/akismet.php", "network-tool/tool.php"},
		listed(t, conn, resourcePlugin, "file"))
	assert.Equal(t, []any{"6.1.5", "1.7.2", "5.3", "1.0"}, listed(t, conn, resourcePlugin, "version"))
	assert.Equal(t, []any{"Advanced Custom Fields", "Hello Dolly", "Akismet", "Network Tool"}, listed(t, conn, resourcePlugin, "name"))
	assert.Equal(t, []any{false, false, true, true}, listed(t, conn, resourcePlugin, "active"))
	assert.Equal(t, []any{false, false, false, true}, listed(t, conn, resourcePlugin, "networkActive"))
	for _, v := range listed(t, conn, resourcePlugin, "autoUpdateEnabled") {
		assert.ErrorIs(t, v.(error), ErrNotServed)
	}
	assert.Equal(t, []any{"ipsum-child", "ipsum", "twentytwentyfive", "twentyeleven"}, listed(t, conn, resourceTheme, "stylesheet"))
	assert.Equal(t, []any{"Ipsum Child", "Ipsum", "Twenty Twenty-Five", "Twenty Eleven"}, listed(t, conn, resourceTheme, "name"))
	assert.Equal(t, []any{true, false, false, false}, listed(t, conn, resourceTheme, "active"))
	// ipsum is the parent of the active child theme.
	assert.Equal(t, []any{false, true, false, false}, listed(t, conn, resourceTheme, "parentOfActive"))
	for _, v := range listed(t, conn, resourceTheme, "autoUpdateEnabled") {
		assert.ErrorIs(t, v.(error), ErrNotServed)
	}
	assert.Equal(t, "8.3.38", value(t, conn, "phpVersion"))
	assert.Equal(t, true, value(t, conn, "phpExposePhpEnabled"))
	assert.Equal(t, int64(2), value(t, conn, "administratorCount"))
	// Logins compare without case, like the WordPress database.
	assert.Equal(t, true, value(t, conn, "adminLoginExists"))

	for _, field := range []string{"debugEnabled", "debugDisplayEnabled", "fileEditorEnabled", "authKeysSet", "tablePrefix", "forceSslAdminEnabled"} {
		assert.ErrorIs(t, fieldErr(t, conn, field), ErrNotServed)
	}
	assert.ErrorIs(t, fieldErr(t, conn, "defaultRole"), ErrNotServed)
	assert.ErrorIs(t, fieldErr(t, conn, "phpDisplayErrorsEnabled"), ErrNotServed)
	assert.ErrorIs(t, fieldErr(t, conn, "phpAllowUrlIncludeEnabled"), ErrNotServed)

	// Every field has a value or a reason.
	for _, name := range fieldNames[resourceWordpress] {
		_, ok := conn.Fields()[name]
		assert.True(t, ok, "wordpress.%s is missing", name)
	}
	for _, resource := range []string{resourcePlugin, resourceTheme} {
		items, err := conn.List(resource)
		require.NoError(t, err)
		for _, item := range items {
			for _, name := range fieldNames[resource] {
				_, ok := item[name]
				assert.True(t, ok, "%s.%s is missing", resource, name)
			}
		}
	}
}

func TestLiveSiteAnonymous(t *testing.T) {
	f := &fakeSite{registration: true, user: "alice", password: "x"}
	conn := connect(t, f, "", "")

	// The site URL, version and the visitor probes need no sign-in. The REST
	// root comes from the Link header, here the ?rest_route= form.
	assert.Equal(t, conn.Site().String(), value(t, conn, "url"))
	assert.Equal(t, "7.2", value(t, conn, "version"))
	assert.Equal(t, true, value(t, conn, "registrationEnabled"))
	assert.Equal(t, false, value(t, conn, "applicationPasswordsEnabled"))
	assert.Equal(t, false, value(t, conn, "phpExposePhpEnabled"))

	for _, field := range []string{"environmentType", "xmlrpcEnabled", "phpVersion", "administratorCount", "adminLoginExists"} {
		assert.ErrorIs(t, fieldErr(t, conn, field), ErrNeedsCredentials, field)
	}
	for _, resource := range []string{resourcePlugin, resourceTheme} {
		_, err := conn.List(resource)
		assert.ErrorIs(t, err, ErrNeedsCredentials, resource)
	}
}

func TestLiveSiteRefusedPassword(t *testing.T) {
	f := &fakeSite{prettyPermalinks: true, user: "alice", password: "right"}
	conn := connect(t, f, "alice", "wrong")
	_, err := conn.List(resourcePlugin)
	assert.ErrorContains(t, err, "HTTP 401")
}

func TestLiveSiteMultisiteAndXMLRPCOff(t *testing.T) {
	f := &fakeSite{prettyPermalinks: true, multisite: true, xmlrpcDisabled: true, user: "alice", password: "pw"}
	conn := connect(t, f, f.user, f.password)

	assert.Equal(t, true, value(t, conn, "multisite"))
	assert.Equal(t, false, value(t, conn, "xmlrpcEnabled"))
	// A network's registration and its super admins are not in the API.
	assert.ErrorIs(t, fieldErr(t, conn, "registrationEnabled"), errMultisite)
	assert.Contains(t, fieldErr(t, conn, "administratorCount").Error(), "super admins")
}

// Synthetic: a web server rule that refuses xmlrpc.php answers 405 without
// WordPress's fault, which says nothing about whether WordPress accepts
// XML-RPC logins.
func TestLiveSiteXMLRPCBlockedByTheWebServer(t *testing.T) {
	f := &fakeSite{prettyPermalinks: true, xmlrpcBlocked: true, user: "alice", password: "pw"}
	conn := connect(t, f, f.user, f.password)

	assert.Contains(t, fieldErr(t, conn, "xmlrpcEnabled").Error(), "HTTP 405")
}

func TestNotWordPress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "<html>hello</html>")
	}))
	t.Cleanup(srv.Close)
	conn, err := NewWordpressConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{OptionURL: srv.URL}})
	require.NoError(t, err)
	assert.Contains(t, fieldErr(t, conn, "version").Error(), "no WordPress REST API")
}

func TestParseSiteURL(t *testing.T) {
	u, err := ParseSiteURL("www.example.com/blog/")
	require.NoError(t, err)
	assert.Equal(t, "https://www.example.com/blog", u.String())
	_, err = ParseSiteURL("ftp://example.com")
	assert.Error(t, err)
}

func TestCredentialsComeInPairs(t *testing.T) {
	t.Setenv(EnvUser, "alice")
	t.Setenv(EnvApplicationPassword, "")
	_, err := NewWordpressConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{OptionURL: "https://example.com"}})
	assert.ErrorContains(t, err, "both")
}

func TestCredentialsStayOnTheSite(t *testing.T) {
	var leaked bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); ok {
			leaked = true
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(other.Close)

	// The home page names a REST root on another server. The provider keeps
	// to the site's own /wp-json/.
	f := &fakeSite{prettyPermalinks: true, linkTo: other.URL, user: "alice", password: "pw"}
	conn := connect(t, f, f.user, f.password)
	assert.Len(t, listed(t, conn, resourcePlugin, "file"), 4)
	assert.False(t, leaked, "the credentials reached the other server")
}

func TestSiteThatMovedToAnotherHost(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(target.Close)
	moved := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/", http.StatusMovedPermanently)
	}))
	t.Cleanup(moved.Close)

	t.Setenv(EnvUser, "")
	t.Setenv(EnvApplicationPassword, "")
	conn, err := NewWordpressConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{OptionURL: moved.URL}})
	require.NoError(t, err)
	err = fieldErr(t, conn, "version")
	assert.ErrorIs(t, err, errMoved)
	assert.Contains(t, err.Error(), target.URL)
}

func TestSameSite(t *testing.T) {
	site, err := ParseSiteURL("https://www.example.com")
	require.NoError(t, err)
	conn := &WordpressConnection{site: site}
	for raw, want := range map[string]bool{
		"https://www.example.com/wp-json/":      true,
		"https://WWW.EXAMPLE.COM/wp-json/":      true,
		"https://www.example.com:443/wp-json/":  true,
		"http://www.example.com/wp-json/":       false, // never downgrade
		"https://example.com/wp-json/":          false,
		"https://www.example.com.evil/wp-json/": false,
		"https://www.example.com:8443/":         false,
		"ftp://www.example.com/":                false,
	} {
		u, err := url.Parse(raw)
		require.NoError(t, err)
		assert.Equal(t, want, conn.sameSite(u), raw)
	}
}

func TestPHPVersionWithoutAnySource(t *testing.T) {
	home := &response{header: http.Header{}}
	// The ability answered, but without php_version, and the header is off.
	f := (&WordpressConnection{}).phpVersion(home, home, map[string]any{"environment": "production"}, nil)
	assert.Nil(t, f.Value)
	assert.ErrorContains(t, f.Err, "PHP version")
}

func TestExposePhpBehindAPageCache(t *testing.T) {
	// Synthetic: the cached home page has no X-Powered-By; the REST index,
	// which PHP renders, still has it.
	f := &fakeSite{prettyPermalinks: true, poweredBy: "PHP/8.3.38", poweredByAPI: true}
	conn := connect(t, f, "", "")
	assert.Equal(t, true, value(t, conn, "phpExposePhpEnabled"))
	assert.Equal(t, "8.3.38", value(t, conn, "phpVersion"))
}

func TestAdminLoginOnALaterPage(t *testing.T) {
	// Synthetic: the search for admin matches more logins than one page
	// holds, and admin is on the second page.
	f := &fakeSite{prettyPermalinks: true, adminOnPage2: true, user: "alice", password: "pw"}
	conn := connect(t, f, f.user, f.password)
	assert.Equal(t, true, value(t, conn, "adminLoginExists"))
}

func TestNoApplicationPasswordOverHTTP(t *testing.T) {
	t.Setenv(EnvUser, "")
	t.Setenv(EnvApplicationPassword, "")
	creds := []*vault.Credential{{Type: vault.CredentialType_password, User: "alice", Secret: []byte("pw")}}
	_, err := NewWordpressConnection(1, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{OptionURL: "http://www.example.com"}, Credentials: creds,
	})
	assert.ErrorContains(t, err, "https")
	// A site on this machine is fine, as WordPress allows it there too.
	for _, local := range []string{"http://localhost:8888", "http://127.0.0.1:8080", "http://[::1]/"} {
		_, err := NewWordpressConnection(1, &inventory.Asset{}, &inventory.Config{
			Options: map[string]string{OptionURL: local}, Credentials: creds,
		})
		assert.NoError(t, err, local)
	}
	// Without a password, any visitor may read an http site.
	_, err = NewWordpressConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{OptionURL: "http://www.example.com"}})
	assert.NoError(t, err)
}

func TestLinkTargets(t *testing.T) {
	// Measured: the Link headers of the sample page of a WordPress 7.2 site
	// with pretty permalinks, PHP 8.3.38, on localhost:8888.
	header := []string{
		`<http://localhost:8888/wp-json/>; rel="https://api.w.org/"`,
		`<http://localhost:8888/wp-json/wp/v2/pages/2>; rel="alternate"; title="JSON"; type="application/json"`,
		`<http://localhost:8888/?p=2>; rel=shortlink`,
	}
	assert.Equal(t, []string{"http://localhost:8888/wp-json/"}, linkTargets(header, restRel))
	// Synthetic: both links in one header value, and a relation list.
	assert.Equal(t, []string{"/?rest_route=/"}, linkTargets([]string{`</p/2>; rel=alternate, </?rest_route=/>; rel="shortlink https://api.w.org/"`}, restRel))
	assert.Empty(t, linkTargets([]string{`https://www.example.com/wp-json/; rel="https://api.w.org/"`}, restRel))
}

func TestFeedVersion(t *testing.T) {
	// Measured: the generator element of the ?feed=rss2 feed of the same site.
	v, ok := feedVersion([]byte(`<channel><generator>https://wordpress.org/?v=7.2</generator></channel>`))
	assert.True(t, ok)
	assert.Equal(t, "7.2", v)
	// Synthetic: a generator that is not WordPress, a look-alike host, none.
	for _, feed := range []string{
		`<generator>https://example.org/?v=1.0</generator>`,
		`<generator>https://wordpress.org.example.com/?v=7.2</generator>`,
		`<generator>https://wordpress.org/?v=</generator>`,
		`<channel></channel>`,
	} {
		_, ok := feedVersion([]byte(feed))
		assert.False(t, ok, feed)
	}
}
