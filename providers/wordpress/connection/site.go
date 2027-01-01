// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Field is the live value of one resource field, or why it has none.
type Field struct {
	Value any // bool, string or int64
	Err   error
}

var (
	// ErrNotServed is the value of a field that WordPress keeps out of its
	// APIs, such as wp-config.php constants and php.ini settings. Only a
	// recording made inside the site carries it.
	ErrNotServed error = llx.NotApplicable(errors.New("WordPress does not serve this over its API; only a recording made inside the site has it"))
	// ErrNeedsCredentials is the value of a field that only a signed-in
	// administrator can read.
	ErrNeedsCredentials error = llx.Unauthenticated(errors.New("reading this needs a WordPress administrator and an application password (--user and --application-password)"))
	errMultisite        error = llx.NotApplicable(errors.New("on a multisite network this is a network setting, which the API does not serve"))
)

const maxBody = 8 << 20

// response is what one request to the site returned.
type response struct {
	status int
	header http.Header
	body   []byte
	url    *url.URL // where the answer came from, after redirects
}

// sameSite reports whether a request may go to u with the site's
// credentials: the host the user named, its port, and never plain http once
// the site is https. The credentials then reach nothing the site's pages or
// redirects name elsewhere.
func (c *WordpressConnection) sameSite(u *url.URL) bool {
	if !strings.EqualFold(u.Hostname(), c.site.Hostname()) {
		return false
	}
	if c.site.Scheme == "https" && u.Scheme != "https" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return effectivePort(u) == effectivePort(c.site) || (u.Port() == "" && c.site.Port() == "")
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "http" {
		return "80"
	}
	return "443"
}

func (c *WordpressConnection) do(method, target string, body io.Reader, contentType string, auth, follow bool) (*response, error) {
	for range 10 {
		// The target is the site the user names on the command line, or where
		// it redirects; sameSite keeps the credentials on the site.
		req, err := http.NewRequest(method, target, body)
		if err != nil {
			return nil, err
		}
		if auth && !c.sameSite(req.URL) {
			return nil, fmt.Errorf("refusing to send the credentials to %s, which is not the site %s", req.URL.Redacted(), c.site.Redacted())
		}
		req.Header.Set("User-Agent", "mql-wordpress")
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if auth {
			req.SetBasicAuth(c.user, c.secret)
		}
		resp, err := c.client.Do(req)
		if err != nil {
			return nil, unreachable(err)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		loc := resp.Header.Get("Location")
		if !follow || resp.StatusCode < 300 || resp.StatusCode >= 400 || loc == "" || method != http.MethodGet {
			return &response{status: resp.StatusCode, header: resp.Header, body: data, url: req.URL}, nil
		}
		next, err := req.URL.Parse(loc)
		if err != nil {
			return nil, err
		}
		// The check at the top of the loop keeps the credentials from following
		// a redirect away from the site.
		target = next.String()
	}
	return nil, errors.New("the site redirected too many times: " + target)
}

// apiError reads the error WordPress puts in the body of a failed request.
func apiError(what string, res *response) error {
	var wpErr struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(res.body, &wpErr)
	switch {
	case res.status == http.StatusUnauthorized:
		// Credentials the site refuses are refused for every other call too.
		return llx.Unauthenticated(fmt.Errorf("the site refused the user and application password when reading %s (HTTP 401 %s)", what, wpErr.Code),
			llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case res.status == http.StatusForbidden:
		return llx.Forbidden(fmt.Errorf("the user may not read %s (HTTP 403 %s); use an administrator", what, wpErr.Code))
	case res.status == http.StatusNotFound && wpErr.Code == "rest_no_route":
		// The site has no such route: an API newer than the site, such as
		// the Abilities API before WordPress 6.9, or one a plugin turned off.
		return llx.NotApplicable(fmt.Errorf("the site does not offer %s (HTTP 404 rest_no_route)", what))
	}
	var err error
	if wpErr.Code != "" {
		err = fmt.Errorf("reading %s failed: HTTP %d %s: %s", what, res.status, wpErr.Code, wpErr.Message)
	} else {
		err = fmt.Errorf("reading %s failed: HTTP %d", what, res.status)
	}
	return plugin.ClassifyHTTPStatus(err, res.status, res.header)
}

// restAPI addresses the site's REST API from the root its pages advertise.
// Sites without pretty permalinks advertise ?rest_route=/ instead of /wp-json/.
type restAPI struct {
	root *url.URL
}

func (a restAPI) url(route string, query url.Values) string {
	u := *a.root
	q := u.Query()
	if q.Has("rest_route") {
		q.Set("rest_route", "/"+strings.TrimPrefix(route, "/"))
	} else {
		u.Path = strings.TrimRight(u.Path, "/") + "/" + strings.TrimPrefix(route, "/")
		q = url.Values{}
	}
	for k, v := range query {
		q[k] = v
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// restRel is the link relation WordPress gives its REST API root.
const restRel = "https://api.w.org/"

// linkTargets returns the targets of the Link header values that carry the
// relation rel, as in `<https://example.com/wp-json/>; rel="https://api.w.org/"`.
func linkTargets(values []string, rel string) []string {
	var out []string
	for _, value := range values {
		for _, link := range strings.Split(value, ",") {
			parts := strings.Split(link, ";")
			target := strings.TrimSpace(parts[0])
			if len(target) < 2 || target[0] != '<' || target[len(target)-1] != '>' {
				continue
			}
			for _, param := range parts[1:] {
				k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
				if ok && strings.EqualFold(strings.TrimSpace(k), "rel") && slices.Contains(strings.Fields(strings.Trim(strings.TrimSpace(v), `"`)), rel) {
					out = append(out, target[1:len(target)-1])
				}
			}
		}
	}
	return out
}

// discoverAPI finds the REST root from the Link header of the home page. A
// root on another host or scheme is ignored: the credentials go only to the
// site.
func (c *WordpressConnection) discoverAPI(home *response) restAPI {
	for _, target := range linkTargets(home.header.Values("Link"), restRel) {
		if u, err := c.site.Parse(target); err == nil && c.sameSite(u) {
			return restAPI{root: u}
		}
	}
	root := *c.site
	root.Path += "/wp-json/"
	return restAPI{root: &root}
}

type restIndex struct {
	URL            string                     `json:"url"`
	Home           string                     `json:"home"`
	Namespaces     []string                   `json:"namespaces"`
	Authentication map[string]json.RawMessage `json:"authentication"`
}

// site gathers what one read of the site found, before it becomes fields.
type site struct {
	reachErr error
	home     *response
	api      restAPI
	index    *restIndex
	// indexRes is the answer of the REST index, which PHP always renders:
	// page caches serve the home page, not the API.
	indexRes *response
	indexErr error
}

// reading is what one read of the site found: the fields of the wordpress
// resource, and the plugin and theme lists.
type reading struct {
	fields map[string]Field
	lists  map[string]itemList
}

// itemList is the entries of a list resource, or why there are none.
type itemList struct {
	items []map[string]Field
	err   error
}

// collect reads the site and returns the value of every field.
func (c *WordpressConnection) collect() *reading {
	s := &site{}
	s.home, s.reachErr = c.do(http.MethodGet, c.site.String()+"/", nil, "", false, true)
	if s.reachErr == nil {
		s.reachErr = c.followHome(s.home.url)
	}
	if s.reachErr == nil {
		s.api = c.discoverAPI(s.home)
		s.index, s.indexRes, s.indexErr = c.readIndex(s.api)
	} else if !errors.Is(s.reachErr, errMoved) {
		s.reachErr = fmt.Errorf("cannot reach the site: %w", s.reachErr)
		if kind := llx.KindOf(s.reachErr); kind != llx.ErrorKind_ERROR_KIND_UNSPECIFIED {
			// Nothing on the site can be read without it.
			s.reachErr = llx.NewError(kind, s.reachErr, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
		}
	}

	out := &reading{fields: map[string]Field{}, lists: map[string]itemList{}}
	if s.reachErr != nil || s.indexErr != nil {
		err := s.reachErr
		if err == nil {
			err = s.indexErr
		}
		for _, f := range fieldNames[resourceWordpress] {
			out.fields[f] = Field{Err: err}
		}
		for _, name := range []string{resourcePlugin, resourceTheme} {
			out.lists[name] = itemList{err: err}
		}
		return out
	}

	siteInfo, siteInfoErr := c.runAbility(s.api, "core/get-site-info")
	envInfo, envInfoErr := c.runAbility(s.api, "core/get-environment-info")
	multisite, multisiteErr, register := c.registration()

	w := out.fields
	w["url"] = Field{Value: s.index.Home}
	w["siteUrl"] = Field{Value: s.index.URL}
	w["version"] = c.version(s.home, siteInfo, siteInfoErr)
	w["multisite"] = Field{Value: multisite, Err: multisiteErr}
	w["environmentType"] = stringField(envInfo, envInfoErr, "environment")

	// The constants of wp-config.php, the default role and the PHP ini
	// settings other than expose_php are in no API.
	for _, f := range []string{
		"debugEnabled", "debugDisplayEnabled", "debugLogEnabled", "scriptDebugEnabled",
		"fileEditorEnabled", "fileModsEnabled", "forceSslAdminEnabled", "authKeysSet",
		"tablePrefix", "coreAutoUpdate", "defaultRole",
		"phpDisplayErrorsEnabled", "phpAllowUrlIncludeEnabled",
	} {
		w[f] = Field{Err: ErrNotServed}
	}

	w["registrationEnabled"] = register
	w["xmlrpcEnabled"] = c.xmlrpc()
	_, apppw := s.index.Authentication["application-passwords"]
	w["applicationPasswordsEnabled"] = Field{Value: apppw}

	w["phpVersion"] = c.phpVersion(s.home, s.indexRes, envInfo, envInfoErr)
	// PHP sends X-Powered-By only while expose_php is on. The home page may
	// come from a page cache that drops it, so the REST index, which PHP
	// renders every time, is asked too. A proxy that strips the header from
	// both hides the version from visitors just as well, so that reads as off.
	w["phpExposePhpEnabled"] = Field{Value: poweredByPHP.MatchString(s.home.header.Get("X-Powered-By")) ||
		poweredByPHP.MatchString(s.indexRes.header.Get("X-Powered-By"))}

	switch {
	case multisiteErr != nil:
		w["administratorCount"] = Field{Err: fmt.Errorf("whether the site is a multisite network is unknown, so which role to count is too: %w", multisiteErr)}
	case multisite:
		w["administratorCount"] = Field{Err: llx.NotApplicable(errors.New("the API does not list the super admins of a multisite network"))}
	default:
		w["administratorCount"] = c.administrators(s.api)
	}
	w["adminLoginExists"] = c.adminLogin(s.api)

	out.lists[resourcePlugin] = c.plugins(s.api)
	out.lists[resourceTheme] = c.themes(s.api)

	// On the machine the site runs on, its files decide what the API does
	// not serve.
	if c.root != "" {
		phpVersion, _ := w["phpVersion"].Value.(string)
		for f, v := range hostFields(c.hostFs, c.root, phpVersion) {
			if errors.Is(w[f].Err, ErrNotServed) {
				w[f] = v
			}
		}
	}
	return out
}

var errMoved = errors.New("the site has moved")

// followHome takes on where the home page answered from. Moving from http to
// https on the same host is followed, so the rest of the read uses https.
// Moving to another host is not: the user names the site the credentials go
// to.
func (c *WordpressConnection) followHome(final *url.URL) error {
	if final == nil || (strings.EqualFold(final.Host, c.site.Host) && final.Scheme == c.site.Scheme) {
		return nil
	}
	if strings.EqualFold(final.Hostname(), c.site.Hostname()) && c.site.Scheme == "http" && final.Scheme == "https" {
		c.site.Scheme = "https"
		c.site.Host = final.Host
		return nil
	}
	moved := *final
	moved.Path = strings.TrimRight(moved.Path, "/")
	moved.RawQuery, moved.Fragment = "", ""
	return fmt.Errorf("%w to %s; scan that address", errMoved, moved.Redacted())
}

const (
	resourceWordpress = "wordpress"
	resourcePlugin    = "wordpress.plugin"
	resourceTheme     = "wordpress.theme"
)

// fieldNames lists the data fields of each resource, in the order of the
// schema.
var fieldNames = map[string][]string{
	resourceWordpress: {
		"url", "siteUrl", "version", "multisite", "environmentType",
		"debugEnabled", "debugDisplayEnabled", "debugLogEnabled", "scriptDebugEnabled",
		"fileEditorEnabled", "fileModsEnabled", "forceSslAdminEnabled", "authKeysSet",
		"tablePrefix", "coreAutoUpdate",
		"registrationEnabled", "defaultRole", "xmlrpcEnabled", "applicationPasswordsEnabled",
		"phpVersion", "phpDisplayErrorsEnabled", "phpExposePhpEnabled", "phpAllowUrlIncludeEnabled",
		"administratorCount", "adminLoginExists",
	},
	resourcePlugin: {"file", "name", "version", "active", "networkActive", "autoUpdateEnabled"},
	resourceTheme:  {"stylesheet", "name", "version", "active", "parentOfActive", "autoUpdateEnabled"},
}

// FieldNames returns the data fields of a resource.
func FieldNames(resource string) []string {
	return fieldNames[resource]
}

func (c *WordpressConnection) readIndex(api restAPI) (*restIndex, *response, error) {
	res, err := c.do(http.MethodGet, api.url("/", nil), nil, "", false, true)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read the WordPress REST API: %w", err)
	}
	var idx restIndex
	if res.status != http.StatusOK {
		err := fmt.Errorf("no WordPress REST API at %s (HTTP %d)", api.url("/", nil), res.status)
		return nil, nil, plugin.ClassifyHTTPStatus(err, res.status, res.header)
	}
	if json.Unmarshal(res.body, &idx) != nil || len(idx.Namespaces) == 0 {
		// It answered, and not as WordPress does.
		return nil, nil, llx.MalformedData(fmt.Errorf("no WordPress REST API at %s: the answer is not a WordPress REST index", api.url("/", nil)))
	}
	return &idx, res, nil
}

func (c *WordpressConnection) hasCredentials() bool {
	return c.user != "" && c.secret != ""
}

// getJSON reads one authenticated REST route into v.
func (c *WordpressConnection) getJSON(api restAPI, route string, query url.Values, what string, v any) (*response, error) {
	if !c.hasCredentials() {
		return nil, ErrNeedsCredentials
	}
	res, err := c.do(http.MethodGet, api.url(route, query), nil, "", true, true)
	if err != nil {
		return nil, fmt.Errorf("reading %s failed: %w", what, err)
	}
	if res.status != http.StatusOK {
		return nil, apiError(what, res)
	}
	if err := json.Unmarshal(res.body, v); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("reading %s failed: the answer is not JSON", what))
	}
	return res, nil
}

// runAbility runs a read-only ability of the Abilities API (WordPress 6.9
// and later).
func (c *WordpressConnection) runAbility(api restAPI, name string) (map[string]any, error) {
	var out map[string]any
	_, err := c.getJSON(api, "/wp-abilities/v1/abilities/"+name+"/run", nil, "the "+name+" ability", &out)
	return out, err
}

func stringField(data map[string]any, err error, key string) Field {
	if err != nil {
		return Field{Err: err}
	}
	v, ok := data[key].(string)
	if !ok {
		return Field{Err: llx.MalformedData(fmt.Errorf("the answer has no %s", key))}
	}
	return Field{Value: v}
}

var metaGenerator = regexp.MustCompile(`<meta name="generator" content="WordPress ([0-9][^"\s]*)"`)

// feedVersion reads the version out of a feed's generator element, which
// WordPress writes as https://wordpress.org/?v=6.7.1.
func feedVersion(feed []byte) (string, bool) {
	_, rest, ok := strings.Cut(string(feed), "<generator>")
	if !ok {
		return "", false
	}
	raw, _, ok := strings.Cut(rest, "</generator>")
	if !ok {
		return "", false
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Hostname(), "wordpress.org") {
		return "", false
	}
	v := u.Query().Get("v")
	if v == "" || v[0] < '0' || v[0] > '9' {
		return "", false
	}
	return v, true
}

// version reads the core version from the site-info ability, else from the
// generator the home page or the feed announces. Many sites remove the
// generator, so without an ability the version can be unknown.
func (c *WordpressConnection) version(home *response, siteInfo map[string]any, siteInfoErr error) Field {
	if f := stringField(siteInfo, siteInfoErr, "version"); f.Err == nil {
		return f
	}
	if m := metaGenerator.FindSubmatch(home.body); m != nil {
		return Field{Value: string(m[1])}
	}
	// ?feed=rss2 answers with or without pretty permalinks.
	if res, err := c.do(http.MethodGet, c.site.String()+"/?feed=rss2", nil, "", false, true); err == nil && res.status == http.StatusOK {
		if v, ok := feedVersion(res.body); ok {
			return Field{Value: v}
		}
	}
	if siteInfoErr != nil {
		return Field{Err: fmt.Errorf("the site does not announce its version, and %w", siteInfoErr)}
	}
	return Field{Err: errors.New("the site does not announce its version")}
}

var poweredByPHP = regexp.MustCompile(`^PHP/([0-9][^\s;]*)`)

func (c *WordpressConnection) phpVersion(home, index *response, envInfo map[string]any, envInfoErr error) Field {
	if f := stringField(envInfo, envInfoErr, "php_version"); f.Err == nil {
		return f
	}
	for _, res := range []*response{home, index} {
		if m := poweredByPHP.FindStringSubmatch(res.header.Get("X-Powered-By")); m != nil {
			return Field{Value: m[1]}
		}
	}
	if envInfoErr != nil {
		return Field{Err: envInfoErr}
	}
	return Field{Err: errors.New("the site does not announce its PHP version")}
}

// registration asks wp-login.php for the registration form, as a visitor
// does. A multisite network sends the visitor to wp-signup.php. A single
// site with registration closed sends them back with registration=disabled,
// and one with registration open shows the form.
func (c *WordpressConnection) registration() (multisite bool, multisiteErr error, register Field) {
	res, err := c.do(http.MethodGet, c.site.String()+"/wp-login.php?action=register", nil, "", false, false)
	if err != nil {
		err = fmt.Errorf("cannot read wp-login.php: %w", err)
		return false, err, Field{Err: err}
	}
	loc := res.header.Get("Location")
	switch {
	case res.status >= 300 && res.status < 400 && strings.Contains(loc, "wp-signup.php"):
		return true, nil, Field{Err: errMultisite}
	case res.status >= 300 && res.status < 400 && strings.Contains(loc, "registration=disabled"):
		return false, nil, Field{Value: false}
	case res.status == http.StatusOK && strings.Contains(string(res.body), `id="registerform"`):
		return false, nil, Field{Value: true}
	}
	err = fmt.Errorf("wp-login.php answered HTTP %d without a registration answer; a security plugin may hide it", res.status)
	return false, err, Field{Err: err}
}

// xmlrpc signs in to xmlrpc.php with the application password. WordPress
// answers fault 405 when the xmlrpc_enabled filter turns logins off. It uses
// the real credentials, so the probe never leaves a failed login behind.
func (c *WordpressConnection) xmlrpc() Field {
	if !c.hasCredentials() {
		return Field{Err: ErrNeedsCredentials}
	}
	var call strings.Builder
	call.WriteString(`<?xml version="1.0"?><methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value><string>`)
	_ = xml.EscapeText(&call, []byte(c.user))
	call.WriteString(`</string></value></param><param><value><string>`)
	_ = xml.EscapeText(&call, []byte(c.secret))
	call.WriteString(`</string></value></param></params></methodCall>`)

	res, err := c.do(http.MethodPost, c.site.String()+"/xmlrpc.php", strings.NewReader(call.String()), "text/xml", false, false)
	if err != nil {
		return Field{Err: fmt.Errorf("cannot reach xmlrpc.php: %w", err)}
	}
	code, isFault := xmlrpcFault(res.body)
	// WordPress answers fault 405 with HTTP 405 when XML-RPC is off: it sets
	// the status to the fault code (wp_xmlrpc_server::error). A 405 without
	// that fault is a web server refusing the endpoint, which says nothing
	// about WordPress's own setting.
	if isFault && code == http.StatusMethodNotAllowed && (res.status == http.StatusOK || res.status == http.StatusMethodNotAllowed) {
		return Field{Value: false}
	}
	// A wrong user or password is fault 403, sent with HTTP 403 the same way.
	if isFault && code == http.StatusForbidden && (res.status == http.StatusOK || res.status == http.StatusForbidden) {
		return Field{Err: llx.Unauthenticated(errors.New("xmlrpc.php refused the user and application password (fault 403)"))}
	}
	if res.status != http.StatusOK {
		err := fmt.Errorf("xmlrpc.php answered HTTP %d, so whether it accepts logins is unknown", res.status)
		return Field{Err: plugin.ClassifyHTTPStatus(err, res.status, res.header)}
	}
	if !isFault {
		return Field{Value: true}
	}
	return Field{Err: fmt.Errorf("xmlrpc.php refused the sign-in with fault %d", code)}
}

var faultCode = regexp.MustCompile(`<name>faultCode</name>\s*<value>\s*<(?:int|i4)>(-?[0-9]+)</(?:int|i4)>`)

func xmlrpcFault(body []byte) (int, bool) {
	m := faultCode.FindSubmatch(body)
	if m == nil {
		return 0, false
	}
	code, _ := strconv.Atoi(string(m[1]))
	return code, true
}

type restPlugin struct {
	Plugin  string `json:"plugin"`
	Status  string `json:"status"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// errAutoUpdateNotServed is the auto-update choice of a plugin or theme: the
// REST API lists neither the auto_update_plugins nor the auto_update_themes
// option.
var errAutoUpdateNotServed = fmt.Errorf("the REST API does not say whether it updates automatically: %w", ErrNotServed)

// plugins lists the installed plugins. The REST API names a plugin by its
// file without the .php extension, so the extension is put back to name it
// as WordPress does everywhere else.
func (c *WordpressConnection) plugins(api restAPI) itemList {
	var list []restPlugin
	if _, err := c.getJSON(api, "/wp/v2/plugins", nil, "the plugins", &list); err != nil {
		return itemList{err: err}
	}
	items := make([]map[string]Field, 0, len(list))
	for _, p := range list {
		if p.Plugin == "" {
			continue
		}
		// The API names a plugin by its main file without ".php"
		// (WP_REST_Plugins_Controller cuts the last four characters), so
		// akismet/akismet.php comes back as akismet/akismet and hello.php as
		// hello. The file is the id a recording made inside the site uses.
		items = append(items, map[string]Field{
			"file":              {Value: p.Plugin + ".php"},
			"name":              {Value: p.Name},
			"version":           {Value: p.Version},
			"active":            {Value: p.Status == "active" || p.Status == "network-active"},
			"networkActive":     {Value: p.Status == "network-active"},
			"autoUpdateEnabled": {Err: errAutoUpdateNotServed},
		})
	}
	return itemList{items: items}
}

type restTheme struct {
	Stylesheet string `json:"stylesheet"`
	Template   string `json:"template"`
	Status     string `json:"status"`
	Version    string `json:"version"`
	Name       struct {
		Raw string `json:"raw"`
	} `json:"name"`
}

// themes lists the installed themes.
func (c *WordpressConnection) themes(api restAPI) itemList {
	var list []restTheme
	if _, err := c.getJSON(api, "/wp/v2/themes", nil, "the themes", &list); err != nil {
		return itemList{err: err}
	}
	var parent string
	for _, t := range list {
		if t.Status == "active" && t.Template != t.Stylesheet {
			parent = t.Template
		}
	}
	items := make([]map[string]Field, 0, len(list))
	for _, t := range list {
		if t.Stylesheet == "" {
			continue
		}
		items = append(items, map[string]Field{
			"stylesheet":        {Value: t.Stylesheet},
			"name":              {Value: t.Name.Raw},
			"version":           {Value: t.Version},
			"active":            {Value: t.Status == "active"},
			"parentOfActive":    {Value: parent != "" && t.Stylesheet == parent},
			"autoUpdateEnabled": {Err: errAutoUpdateNotServed},
		})
	}
	return itemList{items: items}
}

type restUser struct {
	Username string `json:"username"`
}

// administrators counts users with the administrator role. WordPress gives
// the total in X-WP-Total, so one short page is enough.
func (c *WordpressConnection) administrators(api restAPI) Field {
	var list []restUser
	res, err := c.getJSON(api, "/wp/v2/users", url.Values{
		"roles": {"administrator"}, "context": {"edit"}, "per_page": {"1"},
	}, "the administrators", &list)
	if err != nil {
		return Field{Err: err}
	}
	n, err := strconv.ParseInt(res.header.Get("X-WP-Total"), 10, 64)
	if err != nil {
		return Field{Err: llx.MalformedData(errors.New("the answer has no X-WP-Total count of administrators"))}
	}
	return Field{Value: n}
}

// adminLogin looks for a user whose login is admin. The search matches
// every login that contains admin, so it reads every page of the answer.
// Logins compare without case, as the WordPress database does.
func (c *WordpressConnection) adminLogin(api restAPI) Field {
	for page := 1; ; page++ {
		var list []restUser
		res, err := c.getJSON(api, "/wp/v2/users", url.Values{
			"search": {"admin"}, "search_columns": {"username"}, "context": {"edit"},
			"per_page": {"100"}, "page": {strconv.Itoa(page)},
		}, "the users", &list)
		if err != nil {
			return Field{Err: err}
		}
		for _, u := range list {
			if strings.EqualFold(u.Username, "admin") {
				return Field{Value: true}
			}
		}
		pages, _ := strconv.Atoi(res.header.Get("X-WP-TotalPages"))
		if page >= pages || len(list) == 0 {
			return Field{Value: false}
		}
	}
}
