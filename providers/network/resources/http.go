// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net"
	"net/http"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/checksums"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/connection"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/iox"
	"go.mondoo.com/mql/utils/sortx"
)

type mqlHttpGetInternal struct {
	lock         sync.Mutex
	resp         plugin.TValue[*http.Response]
	bodyOnce     sync.Once
	responseBody string
	bodyError    error
}

func initHttpGet(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if rawUrl, ok := args["rawUrl"]; ok {
		// We add a default prefix if it is missing. Otherwise the URL parser
		// will return unintuitive results. For example: "mondoo.com" would
		// return a host="" with path="mondoo.com", correctly following the spec.
		if !strings.Contains(rawUrl.Value.(string), "://") {
			rawUrl.Value = "http://" + rawUrl.Value.(string)
		}

		url, err := NewResource(runtime, "url", map[string]*llx.RawData{
			"raw": rawUrl,
			// Additional arguments for this resource are used only if parsing
			// of the raw url doesn't overwrite them. They are defaults.
			"scheme": llx.StringData("http"),
		})
		if err != nil {
			return nil, nil, err
		}

		delete(args, "rawUrl")
		args["url"] = llx.ResourceData(url, "url")
	}

	if _, ok := args["url"]; !ok {
		conn := runtime.Connection.(*connection.HostConnection)
		if conn.Conf == nil {
			return nil, nil, errors.New("missing URL for http.get")
		}

		scheme := conn.Conf.Runtime
		if scheme == "" {
			scheme = defaultHTTPScheme(conn.Conf.Port)
		}
		// The server name, not the address: a host probed for a domain asks
		// for the domain, and the connection dials the address.
		url, err := NewResource(runtime, "url", map[string]*llx.RawData{
			"host":   llx.StringData(conn.ServerName()),
			"port":   llx.IntData(int64(conn.Conf.Port)),
			"scheme": llx.StringData(scheme),
		})
		if err != nil {
			return nil, nil, err
		}
		args["url"] = llx.ResourceData(url, "url")
		args["followRedirects"] = llx.BoolData(conn.FollowRedirects)
	}

	if _, ok := args["followRedirects"]; !ok {
		args["followRedirects"] = llx.BoolData(false)
	}

	if _, ok := args["requestHeaders"]; !ok {
		args["requestHeaders"] = llx.MapData(map[string]any{}, types.String)
	}

	return args, nil, nil
}

// defaultHTTPScheme picks the URL scheme for http.get when the target carried no
// explicit scheme (a bare `host <domain>`). It defaults to HTTPS — the modern
// web default and consistent with the tls resource, which assumes 443 for a bare
// target — so scanning a bare domain exercises the HTTPS endpoint, where the
// hardening headers policies check (HSTS, CSP, cookie flags) actually live,
// instead of plain :80. Only an explicit non-TLS port falls back to HTTP, so
// `http.get` on `example.com:8080` still speaks HTTP. Users can always prefix a
// scheme to be prescriptive.
func defaultHTTPScheme(port int32) string {
	switch port {
	case 0, 443:
		return "https"
	default:
		return "http"
	}
}

func (x *mqlHttpGet) id() (string, error) {
	parts := []string{x.Url.Data.__id, strconv.FormatBool(x.FollowRedirects.Data)}
	// Two requests to the same URL with different headers are different
	// requests, so the headers are part of the id. They go in as a checksum:
	// the id is logged and stored, and a header value may be a credential.
	// Without headers the id stays what it was before headers existed.
	if sum := requestHeadersChecksum(requestHeaders(x.RequestHeaders.Data)); sum != "" {
		parts = append(parts, sum)
	}
	return strings.Join(parts, ";"), nil
}

// requestHeaders converts the map of the requestHeaders field into header
// names and values. Entries whose value is not a string are dropped: the
// field is declared map[string]string, so they cannot come from a query.
func requestHeaders(raw map[string]any) map[string]string {
	res := make(map[string]string, len(raw))
	for k, v := range raw {
		if s, ok := v.(string); ok {
			res[k] = s
		}
	}
	return res
}

// requestHeadersChecksum identifies a set of request headers without
// exposing their values. It is empty for an empty set and independent of
// the order and of the capitalization of the header names.
func requestHeadersChecksum(headers map[string]string) string {
	if len(headers) == 0 {
		return ""
	}
	canonical := make(map[string]string, len(headers))
	for k, v := range headers {
		canonical[textproto.CanonicalMIMEHeaderKey(k)] = v
	}
	c := checksums.New
	for _, k := range sortx.Keys(canonical) {
		c = c.Add(k).Add(canonical[k])
	}
	return c.String()
}

// newGetRequest builds the GET request for rawURL with the given headers.
// net/http takes the Host header from Request.Host and ignores it in the
// header map, so a Host entry is moved there.
func newGetRequest(rawURL string, headers map[string]string) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		if textproto.CanonicalMIMEHeaderKey(k) == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	return req, nil
}

// maxRedirects is the limit net/http applies when a client has no
// CheckRedirect of its own.
const maxRedirects = 10

// keepHeadersOnOrigin returns a redirect check that removes the given
// request headers as soon as a redirect leaves the host the request was
// made to. net/http copies the headers of the first request onto every
// redirected one and only drops Authorization, Cookie and WWW-Authenticate
// for another domain, so a token in a custom header (X-Vault-Token,
// X-API-Key) would otherwise reach whatever host the target redirects to.
func keepHeadersOnOrigin(headers map[string]string) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return errors.New("stopped after 10 redirects")
		}
		if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
			for k := range headers {
				req.Header.Del(k)
			}
		}
		return nil
	}
}

func (x *mqlHttpGet) do() error {
	x.lock.Lock()
	defer x.lock.Unlock()

	if x.resp.State&plugin.StateIsSet != 0 {
		return x.resp.Error
	}

	if x.Url.Data == nil {
		return errors.New("missing URL for http.get")
	}

	conn := x.MqlRuntime.Connection.(*connection.HostConnection)
	headers := requestHeaders(x.RequestHeaders.Data)
	client := conn.Client(x.FollowRedirects.Data)
	if x.FollowRedirects.Data && len(headers) > 0 {
		client.CheckRedirect = keepHeadersOnOrigin(headers)
	}
	var resp *http.Response
	req, err := newGetRequest(x.Url.Data.String.Data, headers)
	if err == nil {
		resp, err = client.Do(req)
	}
	x.resp.State = plugin.StateIsSet
	x.resp.Data = resp
	x.resp.Error = err
	if err != nil {
		return err
	}

	x.StatusCode.Data = int64(resp.StatusCode)
	x.StatusCode.State = plugin.StateIsSet

	x.Version.Data = strconv.Itoa(resp.ProtoMajor) + "." + strconv.Itoa(resp.ProtoMinor)
	x.Version.State = plugin.StateIsSet
	return nil
}

// httpNotReachable reports whether err means the target did not speak HTTP on
// this endpoint — nothing was listening, the connection was refused/reset, the
// dial timed out, or the name did not resolve — as opposed to an unexpected
// internal error. In that case the http.get fields (header, statusCode, version,
// body) all resolve to null (like the tls resource's params when TLS is not
// enabled), so policies can gate on `http.get.header != empty` and skip instead
// of erroring on non-HTTP hosts (mail/DNS/infra servers commonly surfaced by
// attack-surface enumeration).
func httpNotReachable(err error) bool {
	if err == nil {
		return false
	}
	// A timeout is an incomplete inspection, not proof that HTTP is absent.
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return true
	}
	if _, ok := errors.AsType[*net.OpError](err); ok {
		// dial/read/write at the socket level: connection refused, reset, no route
		return true
	}
	return false
}

func (x *mqlHttpGet) header() (*mqlHttpHeader, error) {
	if err := x.do(); err != nil {
		if httpNotReachable(err) {
			x.Header.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}

	header := x.resp.Data.Header
	params := make(map[string]any, len(header))
	for key := range header {
		mkey := textproto.CanonicalMIMEHeaderKey(key)
		vals := header[mkey]
		ivals := make([]any, len(vals))
		for j := range vals {
			ivals[j] = vals[j]
		}
		params[normalizeHeaderKey(mkey)] = ivals
	}

	o, err := CreateResource(x.MqlRuntime, "http.header", map[string]*llx.RawData{
		"__id":   llx.StringData(x.__id),
		"params": llx.MapData(params, types.Array(types.String)),
	})
	if err != nil {
		return nil, err
	}
	return o.(*mqlHttpHeader), nil
}

var normHeaderKeys = map[string]string{
	"X-Xss-Protection": "X-XSS-Protection",
}

// adds a few more key normalizations
func normalizeHeaderKey(key string) string {
	if res, ok := normHeaderKeys[key]; ok {
		return res
	}
	return key
}

func (x *mqlHttpGet) statusCode() (int64, error) {
	if err := x.do(); err != nil {
		if httpNotReachable(err) {
			x.StatusCode.State = plugin.StateIsSet | plugin.StateIsNull
			return 0, nil
		}
		return 0, err
	}
	// do() sets StatusCode on success.
	return 0, nil
}

func (x *mqlHttpGet) version() (string, error) {
	if err := x.do(); err != nil {
		if httpNotReachable(err) {
			x.Version.State = plugin.StateIsSet | plugin.StateIsNull
			return "", nil
		}
		return "", err
	}
	// do() sets Version on success.
	return "", nil
}

func (x *mqlHttpGet) body() (string, error) {
	if err := x.do(); err != nil {
		if httpNotReachable(err) {
			x.Body.State = plugin.StateIsSet | plugin.StateIsNull
			return "", nil
		}
		return "", err
	}
	x.bodyOnce.Do(func() {
		defer x.resp.Data.Body.Close()
		raw, err := iox.ReadAllLimit(x.resp.Data.Body, 16<<20)
		x.responseBody, x.bodyError = string(raw), err
	})
	return x.responseBody, x.bodyError
}

func parseHeaderFields(raw []any, f func(key string, value string)) {
	for i := range raw {
		h := raw[i].(string)
		fields := strings.Split(h, ";")
		for j := range fields {
			field := strings.TrimSpace(fields[j])
			if field == "" {
				// a trailing or doubled delimiter separates nothing
				continue
			}
			s := strings.SplitN(field, "=", 2)
			if len(s) == 1 {
				f(s[0], "")
			} else {
				f(s[0], s[1])
			}
		}
	}
}

func parseSingleHeaderValue[T any](raw any, found bool, field *plugin.TValue[T]) (string, error) {
	if !found {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}

	arr := raw.([]any)
	var res strings.Builder
	for i := range arr {
		if i != 0 {
			res.WriteByte(' ')
		}
		res.WriteString(arr[i].(string))
	}
	return res.String(), nil
}

func (x *mqlHttpHeader) id() (string, error) {
	return "", errors.New("http header not initialized")
}

func parseStsDirectives(raw []any) (preload bool, includeSubDomains bool, maxAge *llx.RawData) {
	maxAge = llx.NilData
	// RFC 6797 section 8.1: of several headers, only the first is processed
	if len(raw) > 1 {
		raw = raw[:1]
	}
	parseHeaderFields(raw, func(key string, value string) {
		// RFC 6797 section 6.1: directive names are case-insensitive, LWS may
		// surround the "=", and a value may be a token or a quoted-string
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
		}
		switch strings.ToLower(key) {
		case "preload":
			preload = true
		case "includesubdomains":
			includeSubDomains = true
		case "max-age":
			age, err := strconv.Atoi(value)
			if err != nil {
				maxAge = llx.TimeData(time.Time{})
				maxAge.Error = errors.New("maxAge is invalid: " + value)
			} else {
				maxAge = llx.TimeData(llx.DurationToTime(int64(age)))
			}
		}
	})
	return preload, includeSubDomains, maxAge
}

func (x *mqlHttpHeader) sts() (*mqlHttpHeaderSts, error) {
	raw, ok := x.Params.Data["Strict-Transport-Security"]
	if !ok {
		x.Sts.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	preload, includeSubDomains, maxAge := parseStsDirectives(raw.([]any))

	o, err := CreateResource(x.MqlRuntime, "http.header.sts", map[string]*llx.RawData{
		"preload":           llx.BoolData(preload),
		"includeSubDomains": llx.BoolData(includeSubDomains),
		"maxAge":            maxAge,
	})
	if err != nil {
		return nil, err
	}
	return o.(*mqlHttpHeaderSts), nil
}

func (x *mqlHttpHeaderSts) id() (string, error) {
	id := ""
	if x.MaxAge.Data != nil {
		id += "maxAge=" + strconv.Itoa(int(x.MaxAge.Data.Unix()))
	}
	if x.Preload.Data {
		id += ";preload"
	}
	if x.IncludeSubDomains.Data {
		id += ";includeSubdomains"
	}
	return id, nil
}

func (x *mqlHttpHeader) xFrameOptions() (string, error) {
	params, ok := x.Params.Data["X-Frame-Options"]
	return parseSingleHeaderValue(params, ok, &x.XFrameOptions)
}

func parseXssProtectionDirectives(raw []any) (enabled *llx.RawData, mode *llx.RawData, report *llx.RawData) {
	enabled, mode, report = llx.NilData, llx.NilData, llx.NilData
	parseHeaderFields(raw, func(key string, value string) {
		// directive names are case-insensitive, matching the other parsers
		switch strings.ToLower(key) {
		case "0":
			enabled = llx.BoolFalse
		case "1":
			enabled = llx.BoolTrue
		case "mode":
			mode = llx.StringData(value)
		case "report":
			report = llx.StringData(value)
		}
	})
	return enabled, mode, report
}

func (x *mqlHttpHeader) xXssProtection() (*mqlHttpHeaderXssProtection, error) {
	raw, ok := x.Params.Data["X-XSS-Protection"]
	if !ok {
		x.XXssProtection.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	enabled, mode, report := parseXssProtectionDirectives(raw.([]any))

	o, err := CreateResource(x.MqlRuntime, "http.header.xssProtection", map[string]*llx.RawData{
		"enabled": enabled,
		"mode":    mode,
		"report":  report,
	})
	if err != nil {
		return nil, err
	}
	return o.(*mqlHttpHeaderXssProtection), nil
}

func (x *mqlHttpHeaderXssProtection) id() (string, error) {
	var id string
	if x.Enabled.Data {
		id = "1"
	} else {
		id = "0"
	}
	if x.Mode.Data != "" {
		id += ";mode=" + x.Mode.Data
	}
	if x.Report.Data != "" {
		id += ";report=" + x.Report.Data
	}
	return id, nil
}

func (x *mqlHttpHeader) xContentTypeOptions() (string, error) {
	params, ok := x.Params.Data["X-Content-Type-Options"]
	return parseSingleHeaderValue(params, ok, &x.XContentTypeOptions)
}

func (x *mqlHttpHeader) referrerPolicy() (string, error) {
	params, ok := x.Params.Data["Referrer-Policy"]
	return parseSingleHeaderValue(params, ok, &x.ReferrerPolicy)
}

func (x *mqlHttpHeader) server() (string, error) {
	params, ok := x.Params.Data["Server"]
	return parseSingleHeaderValue(params, ok, &x.Server)
}

func parseContentTypeDirectives(raw []any) (typ *llx.RawData, params *llx.RawData) {
	typ, params = llx.NilData, llx.NilData
	parseHeaderFields(raw, func(key string, value string) {
		// RFC 9110 section 8.3.1: media types and parameter names are
		// case-insensitive; parameter values keep their casing
		if typ.Value == nil && value == "" {
			typ = llx.StringData(strings.ToLower(key))
			return
		}
		if params.Value == nil {
			params = llx.MapData(map[string]any{}, types.String)
		}
		params.Value.(map[string]any)[strings.ToLower(key)] = value
	})
	return typ, params
}

func (x *mqlHttpHeader) contentType() (*mqlHttpHeaderContentType, error) {
	raw, ok := x.Params.Data["Content-Type"]
	if !ok {
		x.ContentType.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	typ, params := parseContentTypeDirectives(raw.([]any))

	o, err := CreateResource(x.MqlRuntime, "http.header.contentType", map[string]*llx.RawData{
		"type":   typ,
		"params": params,
	})
	if err != nil {
		return nil, err
	}
	return o.(*mqlHttpHeaderContentType), nil
}

func (x *mqlHttpHeaderContentType) id() (string, error) {
	var id strings.Builder
	id.WriteString(x.Type.Data)
	if x.Params.Data != nil {
		keys := sortx.Keys(x.Params.Data)
		for _, key := range keys {
			id.WriteByte(';')
			id.WriteString(key)
			id.WriteByte('=')
			id.WriteString(x.Params.Data[key].(string))
		}
	}
	return id.String(), nil
}

// parseSetCookieDirectives parses a single Set-Cookie header value. Each header
// carries exactly one cookie, so this takes one value rather than the whole
// list: parsing several at once folds the later cookies' name=value pairs into
// this cookie's attribute map.
func parseSetCookieDirectives(raw any) (name *llx.RawData, value *llx.RawData, params *llx.RawData) {
	name, value, params = llx.NilData, llx.NilData, llx.NilData

	header, ok := raw.(string)
	if !ok {
		return name, value, params
	}

	for i, field := range strings.Split(header, ";") {
		field = strings.TrimSpace(field)
		key, val, hasValue := strings.Cut(field, "=")

		// RFC 6265 section 5.2: the first field is the cookie's name and value,
		// and every field after it is an attribute. Position is what decides
		// this, not whether a value is present - a cookie cleared by setting it
		// to the empty string is still that cookie, and reading it as an
		// attribute shifts every following attribute onto the wrong key.
		if i == 0 {
			// No "=" at all is not a name-value pair, so the header sets no
			// cookie; a browser discards the whole thing.
			if hasValue {
				name, value = llx.StringData(key), llx.StringData(val)
			}
			continue
		}

		if field == "" {
			// a trailing semicolon starts no attribute
			continue
		}

		// Attribute names are case-insensitive; their values keep their casing.
		if params.Value == nil {
			params = llx.MapData(map[string]any{}, types.String)
		}
		params.Value.(map[string]any)[strings.ToLower(key)] = val
	}

	return name, value, params
}

// setCookieValues returns the raw Set-Cookie header values, one per cookie.
func (x *mqlHttpHeader) setCookieValues() ([]any, bool) {
	raw, ok := x.Params.Data["Set-Cookie"]
	if !ok {
		return nil, false
	}
	values, ok := raw.([]any)
	if !ok || len(values) == 0 {
		return nil, false
	}
	return values, true
}

// newSetCookie builds the resource for one Set-Cookie header value.
func (x *mqlHttpHeader) newSetCookie(raw any) (*mqlHttpHeaderSetCookie, error) {
	cname, cval, params := parseSetCookieDirectives(raw)

	o, err := CreateResource(x.MqlRuntime, "http.header.setCookie", map[string]*llx.RawData{
		"name":   cname,
		"value":  cval,
		"params": params,
	})
	if err != nil {
		return nil, err
	}
	return o.(*mqlHttpHeaderSetCookie), nil
}

// Deprecated: use setCookies, which reports every cookie the response sets.
func (x *mqlHttpHeader) setCookie() (*mqlHttpHeaderSetCookie, error) {
	values, ok := x.setCookieValues()
	if !ok {
		x.SetCookie.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	return x.newSetCookie(values[0])
}

func (x *mqlHttpHeader) setCookies() ([]any, error) {
	values, ok := x.setCookieValues()
	if !ok {
		x.SetCookies.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	res := make([]any, 0, len(values))
	for i := range values {
		cookie, err := x.newSetCookie(values[i])
		if err != nil {
			return nil, err
		}
		res = append(res, cookie)
	}

	return res, nil
}

// parseCspPolicy parses one serialized policy as CSP3 section 2.2.1 does:
// directives are separated by semicolons and their tokens by any whitespace.
// Directive names are ASCII case-insensitive, values keep their casing. A
// browser ignores a directive whose name the policy already used, so the first
// one is in effect.
func parseCspPolicy(policy string) map[string]string {
	res := map[string]string{}
	for directive := range strings.SplitSeq(policy, ";") {
		tokens := strings.Fields(directive)
		if len(tokens) == 0 {
			// a trailing or doubled semicolon separates nothing
			continue
		}
		name := strings.ToLower(tokens[0])
		if _, ok := res[name]; !ok {
			res[name] = strings.Join(tokens[1:], " ")
		}
	}
	return res
}

// parseCspDirectives merges the policies of all Content-Security-Policy headers,
// each of which can hold a comma-separated list of them. A browser enforces
// every policy, so a resource has to be allowed by all of them. One value per
// directive cannot express that in general, so different values are all kept,
// separated by ", " as in a combined header; a value never holds a comma of its
// own. Only a value that allows nothing decides the directive alone.
func parseCspDirectives(raw []any) map[string]any {
	values := map[string][]string{}
	for i := range raw {
		for policy := range strings.SplitSeq(raw[i].(string), ",") {
			for name, value := range parseCspPolicy(policy) {
				if !slices.Contains(values[name], value) {
					values[name] = append(values[name], value)
				}
			}
		}
	}

	res := make(map[string]any, len(values))
	for name, all := range values {
		if i := slices.IndexFunc(all, cspAllowsNothing); i >= 0 {
			res[name] = all[i]
			continue
		}
		res[name] = strings.Join(all, ", ")
	}
	return res
}

// cspAllowsNothing reports whether a directive's value is the strictest one: a
// source list of 'none', or an empty list, which also matches nothing.
func cspAllowsNothing(value string) bool {
	return value == "" || strings.EqualFold(value, "'none'")
}

func (x *mqlHttpHeader) csp() (map[string]any, error) {
	raw, ok := x.Params.Data["Content-Security-Policy"]
	if !ok {
		x.Csp.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	return parseCspDirectives(raw.([]any)), nil
}

func (x *mqlHttpHeaderSetCookie) id() (string, error) {
	// cookies may be very long, so it's more efficient to checksum them
	res := checksums.New.Add(x.Name.Data).Add(x.Value.Data)
	if x.Params.Data != nil {
		keys := sortx.Keys(x.Params.Data)
		for _, key := range keys {
			res = res.
				Add(key).
				Add(x.Params.Data[key].(string))
		}
	}
	return res.String(), nil
}
