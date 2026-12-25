// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1
package resources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	cloudflare "github.com/cloudflare/cloudflare-go/v7"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/cloudflare/connection"
	"go.mondoo.com/mql/types"
)

// errNoAccountBound guards the account-scoped accessors. An empty account id
// interpolates into a request against /accounts//… , which the API answers 404;
// isUnavailable then degrades that to an empty list, so a malformed request
// reads as "nothing configured" and any all()/none() check over it passes. Fail
// instead, so the query reports why it could not run.
var errNoAccountBound = errors.New("no Cloudflare account bound to this resource")

// connectionAccountID returns the account this connection is scoped to, read
// from the asset's platform id — the same source initCloudflareAccount uses to
// resolve the singular cloudflare.account.
//
// Account-scoped resources reached bare (cloudflare.r2, cloudflare.workers) have
// no parent to inherit an account from, so they resolve it through this.
func connectionAccountID(runtime *plugin.Runtime) (string, error) {
	conn, ok := runtime.Connection.(*connection.CloudflareConnection)
	if !ok || conn.Asset() == nil {
		return "", errors.New("no asset found")
	}

	for _, platformID := range conn.Asset().PlatformIds {
		if accID, ok := strings.CutPrefix(platformID, connection.PlatformIdCloudflareAccount); ok {
			return accID, nil
		}
	}
	return "", errors.New("cannot determine the Cloudflare account for this asset; " +
		"scan an account, or reach this resource through cloudflare.account")
}

// timeOrNil converts a cloudflare-go time.Time value into MQL time data,
// returning a null value when the timestamp is the zero value. The current SDK
// models optional/nullable timestamps as a plain time.Time (a JSON `null`
// decodes to the zero value), whereas the v0 SDK used *time.Time. This helper
// preserves the original null semantics in the MQL schema.
func timeOrNil(t time.Time) *llx.RawData {
	if t.IsZero() {
		return llx.NilData
	}
	tt := t
	return llx.TimeDataPtr(&tt)
}

// rawJSONDict decodes a raw JSON value, as the API sent it, into dict data. An
// absent value, an explicit JSON null and a value that does not parse all read
// as null rather than as an empty dict.
func rawJSONDict(raw string) *llx.RawData {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return llx.NilData
	}
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil || v == nil {
		return llx.NilData
	}
	return llx.DictData(v)
}

// stringSliceOrNil converts a string slice into MQL list data, returning null
// for a nil slice (the value was absent) and an empty list for an empty one.
func stringSliceOrNil(in []string) *llx.RawData {
	if in == nil {
		return llx.NilData
	}
	return llx.ArrayData(convert.SliceAnyToInterface(in), types.String)
}

// boolOrNil returns null for a value the API omitted or sent as null, and the
// boolean otherwise. The SDK decodes an absent boolean to false, so absent is
// read from the field's JSON metadata.
func boolOrNil(v bool, absent bool) *llx.RawData {
	if absent {
		return llx.NilData
	}
	return llx.BoolData(v)
}

// cfGetPaged walks a page-numbered Cloudflare list endpoint via the client's
// generic Get, decoding each page's `result` array into T and following
// `result_info.total_pages`. It's used for endpoints whose typed cloudflare-go
// representation is a polymorphic union (or drops fields we expose), where
// decoding the raw payload into our own shape is simpler and preserves the MQL
// schema. uriBase is the path without pagination query params.
func cfGetPaged[T any](conn *connection.CloudflareConnection, uriBase string) ([]T, error) {
	return cfGetPagedSize[T](conn, uriBase, 100)
}

// cfGetPagedSize is cfGetPaged for endpoints with a smaller page limit. The
// Pages projects list rejects per_page above 10 with "Invalid list options
// provided", so it can't use the default of 100.
func cfGetPagedSize[T any](conn *connection.CloudflareConnection, uriBase string, perPage int) ([]T, error) {
	var all []T
	page := 1
	for {
		var env struct {
			Result     []T `json:"result"`
			ResultInfo struct {
				Page       int `json:"page"`
				TotalPages int `json:"total_pages"`
			} `json:"result_info"`
		}
		sep := "?"
		if strings.Contains(uriBase, "?") {
			sep = "&"
		}
		uri := fmt.Sprintf("%s%spage=%d&per_page=%d", uriBase, sep, page, perPage)
		if err := conn.Cf.Get(context.TODO(), uri, nil, &env); err != nil {
			return nil, err
		}
		all = append(all, env.Result...)
		// Terminate on the local page counter, not the server-echoed
		// ResultInfo.Page: if the API ever returned page:0 with total_pages>0
		// the echoed-page comparison would never satisfy and the loop would
		// spin forever appending empty pages.
		if env.ResultInfo.TotalPages == 0 || page >= env.ResultInfo.TotalPages {
			break
		}
		page++
	}
	return all, nil
}

// degradedList maps an unavailable-resource error (401/403/404, via
// isUnavailable) to an empty list, so a gated add-on or permission-limited
// collection endpoint reads as "nothing here" instead of failing the whole
// query. Other errors propagate unchanged. Callers use it as the error branch
// of a list accessor: `if err != nil { return degradedList(err) }`.
func degradedList(err error) ([]any, error) {
	if isUnavailable(err) {
		return []any{}, nil
	}
	return nil, err
}

// refusedList is degradedList for an endpoint that every plan provides, where
// a 401 or 403 cannot mean "not on this plan" and so can only mean the token
// lacks the permission. With structured errors on, that refusal is returned as
// a classified error naming the permission, so a check over the list reports
// an error instead of passing over an empty list. With the flag off, and for
// 404 and every other status, it behaves exactly like degradedList (ADR 046
// §9).
func refusedList(err error, permissions ...string) ([]any, error) {
	if plugin.StructuredErrors() {
		var apiErr *cloudflare.Error
		if errors.As(err, &apiErr) && !isCredentialScope(apiErr) {
			switch apiErr.StatusCode {
			case http.StatusUnauthorized:
				return nil, llx.Unauthenticated(err, llx.WithPermissions(permissions...))
			case http.StatusForbidden:
				return nil, llx.Forbidden(err, llx.WithPermissions(permissions...))
			}
		}
	}
	return degradedList(err)
}

// unreadList reports a failed read of a list that every account or zone has, so
// that it never looks like an empty one. With structured errors on, a 401 or
// 403 is returned as a classified error naming the permission. Otherwise every
// response isUnavailable accepts leaves the field null. Other errors propagate
// unchanged.
func unreadList(err error, field *plugin.TValue[[]any], permissions ...string) ([]any, error) {
	if plugin.StructuredErrors() {
		if refused := classifyRefusal(err, permissions...); llx.KindOf(refused) != llx.KindOf(err) {
			return nil, refused
		}
	}
	if isUnavailable(err) {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return nil, err
}

// refusedErr classifies a 401 or 403 from an endpoint every plan provides as
// an authentication or permission error naming the permission, when
// structured errors are on. Every other error, and every error with the flag
// off, is returned unchanged. Unlike refusedList it never degrades to an empty
// value: the caller always gets an error.
func refusedErr(err error, permissions ...string) error {
	if plugin.StructuredErrors() {
		return classifyRefusal(err, permissions...)
	}
	return err
}

// classifyRefusal is refusedErr without the flag, for fields that never shipped
// an unclassified error.
func classifyRefusal(err error, permissions ...string) error {
	var apiErr *cloudflare.Error
	if errors.As(err, &apiErr) && !isCredentialScope(apiErr) {
		switch apiErr.StatusCode {
		case http.StatusUnauthorized:
			return llx.Unauthenticated(err, llx.WithPermissions(permissions...))
		case http.StatusForbidden:
			return llx.Forbidden(err, llx.WithPermissions(permissions...))
		}
	}
	return err
}

// cloudflareTimeLayouts are the timestamp formats seen on Cloudflare endpoints
// that report a date as a JSON string rather than an RFC 3339 timestamp. The
// client-certificate and content-scanning endpoints are the two cases we hit:
// both type the field as a string in cloudflare-go, and the wire format
// varies between RFC 3339 and Go's default time.Time rendering.
var cloudflareTimeLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02 15:04:05.999999999 -0700 MST",
	"2006-01-02 15:04:05 -0700 MST",
	"2006-01-02T15:04:05.999999999",
	"2006-01-02 15:04:05",
	"2006-01-02",
}

// parseCloudflareTime parses a string-typed Cloudflare timestamp, trying each
// known layout in turn. It reports false for an empty or unrecognized value so
// callers can surface the field as null rather than as a zero time, which would
// read as January 1 year 1 in a query result.
//
// This is a superset of parseRFC3339 in devices.go, which stays strict because
// the device endpoints are documented to emit RFC 3339. Use this one for the
// endpoints that type a date as a plain string in cloudflare-go, where the
// layout is not guaranteed.
func parseCloudflareTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range cloudflareTimeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// cfTimeString converts a string-typed Cloudflare timestamp into MQL time data,
// yielding null when the value is absent or unparseable.
func cfTimeString(s string) *llx.RawData {
	t, ok := parseCloudflareTime(s)
	if !ok {
		return llx.NilData
	}
	return llx.TimeDataPtr(&t)
}

// credentialScopeCodes are the Cloudflare error codes that blame the caller's
// credentials rather than the resource: the token is the wrong kind, or lacks the
// permission outright. The API still answers 403, so status alone cannot tell
// them apart from a plan-gated or unprovisioned product.
//
// They must not degrade to an empty result. cnspec scores on what the provider
// returns, so an empty list makes `list.all(...)`/`none(...)` pass vacuously and
// the account is reported compliant on data that was never read. An account with
// five API tokens scanned by an account-scoped token hits exactly this: the
// user-scoped token endpoint answers 9109, and all three api-token checks pass.
// Surfacing the error makes those checks report as errored, which is visible.
//
// The deny-list stays deliberately narrow. Cloudflare overloads 403 for
// plan-gated features too (bot management, leaked-credential checks, security.txt
// on a free zone), and those carry the generic code 10000. A zone whose plan does
// not include a feature genuinely has nothing to assess, so those keep degrading.
var credentialScopeCodes = map[int64]struct{}{
	// "Valid user-level authentication not found" — an account-scoped token used
	// against a user-scoped endpoint such as /user/tokens.
	9109: {},
	// "Authorization Failure: The authentication credentials are not authorized
	// to perform the request. Verify the credentials and try again."
	10002: {},
}

// notEnabledCodes are the 400 answers Cloudflare gives for a product the zone
// has not enabled or whose plan does not include it. Unlike the 403 plan
// gates these come back as bad requests, so they are listed by code.
var notEnabledCodes = map[int64]struct{}{
	// "Plan level does not allow custom certificates with type" (custom_certificates)
	1011: {},
	// "product has not been enabled" (leaked-credential-checks)
	11001: {},
}

// isNotEnabled reports a 400 that says the product is off for the zone. The
// content scanning endpoints answer with no code at all, only the message
// "File Upload Scan not enabled".
func isNotEnabled(apiErr *cloudflare.Error) bool {
	for _, e := range apiErr.Errors {
		if _, ok := notEnabledCodes[e.Code]; ok {
			return true
		}
		if e.Code == 0 && strings.HasSuffix(e.Message, " not enabled") {
			return true
		}
	}
	return false
}

// isUnavailable reports whether err may be degraded to a null/empty result
// instead of failing the query.
//
// 401, 403, and 404 mean the resource isn't available to the calling token — an
// unsupported plan, an unprovisioned product, or an absent resource — and empty
// is the honest answer for those. The exception is a failure the API attributes
// to the credentials themselves, which says nothing about whether the resource
// exists and so must surface. See credentialScopeCodes.
//
// cloudflare-go collapses the v0 typed *AuthenticationError/*AuthorizationError/
// *NotFoundError into a single *cloudflare.Error with a StatusCode.
func isUnavailable(err error) bool {
	var apiErr *cloudflare.Error
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		if isCredentialScope(apiErr) {
			return false
		}
	case http.StatusBadRequest:
		if !isNotEnabled(apiErr) {
			return false
		}
	// A retired endpoint (the legacy zone rate_limits API answers 410 "This
	// API has been deprecated") can't hold anything to assess.
	case http.StatusNotFound, http.StatusGone:
	default:
		return false
	}
	logDegraded(apiErr)
	return true
}

// logDegraded records that a response was turned into an empty/null result. The
// scan still succeeds, so without this the difference between "nothing is
// configured" and "nothing was readable" leaves no trace at all. Mirrors the
// warning the AWS provider emits when it degrades an AccessDenied region
// (providers/aws/resources/aws_acm.go).
func logDegraded(apiErr *cloudflare.Error) {
	ev := log.Warn().Int("status", apiErr.StatusCode)
	if apiErr.Request != nil && apiErr.Request.URL != nil {
		ev = ev.Str("path", apiErr.Request.URL.Path)
	}
	if len(apiErr.Errors) > 0 {
		ev = ev.Int64("code", apiErr.Errors[0].Code).Str("error", apiErr.Errors[0].Message)
	}
	ev.Msg("cloudflare> no data returned; reporting an empty result for this resource")
}

// isCredentialScope reports whether the API blamed the caller's credentials, as
// opposed to the resource being absent or not enabled.
//
// Every 401 or 403 on a wrangler OAuth token counts: its scopes are fixed by
// wrangler, so a refusal there means the login lacks the scope, and reading it
// as "not enabled" would report data that was never read.
func isCredentialScope(apiErr *cloudflare.Error) bool {
	if (apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden) &&
		connection.IsOAuthResponse(apiErr.Response) {
		return true
	}
	for _, e := range apiErr.Errors {
		if _, ok := credentialScopeCodes[e.Code]; ok {
			return true
		}
	}
	return false
}

// singularErr decides how a failed read of a single value is reported. With
// structured errors off, a response isUnavailable accepts reads as null
// (reported as null=true), as the provider's other singular fields do. With
// the flag on, a 401 or 403 is classified as an authentication or permission
// error, and everything else is returned unchanged.
func singularErr(err error, permissions ...string) (null bool, out error) {
	if !plugin.StructuredErrors() && isUnavailable(err) {
		return true, nil
	}
	return false, refusedErr(err, permissions...)
}

// planGatedErr is singularErr for a feature only some plans include. With
// structured errors on, a 403 whose message says the plan or entitlement does
// not include the feature, or a 400 isNotEnabled accepts, is classified as not
// applicable; a 404 means nothing is configured and reads as null; a 401 or a
// credential-scope 403 is an authentication or permission error. Any other
// 403 says nothing that tells a plan gate from a missing permission, so it is
// returned unclassified.
func planGatedErr(err error) (null bool, out error) {
	if !plugin.StructuredErrors() {
		return singularErr(err)
	}
	var apiErr *cloudflare.Error
	if !errors.As(err, &apiErr) {
		return false, err
	}
	switch apiErr.StatusCode {
	case http.StatusNotFound:
		return true, nil
	case http.StatusUnauthorized:
		return false, llx.Unauthenticated(err)
	case http.StatusBadRequest:
		if isNotEnabled(apiErr) {
			return false, llx.NotApplicable(err)
		}
	case http.StatusForbidden:
		if isCredentialScope(apiErr) {
			return false, llx.Forbidden(err)
		}
		if isPlanGateMessage(apiErr) {
			return false, llx.NotApplicable(err)
		}
	}
	return false, err
}

// isPlanGateMessage reports a 403 whose message blames the plan or the
// account's entitlements rather than the token.
func isPlanGateMessage(apiErr *cloudflare.Error) bool {
	for _, e := range apiErr.Errors {
		msg := strings.ToLower(e.Message)
		if strings.Contains(msg, "entitle") || strings.Contains(msg, "not available on your plan") ||
			strings.Contains(msg, "plan does not") || strings.Contains(msg, "upgrade your plan") ||
			strings.Contains(msg, "enterprise") {
			return true
		}
	}
	return false
}
