// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/auth0/go-auth0/v3/management/core"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/auth0/connection"
	"go.mondoo.com/mql/types"
)

func (r *mqlAuth0) id() (string, error) {
	return "auth0", nil
}

// initAuth0Tenant reads the tenant-wide settings singleton. It is queried
// directly (auth0.tenant); its cache key is the tenant domain, since there is
// exactly one tenant per connection.
func initAuth0Tenant(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}

	conn := runtime.Connection.(*connection.Auth0Connection)
	t, err := conn.Client().Tenants.Settings.Get(context.Background(), &management.GetTenantSettingsRequestParameters{})
	if err != nil {
		return nil, nil, classifyAuth0Error(err, "read:tenant_settings")
	}

	flags := map[string]any{}
	if t.Flags != nil {
		flags, err = jsonDict(t.Flags)
		if err != nil {
			return nil, nil, err
		}
	}

	args["__id"] = llx.StringData(conn.Domain())
	args["friendlyName"] = llx.StringDataPtr(t.FriendlyName)
	args["supportEmail"] = llx.StringDataPtr(t.SupportEmail)
	args["supportUrl"] = llx.StringDataPtr(t.SupportURL)
	args["pictureUrl"] = llx.StringDataPtr(t.PictureURL)
	args["allowedLogoutUrls"] = llx.ArrayData(strList(t.AllowedLogoutURLs), types.String)
	args["sessionLifetime"] = floatPtr(t.SessionLifetime)
	args["idleSessionLifetime"] = floatPtr(t.IdleSessionLifetime)
	args["defaultAudience"] = llx.StringDataPtr(t.DefaultAudience)
	args["defaultDirectory"] = llx.StringDataPtr(t.DefaultDirectory)
	args["enabledLocales"] = llx.ArrayData(strList(t.EnabledLocales), types.String)
	args["flags"] = llx.DictData(flags)
	oidcPrompt, anonLifetime, anonCookie := tenantSessionSettings(t.Sessions)
	args["oidcLogoutPromptEnabled"] = llx.BoolDataPtr(oidcPrompt)
	args["anonymousSessionLifetime"] = llx.IntDataPtr(anonLifetime)
	args["anonymousSessionCookieEnabled"] = llx.BoolDataPtr(anonCookie)
	args["clientIdMetadataDocumentSupported"] = llx.BoolDataPtr(t.ClientIDMetadataDocumentSupported)
	args["clientIdMetadataDocumentDynamicRegistrationSupported"] = llx.BoolDataPtr(t.ClientIDMetadataDocumentDynamicRegistrationSupported)
	return args, nil, nil
}

// tenantSessionSettings returns the OIDC logout prompt flag and the anonymous
// session lifetime and cookie flag, each nil when the API did not report it.
func tenantSessionSettings(s *management.TenantSettingsSessions) (oidcLogoutPrompt *bool, anonymousLifetime *int, anonymousCookie *bool) {
	if s == nil {
		return nil, nil, nil
	}
	if s.Anonymous != nil {
		anonymousLifetime = s.Anonymous.LifetimeInMinutes
		anonymousCookie = s.Anonymous.ActivateCookie
	}
	return s.OidcLogoutPromptEnabled, anonymousLifetime, anonymousCookie
}

// auth0conn returns the Auth0 connection backing this runtime.
func (r *mqlAuth0) conn() *connection.Auth0Connection {
	return r.MqlRuntime.Connection.(*connection.Auth0Connection)
}

// strList converts a string slice (or a slice of string enums, as returned by
// the SDK) into an MQL string array value. A nil slice is an empty list.
func strList[T ~string](s []T) []any {
	res := make([]any, 0, len(s))
	for _, v := range s {
		res = append(res, string(v))
	}
	return res
}

// enumPtr converts an optional SDK enum into an optional string, preserving an
// absent value as nil.
func enumPtr[T ~string](v *T) *string {
	if v == nil {
		return nil
	}
	s := string(*v)
	return &s
}

// enumVal converts a non-pointer SDK enum into an optional string. The SDK
// decodes an absent enum as its zero value, so an empty string is nil.
func enumVal[T ~string](v T) *string {
	if v == "" {
		return nil
	}
	s := string(v)
	return &s
}

// nonZeroTime returns a pointer to t, or nil when the SDK decoded an absent
// timestamp as the zero time.
func nonZeroTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// floatPtr converts a *float64 into an MQL float value, preserving nil as null.
func floatPtr(v *float64) *llx.RawData {
	if v == nil {
		return llx.NilData
	}
	return llx.FloatData(*v)
}

// mapBool safely extracts a boolean value from a loosely typed JSON map
// (map[string]interface{}), returning nil when the key is absent or not a bool.
func mapBool(m map[string]any, key string) *bool {
	if m == nil {
		return nil
	}
	if v, ok := m[key].(bool); ok {
		return &v
	}
	return nil
}

// mapInt safely extracts an integer value from a loosely typed JSON map,
// tolerating the float64 that encoding/json produces for numbers.
func mapInt(m map[string]any, key string) *int64 {
	if m == nil {
		return nil
	}
	switch v := m[key].(type) {
	case float64:
		i := int64(v)
		return &i
	case int:
		i := int64(v)
		return &i
	case int64:
		return &v
	}
	return nil
}

// mapDict extracts a nested JSON object from a loosely typed JSON map,
// returning nil when the key is absent or not an object.
func mapDict(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	v, _ := m[key].(map[string]any)
	return v
}

// mapString extracts a string value from a loosely typed JSON map, returning
// nil when the key is absent or not a string.
func mapString(m map[string]any, key string) *string {
	if m == nil {
		return nil
	}
	if v, ok := m[key].(string); ok {
		return &v
	}
	return nil
}

// mapStrings extracts a list of strings from a loosely typed JSON map,
// returning nil when the key is absent or not a list. Non-string elements are
// skipped.
func mapStrings(m map[string]any, key string) []any {
	if m == nil {
		return nil
	}
	list, ok := m[key].([]any)
	if !ok {
		return nil
	}
	res := make([]any, 0, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok {
			res = append(res, s)
		}
	}
	return res
}

// stringListData converts a list from mapStrings into an MQL string list,
// preserving nil as null.
func stringListData(v []any) *llx.RawData {
	if v == nil {
		return llx.NilData
	}
	return llx.ArrayData(v, types.String)
}

// extraProperties is implemented by SDK types that keep the response keys they
// do not model in an unexported map, which their MarshalJSON leaves out.
type extraProperties interface {
	GetExtraProperties() map[string]any
}

// jsonDict renders an SDK value as the JSON object the API returned: the keys
// the SDK models plus any it does not.
func jsonDict(v any) (map[string]any, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	res := map[string]any{}
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, err
	}
	if ep, ok := v.(extraProperties); ok {
		for k, val := range ep.GetExtraProperties() {
			if _, exists := res[k]; !exists {
				res[k] = val
			}
		}
	}
	return res, nil
}

// jsonDictSlice renders a slice of SDK values as a list of JSON objects.
func jsonDictSlice[T any](items []T) ([]any, error) {
	res := make([]any, 0, len(items))
	for i := range items {
		d, err := jsonDict(items[i])
		if err != nil {
			return nil, err
		}
		res = append(res, d)
	}
	return res, nil
}

// maxPages bounds a paginated walk, so a server that never reports the end of
// a listing cannot keep the walk going forever.
const maxPages = 10000

// collectPages walks every page of an SDK listing, starting from the first
// page the caller fetched. A cursor seen before ends the walk, so a server
// that hands back the same cursor cannot loop it.
func collectPages[C comparable, T any, R any](ctx context.Context, page *core.Page[C, T, R], err error) ([]T, error) {
	if err != nil {
		return nil, err
	}
	var all []T
	seen := map[string]struct{}{}
	for i := 0; page != nil && i < maxPages; i++ {
		all = append(all, page.Results...)
		if page.RawResponse.Done || len(page.Results) == 0 {
			break
		}
		key := cursorKey(page.RawResponse.Next)
		if _, dup := seen[key]; dup {
			break
		}
		seen[key] = struct{}{}

		page, err = page.GetNextPage(ctx)
		if errors.Is(err, core.ErrNoPages) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	return all, nil
}

// cursorKey renders a page cursor (a page number or an opaque checkpoint
// string, both passed by pointer) as a comparable string.
func cursorKey(c any) string {
	switch v := c.(type) {
	case *string:
		if v == nil {
			return ""
		}
		return "s:" + *v
	case *int:
		if v == nil {
			return ""
		}
		return fmt.Sprintf("i:%d", *v)
	}
	return fmt.Sprintf("%v", c)
}
