// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
)

// grafanaSsoSettingsJSON mirrors one element of /api/v1/sso-settings.
// Settings is provider-specific; Grafana redacts secret fields server-side.
type grafanaSsoSettingsJSON struct {
	ID       string         `json:"id"`
	Provider string         `json:"provider"`
	Source   string         `json:"source"`
	Settings map[string]any `json:"settings"`
}

// ssoSettings queries /api/v1/sso-settings, listing all configured identity
// providers. On versions without the endpoint it returns 404 and we surface an
// empty list. A 403 is a refusal; without structured errors it returns the
// empty list as before. Grafana answers 200 with only the providers the
// caller may read, so an organization admin gets an empty list.
func (g *mqlGrafana) ssoSettings() ([]any, error) {
	conn, err := grafanaConnection(g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	resp, err := conn.Get(context.Background(), "/api/v1/sso-settings")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		if !plugin.StructuredErrors() {
			return []any{}, nil
		}
		return nil, forbiddenError(resp, "/api/v1/sso-settings", "settings:read")
	}
	if resp.StatusCode == http.StatusNotFound {
		return []any{}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("grafana: GET /api/v1/sso-settings returned status %d", resp.StatusCode)
	}

	var raw []grafanaSsoSettingsJSON
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("grafana: decoding /api/v1/sso-settings response: %w", err)
	}

	list := make([]any, 0, len(raw))
	for _, s := range raw {
		res, err := buildSsoSettingsResource(g.MqlRuntime, s)
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

// buildSsoSettingsResource converts a single grafanaSsoSettingsJSON to an
// MQL grafana.ssoSettings resource.
func buildSsoSettingsResource(runtime *plugin.Runtime, s grafanaSsoSettingsJSON) (plugin.Resource, error) {
	settingsDict, err := convert.JsonToDict(s.Settings)
	if err != nil {
		return nil, fmt.Errorf("grafana: converting sso settings for %s: %w", s.Provider, err)
	}

	enabled, allowSignUp, hasRestriction := ssoSettingsSummary(s.Settings)

	return CreateResource(runtime, "grafana.ssoSettings", map[string]*llx.RawData{
		"provider":             llx.StringData(s.Provider),
		"source":               llx.StringData(s.Source),
		"enabled":              llx.BoolData(enabled),
		"settings":             llx.DictData(settingsDict),
		"allowSignUp":          llx.BoolData(allowSignUp),
		"hasDomainRestriction": llx.BoolData(hasRestriction),
	})
}

// ssoProviders is the list of ssoSettings under a name that no resource shares.
// The path grafana.ssoSettings resolves to the resource, never to the field.
func (g *mqlGrafana) ssoProviders() ([]any, error) {
	settings := g.GetSsoSettings()
	return settings.Data, settings.Error
}

// initGrafanaSsoSettings looks up one identity provider by name. Without a
// name there is nothing to select, and falling through would build a resource
// whose fields were never set, so it is an error that names the list.
func initGrafanaSsoSettings(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	provider := ""
	if raw, ok := args["provider"]; ok {
		provider, _ = raw.Value.(string)
	}
	if provider == "" {
		return nil, nil, errors.New(`grafana.ssoSettings needs a provider, for example grafana.ssoSettings(provider: "github"); use grafana.ssoProviders to list all of them`)
	}

	grafanaRes, err := NewResource(runtime, "grafana", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	providers := grafanaRes.(*mqlGrafana).GetSsoSettings()
	if providers.Error != nil {
		return nil, nil, providers.Error
	}
	for _, raw := range providers.Data {
		if s, ok := raw.(*mqlGrafanaSsoSettings); ok && s.Provider.Data == provider {
			return nil, s, nil
		}
	}
	return nil, nil, fmt.Errorf("grafana.ssoSettings with provider %q not found", provider)
}

func (s *mqlGrafanaSsoSettings) id() (string, error) {
	return "grafana-sso/" + s.Provider.Data, nil
}

// initGrafanaSamlSettings delegates to the parent grafana resource when the
// SAML settings are accessed directly (e.g. grafana.samlSettings.enabled).
func initGrafanaSamlSettings(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}
	grafanaRes, err := NewResource(runtime, "grafana", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	saml := grafanaRes.(*mqlGrafana).GetSamlSettings()
	if saml.Error != nil {
		return nil, nil, saml.Error
	}
	return nil, saml.Data, nil
}

// samlSettings fetches /api/v1/sso-settings/saml directly and surfaces the
// security-relevant fields (signing, encryption, logout, signup policy).
// Returns an empty resource (enabled=false) on instances without SAML (404). A
// 403 is a refusal; without structured errors it returns the empty resource as
// before.
func (g *mqlGrafana) samlSettings() (*mqlGrafanaSamlSettings, error) {
	conn, err := grafanaConnection(g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	resp, err := conn.Get(context.Background(), "/api/v1/sso-settings/saml")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	args := map[string]*llx.RawData{
		"enabled":              llx.BoolData(false),
		"source":               llx.StringData(""),
		"signatureAlgorithm":   llx.StringData(""),
		"signRequests":         llx.BoolData(false),
		"singleLogoutEnabled":  llx.BoolData(false),
		"allowIdpInitiated":    llx.BoolData(false),
		"allowSignUp":          llx.BoolData(false),
		"allowedOrganizations": llx.StringData(""),
		"skipOrgRoleSync":      llx.BoolData(false),
		"settings":             llx.DictData(nil),
	}

	notConfigured := func() (*mqlGrafanaSamlSettings, error) {
		res, err := CreateResource(g.MqlRuntime, "grafana.samlSettings", args)
		if err != nil {
			return nil, err
		}
		return res.(*mqlGrafanaSamlSettings), nil
	}
	if resp.StatusCode == http.StatusForbidden {
		if !plugin.StructuredErrors() {
			return notConfigured()
		}
		return nil, forbiddenError(resp, "/api/v1/sso-settings/saml", "settings:read")
	}
	if resp.StatusCode == http.StatusNotFound {
		return notConfigured()
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("grafana: GET /api/v1/sso-settings/saml returned status %d", resp.StatusCode)
	}

	var saml grafanaSsoSettingsJSON
	if err := json.NewDecoder(resp.Body).Decode(&saml); err != nil {
		return nil, fmt.Errorf("grafana: decoding /api/v1/sso-settings/saml response: %w", err)
	}

	settingsDict, err := convert.JsonToDict(saml.Settings)
	if err != nil {
		return nil, fmt.Errorf("grafana: converting saml settings: %w", err)
	}

	applySamlSettings(args, saml)
	args["settings"] = llx.DictData(settingsDict)

	res, err := CreateResource(g.MqlRuntime, "grafana.samlSettings", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlGrafanaSamlSettings), nil
}

func (s *mqlGrafanaSamlSettings) id() (string, error) {
	return "grafana-sso/saml", nil
}

// boolFromAny extracts a bool from a JSON-decoded value. Grafana settings are
// often stored as strings even for boolean keys, so accept both.
func boolFromAny(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		b, _ := strconv.ParseBool(strings.TrimSpace(x))
		return b
	}
	return false
}

func stringFromAny(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// ssoSettingsSummary derives the enabled, allowSignUp and hasDomainRestriction
// fields of grafana.ssoSettings from a provider's settings map.
func ssoSettingsSummary(settings map[string]any) (enabled bool, allowSignUp bool, hasRestriction bool) {
	enabled = boolFromAny(ssoSetting(settings, "enabled"))
	allowSignUp = boolFromAny(ssoSetting(settings, "allow_sign_up"))
	// Any of the allowed_* lists limits who can sign in.
	hasRestriction = len(listFromAny(ssoSetting(settings, "allowed_domains"))) > 0 ||
		len(listFromAny(ssoSetting(settings, "allowed_organizations"))) > 0 ||
		len(listFromAny(ssoSetting(settings, "allowed_groups"))) > 0
	return enabled, allowSignUp, hasRestriction
}

// applySamlSettings fills the grafana.samlSettings fields from a decoded
// /api/v1/sso-settings/saml response.
func applySamlSettings(args map[string]*llx.RawData, saml grafanaSsoSettingsJSON) {
	sigAlg := strings.TrimSpace(stringFromAny(ssoSetting(saml.Settings, "signature_algorithm")))
	args["enabled"] = llx.BoolData(boolFromAny(ssoSetting(saml.Settings, "enabled")))
	args["source"] = llx.StringData(saml.Source)
	args["signatureAlgorithm"] = llx.StringData(sigAlg)
	// Grafana has no separate switch for request signing: it signs
	// AuthnRequests and logout requests whenever signature_algorithm is set.
	args["signRequests"] = llx.BoolData(sigAlg != "")
	args["singleLogoutEnabled"] = llx.BoolData(boolFromAny(ssoSetting(saml.Settings, "single_logout")))
	args["allowIdpInitiated"] = llx.BoolData(boolFromAny(ssoSetting(saml.Settings, "allow_idp_initiated")))
	args["allowSignUp"] = llx.BoolData(boolFromAny(ssoSetting(saml.Settings, "allow_sign_up")))
	args["allowedOrganizations"] = llx.StringData(strings.Join(listFromAny(ssoSetting(saml.Settings, "allowed_organizations")), ","))
	args["skipOrgRoleSync"] = llx.BoolData(boolFromAny(ssoSetting(saml.Settings, "skip_org_role_sync")))
}

// ssoSetting looks up a setting by its snake_case option name. The SSO
// settings API returns keys in lowerCamelCase (Grafana converts them in
// SSOSettings.MarshalJSON), so that form is tried first; the snake_case form
// is kept as a fallback.
func ssoSetting(settings map[string]any, snakeKey string) any {
	if v, ok := settings[snakeToLowerCamel(snakeKey)]; ok {
		return v
	}
	return settings[snakeKey]
}

func snakeToLowerCamel(s string) string {
	parts := strings.Split(s, "_")
	for i := 1; i < len(parts); i++ {
		if parts[i] != "" {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	return strings.Join(parts, "")
}

// listFromAny reads a list-valued SSO setting. Grafana stores these as a
// JSON array, as a JSON-encoded array string (what the Grafana UI saves, so
// an empty selection is "[]"), or as a comma or space separated string (the
// config file form).
func listFromAny(v any) []string {
	var items []string
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok {
				items = append(items, s)
			}
		}
	case []string:
		items = x
	case string:
		t := strings.TrimSpace(x)
		var arr []string
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") && json.Unmarshal([]byte(t), &arr) == nil {
			items = arr
		} else {
			items = strings.FieldsFunc(t, func(r rune) bool {
				return r == ',' || r == ' ' || r == '\t' || r == '\n'
			})
		}
	}
	out := make([]string, 0, len(items))
	for _, s := range items {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}
