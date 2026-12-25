// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sort"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/opensearch/connection"
)

// pathSecurityHealth is the security plugin's health endpoint. It answers
// without credentials, and only exists while the plugin is active.
const pathSecurityHealth = "/_plugins/_security/health"

// pathSecurityDashboardsInfo returns the settings the security plugin shares
// with OpenSearch Dashboards, including the password rule. Any authenticated
// user can read it.
const pathSecurityDashboardsInfo = "/_plugins/_security/dashboardsinfo"

func (r *mqlOpensearchCluster) securityPluginEnabled() (bool, error) {
	return securityPluginActive(osConnection(r.MqlRuntime).Get(pathSecurityHealth, nil))
}

// securityPluginActive reads the answer of the security health endpoint. A
// cluster without the plugin, or with plugins.security.disabled, has no
// handler for the path; any other failure says nothing about the plugin and
// stays an error.
func securityPluginActive(err error) (bool, error) {
	if err == nil {
		return true, nil
	}
	if connection.IsNoHandler(err) {
		return false, nil
	}
	return false, refusal(err)
}

// osAuthFailureListener is one entry of auth_failure_listeners in the security
// config. Settings the configuration leaves out are absent from the API
// answer, so each is a pointer.
type osAuthFailureListener struct {
	Type                  *string `json:"type"`
	AuthenticationBackend *string `json:"authentication_backend"`
	AllowedTries          *int64  `json:"allowed_tries"`
	TimeWindowSeconds     *int64  `json:"time_window_seconds"`
	BlockExpirySeconds    *int64  `json:"block_expiry_seconds"`
	MaxBlockedClients     *int64  `json:"max_blocked_clients"`
	MaxTrackedClients     *int64  `json:"max_tracked_clients"`
}

// osXFF is the X-Forwarded-For handling of the security config.
type osXFF struct {
	Enabled         bool    `json:"enabled"`
	InternalProxies *string `json:"internalProxies"`
	RemoteIPHeader  *string `json:"remoteIpHeader"`
}

// osAPITokens is the API token section of the security config, present from
// OpenSearch 3.0.
type osAPITokens struct {
	Enabled            *bool  `json:"enabled"`
	MaxDurationSeconds *int64 `json:"max_duration_seconds"`
	MaxTokens          *int64 `json:"max_tokens"`
}

// authFailureListenerArgs maps the auth failure listeners onto resource
// arguments, sorted by name. Each id carries the listener name, which is the
// listener's key in the security config.
func authFailureListenerArgs(securityID string, listeners map[string]osAuthFailureListener) []map[string]*llx.RawData {
	names := make([]string, 0, len(listeners))
	for name := range listeners {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]map[string]*llx.RawData, 0, len(names))
	for _, name := range names {
		l := listeners[name]
		out = append(out, map[string]*llx.RawData{
			"__id":                  llx.StringData(securityID + "/authFailureListener/" + name),
			"name":                  llx.StringData(name),
			"type":                  llx.StringDataPtr(l.Type),
			"authenticationBackend": llx.StringDataPtr(l.AuthenticationBackend),
			"allowedTries":          llx.IntDataPtr(l.AllowedTries),
			"timeWindowSeconds":     llx.IntDataPtr(l.TimeWindowSeconds),
			"blockExpirySeconds":    llx.IntDataPtr(l.BlockExpirySeconds),
			"maxBlockedClients":     llx.IntDataPtr(l.MaxBlockedClients),
			"maxTrackedClients":     llx.IntDataPtr(l.MaxTrackedClients),
		})
	}
	return out
}

func (r *mqlOpensearchCluster) authFailureListeners(securityID string, listeners map[string]osAuthFailureListener) ([]any, error) {
	list := []any{}
	for _, args := range authFailureListenerArgs(securityID, listeners) {
		res, err := CreateResource(r.MqlRuntime, "opensearch.security.authFailureListener", args)
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

// apiTokenArgs maps the API token section onto resource arguments, null when
// the cluster's security plugin has no API tokens.
func apiTokenArgs(t *osAPITokens) map[string]*llx.RawData {
	if t == nil {
		t = &osAPITokens{}
	}
	return map[string]*llx.RawData{
		"apiTokensEnabled":            llx.BoolDataPtr(t.Enabled),
		"apiTokensMaxDurationSeconds": llx.IntDataPtr(t.MaxDurationSeconds),
		"apiTokensMaxCount":           llx.IntDataPtr(t.MaxTokens),
	}
}

// osDashboardsInfo is the subset of the dashboards info used here.
type osDashboardsInfo struct {
	PasswordValidationRegex string `json:"password_validation_regex"`
}

func (r *mqlOpensearchSecurity) passwordValidationRegex() (string, error) {
	var info osDashboardsInfo
	if err := osConnection(r.MqlRuntime).Get(pathSecurityDashboardsInfo, &info); err != nil {
		if connection.IsPermissionError(err) && !plugin.StructuredErrors() {
			r.PasswordValidationRegex.State = plugin.StateIsSet | plugin.StateIsNull
			return "", nil
		}
		return "", refusal(err)
	}
	if info.PasswordValidationRegex == "" {
		r.PasswordValidationRegex.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return info.PasswordValidationRegex, nil
}
