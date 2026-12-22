// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const adminSettingsPath = "/api/admin/settings"

// grafanaSettings mirrors /api/admin/settings: section -> key -> value. Grafana
// returns only the sections the caller may read and redacts secret values.
type grafanaSettings map[string]map[string]string

// lookup returns the value of key in section and whether it was present.
func (s grafanaSettings) lookup(section, key string) (string, bool) {
	sec, ok := s[section]
	if !ok {
		return "", false
	}
	v, ok := sec[key]
	return v, ok
}

// lookupBool returns the boolean value of key in section. ok is false when the
// key is absent or its value is not a boolean.
func (s grafanaSettings) lookupBool(section, key string) (bool, bool) {
	v, ok := s.lookup(section, key)
	if !ok {
		return false, false
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return false, false
	}
	return b, true
}

type mqlGrafanaInternal struct {
	settingsLock    sync.Mutex
	settingsFetched bool
	settings        grafanaSettings
	settingsErr     error
}

// decodeGrafanaSettings decodes an /api/admin/settings response body.
func decodeGrafanaSettings(r io.Reader) (grafanaSettings, error) {
	var s grafanaSettings
	if err := json.NewDecoder(r).Decode(&s); err != nil {
		return nil, fmt.Errorf("grafana: decoding %s response: %w", adminSettingsPath, err)
	}
	return s, nil
}

// adminSettings fetches /api/admin/settings once per scan.
func (g *mqlGrafana) adminSettings() (grafanaSettings, error) {
	g.settingsLock.Lock()
	defer g.settingsLock.Unlock()
	if g.settingsFetched {
		return g.settings, g.settingsErr
	}
	g.settings, g.settingsErr = g.fetchAdminSettings()
	g.settingsFetched = true
	return g.settings, g.settingsErr
}

func (g *mqlGrafana) fetchAdminSettings() (grafanaSettings, error) {
	conn, err := grafanaConnection(g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	resp, err := conn.Get(context.Background(), adminSettingsPath)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return nil, llx.Unauthenticated(fmt.Errorf("grafana: GET %s returned status %d", adminSettingsPath, resp.StatusCode))
	case http.StatusForbidden:
		return nil, forbiddenError(resp, adminSettingsPath, "settings:read")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("grafana: GET %s returned status %d", adminSettingsPath, resp.StatusCode)
	}
	return decodeGrafanaSettings(resp.Body)
}

func (g *mqlGrafana) settingString(field *plugin.TValue[string], section, key string) (string, error) {
	s, err := g.adminSettings()
	if err != nil {
		return "", err
	}
	v, ok := s.lookup(section, key)
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return v, nil
}

func (g *mqlGrafana) settingBool(field *plugin.TValue[bool], section, key string) (bool, error) {
	s, err := g.adminSettings()
	if err != nil {
		return false, err
	}
	v, ok := s.lookupBool(section, key)
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return v, nil
}

func (g *mqlGrafana) serverProtocol() (string, error) {
	return g.settingString(&g.ServerProtocol, "server", "protocol")
}

func (g *mqlGrafana) serverMinTlsVersion() (string, error) {
	return g.settingString(&g.ServerMinTlsVersion, "server", "min_tls_version")
}

// databaseURL returns the [database] url setting. When it is set, Grafana takes
// the engine from it and ignores type, which the settings API still reports with
// its default. An sslmode parameter in the URL wins over ssl_mode.
func (s grafanaSettings) databaseURL() *url.URL {
	v, _ := s.lookup("database", "url")
	if v = strings.TrimSpace(v); v == "" {
		return nil
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme == "" {
		return nil
	}
	return u
}

func (g *mqlGrafana) databaseType() (string, error) {
	s, err := g.adminSettings()
	if err != nil {
		return "", err
	}
	if u := s.databaseURL(); u != nil {
		return u.Scheme, nil
	}
	return g.settingString(&g.DatabaseType, "database", "type")
}

func (g *mqlGrafana) databaseSslMode() (string, error) {
	s, err := g.adminSettings()
	if err != nil {
		return "", err
	}
	if u := s.databaseURL(); u != nil {
		if mode := u.Query().Get("sslmode"); mode != "" {
			return mode, nil
		}
	}
	return g.settingString(&g.DatabaseSslMode, "database", "ssl_mode")
}

func (g *mqlGrafana) smtpEnabled() (bool, error) {
	return g.settingBool(&g.SmtpEnabled, "smtp", "enabled")
}

func (g *mqlGrafana) smtpStartTlsPolicy() (string, error) {
	return g.settingString(&g.SmtpStartTlsPolicy, "smtp", "startTLS_policy")
}

func (g *mqlGrafana) smtpSkipVerify() (bool, error) {
	return g.settingBool(&g.SmtpSkipVerify, "smtp", "skip_verify")
}

func (g *mqlGrafana) anonymousAccessEnabled() (bool, error) {
	return g.settingBool(&g.AnonymousAccessEnabled, "auth.anonymous", "enabled")
}

func (g *mqlGrafana) anonymousAccessRole() (string, error) {
	return g.settingString(&g.AnonymousAccessRole, "auth.anonymous", "org_role")
}

func (g *mqlGrafana) anonymousAccessOrganizationName() (string, error) {
	return g.settingString(&g.AnonymousAccessOrganizationName, "auth.anonymous", "org_name")
}
