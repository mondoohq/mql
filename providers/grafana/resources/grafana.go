// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const healthPath = "/api/health"

func (g *mqlGrafana) id() (string, error) {
	return "grafana", nil
}

// version reads the version from the health endpoint, which leaves it out when
// the server is configured with [auth.anonymous] hide_version.
func (g *mqlGrafana) version() (string, error) {
	conn, err := grafanaConnection(g.MqlRuntime)
	if err != nil {
		return "", err
	}
	resp, err := conn.Get(context.Background(), healthPath)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("grafana: GET %s returned status %d", healthPath, resp.StatusCode)
	}
	var health struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
		return "", fmt.Errorf("grafana: decoding %s response: %w", healthPath, err)
	}
	if health.Version == "" {
		g.Version.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return health.Version, nil
}
