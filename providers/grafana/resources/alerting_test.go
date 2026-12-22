// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestContactPointTLSSkipVerify(t *testing.T) {
	tests := []struct {
		name     string
		settings map[string]any
		want     bool
	}{
		{"nil settings", nil, false},
		{"empty settings", map[string]any{}, false},
		{
			"flat tlsConfig skip",
			map[string]any{"tlsConfig": map[string]any{"insecureSkipVerify": true}},
			true,
		},
		{
			"flat tlsConfig no skip",
			map[string]any{"tlsConfig": map[string]any{"insecureSkipVerify": false}},
			false,
		},
		{
			"nested httpConfig.tlsConfig skip",
			map[string]any{"httpConfig": map[string]any{"tlsConfig": map[string]any{"insecureSkipVerify": true}}},
			true,
		},
		{
			// insecureSkipVerify carried as a string must not be read as a bool.
			"non-bool insecureSkipVerify ignored",
			map[string]any{"tlsConfig": map[string]any{"insecureSkipVerify": "true"}},
			false,
		},
		{
			// tlsConfig present but the wrong shape must not panic.
			"tlsConfig wrong type",
			map[string]any{"tlsConfig": "oops"},
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, contactPointTLSSkipVerify(tt.settings))
		})
	}
}

// Measured: grafana/grafana 13.4.0 (Docker), 2026-12-21, the settings of seven
// contact points in GET /api/v1/provisioning/contact-points.
var measuredContactPoints = []struct {
	name, cpType, settings string
	wantURL                string
	wantRedacted           bool
	wantHTTPS              bool // meaningful only when the URL is not redacted
	wantAuth               bool
}{
	{"alertmanager with basic auth", "prometheus-alertmanager", `{"basicAuthPassword":"[REDACTED]","basicAuthUser":"u","url":"http://am:9093"}`, "http://am:9093", false, false, true},
	{"discord", "discord", `{"url":"[REDACTED]"}`, "", true, false, false},
	{"webhook with bearer token", "webhook", `{"authorization_credentials":"[REDACTED]","authorization_scheme":"Bearer","tlsConfig":{"insecureSkipVerify":true},"url":"https://hook/x"}`, "https://hook/x", false, true, true},
	{"webhook with an empty username", "webhook", `{"url":"http://hook/x","username":""}`, "http://hook/x", false, false, false},
	{"kafka", "kafka", `{"kafkaRestProxy":"http://kafka:8082","kafkaTopic":"t"}`, "http://kafka:8082", false, false, false},
	{"opsgenie", "opsgenie", `{"apiKey":"[REDACTED]","apiUrl":"https://api.opsgenie.com/v2/alerts"}`, "https://api.opsgenie.com/v2/alerts", false, true, false},
	{"slack with a bot name", "slack", `{"url":"[REDACTED]","username":"grafana-bot"}`, "", true, false, false},
}

func TestContactPointFields(t *testing.T) {
	for _, tt := range measuredContactPoints {
		t.Run(tt.name, func(t *testing.T) {
			var settings map[string]any
			require.NoError(t, json.Unmarshal([]byte(tt.settings), &settings))
			cp := &mqlGrafanaContactPoint{}
			cp.Type.Data = tt.cpType
			cp.Settings.Data = settings

			url := cp.GetUrl()
			assert.Equal(t, tt.wantURL, url.Data)
			assert.Equal(t, tt.wantRedacted, url.IsNull())
			https := cp.GetIsHttps()
			assert.Equal(t, tt.wantRedacted, https.IsNull())
			assert.Equal(t, tt.wantHTTPS, https.Data)
			assert.Equal(t, tt.wantAuth, cp.GetHasHttpAuth().Data)
		})
	}
}

func TestContactPointURL(t *testing.T) {
	// Synthetic: shapes no target showed.
	tests := []struct {
		name         string
		settings     map[string]any
		want         string
		wantRedacted bool
	}{
		{"nil settings", nil, "", false},
		{"url wins", map[string]any{"url": "https://a", "webhookUrl": "https://b"}, "https://a", false},
		{"webex and jira", map[string]any{"api_url": "https://a"}, "https://a", false},
		{"non-string url", map[string]any{"url": 42}, "", false},
		{"empty url falls through", map[string]any{"url": "", "endpointUrl": "https://a"}, "https://a", false},
		{"redacted under another key", map[string]any{"url": "", "webhookUrl": "[REDACTED]"}, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, redacted := contactPointURL(tt.settings)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.wantRedacted, redacted)
		})
	}
}

func TestContactPointURLIsHTTPS(t *testing.T) {
	// Synthetic: no target showed these.
	assert.True(t, contactPointURLIsHTTPS(""), "no URL is not flagged")
	assert.True(t, contactPointURLIsHTTPS("HTTPS://a"))
	assert.True(t, contactPointURLIsHTTPS("https://a, https://b"))
	assert.False(t, contactPointURLIsHTTPS("https://a, http://b"))
}

func TestContactPointHasHTTPAuth(t *testing.T) {
	// Synthetic: shapes no target showed.
	tests := []struct {
		name     string
		settings map[string]any
		want     bool
	}{
		{"nil settings", nil, false},
		{"username", map[string]any{"username": "alice"}, true},
		{"jira user", map[string]any{"user": "alice"}, true},
		{"nested basicAuth", map[string]any{"httpConfig": map[string]any{"basicAuth": map[string]any{"user": "a"}}}, true},
		{"nested bearerToken", map[string]any{"httpConfig": map[string]any{"bearerToken": "t"}}, true},
		{"nested authorization", map[string]any{"httpConfig": map[string]any{"authorization": map[string]any{}}}, true},
		{"httpConfig wrong type", map[string]any{"httpConfig": "oops"}, false},
		{"no auth keys", map[string]any{"url": "https://x", "httpConfig": map[string]any{"proxyUrl": "p"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, contactPointHasHTTPAuth("webhook", tt.settings))
		})
	}
}
