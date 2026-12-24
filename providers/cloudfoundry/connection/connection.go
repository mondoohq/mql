// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// OptionAPI is the address of the foundation's Cloud Controller API.
const OptionAPI = "api"

// EnvironmentToken returns the access token from the environment, or the
// empty string.
func EnvironmentToken() string {
	return strings.TrimSpace(os.Getenv("CLOUDFOUNDRY_TOKEN"))
}

// EnvironmentClientID returns the UAA client ID from the environment, or the
// empty string.
func EnvironmentClientID() string {
	return strings.TrimSpace(os.Getenv("CLOUDFOUNDRY_CLIENT_ID"))
}

// EnvironmentClientSecret returns the UAA client secret from the
// environment, or the empty string.
func EnvironmentClientSecret() string {
	return os.Getenv("CLOUDFOUNDRY_CLIENT_SECRET")
}

// APIRoot returns the root of the Cloud Controller API for the address a
// user gave: a host, a host with a port, or a URL, with or without `/v3`.
// The second value is the host, with the port when the address has one,
// which identifies the foundation.
func APIRoot(target string) (string, string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "", errors.New("the address of the Cloud Foundry API is required, for example https://api.sys.example.com")
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil {
		return "", "", fmt.Errorf("the address of the Cloud Foundry API is not a URL: %w", err)
	}
	if u.Scheme != "https" {
		// The token would travel in the clear.
		return "", "", fmt.Errorf("the address of the Cloud Foundry API must use https, not %q", u.Scheme)
	}
	if u.Host == "" {
		return "", "", errors.New("the address of the Cloud Foundry API has no host")
	}
	path := strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/v3")
	return "https://" + u.Host + path, u.Host, nil
}

type CloudfoundryConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	apiRoot string
	host    string
	client  *http.Client

	// Either a token the user gave, which is used as it is, or a UAA
	// client, whose tokens are fetched and renewed.
	staticToken  string
	clientID     string
	clientSecret string

	tokenLock    sync.Mutex
	token        string
	tokenExpires time.Time
}

func NewCloudfoundryConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*CloudfoundryConnection, error) {
	target := conf.Options[OptionAPI]
	if target == "" {
		target = conf.Host
	}
	apiRoot, host, err := APIRoot(target)
	if err != nil {
		return nil, err
	}

	conn := &CloudfoundryConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		apiRoot:    apiRoot,
		host:       host,
		client: &http.Client{
			Timeout: 120 * time.Second,
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
					// #nosec G402 -- only when the user asks for it with --insecure
					InsecureSkipVerify: conf.Insecure,
				},
			},
		},
	}

	for _, cred := range conf.GetCredentials() {
		if len(cred.GetSecret()) == 0 {
			continue
		}
		switch cred.GetType() {
		case vault.CredentialType_bearer:
			conn.staticToken = normalizeToken(string(cred.GetSecret()))
		case vault.CredentialType_password:
			conn.clientID = cred.GetUser()
			conn.clientSecret = string(cred.GetSecret())
		}
	}
	if conn.staticToken == "" && conn.clientID == "" {
		if token := EnvironmentToken(); token != "" {
			conn.staticToken = normalizeToken(token)
		} else if EnvironmentClientID() != "" {
			conn.clientID = EnvironmentClientID()
			conn.clientSecret = EnvironmentClientSecret()
		}
	}
	if conn.staticToken == "" && (conn.clientID == "" || conn.clientSecret == "") {
		return nil, errors.New("a login for Cloud Foundry is required: an access token (--token or CLOUDFOUNDRY_TOKEN), or a UAA client (--client-id and --client-secret, or CLOUDFOUNDRY_CLIENT_ID and CLOUDFOUNDRY_CLIENT_SECRET)")
	}
	return conn, nil
}

// normalizeToken strips the "bearer " that `cf oauth-token` prints in front
// of the token.
func normalizeToken(token string) string {
	token = strings.TrimSpace(token)
	if len(token) > 7 && strings.EqualFold(token[:7], "bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	return token
}

func (c *CloudfoundryConnection) Name() string {
	return "cloudfoundry"
}

func (c *CloudfoundryConnection) Asset() *inventory.Asset {
	return c.asset
}

// Host returns the host of the foundation's API, with the port when the
// address has one.
func (c *CloudfoundryConnection) Host() string {
	return c.host
}
