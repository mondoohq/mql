// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/ovh/go-ovh/ovh"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Flag and option names. The non-secret values (endpoint, application key,
// client id) travel in the connection options; the secrets (application
// secret, consumer key, client secret, access token) travel as password
// credentials, keyed by the credential user so each can be told apart.
const (
	OptionEndpoint       = "endpoint"
	OptionApplicationKey = "application-key"
	OptionClientID       = "client-id"

	CredApplicationSecret = "application-secret"
	CredConsumerKey       = "consumer-key"
	CredClientSecret      = "client-secret"
	CredAccessToken       = "access-token"
)

// Environment variables, the same names the OVHcloud SDKs and CLI read.
const (
	EnvEndpoint          = "OVH_ENDPOINT"
	EnvApplicationKey    = "OVH_APPLICATION_KEY"
	EnvApplicationSecret = "OVH_APPLICATION_SECRET"
	EnvConsumerKey       = "OVH_CONSUMER_KEY"
	EnvClientID          = "OVH_CLIENT_ID"
	EnvClientSecret      = "OVH_CLIENT_SECRET"
	EnvAccessToken       = "OVH_ACCESS_TOKEN"
)

// DefaultEndpoint is the API region used when none is given.
const DefaultEndpoint = "ovh-eu"

// SupportedEndpoints lists the named API endpoints the provider accepts.
var SupportedEndpoints = []string{"ovh-eu", "ovh-ca", "ovh-us"}

// AuthMethod is how the provider authenticates against the OVHcloud API.
type AuthMethod int

const (
	// AuthNone means no credentials were given on the command line or in the
	// environment. The SDK then reads ~/.ovh.conf.
	AuthNone AuthMethod = iota
	// AuthApplicationKey signs every request with an application key, an
	// application secret and a consumer key.
	AuthApplicationKey
	// AuthOAuth2 exchanges a service account's client id and secret for an
	// access token (client credentials flow).
	AuthOAuth2
	// AuthAccessToken sends an OAuth2 access token that was obtained
	// elsewhere, for example by an authorization-code grant, as a bearer
	// token. The token is short-lived and is not refreshed.
	AuthAccessToken
)

// Credentials is the resolved authentication configuration.
type Credentials struct {
	Endpoint          string
	ApplicationKey    string
	ApplicationSecret string
	ConsumerKey       string
	ClientID          string
	ClientSecret      string
	AccessToken       string
}

// Method reports which authentication method the credentials select.
func (c Credentials) Method() AuthMethod {
	switch {
	case c.AccessToken != "":
		return AuthAccessToken
	case c.ClientID != "" || c.ClientSecret != "":
		return AuthOAuth2
	case c.ApplicationKey != "" || c.ApplicationSecret != "" || c.ConsumerKey != "":
		return AuthApplicationKey
	default:
		return AuthNone
	}
}

// Validate checks that the credentials name exactly one complete method.
func (c Credentials) Validate() error {
	appKeySet := c.ApplicationKey != "" || c.ApplicationSecret != "" || c.ConsumerKey != ""
	oauthSet := c.ClientID != "" || c.ClientSecret != ""
	if c.AccessToken != "" && (appKeySet || oauthSet) {
		return errors.New("use an access token on its own, without an application key or an OAuth2 client id and client secret")
	}
	if c.AccessToken != "" {
		return nil
	}
	if appKeySet && oauthSet {
		return errors.New("use either an application key, application secret and consumer key, or an OAuth2 client id and client secret, not both")
	}
	if oauthSet {
		if c.ClientID == "" || c.ClientSecret == "" {
			return errors.New("OAuth2 authentication needs both --client-id and --client-secret")
		}
		return nil
	}
	if appKeySet {
		missing := []string{}
		if c.ApplicationKey == "" {
			missing = append(missing, "--application-key")
		}
		if c.ApplicationSecret == "" {
			missing = append(missing, "--application-secret")
		}
		if c.ConsumerKey == "" {
			missing = append(missing, "--consumer-key")
		}
		if len(missing) > 0 {
			return fmt.Errorf("application key authentication is missing %s", strings.Join(missing, ", "))
		}
	}
	return nil
}

// EndpointURL resolves an endpoint name (ovh-eu, ovh-ca, ovh-us) to its API
// URL. A value that is already a URL is returned as is.
func EndpointURL(name string) (string, error) {
	if name == "" {
		name = DefaultEndpoint
	}
	if strings.Contains(name, "/") {
		return strings.TrimSuffix(name, "/"), nil
	}
	if u, ok := ovh.Endpoints[name]; ok {
		return u, nil
	}
	known := make([]string, 0, len(ovh.Endpoints))
	for k := range ovh.Endpoints {
		known = append(known, k)
	}
	sort.Strings(known)
	return "", fmt.Errorf("unknown OVHcloud endpoint %q, use one of %s", name, strings.Join(known, ", "))
}

// CredentialsFromConfig reads the credentials stored on a connection config,
// falling back to the OVH_* environment variables for anything not set.
func CredentialsFromConfig(conf *inventory.Config) Credentials {
	c := Credentials{
		Endpoint:       firstNonEmpty(conf.Options[OptionEndpoint], os.Getenv(EnvEndpoint), DefaultEndpoint),
		ApplicationKey: firstNonEmpty(conf.Options[OptionApplicationKey], os.Getenv(EnvApplicationKey)),
		ClientID:       firstNonEmpty(conf.Options[OptionClientID], os.Getenv(EnvClientID)),
	}
	for _, cred := range conf.Credentials {
		if cred == nil || cred.Type != vault.CredentialType_password || len(cred.Secret) == 0 {
			continue
		}
		switch cred.User {
		case CredApplicationSecret:
			c.ApplicationSecret = string(cred.Secret)
		case CredConsumerKey:
			c.ConsumerKey = string(cred.Secret)
		case CredClientSecret:
			c.ClientSecret = string(cred.Secret)
		case CredAccessToken:
			c.AccessToken = string(cred.Secret)
		}
	}
	if c.ApplicationSecret == "" {
		c.ApplicationSecret = os.Getenv(EnvApplicationSecret)
	}
	if c.ConsumerKey == "" {
		c.ConsumerKey = os.Getenv(EnvConsumerKey)
	}
	if c.ClientSecret == "" {
		c.ClientSecret = os.Getenv(EnvClientSecret)
	}
	if c.AccessToken == "" {
		c.AccessToken = os.Getenv(EnvAccessToken)
	}
	return c
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
