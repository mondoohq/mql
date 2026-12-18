// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const (
	// TokenOption carries the REST API key when it is not passed as a credential.
	TokenOption = "token"
	// RegionOption selects the PagerDuty service region: us (default) or eu.
	RegionOption = "region"

	RegionUS = "us"
	RegionEU = "eu"

	apiEndpointUS = "https://api.pagerduty.com"
	apiEndpointEU = "https://api.eu.pagerduty.com"

	PlatformIdPrefix = "//platformid.api.mondoo.app/runtime/pagerduty"
)

type PagerdutyConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	client    *Client
	region    string
	subdomain string
	tokenHash string
}

// APIEndpoint returns the REST API base URL for a service region. An empty
// region is the US service region, which is where PagerDuty accounts live
// unless they were created in the EU.
func APIEndpoint(region string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(region)) {
	case "", RegionUS:
		return apiEndpointUS, nil
	case RegionEU:
		return apiEndpointEU, nil
	default:
		return "", fmt.Errorf("unsupported PagerDuty region %q, use %q or %q", region, RegionUS, RegionEU)
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func NewPagerdutyConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*PagerdutyConnection, error) {
	token := firstNonEmpty(conf.PasswordSecret(""), conf.Options[TokenOption], os.Getenv("PAGERDUTY_TOKEN"))
	if token == "" {
		return nil, errors.New("a PagerDuty REST API key is required (set PAGERDUTY_TOKEN or use --token)")
	}

	region := strings.ToLower(firstNonEmpty(conf.Options[RegionOption], os.Getenv("PAGERDUTY_REGION"), RegionUS))
	endpoint, err := APIEndpoint(region)
	if err != nil {
		return nil, err
	}

	return NewConnectionWithClient(id, asset, conf, NewClient(token, endpoint), region, token)
}

// NewConnectionWithClient builds a connection around an existing client. The
// token is only hashed, as the identity of last resort.
func NewConnectionWithClient(id uint32, asset *inventory.Asset, conf *inventory.Config, client *Client, region string, token string) (*PagerdutyConnection, error) {
	sum := sha256.Sum256([]byte(token))
	conn := &PagerdutyConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		client:     client,
		region:     region,
		tokenHash:  hex.EncodeToString(sum[:8]),
	}

	// The account subdomain is the asset's identity, stable across key
	// rotations. A failure to read it fails the connection: falling back to
	// the key hash on a transient error would report the same account as a
	// second asset. Only a key that is refused the user list, which is the
	// same answer on every scan, keeps the key hash as its identity.
	sub, err := conn.client.AccountSubdomain(context.Background())
	switch {
	case err == nil:
		conn.subdomain = sub
	case isForbidden(err):
	default:
		return nil, fmt.Errorf("pagerduty: could not identify the account: %w", Classify(err))
	}
	return conn, nil
}

// isForbidden reports whether err is a 403 response.
func isForbidden(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden
}

func (c *PagerdutyConnection) Name() string {
	return "pagerduty"
}

func (c *PagerdutyConnection) Asset() *inventory.Asset {
	return c.asset
}

// Client returns the REST client for this connection.
func (c *PagerdutyConnection) Client() *Client {
	return c.client
}

// Region returns the service region (us or eu).
func (c *PagerdutyConnection) Region() string {
	return c.region
}

// Subdomain returns the account subdomain (the `acme` in acme.pagerduty.com),
// or the empty string when it could not be determined.
func (c *PagerdutyConnection) Subdomain() string {
	return c.subdomain
}

// Identifier names the account: its subdomain when known, otherwise a hash of
// the API key.
func (c *PagerdutyConnection) Identifier() string {
	if c.subdomain != "" {
		return c.subdomain
	}
	return c.tokenHash
}

func (c *PagerdutyConnection) PlatformId() string {
	if c.subdomain != "" {
		return PlatformIdPrefix + "/account/" + c.subdomain
	}
	return PlatformIdPrefix + "/key/" + c.tokenHash
}

// SubdomainFromHTMLURL extracts the account subdomain from the html_url of any
// account object, such as https://acme.pagerduty.com/users/PXPGF42 or
// https://acme.eu.pagerduty.com/users/PXPGF42.
func SubdomainFromHTMLURL(htmlURL string) string {
	u, err := url.Parse(htmlURL)
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if !strings.HasSuffix(host, ".pagerduty.com") {
		return ""
	}
	label, _, _ := strings.Cut(host, ".")
	if label == "" || label == "api" || label == "app" || label == "www" {
		return ""
	}
	return label
}
