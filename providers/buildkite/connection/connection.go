// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/buildkite/go-buildkite/v4"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	// DefaultRESTURL is the root of the Buildkite REST API.
	DefaultRESTURL = "https://api.buildkite.com/"
	// DefaultGraphQLURL is the Buildkite GraphQL endpoint.
	DefaultGraphQLURL = "https://graphql.buildkite.com/v1"

	// OptionOrganization is the connection option holding the organization slug.
	OptionOrganization = "organization"
)

var (
	ErrTokenRequired        = errors.New("a Buildkite API access token is required (set BUILDKITE_API_TOKEN or use --token)")
	ErrOrganizationRequired = errors.New("a Buildkite organization slug is required (set BUILDKITE_ORGANIZATION_SLUG, use --organization, or select one with `bk use`)")
)

type BuildkiteConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	org        string
	token      string
	rest       *buildkite.Client
	httpClient *http.Client
	graphqlURL string
}

func NewBuildkiteConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*BuildkiteConnection, error) {
	token := ""
	for _, cred := range conf.GetCredentials() {
		if cred.GetType() == vault.CredentialType_password && len(cred.GetSecret()) != 0 {
			token = string(cred.GetSecret())
		}
	}
	if token == "" {
		token = strings.TrimSpace(os.Getenv(EnvAPIToken))
	}
	if token == "" {
		return nil, ErrTokenRequired
	}

	org := ""
	if conf.Options != nil {
		org = strings.TrimSpace(conf.Options[OptionOrganization])
	}
	if org == "" {
		org = envOrganization(os.Getenv)
	}
	if org == "" {
		return nil, ErrOrganizationRequired
	}

	return newConnection(id, asset, conf, org, token, DefaultRESTURL, DefaultGraphQLURL, newHTTPClient())
}

// newHTTPClient returns the client both APIs share. Each attempt must answer
// within a minute; the overall timeout leaves room for the retries of
// retryTransport (up to a minute of rate-limit waits plus backoff).
func newHTTPClient() *http.Client {
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.ResponseHeaderTimeout = 60 * time.Second
	return &http.Client{
		Transport: newRetryTransport(base),
		Timeout:   4 * time.Minute,
	}
}

func newConnection(id uint32, asset *inventory.Asset, conf *inventory.Config, org, token, restURL, graphqlURL string, httpClient *http.Client) (*BuildkiteConnection, error) {
	rest, err := buildkite.NewClient(
		buildkite.WithTokenAuth(token),
		buildkite.WithBaseURL(restURL),
		buildkite.WithHTTPClient(httpClient),
	)
	if err != nil {
		return nil, err
	}
	return &BuildkiteConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		org:        org,
		token:      token,
		rest:       rest,
		httpClient: httpClient,
		graphqlURL: graphqlURL,
	}, nil
}

// NewTestConnection returns a connection that sends REST and GraphQL requests
// to the given base URLs. It is for tests that serve recorded responses.
func NewTestConnection(org, restURL, graphqlURL string, httpClient *http.Client) (*BuildkiteConnection, error) {
	asset := &inventory.Asset{}
	return newConnection(1, asset, &inventory.Config{}, org, "test-token", restURL, graphqlURL, httpClient)
}

func (c *BuildkiteConnection) Name() string {
	return "buildkite"
}

func (c *BuildkiteConnection) Asset() *inventory.Asset {
	return c.asset
}

// Organization returns the slug of the organization this connection scans.
func (c *BuildkiteConnection) Organization() string {
	return c.org
}
