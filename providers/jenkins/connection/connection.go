// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Flag Options
const (
	OPTION_URL      = "url"
	OPTION_USER     = "user"
	OPTION_TOKEN    = "token"
	OPTION_INSECURE = "insecure"
)

// Jenkins environment variables, named as jenkins-cli names them.
const (
	JENKINS_URL_VAR       = "JENKINS_URL"
	JENKINS_USER_ID_VAR   = "JENKINS_USER_ID"
	JENKINS_API_TOKEN_VAR = "JENKINS_API_TOKEN"
)

// Deprecated environment variables, read after the jenkins-cli names until
// Mondoo 16.
const (
	JENKINS_USER_VAR  = "JENKINS_USER"
	JENKINS_TOKEN_VAR = "JENKINS_TOKEN"
)

var deprecatedEnvWarnings = map[string]*sync.Once{
	JENKINS_USER_VAR:  {},
	JENKINS_TOKEN_VAR: {},
}

// envValue returns the value of the variable named current, or else the
// value of the deprecated variable, with a warning logged once per process
// when the deprecated one is what supplies it.
func envValue(getenv func(string) string, current, deprecated string) string {
	if v := getenv(current); v != "" {
		return v
	}
	v := getenv(deprecated)
	if v != "" {
		deprecatedEnvWarnings[deprecated].Do(func() {
			log.Warn().Msgf("%s is deprecated and will be removed in Mondoo 16, use %s instead", deprecated, current)
		})
	}
	return v
}

type JenkinsConnection struct {
	plugin.Connection
	Conf    *inventory.Config
	asset   *inventory.Asset
	baseUrl string
	client  *Client

	// Read once by probe, on the connection's first request.
	version      string
	mode         string
	quietingDown *bool

	nodesOnce sync.Once
	nodes     any
	nodesErr  error

	jobTreeOnce sync.Once
	jobTree     any
	jobTreeErr  error

	configOnce sync.Once
	config     []byte
	configErr  error
}

func NewJenkinsConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*JenkinsConnection, error) {
	conn := &JenkinsConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
	}

	baseUrl := conf.Host
	if baseUrl == "" {
		baseUrl = os.Getenv(JENKINS_URL_VAR)
	}
	if conf.Options != nil && conf.Options[OPTION_URL] != "" {
		baseUrl = conf.Options[OPTION_URL]
	}
	if baseUrl == "" {
		return nil, errors.New("a Jenkins base URL is required, pass --url 'https://jenkins.example.com' or set JENKINS_URL")
	}
	baseUrl, urlUser, urlToken, err := SplitBaseURL(baseUrl)
	if err != nil {
		return nil, err
	}

	var user, token string
	if conf.Options != nil && conf.Options[OPTION_USER] != "" {
		user = conf.Options[OPTION_USER]
	}
	for i := range conf.Credentials {
		cred := conf.Credentials[i]
		switch cred.Type {
		case vault.CredentialType_password:
			if cred.User != "" {
				user = cred.User
			}
			token = string(cred.Secret)
		default:
			log.Warn().Str("credential-type", cred.Type.String()).Msg("unsupported credential type for Jenkins provider")
		}
	}
	if user == "" {
		user = envValue(os.Getenv, JENKINS_USER_ID_VAR, JENKINS_USER_VAR)
	}
	if token == "" {
		token = envValue(os.Getenv, JENKINS_API_TOKEN_VAR, JENKINS_TOKEN_VAR)
	}
	// Credentials written into the URL (https://user:token@host) are used only
	// when nothing else sets them, and never kept in the URL.
	if user == "" {
		user = urlUser
	}
	if token == "" {
		token = urlToken
	}
	if user == "" || token == "" {
		return nil, errors.New("a Jenkins username and API token are required, pass --user/--token or set JENKINS_USER_ID/JENKINS_API_TOKEN")
	}

	conn.baseUrl = baseUrl
	conn.client = NewClient(ClientOptions{
		BaseURL:  baseUrl,
		User:     user,
		Token:    token,
		Insecure: conf.Insecure || (conf.Options != nil && conf.Options[OPTION_INSECURE] == "true"),
	})
	if err := conn.probe(context.Background()); err != nil {
		// %w keeps the kind of a classified failure (a rejected token, an
		// unreachable controller) readable through the wrap.
		return nil, fmt.Errorf("failed to connect to Jenkins at %s: %w", baseUrl, err)
	}

	return conn, nil
}

// probe is the connection's first request. It reads the two root fields the
// provider reports, checks that the server is a Jenkins controller, and records
// the core version from the X-Jenkins header.
func (c *JenkinsConnection) probe(ctx context.Context) error {
	var root struct {
		Mode         string `json:"mode"`
		QuietingDown *bool  `json:"quietingDown"`
	}
	header, err := c.client.GetJSON(ctx, "/", &root, map[string]string{
		"tree": "mode,quietingDown",
	})
	// Jenkins sets X-Jenkins on every response except the 401 of its security
	// filter (measured on 2.580.3), so an answer without it, other than that
	// 401, means the URL is not a Jenkins controller.
	version := header.Get("X-Jenkins")
	status := 200
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		status = apiErr.StatusCode
	}
	if header != nil && version == "" && status != 401 {
		return fmt.Errorf("the server did not identify as Jenkins (HTTP %d without an X-Jenkins header)", status)
	}
	if err != nil {
		// A user the controller knows but that may not read it at all.
		return WithPermissions(err, "Overall/Read")
	}
	c.version = version
	c.mode = root.Mode
	c.quietingDown = root.QuietingDown
	return nil
}

func (c *JenkinsConnection) Name() string {
	return "jenkins"
}

func (c *JenkinsConnection) Asset() *inventory.Asset {
	return c.asset
}

// SplitBaseURL removes the user and password from a Jenkins base URL and
// returns them separately, so that the URL used for the asset's identity, its
// platform ID and error messages never carries a credential. The parse error
// does not quote the URL, which may hold one.
func SplitBaseURL(raw string) (base string, user string, password string, err error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", "", "", errors.New("the Jenkins base URL is not valid, pass a URL such as 'https://jenkins.example.com'")
	}
	if u.User != nil {
		user = u.User.Username()
		password, _ = u.User.Password()
		u.User = nil
	}
	return u.String(), user, password, nil
}

// BaseUrl returns the Jenkins base URL this connection targets.
func (c *JenkinsConnection) BaseUrl() string {
	return c.baseUrl
}

// Version is the Jenkins core version, from the X-Jenkins response header.
func (c *JenkinsConnection) Version() string {
	return c.version
}

// Mode is the controller's operating mode, NORMAL or EXCLUSIVE.
func (c *JenkinsConnection) Mode() string {
	return c.mode
}

// QuietingDown reports whether the controller is preparing to shut down, nil
// when the controller did not report it.
func (c *JenkinsConnection) QuietingDown() *bool {
	return c.quietingDown
}

// PlatformID is the platform id of the controller this connection targets.
func (c *JenkinsConnection) PlatformID() string {
	return PlatformID(c.baseUrl)
}

// CachedNodes returns the controller's node list, fetching it at most once per
// connection via fetch and memoizing the result (including an error). It lets
// many job.node resolutions share a single /computer read instead of paying
// one fetch each.
func (c *JenkinsConnection) CachedNodes(fetch func() (any, error)) (any, error) {
	c.nodesOnce.Do(func() {
		c.nodes, c.nodesErr = fetch()
	})
	return c.nodes, c.nodesErr
}

// CachedJobTree returns the controller's job tree, fetching it at most once per
// connection via fetch and memoizing the result (including an error). It lets
// the jobs lister and folder-scoped credential enumeration share a single root
// tree read instead of each issuing its own fetch.
func (c *JenkinsConnection) CachedJobTree(fetch func() (any, error)) (any, error) {
	c.jobTreeOnce.Do(func() {
		c.jobTree, c.jobTreeErr = fetch()
	})
	return c.jobTree, c.jobTreeErr
}

// GetJSON reads the /api/json view of a Jenkins endpoint into out. A status
// that is not a success comes back as a classified error (see Client.GetJSON).
func (c *JenkinsConnection) GetJSON(ctx context.Context, endpoint string, out any, query map[string]string) error {
	_, err := c.client.GetJSON(ctx, endpoint, out, query)
	return err
}

// ExportedConfiguration returns the YAML export of the Configuration as Code
// plugin, read at most once per connection (including an error). A 404 means
// the plugin is not installed.
func (c *JenkinsConnection) ExportedConfiguration(ctx context.Context) ([]byte, error) {
	c.configOnce.Do(func() {
		c.config, c.configErr = c.client.ExportConfiguration(ctx)
		if IsNotFound(c.configErr) {
			c.configErr = llx.NotApplicable(errors.New("the controller has no configuration export: the Configuration as Code plugin is not installed"))
		} else if c.configErr != nil {
			c.configErr = WithPermissions(c.configErr, "Overall/SystemRead")
		}
	})
	return c.config, c.configErr
}

// AnonymousReadAllowed reports whether a request without credentials can read
// the controller (see Client.AnonymousReadAllowed).
func (c *JenkinsConnection) AnonymousReadAllowed(ctx context.Context) (bool, error) {
	return c.client.AnonymousReadAllowed(ctx)
}
