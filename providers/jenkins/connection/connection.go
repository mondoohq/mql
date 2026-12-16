// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/bndr/gojenkins"
	"github.com/cockroachdb/errors"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Flag Options
const (
	OPTION_URL   = "url"
	OPTION_USER  = "user"
	OPTION_TOKEN = "token"
)

// Jenkins environment variables
const (
	JENKINS_URL_VAR   = "JENKINS_URL"
	JENKINS_USER_VAR  = "JENKINS_USER"
	JENKINS_TOKEN_VAR = "JENKINS_TOKEN"
)

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/jenkins.json so the CLI and generated docs can
// list what the provider supports. Add an entry here for every platform your
// asset discovery produces.
var Platforms = []*plugin.PlatformInfo{
	{Name: "jenkins", Title: "Jenkins", Family: []string{"jenkins"}, Kind: []string{"api"}, Runtime: []string{"jenkins"}},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// NewJenkinsPlatform describes a Jenkins controller asset, from its catalog
// entry.
func NewJenkinsPlatform() *inventory.Platform {
	pf := &inventory.Platform{}
	PlatformByName("jenkins").Apply(pf)
	return pf
}

type JenkinsConnection struct {
	plugin.Connection
	Conf    *inventory.Config
	asset   *inventory.Asset
	baseUrl string
	client  *gojenkins.Jenkins

	nodesOnce sync.Once
	nodes     any
	nodesErr  error

	jobTreeOnce sync.Once
	jobTree     any
	jobTreeErr  error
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

	user := os.Getenv(JENKINS_USER_VAR)
	token := os.Getenv(JENKINS_TOKEN_VAR)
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
	// Credentials written into the URL (https://user:token@host) are used only
	// when nothing else sets them, and never kept in the URL.
	if user == "" {
		user = urlUser
	}
	if token == "" {
		token = urlToken
	}
	if user == "" || token == "" {
		return nil, errors.New("a Jenkins username and API token are required, pass --user/--token or set JENKINS_USER/JENKINS_TOKEN")
	}

	conn.baseUrl = baseUrl
	conn.client = gojenkins.CreateJenkins(nil, baseUrl, user, token)
	if err := conn.probe(context.Background()); err != nil {
		return nil, errors.Wrap(err, "failed to connect to Jenkins at "+baseUrl)
	}

	return conn, nil
}

// probe reads the controller root once, in place of gojenkins' Init. Init
// decodes the body without checking the status, so a rejected token showed up
// as an HTML decode error; it also fetched the whole root (every top-level job
// and view) and installed loggers that write to stdout. probe asks only for
// the fields the provider reads and records the core version from the
// X-Jenkins header.
func (c *JenkinsConnection) probe(ctx context.Context) error {
	c.client.Raw = new(gojenkins.ExecutorResponse)
	resp, err := c.client.Requester.GetJSON(ctx, "/", c.client.Raw, map[string]string{
		"tree": "mode,quietingDown",
	})
	if resp != nil {
		// Jenkins sets X-Jenkins on every response except the 401 of its
		// security filter (measured on 2.580.3), so a missing header on
		// anything else means the URL is not a Jenkins controller.
		if resp.StatusCode != http.StatusUnauthorized && resp.Header.Get("X-Jenkins") == "" {
			return errors.Newf("the server did not identify as Jenkins (HTTP %d without an X-Jenkins header)", resp.StatusCode)
		}
		if statusErr := StatusError("/", resp.StatusCode); statusErr != nil {
			return statusErr
		}
	}
	if err != nil {
		return err
	}
	c.client.Version = resp.Header.Get("X-Jenkins")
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

// Client returns the authenticated gojenkins client.
func (c *JenkinsConnection) Client() *gojenkins.Jenkins {
	return c.client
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

// GetJSON reads a Jenkins API endpoint into out. gojenkins decodes the body
// whatever the status, so a 403 page arrives as an HTML decode error
// ("invalid character '<'"). GetJSON checks the status first and reports
// what the controller refused instead.
func (c *JenkinsConnection) GetJSON(ctx context.Context, endpoint string, out any, query map[string]string) error {
	resp, err := c.client.Requester.GetJSON(ctx, endpoint, out, query)
	if resp != nil {
		if statusErr := StatusError(endpoint, resp.StatusCode); statusErr != nil {
			return statusErr
		}
	}
	return err
}

// StatusError describes a non-success status of a Jenkins API response, or
// returns nil for a success.
func StatusError(endpoint string, status int) error {
	switch {
	case status < 400:
		return nil
	case status == http.StatusUnauthorized:
		return errors.Newf("Jenkins rejected the credentials for %s (401): check the user and API token", endpoint)
	case status == http.StatusForbidden:
		return errors.Newf("the Jenkins user may not read %s (403): it needs a permission it does not have", endpoint)
	case status == http.StatusNotFound:
		return &NotFoundError{Endpoint: endpoint}
	default:
		return errors.Newf("Jenkins returned %d %s for %s", status, http.StatusText(status), endpoint)
	}
}

// NotFoundError is a 404 from the Jenkins API, for callers that treat a
// missing endpoint (a store that does not exist) as empty.
type NotFoundError struct {
	Endpoint string
}

func (e *NotFoundError) Error() string {
	return "Jenkins has no " + e.Endpoint + " (404)"
}
