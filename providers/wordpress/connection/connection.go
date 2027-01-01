// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	// OptionURL names the site's address, as a visitor types it.
	OptionURL = "url"
	// OptionInsecure turns off certificate verification, for lab sites with
	// a self-signed certificate.
	OptionInsecure = "insecure"
	// OptionPath names the WordPress directory on the machine the scan runs
	// on. The provider then also reads wp-config.php and the PHP
	// configuration from this machine.
	OptionPath = "path"

	// EnvUser and EnvApplicationPassword are read when no credential is given
	// on the command line.
	EnvUser                = "WORDPRESS_USER"
	EnvApplicationPassword = "WORDPRESS_APPLICATION_PASSWORD"

	requestTimeout = 30 * time.Second
)

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/wordpress.json so the CLI and generated docs can
// list what the provider supports.
var Platforms = []*plugin.PlatformInfo{
	{Name: "wordpress", Title: "WordPress", Family: []string{"wordpress"}, Kind: []string{"api"}, Runtime: []string{"wordpress"}},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

type WordpressConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	site *url.URL
	// root is the WordPress directory on this machine, and hostFs the
	// filesystem it is on; root is empty when only the site is read.
	root   string
	hostFs afero.Fs
	user   string
	secret string
	client *http.Client

	once    sync.Once
	reading *reading
}

// NewWordpressConnection sets up a connection. A connection without a site
// address can only serve a recording.
func NewWordpressConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*WordpressConnection, error) {
	conn := &WordpressConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
	}

	raw := conf.Options[OptionURL]
	if raw == "" {
		if conf.Options[OptionPath] != "" {
			return nil, errors.New("a WordPress directory is read together with the site: give the site's address too")
		}
		return conn, nil
	}
	site, err := ParseSiteURL(raw)
	if err != nil {
		return nil, err
	}
	conn.site = site
	if root := conf.Options[OptionPath]; root != "" {
		// The CLI makes --path absolute. A relative one from an inventory
		// would depend on where the provider happens to run.
		if !path.IsAbs(root) && !filepath.IsAbs(root) {
			return nil, fmt.Errorf("the WordPress directory must be an absolute path, not %q", root)
		}
		conn.root = path.Clean(filepath.ToSlash(root))
		conn.hostFs = afero.NewOsFs()
	}

	for _, cred := range conf.Credentials {
		if cred != nil && cred.Type == vault.CredentialType_password {
			conn.user = cred.User
			conn.secret = string(cred.Secret)
		}
	}
	if conn.user == "" {
		conn.user = os.Getenv(EnvUser)
	}
	if conn.secret == "" {
		conn.secret = os.Getenv(EnvApplicationPassword)
	}
	if (len(conn.user) == 0) != (len(conn.secret) == 0) {
		return nil, errors.New("give both a user and an application password, or neither")
	}
	if len(conn.secret) != 0 && site.Scheme == "http" && !isLoopback(site.Hostname()) {
		// WordPress itself turns application passwords off without https,
		// except on a local site, and over http they would cross the network
		// in the clear.
		return nil, errors.New("an application password is only sent over https; give the site's https address")
	}

	// --insecure turns off certificate verification, for lab sites with a
	// self-signed certificate.
	insecure, _ := strconv.ParseBool(conf.Options[OptionInsecure])
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: insecure} //nolint:gosec // user-controlled flag for lab sites
	conn.client = &http.Client{
		Timeout:   requestTimeout,
		Transport: transport,
		// The probes read redirects themselves: where wp-login.php sends a
		// visitor is the answer, not a page to follow.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return conn, nil
}

// ParseSiteURL reads a site address. An address without a scheme is taken as
// https.
func ParseSiteURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("not a site address: " + raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("a site address starts with http:// or https://, not " + u.Scheme + "://")
	}
	if u.Host == "" {
		return nil, errors.New("the site address has no host: " + raw)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery, u.Fragment = "", ""
	return u, nil
}

// isLoopback reports whether a host is this machine, where WordPress accepts
// application passwords without https.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *WordpressConnection) Name() string {
	return "wordpress"
}

func (c *WordpressConnection) Asset() *inventory.Asset {
	return c.asset
}

// Site is the site's address, or nil when the connection only serves a
// recording.
func (c *WordpressConnection) Site() *url.URL {
	return c.site
}

// Fields returns the live values of the wordpress resource's fields. The site
// is read once, on the first call, and every resource is served from that
// read.
func (c *WordpressConnection) Fields() map[string]Field {
	return c.read().fields
}

// List returns the entries of a list resource, wordpress.plugin or
// wordpress.theme, each as the values of its fields.
func (c *WordpressConnection) List(resource string) ([]map[string]Field, error) {
	l, ok := c.read().lists[resource]
	if !ok {
		return nil, fmt.Errorf("%s is not a list the provider reads", resource)
	}
	return l.items, l.err
}

func (c *WordpressConnection) read() *reading {
	c.once.Do(func() {
		c.reading = c.collect()
	})
	return c.reading
}
