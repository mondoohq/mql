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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-cleanhttp"
	"github.com/hashicorp/nomad/api"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

type NomadConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	client    *api.Client
	address   string
	host      string
	region    string
	namespace string

	agentMu   sync.Mutex
	agentInfo *AgentInfo
}

func NewNomadConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*NomadConnection, error) {
	cfg, err := clientConfig(conf)
	if err != nil {
		return nil, err
	}
	if cfg.HttpClient, err = retryingHTTPClient(cfg); err != nil {
		return nil, err
	}
	client, err := api.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create the Nomad client: %w", err)
	}
	conn := &NomadConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		client:     client,
		address:    cfg.Address,
		region:     cfg.Region,
		namespace:  cfg.Namespace,
	}
	if u, err := url.Parse(cfg.Address); err == nil {
		conn.host = u.Host
	}

	// /v1/regions needs no ACL token, so it proves the address points at a
	// Nomad agent before the token is used at all.
	if _, err := client.Regions().List(); err != nil {
		return nil, fmt.Errorf("failed to connect to Nomad at %s: %w", cfg.Address, Classify(err))
	}
	if cfg.SecretID != "" {
		if err := checkToken(client); err != nil {
			return nil, err
		}
	}
	return conn, nil
}

// retryingHTTPClient builds the HTTP client the Nomad SDK would build, with
// the same TLS settings, and wraps its transport to retry rate-limited and
// transiently failed reads. A unix socket address keeps the SDK's own client,
// which dials the socket and needs no retry.
func retryingHTTPClient(cfg *api.Config) (*http.Client, error) {
	if strings.HasPrefix(cfg.Address, "unix://") {
		return nil, nil
	}
	hc := cleanhttp.DefaultPooledClient()
	tr := hc.Transport.(*http.Transport)
	tr.TLSHandshakeTimeout = 10 * time.Second
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	tr.ForceAttemptHTTP2 = false
	if err := api.ConfigureTLS(hc, cfg.TLSConfig); err != nil {
		return nil, fmt.Errorf("failed to configure TLS for Nomad: %w", err)
	}
	hc.Transport = newRetryTransport(tr)
	return hc, nil
}

// selfToken is the part of /v1/acl/token/self the connection reads. It has no
// field for the secret ID, so the secret is never decoded.
type selfToken struct {
	AccessorID string
	Type       string
}

// checkToken proves the token is known to the cluster. A cluster without ACLs
// accepts any token, which is no error: `nomad.agent.aclEnabled` reports it.
func checkToken(client *api.Client) error {
	var tok selfToken
	_, err := client.Raw().Query("/v1/acl/token/self", &tok, nil)
	if err == nil || IsACLDisabled(err) {
		return nil
	}
	return fmt.Errorf("failed to authenticate against Nomad, check the token: %w", Classify(err))
}

// clientConfig collects the address, token, region, namespace and TLS
// settings. Flags and inventory values win over the environment variables of
// the Nomad CLI.
func clientConfig(conf *inventory.Config) (*api.Config, error) {
	cfg := &api.Config{
		Address:   firstNonEmpty(conf.Options[OptionAddress], os.Getenv(EnvAddress)),
		Region:    firstNonEmpty(conf.Options[OptionRegion], os.Getenv(EnvRegion)),
		Namespace: firstNonEmpty(conf.Options[OptionNamespace], os.Getenv(EnvNamespace)),
		SecretID:  strings.TrimSpace(os.Getenv(EnvToken)),
		TLSConfig: &api.TLSConfig{
			CACert:        firstNonEmpty(conf.Options[OptionCACert], os.Getenv(EnvCACert)),
			ClientCert:    firstNonEmpty(conf.Options[OptionClientCert], os.Getenv(EnvClientCert)),
			ClientKey:     firstNonEmpty(conf.Options[OptionClientKey], os.Getenv(EnvClientKey)),
			TLSServerName: firstNonEmpty(conf.Options[OptionTLSServer], os.Getenv(EnvTLSServer)),
			// Honor both the provider flag and the global --insecure.
			Insecure: conf.Insecure || conf.Options[OptionInsecure] == "true",
		},
	}
	if v := strings.TrimSpace(os.Getenv(EnvSkipVerify)); v != "" && !cfg.TLSConfig.Insecure {
		skip, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("cannot read %s=%q as a boolean", EnvSkipVerify, v)
		}
		cfg.TLSConfig.Insecure = skip
	}
	if (cfg.TLSConfig.ClientCert == "") != (cfg.TLSConfig.ClientKey == "") {
		return nil, errors.New("--client-cert and --client-key must be given together")
	}

	addr, err := normalizeAddress(cfg.Address)
	if err != nil {
		return nil, err
	}
	cfg.Address = addr

	for _, c := range conf.Credentials {
		if c.Type == vault.CredentialType_password {
			// A token read from a file often ends in a newline, which would
			// corrupt the header.
			if s := strings.TrimSpace(string(c.Secret)); s != "" {
				cfg.SecretID = s
			}
			break
		}
		log.Warn().Str("credential-type", c.Type.String()).Msg("unsupported credential type for the nomad provider")
	}
	return cfg, nil
}

// normalizeAddress accepts a full URL, host:port or a bare host. Without a
// scheme http is assumed, the default of a Nomad agent; without a port 4646.
func normalizeAddress(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", errors.New("a Nomad address is required, pass it as argument or set " + EnvAddress)
	}
	if !strings.Contains(addr, "://") {
		addr = "http://" + addr
	}
	u, err := url.Parse(addr)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("cannot read the Nomad address %q", addr)
	}
	if u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "unix" {
		return "", fmt.Errorf("unsupported scheme %q in the Nomad address, use http or https", u.Scheme)
	}
	if u.Port() == "" && u.Scheme != "unix" {
		u.Host += ":4646"
	}
	return strings.TrimSuffix(u.String(), "/"), nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

func (c *NomadConnection) Name() string {
	return "nomad"
}

func (c *NomadConnection) Asset() *inventory.Asset {
	return c.asset
}

// Client returns the Nomad API client.
func (c *NomadConnection) Client() *api.Client {
	return c.client
}

// Address is the URL of the agent the connection was made to.
func (c *NomadConnection) Address() string {
	return c.address
}

// Host is the host:port of the agent.
func (c *NomadConnection) Host() string {
	return c.host
}

// Region is the region given to the connection, empty for the agent's own.
func (c *NomadConnection) Region() string {
	return c.region
}

// Namespace is the namespace given to the connection, empty for all.
func (c *NomadConnection) Namespace() string {
	return c.namespace
}

// PlatformIDs are the platform ids of the asset.
func (c *NomadConnection) PlatformIDs() []string {
	return NomadPlatformIDs(c.host, c.region)
}

// AgentInfo returns what the agent reports about itself on /v1/agent/self,
// fetched once per connection. Only a successful answer is kept.
func (c *NomadConnection) AgentInfo() (*AgentInfo, error) {
	c.agentMu.Lock()
	defer c.agentMu.Unlock()
	if c.agentInfo != nil {
		return c.agentInfo, nil
	}
	// The SDK's Agent().Self() turns the error into a string, which loses the
	// status code; the raw query keeps it for Classify.
	var self api.AgentSelf
	if _, err := c.client.Raw().Query("/v1/agent/self", &self, nil); err != nil {
		return nil, Classify(err)
	}
	info, err := DecodeAgentSelf(&self)
	if err != nil {
		return nil, err
	}
	c.agentInfo = info
	return info, nil
}
