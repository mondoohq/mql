// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/gopcua/opcua"
	"github.com/gopcua/opcua/ua"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Connection option keys. They are the single source of truth shared by the
// provider's ParseCLI and this package: a key spelled differently on either
// side is dropped without an error and the flag becomes a no-op.
const (
	OptionEndpoint       = "endpoint"
	OptionSecurityPolicy = "security-policy"
	OptionSecurityMode   = "security-mode"
	OptionCertFile       = "cert-file"
	OptionKeyFile        = "key-file"
	// OptionForceNonce sends a non-empty ClientNonce under SecurityPolicy None.
	OptionForceNonce = "force-nonce"
)

type OpcuaConnection struct {
	plugin.Connection
	Conf      *inventory.Config
	asset     *inventory.Asset
	client    *opcua.Client
	endpoint  string
	endpoints []*ua.EndpointDescription
}

// clientOptions holds everything needed to open a session, gathered from the
// asset configuration.
type clientOptions struct {
	endpoint       string
	securityPolicy string
	securityMode   string
	certFile       string
	keyFile        string
	username       string
	password       string
	// forceNonce sends a random ClientNonce when opening a secure channel
	// under SecurityPolicy None, where the nonce is null by default. Some
	// servers close the connection on a null nonce.
	forceNonce bool
}

// channelOptions returns the secure channel options every connection to the
// server uses, the endpoint discovery included.
func (o *clientOptions) channelOptions() []opcua.Option {
	if o.forceNonce {
		return []opcua.Option{opcua.ForceNonEmptyNonce()}
	}
	return nil
}

// tokenType returns the user identity token the configured credentials imply.
func (o *clientOptions) tokenType() ua.UserTokenType {
	if o.username != "" {
		return ua.UserTokenTypeUserName
	}
	return ua.UserTokenTypeAnonymous
}

func newClientOptions(conf *inventory.Config) (*clientOptions, error) {
	if conf.Options == nil || conf.Options[OptionEndpoint] == "" {
		return nil, errors.New("opcua provider requires an endpoint. please set option `endpoint`")
	}

	opts := &clientOptions{
		endpoint:       conf.Options[OptionEndpoint],
		securityPolicy: conf.Options[OptionSecurityPolicy],
		securityMode:   conf.Options[OptionSecurityMode],
		certFile:       conf.Options[OptionCertFile],
		keyFile:        conf.Options[OptionKeyFile],
	}

	if v := conf.Options[OptionForceNonce]; v != "" {
		force, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("invalid `force-nonce` value %q: use true or false", v)
		}
		opts.forceNonce = force
	}

	if (opts.certFile == "") != (opts.keyFile == "") {
		return nil, errors.New("opcua provider requires both `cert-file` and `key-file` when using a client certificate")
	}

	for _, cred := range conf.Credentials {
		if cred == nil || cred.Type != vault.CredentialType_password {
			continue
		}
		opts.username = cred.User
		opts.password = string(cred.Secret)
		break
	}

	// validate the security settings before we reach out to the server so a
	// typo surfaces as a clear message instead of an endpoint mismatch
	if _, err := parseSecurityPolicy(opts.securityPolicy); err != nil {
		return nil, err
	}
	if _, err := parseSecurityMode(opts.securityMode); err != nil {
		return nil, err
	}

	return opts, nil
}

func NewOpcuaConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*OpcuaConnection, error) {
	conn := &OpcuaConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
	}

	// initialize connection
	if conf.Type != "opcua" {
		return nil, plugin.ErrProviderTypeDoesNotMatch
	}

	opts, err := newClientOptions(conf)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, endpoints, err := connectClient(ctx, opts)
	if err != nil {
		return nil, err
	}

	conn.client = client
	conn.endpoint = opts.endpoint
	conn.endpoints = endpoints

	return conn, nil
}

// connectClient walks the endpoints the server advertises, strongest security
// first, and returns the first session it can establish together with every
// endpoint the server advertised.
//
// Preferring the strongest endpoint is what makes a properly secured server
// scannable: it typically offers no None/None endpoint at all, and asking for
// one leaves the asset unreachable. Walking down the list keeps a server that
// only speaks None/None working exactly as before.
func connectClient(ctx context.Context, opts *clientOptions) (*opcua.Client, []*ua.EndpointDescription, error) {
	// discovery opens a None channel too, so a server that drops a null
	// nonce needs the option here as well
	endpoints, err := opcua.GetEndpoints(ctx, opts.endpoint, opts.channelOptions()...)
	if err != nil {
		return nil, nil, err
	}

	tokenType := opts.tokenType()
	candidates, err := selectEndpoints(endpoints, opts.securityPolicy, opts.securityMode, tokenType)
	if err != nil {
		return nil, nil, err
	}

	attemptErrors := []error{}
	for _, ep := range candidates {
		client, err := dialEndpoint(ctx, opts, ep, tokenType)
		if err == nil {
			log.Debug().
				Str("endpoint", opts.endpoint).
				Str("security", describeEndpoint(ep)).
				Msg("opcua> connected")
			return client, endpoints, nil
		}

		log.Debug().
			Err(err).
			Str("endpoint", opts.endpoint).
			Str("security", describeEndpoint(ep)).
			Msg("opcua> could not establish session, trying next endpoint")
		attemptErrors = append(attemptErrors, fmt.Errorf("%s: %w", describeEndpoint(ep), err))
	}

	return nil, nil, fmt.Errorf("could not connect to OPC UA server %s: %w", opts.endpoint, errors.Join(attemptErrors...))
}

// dialEndpoint opens a session against a single advertised endpoint.
func dialEndpoint(ctx context.Context, opts *clientOptions, ep *ua.EndpointDescription, tokenType ua.UserTokenType) (*opcua.Client, error) {
	clientOpts := []opcua.Option{
		opcua.ApplicationName(applicationName),
		opcua.ApplicationURI(applicationURI),
	}
	clientOpts = append(clientOpts, opts.channelOptions()...)

	if tokenType == ua.UserTokenTypeUserName {
		clientOpts = append(clientOpts, opcua.AuthUsername(opts.username, opts.password))
	} else {
		clientOpts = append(clientOpts, opcua.AuthAnonymous())
	}

	switch {
	case opts.certFile != "":
		clientOpts = append(clientOpts,
			opcua.CertificateFile(opts.certFile),
			opcua.PrivateKeyFile(opts.keyFile),
		)
	case ep.SecurityMode != ua.MessageSecurityModeNone || ep.SecurityPolicyURI != ua.SecurityPolicyURINone:
		// a secured channel is only possible with a client certificate
		certDER, key, err := ephemeralCertificate()
		if err != nil {
			return nil, err
		}
		clientOpts = append(clientOpts, opcua.Certificate(certDER), opcua.PrivateKey(key))
	}

	clientOpts = append(clientOpts, opcua.SecurityFromEndpoint(ep, tokenType))

	// connect to the endpoint URL the user supplied rather than the one the
	// server advertises: servers behind NAT or inside a container routinely
	// advertise a hostname that is not resolvable by the client
	client, err := opcua.NewClient(opts.endpoint, clientOpts...)
	if err != nil {
		return nil, err
	}
	if err := client.Connect(ctx); err != nil {
		// the client holds an open socket even when the session handshake
		// failed, so release it before moving on to the next endpoint
		_ = client.Close(ctx)
		return nil, err
	}
	return client, nil
}

// closeTimeout bounds the request that ends the session, so a server that went
// away does not hold up the shutdown.
const closeTimeout = 5 * time.Second

// Close ends the session on the server. Dropping the TCP connection alone keeps
// the session open until it times out, and devices allow only a few sessions.
func (c *OpcuaConnection) Close() {
	if c.client == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	if err := c.client.Close(ctx); err != nil {
		log.Debug().Err(err).Str("endpoint", c.endpoint).Msg("opcua> could not close the session")
	}
}

func (c *OpcuaConnection) Name() string {
	return "opcua"
}

func (c *OpcuaConnection) Asset() *inventory.Asset {
	return c.asset
}

func (c *OpcuaConnection) Client() *opcua.Client {
	return c.client
}

func (c *OpcuaConnection) Endpoint() string {
	return c.endpoint
}

// Endpoints returns every endpoint the server advertised when the connection
// was established.
func (c *OpcuaConnection) Endpoints() []*ua.EndpointDescription {
	return c.endpoints
}
