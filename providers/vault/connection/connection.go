// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

type VaultConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	client *Client
	health *Health
	// loggedIn is true when the token was created by logging in with an auth
	// method, so Close revokes it.
	loggedIn bool

	// The mount table is read by vault.secretsEngines and by the engines of
	// each type, so it is fetched once per connection. The auth table is read
	// by vault.authMethods and by every role that resolves its method.
	secretsEngines cached[[]Mount]
	authMethods    cached[[]Mount]
	// The names of the ACL policies, read by vault.policies and by every auth
	// role that resolves its token policies.
	policyNames cached[[]string]
}

// cached memoizes one API call. Only a successful result is kept, so a
// transient failure is retried on the next call.
type cached[T any] struct {
	mu      sync.Mutex
	value   T
	fetched bool
}

func (c *cached[T]) get(fetch func() (T, error)) (T, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fetched {
		return c.value, nil
	}
	value, err := fetch()
	if err != nil {
		var zero T
		return zero, err
	}
	c.value, c.fetched = value, true
	return value, nil
}

func NewVaultConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*VaultConnection, error) {
	conn := &VaultConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
	}

	opts, err := clientOptions(conf)
	if err != nil {
		return nil, err
	}
	client, err := NewClient(opts)
	if err != nil {
		return nil, err
	}
	conn.client = client

	// sys/health needs no token, so it proves the address points at a Vault
	// server and gives the cluster id before the token is used at all.
	ctx := context.Background()
	health, err := client.Health(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to Vault at %s: %w", client.Address(), err)
	}
	conn.health = health

	// A sealed or uninitialized server refuses every authenticated call. It
	// is still an asset: its seal state is the finding. Only log in and check
	// the token when the server can answer.
	if health.Initialized && !health.Sealed {
		if opts.Login != nil {
			if err := client.Login(ctx, opts.Login); err != nil {
				return nil, fmt.Errorf("failed to log in to Vault with the %s auth method at %s: %w",
					opts.Login.Method, opts.Login.path(), err)
			}
			conn.loggedIn = true
		}
		if _, err := client.LookupSelf(ctx); err != nil {
			conn.Close()
			return nil, fmt.Errorf("failed to authenticate against Vault, check the token: %w", err)
		}
	}
	return conn, nil
}

// Close revokes the token the connection created by logging in, so no token
// outlives the scan. A token passed by the user is left alone.
func (c *VaultConnection) Close() {
	if !c.loggedIn {
		return
	}
	c.loggedIn = false
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// A batch token cannot be revoked and expires on its own, so a failure
	// is logged, not returned.
	if err := c.client.RevokeSelf(ctx); err != nil {
		log.Debug().Err(err).Msg("could not revoke the Vault token of the login")
	}
}

// clientOptions collects address, token and TLS settings. Flags and inventory
// values win over the environment variables of the Vault CLI.
func clientOptions(conf *inventory.Config) (ClientOptions, error) {
	opts := ClientOptions{
		Address:   firstNonEmpty(conf.Options[OptionAddress], os.Getenv(EnvAddress)),
		Namespace: firstNonEmpty(conf.Options[OptionNamespace], os.Getenv(EnvNamespace)),
		CACert:    firstNonEmpty(conf.Options[OptionCACert], os.Getenv(EnvCACert)),
		// Honor both the provider flag and the global --insecure, which the
		// runtime surfaces as conf.Insecure.
		Insecure: conf.Insecure || conf.Options[OptionInsecure] == "true",
		Token:    strings.TrimSpace(os.Getenv(EnvToken)),
	}
	// VAULT_SKIP_VERIFY is read as the Vault CLI reads it: any value
	// strconv.ParseBool accepts, and an error for anything else, so a typo
	// does not silently keep or drop verification.
	if v := strings.TrimSpace(os.Getenv(EnvSkipVerify)); v != "" && !opts.Insecure {
		skip, err := strconv.ParseBool(v)
		if err != nil {
			return opts, fmt.Errorf("cannot read %s=%q as a boolean", EnvSkipVerify, v)
		}
		opts.Insecure = skip
	}
	if opts.Address == "" {
		return opts, errors.New("a Vault address is required, pass it as argument or set " + EnvAddress)
	}

	// The first password credential carries the secret of the auth method:
	// the token, the AppRole role ID (user) and secret ID, or a JWT.
	var cred *vault.Credential
	for _, c := range conf.Credentials {
		if c.Type == vault.CredentialType_password {
			cred = c
			break
		}
		log.Warn().Str("credential-type", c.Type.String()).Msg("unsupported credential type for the vault provider")
	}
	// Secrets read from a file or a credential store often carry a trailing
	// newline, which would corrupt a header or a login.
	secret, user := "", ""
	if cred != nil {
		secret, user = strings.TrimSpace(string(cred.Secret)), strings.TrimSpace(cred.User)
	}

	method := strings.ToLower(strings.TrimSpace(conf.Options[OptionAuthMethod]))
	if method == "" || method == AuthMethodToken {
		if secret != "" {
			opts.Token = secret
		}
		if opts.Token == "" {
			return opts, errors.New("a Vault token is required, pass --token or set " + EnvToken)
		}
		return opts, nil
	}

	// Logging in replaces the token, including one in VAULT_TOKEN.
	opts.Token = ""
	login := &Login{
		Method: method,
		Mount:  conf.Options[OptionAuthMount],
		Role:   strings.TrimSpace(conf.Options[OptionRole]),
	}
	switch method {
	case AuthMethodAppRole:
		login.RoleID, login.SecretID = user, secret
	case AuthMethodKubernetes, AuthMethodJWT:
		login.JWT = secret
		file := strings.TrimSpace(conf.Options[OptionJWTFile])
		if file == "" && method == AuthMethodKubernetes {
			file = DefaultKubernetesJWTFile
		}
		if login.JWT == "" && file != "" {
			jwt, err := readJWTFile(file)
			if err != nil {
				return opts, err
			}
			login.JWT = jwt
		}
	}
	if err := login.Validate(); err != nil {
		return opts, err
	}
	opts.Login = login
	return opts, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

func (c *VaultConnection) Name() string {
	return "vault"
}

func (c *VaultConnection) Asset() *inventory.Asset {
	return c.asset
}

func (c *VaultConnection) Client() *Client {
	return c.client
}

// Health is the answer of sys/health taken when the connection was made.
func (c *VaultConnection) Health() *Health {
	return c.health
}

// ClusterKey identifies the cluster in platform ids. It is the cluster id
// Vault reports. A server that is not initialized has none yet, so the
// address stands in, which keeps two such servers apart.
func (c *VaultConnection) ClusterKey() string {
	if c.health != nil && c.health.ClusterID != "" {
		return c.health.ClusterID
	}
	return c.client.base.Host
}

// PlatformIDs are the platform ids of the asset, see VaultPlatformIDs.
func (c *VaultConnection) PlatformIDs() []string {
	clusterID := ""
	if c.health != nil {
		clusterID = c.health.ClusterID
	}
	return VaultPlatformIDs(clusterID, c.client.base.Host, c.client.Namespace())
}

// SecretsEngines returns the mount table, fetched once per connection.
func (c *VaultConnection) SecretsEngines() ([]Mount, error) {
	return c.secretsEngines.get(func() ([]Mount, error) {
		return c.client.SecretsEngines(context.Background())
	})
}

// AuthMethods returns the auth table, fetched once per connection.
func (c *VaultConnection) AuthMethods() ([]Mount, error) {
	return c.authMethods.get(func() ([]Mount, error) {
		return c.client.AuthMethods(context.Background())
	})
}

// PolicyNames returns the names of the ACL policies, fetched once per
// connection.
func (c *VaultConnection) PolicyNames() ([]string, error) {
	return c.policyNames.get(func() ([]string, error) {
		return c.client.PolicyNames(context.Background())
	})
}
