// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package register logs a client in to Mondoo Platform with a registration token:
// it exchanges the token for a service-account credential through
// AgentManager.RegisterAgent and (optionally) writes the standard mondoo.yml.
//
// Every Mondoo CLI agent needs this same flow — validate the token, resolve the
// endpoint, register retrying the platform's Aborted (concurrent IAM changes),
// verify the credential, and persist it — so it lives here once instead of being
// reimplemented per tool (ADR-202611300724). It is the token-login sibling of the browser
// OAuth flow in cli/oauthlogin.
package register

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	ranger "go.mondoo.com/ranger-rpc"
	"go.mondoo.com/ranger-rpc/codes"
	"go.mondoo.com/ranger-rpc/plugins/authentication/statictoken"
	"go.mondoo.com/ranger-rpc/status"
)

// DefaultMaxRetries bounds the retries of an Aborted RegisterAgent. The platform
// returns Aborted when a concurrent IAM change loses a write race; the register is
// idempotent on the token, so a bounded retry is safe.
const DefaultMaxRetries = 3

// Options configures a registration-token login. Only Token is required; the rest
// take the documented defaults.
type Options struct {
	// Token is the registration token (required). It is validated locally before
	// any network call.
	Token string
	// APIEndpoint overrides the endpoint; empty uses the one in the token.
	APIEndpoint string
	// Name is the client name to register; empty uses the hostname.
	Name string
	// AgentInfo identifies the registering client. The caller sets Version/Build
	// and the platform fields it knows; Register fills PlatformHostname and the
	// hostname PlatformId when they are empty. A nil AgentInfo is created.
	AgentInfo *upstream.AgentInfo
	// HTTPClient is the client for platform calls; nil uses ranger's default.
	HTTPClient ranger.HTTPClient
	// MaxRetries bounds Aborted retries; zero uses DefaultMaxRetries. A negative
	// value disables retrying.
	MaxRetries int

	// Hostname resolves this host's name (test seam); nil uses os.Hostname.
	Hostname func() (string, error)
	// Backoff is the wait before the nth Aborted retry (test seam); nil uses the
	// default 5s, 10s, 20s … plus up to 5s jitter.
	Backoff func(try int) time.Duration
}

// Result is a completed registration: the credential the platform issued and the
// identities it is scoped to.
type Result struct {
	AgentMrn   string
	SpaceMrn   string
	Endpoint   string
	Credential *upstream.ServiceAccountCredentials
}

func defaultBackoff(try int) time.Duration {
	return 5*(1<<try)*time.Second + time.Duration(rand.IntN(5000))*time.Millisecond //nolint:gosec // G404: retry jitter, not security-sensitive
}

// Register validates the token, resolves the endpoint, and registers the client,
// returning the issued service-account credential. It does not write any config;
// call Result.Store for that, and Result.Verify to confirm the credential works.
func Register(ctx context.Context, o Options) (*Result, error) {
	// 1. Validate the token locally, before any network call.
	claims, err := upstream.ExtractTokenClaims(o.Token)
	if err != nil {
		return nil, fmt.Errorf("registration token is malformed: %w", err)
	}
	if claims.IsExpired() {
		return nil, errors.New("registration token is expired")
	}
	if claims.Space == "" {
		return nil, errors.New("registration token is not scoped to a space; generate a space registration token")
	}

	endpoint := o.APIEndpoint
	if endpoint == "" {
		endpoint = claims.ApiEndpoint
	}
	if endpoint == "" {
		return nil, errors.New("could not determine the API endpoint from the token; set APIEndpoint")
	}

	// 2. Build the client identity. The hostname PlatformId is the one Mondoo's
	// hostname detector emits, so repeated logins from one host register one client.
	hostnameFn := o.Hostname
	if hostnameFn == nil {
		hostnameFn = os.Hostname
	}
	hostname, hostErr := hostnameFn()

	info := o.AgentInfo
	if info == nil {
		info = &upstream.AgentInfo{}
	}
	if info.PlatformHostname == "" {
		info.PlatformHostname = hostname
	}
	if info.PlatformId == "" && hostname != "" {
		info.PlatformId = "//platformid.api.mondoo.app/hostname/" + hostname
	}

	name := o.Name
	if name == "" {
		name = hostname
	}

	httpClient := o.HTTPClient
	if httpClient == nil {
		httpClient = ranger.DefaultHttpClient()
	}
	client, err := upstream.NewAgentManagerClient(endpoint, httpClient, statictoken.NewRangerPlugin(o.Token))
	if err != nil {
		return nil, fmt.Errorf("could not reach Mondoo Platform at %s: %w", endpoint, err)
	}

	// 3. Register, retrying Aborted.
	confirmation, err := registerAgent(ctx, client, &upstream.AgentRegistrationRequest{
		Token:     o.Token,
		Name:      name,
		AgentInfo: info,
	}, o)
	if err != nil {
		switch status.Code(err) {
		case codes.Unauthenticated, codes.PermissionDenied:
			return nil, fmt.Errorf("registration token was rejected by Mondoo Platform at %s (revoked, or not valid for this endpoint)", endpoint)
		}
		return nil, fmt.Errorf("could not register with Mondoo Platform at %s: %w", endpoint, err)
	}

	cred := confirmation.GetCredential()
	if cred == nil {
		return nil, errors.New("Mondoo Platform did not return service-account credentials") //nolint:staticcheck // ST1005: starts with the product name by design
	}
	if cred.GetApiEndpoint() == "" {
		cred.ApiEndpoint = endpoint
	}

	// The hostname error is non-fatal (an empty hostname only weakens per-host
	// dedupe), but a caller cannot see it once it is swallowed, so log it.
	if hostErr != nil {
		log.Warn().Err(hostErr).Msg("could not determine the hostname; the registered client has no hostname platform id and repeated logins from this host will not dedupe")
	}

	return &Result{
		AgentMrn:   confirmation.GetAgentMrn(),
		SpaceMrn:   credentialSpace(cred),
		Endpoint:   cred.GetApiEndpoint(),
		Credential: cred,
	}, nil
}

// registerAgent calls RegisterAgent, retrying Aborted (a concurrent IAM change on
// the platform) with backoff. Every other error is returned at once.
func registerAgent(ctx context.Context, client upstream.AgentManager, req *upstream.AgentRegistrationRequest, o Options) (*upstream.AgentRegistrationConfirmation, error) {
	maxRetries := o.MaxRetries
	if maxRetries == 0 {
		maxRetries = DefaultMaxRetries
	}
	backoff := o.Backoff
	if backoff == nil {
		backoff = defaultBackoff
	}
	for try := 0; ; try++ {
		confirmation, err := client.RegisterAgent(ctx, req)
		if err == nil {
			return confirmation, nil
		}
		if status.Code(err) != codes.Aborted || try >= maxRetries {
			return nil, err
		}
		wait := backoff(try)
		log.Warn().Err(err).Msgf("registration aborted by concurrent IAM changes, retrying (%d/%d) in %s",
			try+1, maxRetries, wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// Verify sends an authenticated PingPong with the issued credential, confirming it
// is accepted end to end. httpClient is nil-safe (ranger's default).
func (r *Result) Verify(ctx context.Context, httpClient ranger.HTTPClient) error {
	if httpClient == nil {
		httpClient = ranger.DefaultHttpClient()
	}
	plugin, err := upstream.NewServiceAccountRangerPlugin(r.Credential)
	if err != nil {
		return err
	}
	client, err := upstream.NewAgentManagerClient(r.Credential.GetApiEndpoint(), httpClient, plugin)
	if err != nil {
		return err
	}
	_, err = client.PingPong(ctx, &upstream.Ping{})
	return err
}

// credentialSpace is the space a credential is scoped to: scope_mrn, else the
// older parent_mrn.
func credentialSpace(cred *upstream.ServiceAccountCredentials) string {
	if s := cred.GetScopeMrn(); s != "" {
		return s
	}
	return cred.GetParentMrn()
}
