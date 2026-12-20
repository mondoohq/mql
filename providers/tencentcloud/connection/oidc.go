// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tcerr "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/errors"
	tchttp "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/http"
	"go.mondoo.com/mql/llx"
)

const (
	OptionOIDCProviderID    = "oidc-provider-id"
	OptionRoleArn           = "role-arn"
	OptionIdentityTokenFile = "identity-token-file"

	// The SDK's DefaultTkeOIDCRoleArnProvider reads these. TKE sets them in
	// pods that use the pod identity webhook.
	EnvTkeProviderID        = "TKE_PROVIDER_ID"
	EnvTkeRoleArn           = "TKE_ROLE_ARN"
	EnvTkeIdentityTokenFile = "TKE_WEB_IDENTITY_TOKEN_FILE"

	// oidcDurationSeconds is how long an exchanged credential lives. It is the
	// API's default; the maximum is 43200.
	oidcDurationSeconds = 7200
	// oidcRefreshMargin is how long before expiry the credential is exchanged
	// again, so a request signed just before expiry does not arrive after it.
	oidcRefreshMargin = 5 * time.Minute
)

// oidcConfig is what one AssumeRoleWithWebIdentity exchange needs.
type oidcConfig struct {
	providerID string
	roleArn    string
	tokenFile  string
}

// oidcFlagsSet reports whether any workload identity federation flag is set.
func oidcFlagsSet(opts map[string]string) bool {
	return opts[OptionOIDCProviderID] != "" || opts[OptionRoleArn] != "" || opts[OptionIdentityTokenFile] != ""
}

// oidcConfigFrom fills the exchange settings from the flags, each falling back
// to the TKE environment variable the SDK reads. ok is false when no setting
// was found at all; an error means some, but not all, were found.
func oidcConfigFrom(opts map[string]string) (oidcConfig, bool, error) {
	cfg := oidcConfig{
		providerID: firstNonEmpty(opts[OptionOIDCProviderID], os.Getenv(EnvTkeProviderID)),
		roleArn:    firstNonEmpty(opts[OptionRoleArn], os.Getenv(EnvTkeRoleArn)),
		tokenFile:  firstNonEmpty(opts[OptionIdentityTokenFile], os.Getenv(EnvTkeIdentityTokenFile)),
	}
	var missing []string
	if cfg.providerID == "" {
		missing = append(missing, "--"+OptionOIDCProviderID+" ("+EnvTkeProviderID+")")
	}
	if cfg.roleArn == "" {
		missing = append(missing, "--"+OptionRoleArn+" ("+EnvTkeRoleArn+")")
	}
	if cfg.tokenFile == "" {
		missing = append(missing, "--"+OptionIdentityTokenFile+" ("+EnvTkeIdentityTokenFile+")")
	}
	switch len(missing) {
	case 0:
		return cfg, true, nil
	case 3:
		return cfg, false, nil
	}
	return cfg, false, errors.New("tencentcloud: workload identity federation needs " + strings.Join(missing, ", "))
}

// oidcCredential is a temporary credential obtained with
// AssumeRoleWithWebIdentity. Every SDK client and the COS transport read it
// per request, so it exchanges the identity token again shortly before the
// credential expires. The token file is read on every exchange, because CI
// systems and Kubernetes rotate it.
type oidcCredential struct {
	cfg         oidcConfig
	client      *common.Client
	sessionName string
	now         func() time.Time

	mu        sync.Mutex
	secretID  string
	secretKey string
	token     string
	expires   time.Time
}

var _ common.CredentialIface = (*oidcCredential)(nil)

// newOIDCCredential exchanges the identity token once, so a token or role the
// API rejects fails the connection instead of the first query.
func newOIDCCredential(cfg oidcConfig, region, endpoint string, insecureHTTP bool, transport http.RoundTripper) (*oidcCredential, error) {
	prof := newClientProfile(endpoint, insecureHTTP)
	// POST keeps the identity token out of the URL.
	prof.HttpProfile.ReqMethod = http.MethodPost
	// The exchange is not signed, so the client has no credential.
	client := common.NewCommonClient(nil, region, prof)
	client.WithHttpTransport(transport)

	c := &oidcCredential{
		cfg:         cfg,
		client:      client,
		sessionName: "mql-" + strconv.FormatInt(time.Now().UnixNano()/1000, 10),
		now:         time.Now,
	}
	if err := c.refresh(); err != nil {
		return nil, err
	}
	return c, nil
}

type assumeRoleWithWebIdentityResponse struct {
	Response struct {
		Credentials struct {
			Token        string `json:"Token"`
			TmpSecretId  string `json:"TmpSecretId"`
			TmpSecretKey string `json:"TmpSecretKey"`
		} `json:"Credentials"`
		ExpiredTime int64 `json:"ExpiredTime"`
	} `json:"Response"`
}

// refresh exchanges the identity token for a temporary credential. The caller
// holds mu, or the credential is not shared yet.
func (c *oidcCredential) refresh() error {
	raw, err := os.ReadFile(c.cfg.tokenFile)
	if err != nil {
		return fmt.Errorf("tencentcloud: reading the identity token file: %w", err)
	}
	identityToken := strings.TrimSpace(string(raw))
	if identityToken == "" {
		return errors.New("tencentcloud: the identity token file " + c.cfg.tokenFile + " is empty")
	}

	req := tchttp.NewCommonRequest("sts", "2018-08-13", "AssumeRoleWithWebIdentity")
	req.SetSkipSign(true)
	if err := req.SetActionParameters(map[string]any{
		"ProviderId":       c.cfg.providerID,
		"WebIdentityToken": identityToken,
		"RoleArn":          c.cfg.roleArn,
		"RoleSessionName":  c.sessionName,
		"DurationSeconds":  oidcDurationSeconds,
	}); err != nil {
		return err
	}
	resp := tchttp.NewCommonResponse()
	if err := c.client.Send(req, resp); err != nil {
		return classifyExchangeError(err)
	}

	var out assumeRoleWithWebIdentityResponse
	if err := json.Unmarshal(resp.GetBody(), &out); err != nil {
		return llx.MalformedData(fmt.Errorf("tencentcloud: AssumeRoleWithWebIdentity answer: %w", err))
	}
	creds := out.Response.Credentials
	if creds.TmpSecretId == "" || creds.TmpSecretKey == "" || creds.Token == "" {
		return llx.MalformedData(errors.New("tencentcloud: AssumeRoleWithWebIdentity returned no credential"))
	}
	c.secretID, c.secretKey, c.token = creds.TmpSecretId, creds.TmpSecretKey, creds.Token
	c.expires = time.Unix(out.Response.ExpiredTime, 0)
	return nil
}

// current returns the credential, exchanging the identity token again when it
// expires within oidcRefreshMargin. A failed exchange keeps the old values;
// the API then answers the request with an authentication error.
func (c *oidcCredential) current() (string, string, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.now().Add(oidcRefreshMargin).Before(c.expires) {
		if err := c.refresh(); err != nil {
			log.Warn().Err(err).Msg("tencentcloud: could not renew the workload identity credential")
		}
	}
	return c.secretID, c.secretKey, c.token
}

func (c *oidcCredential) GetSecretId() string {
	id, _, _ := c.current()
	return id
}

func (c *oidcCredential) GetSecretKey() string {
	_, key, _ := c.current()
	return key
}

func (c *oidcCredential) GetToken() string {
	_, _, token := c.current()
	return token
}

func (c *oidcCredential) GetCredential() (string, string, string) {
	return c.current()
}

// classifyExchangeError gives an AssumeRoleWithWebIdentity refusal its ADR 046
// kind. A rejected identity token is Unauthenticated; a role whose trust
// policy does not admit the token is Forbidden. Anything else, including
// transport failures, is returned as is.
func classifyExchangeError(err error) error {
	wrapped := fmt.Errorf("tencentcloud: AssumeRoleWithWebIdentity: %w", err)
	var sdkErr *tcerr.TencentCloudSDKError
	if !errors.As(err, &sdkErr) {
		return wrapped
	}
	switch {
	case sdkErr.Code == "InvalidParameter.WebIdentityTokenError",
		strings.HasPrefix(sdkErr.Code, "AuthFailure"):
		return llx.Unauthenticated(wrapped)
	case sdkErr.Code == "UnauthorizedOperation",
		strings.HasPrefix(sdkErr.Code, "UnauthorizedOperation."):
		return llx.Forbidden(wrapped)
	}
	return wrapped
}
