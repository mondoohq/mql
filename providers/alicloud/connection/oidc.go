// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/aliyun/credentials-go/credentials/providers"
	"go.mondoo.com/mql/llx"
)

const (
	OptionOIDCProviderArn   = "oidc-provider-arn"
	OptionIdentityTokenFile = "identity-token-file"

	// Environment variables read by the Alibaba Cloud SDKs for the
	// oidc_role_arn credential (RRSA on ACK sets all three).
	envOIDCProviderArn = "ALIBABA_CLOUD_OIDC_PROVIDER_ARN"
	envOIDCTokenFile   = "ALIBABA_CLOUD_OIDC_TOKEN_FILE"
	envRoleArn         = "ALIBABA_CLOUD_ROLE_ARN"
	envRoleSessionName = "ALIBABA_CLOUD_ROLE_SESSION_NAME"
	// envSTSEndpoint is injected by the ACK RRSA webhook (for example a VPC
	// endpoint); credentials-go does not read it itself.
	envSTSEndpoint = "ALIBABA_CLOUD_STS_ENDPOINT"

	defaultRoleSessionName = "mondoo"
)

// oidcSettings is what STS AssumeRoleWithOIDC needs to exchange an identity
// token from an external OIDC issuer (GitHub Actions, GitLab CI, a Kubernetes
// service account) for temporary credentials of a RAM role.
type oidcSettings struct {
	providerArn string
	roleArn     string
	tokenFile   string
	sessionName string
}

// oidcSettingsFromOpts reads the workload identity settings. ok is false when
// workload identity federation is not requested.
//
// The --oidc-provider-arn and --identity-token-file flags request it
// explicitly, so a static access key next to them is an error. Without the
// flags the SDK's environment variables request it, but only when no static
// access key is configured, which keeps the earlier precedence (an access key
// in the environment won over the OIDC variables in the default chain).
func oidcSettingsFromOpts(opts map[string]string, hasStaticKey bool) (oidcSettings, bool, error) {
	flagged := opts[OptionOIDCProviderArn] != "" || opts[OptionIdentityTokenFile] != ""
	if !flagged {
		if hasStaticKey || os.Getenv(envOIDCProviderArn) == "" {
			return oidcSettings{}, false, nil
		}
	} else if hasStaticKey {
		return oidcSettings{}, false, errors.New("alicloud: --oidc-provider-arn and --identity-token-file cannot be combined with an access key; remove the access key (flags, ALIBABA_CLOUD_ACCESS_KEY_ID/ALIBABA_CLOUD_ACCESS_KEY_SECRET) or the OIDC settings")
	}

	s := oidcSettings{
		providerArn: firstNonEmpty(opts[OptionOIDCProviderArn], os.Getenv(envOIDCProviderArn)),
		roleArn:     firstNonEmpty(opts[OptionRoleArn], os.Getenv(envRoleArn)),
		tokenFile:   firstNonEmpty(opts[OptionIdentityTokenFile], os.Getenv(envOIDCTokenFile)),
		sessionName: firstNonEmpty(opts[OptionRoleSessionName], os.Getenv(envRoleSessionName), defaultRoleSessionName),
	}

	var missing []string
	if s.providerArn == "" {
		missing = append(missing, "--oidc-provider-arn ("+envOIDCProviderArn+")")
	}
	if s.roleArn == "" {
		missing = append(missing, "--role-arn ("+envRoleArn+")")
	}
	if s.tokenFile == "" {
		missing = append(missing, "--identity-token-file ("+envOIDCTokenFile+")")
	}
	if len(missing) > 0 {
		return oidcSettings{}, false, errors.New("alicloud: workload identity federation needs " + strings.Join(missing, ", "))
	}
	return s, true, nil
}

// oidcCredentialsProvider exchanges the identity token in a file for STS
// credentials through credentials-go's OIDC provider, which caches the STS
// credentials and exchanges again three minutes before they expire.
//
// It wraps that provider for two reasons. The token file is read on every
// call and trimmed, since CI runners and the kubelet rotate it and a file
// written with `echo` ends in a newline that STS rejects. And a refused
// exchange is classified (ADR 046) instead of surfacing as a bare string.
type oidcCredentialsProvider struct {
	settings oidcSettings
	// stsEndpoint overrides the STS host (ALIBABA_CLOUD_STS_ENDPOINT). Empty
	// uses the SDK default, which honors ALIBABA_CLOUD_STS_REGION and
	// ALIBABA_CLOUD_VPC_ENDPOINT_ENABLED.
	stsEndpoint string

	mu    sync.Mutex
	token string
	inner *providers.OIDCCredentialsProvider
}

func newOIDCCredentialsProvider(s oidcSettings) *oidcCredentialsProvider {
	return &oidcCredentialsProvider{settings: s, stsEndpoint: os.Getenv(envSTSEndpoint)}
}

func (p *oidcCredentialsProvider) GetProviderName() string {
	return "oidc_role_arn"
}

func (p *oidcCredentialsProvider) GetCredentials() (*providers.Credentials, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	raw, err := os.ReadFile(p.settings.tokenFile)
	if err != nil {
		return nil, fmt.Errorf("alicloud: cannot read identity token file: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return nil, fmt.Errorf("alicloud: identity token file %s is empty", p.settings.tokenFile)
	}

	// A new token gets a new SDK provider, so the next call exchanges it.
	// The same token reuses the cached STS credentials until they near expiry.
	if p.inner == nil || subtle.ConstantTimeCompare([]byte(token), []byte(p.token)) != 1 {
		inner, err := providers.NewOIDCCredentialsProviderBuilder().
			WithOIDCProviderARN(p.settings.providerArn).
			WithRoleArn(p.settings.roleArn).
			WithRoleSessionName(p.settings.sessionName).
			WithOIDCToken(token).
			WithSTSEndpoint(p.stsEndpoint).
			Build()
		if err != nil {
			return nil, fmt.Errorf("alicloud: workload identity federation: %w", err)
		}
		p.inner = inner
		p.token = token
	}

	creds, err := p.inner.GetCredentials()
	if err != nil {
		return nil, classifyAssumeRoleWithOIDCError(p.settings.roleArn, err)
	}
	return creds, nil
}

// stsErrorBody is the error document STS returns. credentials-go puts it after
// a "get session token failed: " prefix and drops the HTTP status.
type stsErrorBody struct {
	Code    string `json:"Code"`
	Message string `json:"Message"`
}

// classifyAssumeRoleWithOIDCError maps a failed AssumeRoleWithOIDC call to an
// error kind by the STS error code (STS 2015-04-01 error code list):
// AuthenticationFail.* (401: token expired, bad signature, issuer or audience
// mismatch, provider not registered) means the identity token was rejected;
// NoPermission* (403: the role does not trust this provider or subject) is a
// policy refusal. Anything else, including transport errors, stays unclassified.
func classifyAssumeRoleWithOIDCError(roleArn string, err error) error {
	wrapped := fmt.Errorf("alicloud: AssumeRoleWithOIDC for role %s failed: %w", roleArn, err)

	msg := err.Error()
	i := strings.IndexByte(msg, '{')
	if i < 0 {
		return wrapped
	}
	var body stsErrorBody
	if json.Unmarshal([]byte(msg[i:]), &body) != nil {
		return wrapped
	}
	switch {
	case strings.HasPrefix(body.Code, "AuthenticationFail"):
		return llx.Unauthenticated(wrapped)
	case strings.HasPrefix(body.Code, "NoPermission"):
		return llx.Forbidden(wrapped)
	default:
		return wrapped
	}
}
