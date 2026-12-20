// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1
package connection

import (
	"context"
	"errors"
	"net/http"

	cloudflare "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/option"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

type CloudflareConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	// Cf is the cloudflare-go v7 client.
	Cf *cloudflare.Client
}

func NewCloudflareConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*CloudflareConnection, error) {
	conn := &CloudflareConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
	}

	token := ""
	for _, cred := range conf.Credentials {
		if cred.Type == vault.CredentialType_password {
			token = string(cred.Secret)
		}
	}
	source := TokenSource(conf.Options[OptionAuthSource])
	if token == "" {
		token, source = ResolveEnvToken()
	}
	if token == "" {
		return nil, errors.New("a Cloudflare API token is required: use --token, set " + EnvAPIToken + ", or run `wrangler login`")
	}

	conn.Cf = cloudflare.NewClient(ClientOptions(token, source)...)

	return conn, nil
}

func (c *CloudflareConnection) Name() string {
	return "cloudflare"
}

func (c *CloudflareConnection) Asset() *inventory.Asset {
	return c.asset
}

// CloudflareAPIBaseURL is Cloudflare's production API, where wrangler sends
// its login.
const CloudflareAPIBaseURL = "https://api.cloudflare.com/client/v4/"

// ClientOptions are the cloudflare-go options for a token from source.
//
// A token from wrangler's config is only sent to Cloudflare's production API,
// the host wrangler logs in against. cloudflare-go otherwise takes the base
// URL from CLOUDFLARE_BASE_URL, which would hand the login to any host that
// variable names.
func ClientOptions(token string, source TokenSource) []option.RequestOption {
	opts := []option.RequestOption{option.WithAPIToken(token)}
	if source == SourceWranglerOAuth {
		opts = append(opts, option.WithMiddleware(markOAuthRequest))
	}
	if source.FromWrangler() {
		opts = append(opts, option.WithBaseURL(CloudflareAPIBaseURL))
	}
	return opts
}

type oauthRequestKey struct{}

// markOAuthRequest tags each request made with a wrangler OAuth token, so an
// error handler can tell from the failed response that the credential was the
// OAuth login.
func markOAuthRequest(req *http.Request, next option.MiddlewareNext) (*http.Response, error) {
	req = req.WithContext(context.WithValue(req.Context(), oauthRequestKey{}, true))
	res, err := next(req)
	if res != nil {
		res.Request = req
	}
	return res, err
}

// IsOAuthResponse reports whether res answers a request made with the OAuth
// token of a wrangler login. The scopes of that token are fixed by wrangler
// and leave out much of what the provider reads, so a 401 or 403 on it is a
// refusal of the credential, never a sign that a product is not enabled.
func IsOAuthResponse(res *http.Response) bool {
	if res == nil || res.Request == nil {
		return false
	}
	v, _ := res.Request.Context().Value(oauthRequestKey{}).(bool)
	return v
}
