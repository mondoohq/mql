// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/http"
	"os"
	"strings"

	"github.com/cockroachdb/errors"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"golang.org/x/oauth2"
)

// Credential shapes
//
// Every secret travels as a vault password credential; its User field tags
// which secret it is. The app key is an identifier and travels as the
// OPTION_APP_KEY connection option. A hosted scan sends:
//
//	access token only:   password{User: "",               Secret: <access token>}
//	customer's own app:  password{User: "refresh-token",  Secret: <refresh token>}
//	                     password{User: "app-secret",     Secret: <app secret>}   (omit for a PKCE grant)
//	                     option   app-key = <app key>
//
// The access token keeps the empty tag it had before refresh tokens were
// supported, so existing assets and jobs keep working unchanged.
const (
	CredentialAccessToken  = ""
	CredentialRefreshToken = "refresh-token"
	CredentialAppSecret    = "app-secret"
)

// Environment variables read when the matching flag or credential is absent.
const (
	DROPBOX_REFRESH_TOKEN_VAR = "DROPBOX_REFRESH_TOKEN"
	DROPBOX_APP_KEY_VAR       = "DROPBOX_APP_KEY"
	DROPBOX_APP_SECRET_VAR    = "DROPBOX_APP_SECRET"
)

// DropboxTokenURL is the Dropbox OAuth 2 token endpoint that exchanges a
// refresh token for a short-lived access token.
const DropboxTokenURL = "https://api.dropboxapi.com/oauth2/token"

// authConfig is what a connection authenticates with: either a static access
// token, or a refresh token plus the app that the grant was issued to.
type authConfig struct {
	accessToken  string
	refreshToken string
	appKey       string
	appSecret    string
}

// resolveAuth reads the credentials and options of a connection, falling back
// to the environment for each value that was not supplied. A refresh token
// takes precedence over an access token.
func resolveAuth(conf *inventory.Config) (authConfig, error) {
	res := authConfig{
		accessToken:  os.Getenv(DROPBOX_TEAM_TOKEN_VAR),
		refreshToken: os.Getenv(DROPBOX_REFRESH_TOKEN_VAR),
		appKey:       os.Getenv(DROPBOX_APP_KEY_VAR),
		appSecret:    os.Getenv(DROPBOX_APP_SECRET_VAR),
	}

	// a supplied secret always overrides the env variable since it has precedence
	for _, cred := range conf.GetCredentials() {
		if cred == nil || cred.Type != vault.CredentialType_password || len(cred.Secret) == 0 {
			continue
		}
		switch cred.User {
		case CredentialAccessToken:
			res.accessToken = string(cred.Secret)
		case CredentialRefreshToken:
			res.refreshToken = string(cred.Secret)
		case CredentialAppSecret:
			res.appSecret = string(cred.Secret)
		}
	}
	if v := conf.GetOptions()[OPTION_APP_KEY]; v != "" {
		res.appKey = v
	}

	if res.refreshToken != "" {
		if res.appKey == "" {
			return authConfig{}, errors.New("a Dropbox refresh token needs the key of the app it was issued to (use --app-key or set " +
				DROPBOX_APP_KEY_VAR + ")")
		}
		return res, nil
	}

	if res.accessToken == "" {
		return authConfig{}, errors.New("a valid Dropbox Business team access token or refresh token is required (set " +
			DROPBOX_TEAM_TOKEN_VAR + ", use --token, or use --refresh-token with --app-key)")
	}
	return res, nil
}

// newRefreshTokenSource returns a token source that exchanges the refresh
// token for an access token at tokenURL on first use, reuses it until shortly
// before it expires, and then refreshes it again. The app key and secret are
// sent as form parameters; without a secret (a PKCE grant) only client_id is
// sent, as Dropbox documents for refreshing a PKCE grant.
func newRefreshTokenSource(ctx context.Context, tokenURL string, auth authConfig) oauth2.TokenSource {
	conf := &oauth2.Config{
		ClientID:     auth.appKey,
		ClientSecret: auth.appSecret,
		Endpoint: oauth2.Endpoint{
			TokenURL:  tokenURL,
			AuthStyle: oauth2.AuthStyleInParams,
		},
	}
	// conf.TokenSource already reuses the token until it expires.
	return &classifiedTokenSource{src: conf.TokenSource(ctx, &oauth2.Token{RefreshToken: auth.refreshToken})}
}

// classifiedTokenSource classifies a refused refresh (ADR 046) so the scan
// reports why it cannot authenticate instead of a bare transport error.
type classifiedTokenSource struct {
	src oauth2.TokenSource
}

func (s *classifiedTokenSource) Token() (*oauth2.Token, error) {
	tok, err := s.src.Token()
	if err != nil {
		return nil, classifyRefreshError(err)
	}
	return tok, nil
}

// classifyRefreshError maps a refused refresh to its ADR 046 kind. An
// invalid_grant means the refresh token was revoked or never belonged to this
// app; invalid_client means the app key or secret is wrong. Both fail every
// later call on the asset the same way. Errors Dropbox did not answer with a
// recognized refusal (transport failures) are returned unchanged.
func classifyRefreshError(err error) error {
	var re *oauth2.RetrieveError
	if !errors.As(err, &re) {
		return err
	}
	status := 0
	if re.Response != nil {
		status = re.Response.StatusCode
	}
	// Dropbox can put the description into the error field itself, as in
	// {"error": "invalid_client: Invalid client_id or client_secret"}.
	code, _, _ := strings.Cut(re.ErrorCode, ":")
	switch {
	case code == "invalid_grant":
		return llx.Unauthenticated(
			errors.Wrap(err, "Dropbox refused the refresh token, the grant was revoked or was issued to another app"),
			llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case code == "invalid_client" || status == http.StatusUnauthorized:
		return llx.Unauthenticated(
			errors.Wrap(err, "Dropbox refused the app credentials, check the app key and app secret"),
			llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case status == http.StatusTooManyRequests:
		return llx.TooManyRequests(err)
	case status >= 500:
		return llx.Unavailable(err)
	}
	return err
}
