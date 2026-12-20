// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

const (
	// EnvCLIConfigHome names the IBM Cloud CLI's config directory itself.
	EnvCLIConfigHome = "IBMCLOUD_CONFIG_HOME"
	// EnvCLIHome replaces the home directory the IBM Cloud CLI keeps its
	// config directory in. BLUEMIX_HOME is its older name.
	EnvCLIHome       = "IBMCLOUD_HOME"
	EnvCLIHomeLegacy = "BLUEMIX_HOME"

	// cliExpiryDelta treats a token about to expire as expired, as the CLI
	// does, so a scan doesn't start with a token that dies on the first call.
	cliExpiryDelta = 10 * time.Second

	ibmCloudIAMHost = "iam.cloud.ibm.com"
)

// cliConfig is the part of the IBM Cloud CLI's config.json that holds the
// session of `ibmcloud login`. IAMToken is the access token with its
// "Bearer " prefix; IAMEndpoint is the IAM the session signed in to.
type cliConfig struct {
	IAMToken    string
	IAMEndpoint string
}

// iamTokenClaims are the claims of an IBM Cloud IAM access token that the
// provider reads: the issuer, the expiry, and the account the token was
// issued for.
type iamTokenClaims struct {
	Issuer  string `json:"iss"`
	Expiry  int64  `json:"exp"`
	Account struct {
		BSS string `json:"bss"`
	} `json:"account"`
}

// CLILogin is an IAM access token, with the account it was issued for. Path
// is the CLI config it was read from, if any.
type CLILogin struct {
	Token     string
	AccountID string
	ExpiresAt time.Time
	Path      string
}

// cliSources is where ResolveCLILogin looks. Tests replace it.
type cliSources struct {
	getenv      func(string) string
	userHomeDir func() (string, error)
	now         func() time.Time
}

var defaultCLISources = cliSources{
	getenv:      os.Getenv,
	userHomeDir: os.UserHomeDir,
	now:         time.Now,
}

// configPath is where the IBM Cloud CLI keeps config.json, resolved the way
// the CLI does (ibm-cloud-cli-sdk, bluemix/configuration/config_helpers):
// $IBMCLOUD_CONFIG_HOME, else <home>/.ibmcloud when it exists, else
// <home>/.bluemix, where <home> is $IBMCLOUD_HOME, else $BLUEMIX_HOME, else
// the user's home directory.
func (s cliSources) configPath() (string, error) {
	if dir := s.getenv(EnvCLIConfigHome); dir != "" {
		return filepath.Join(dir, "config.json"), nil
	}
	home := s.getenv(EnvCLIHome)
	if home == "" {
		home = s.getenv(EnvCLIHomeLegacy)
	}
	if home == "" {
		h, err := s.userHomeDir()
		if err != nil {
			return "", err
		}
		home = h
	}
	if dir := filepath.Join(home, ".ibmcloud"); dirExists(dir) {
		return filepath.Join(dir, "config.json"), nil
	}
	return filepath.Join(home, ".bluemix", "config.json"), nil
}

func dirExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

// ResolveCLILogin reads the IAM access token of the current `ibmcloud login`
// session. It returns nil with no error when there is no CLI config or the
// CLI is logged out, and an error when the session's token has expired.
func ResolveCLILogin() (*CLILogin, error) {
	return defaultCLISources.resolve()
}

func (s cliSources) resolve() (*CLILogin, error) {
	path, err := s.configPath()
	if err != nil {
		log.Debug().Err(err).Msg("ibm> cannot locate the IBM Cloud CLI config")
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read the IBM Cloud CLI config %s: %w", path, err)
	}
	var cfg cliConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("cannot parse the IBM Cloud CLI config %s: %w", path, err)
	}
	return cfg.login(path, s.now())
}

func (c *cliConfig) login(path string, now time.Time) (*CLILogin, error) {
	token := strings.TrimSpace(c.IAMToken)
	if len(token) > 7 && strings.EqualFold(token[:7], "bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	if token == "" {
		return nil, nil
	}
	// The provider sends the token only to the public IBM Cloud endpoints
	// the SDKs default to. A session of another IBM Cloud environment is
	// refused rather than sent there.
	if c.IAMEndpoint != "" && !isIBMCloudIAMURL(c.IAMEndpoint) {
		return nil, fmt.Errorf("the IBM Cloud CLI login in %s belongs to the IAM endpoint %s, which is not IBM Cloud's (iam.cloud.ibm.com); use an API key instead", path, c.IAMEndpoint)
	}
	t, err := ParseIAMToken(token, now)
	if err != nil {
		return nil, fmt.Errorf("the IBM Cloud CLI login in %s: %w", path, err)
	}
	t.Path = path
	return t, nil
}

// ParseIAMToken reads the account and expiry of an IBM Cloud IAM access
// token, and refuses one that has expired, that IBM Cloud's IAM did not
// issue, or that names no account.
func ParseIAMToken(token string, now time.Time) (*CLILogin, error) {
	claims, err := decodeIAMToken(token)
	if err != nil {
		return nil, fmt.Errorf("unreadable IAM token (run `ibmcloud login`): %w", err)
	}
	if !isIBMCloudIAMURL(claims.Issuer) {
		return nil, fmt.Errorf("the IAM token was issued by %q, not by IBM Cloud's IAM (iam.cloud.ibm.com); use an API key instead", claims.Issuer)
	}
	if claims.Expiry == 0 {
		return nil, errors.New("the IAM token has no expiry (run `ibmcloud login`)")
	}
	expiresAt := time.Unix(claims.Expiry, 0)
	if !expiresAt.After(now.Add(cliExpiryDelta)) {
		return nil, fmt.Errorf("the IAM token expired at %s; run `ibmcloud login` to sign in again, or pass an API key with --api-key or %s",
			expiresAt.UTC().Format(time.RFC3339), APIKeyEnvVar)
	}
	if claims.Account.BSS == "" {
		return nil, errors.New("the IAM token names no account; run `ibmcloud target -c <account>`")
	}
	return &CLILogin{Token: token, AccountID: claims.Account.BSS, ExpiresAt: expiresAt}, nil
}

// isIBMCloudIAMURL reports whether a URL is on IBM Cloud's public IAM host,
// iam.cloud.ibm.com, or one of its private endpoints such as
// private.us-south.iam.cloud.ibm.com.
func isIBMCloudIAMURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == ibmCloudIAMHost || strings.HasSuffix(h, "."+ibmCloudIAMHost)
}

// decodeIAMToken reads the claims of a JWT without checking its signature:
// IBM Cloud IAM checks the token on every call, and the provider only needs
// the expiry and account to report a clear error and anchor the asset.
func decodeIAMToken(token string) (*iamTokenClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, fmt.Errorf("decoding the JWT payload: %w", err)
	}
	var claims iamTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("parsing the JWT claims: %w", err)
	}
	return &claims, nil
}
