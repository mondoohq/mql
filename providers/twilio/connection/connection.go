// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Connection options and credential users.
const (
	// OptionAccountSid is the SID (AC...) of the account to scan.
	OptionAccountSid = "account-sid"
	// OptionAPIKey is the SID (SK...) of an API key. When set, the password
	// credential holds the key's secret instead of the account's auth token.
	OptionAPIKey = "api-key"
)

// Twilio API hosts, one per product. Each list call names the host it reads.
const (
	HostAPI       = "api"
	HostAccounts  = "accounts"
	HostMessaging = "messaging"
	HostVerify    = "verify"
	HostVoice     = "voice"
)

type TwilioConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	accountSid string
	// username and password are the HTTP basic auth pair: the account SID and
	// auth token, or an API key SID and its secret.
	username string
	password string

	// baseURL, when set, replaces https://<host>.twilio.com for every product.
	// Only tests set it (SetTestServer); no connection option or flag can, so
	// an inventory can't send the credentials to another host.
	baseURL string
	client  *http.Client

	// credentialsAccepted is set once any request succeeds. Twilio answers a
	// call the credential may not make (a Standard API key reading /Keys) with
	// the same 401 as a wrong secret; a credential that has worked tells the
	// two apart.
	credentialsAccepted atomic.Bool
	probeOnce           sync.Once
}

func NewTwilioConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*TwilioConnection, error) {
	accountSid := firstNonEmpty(conf.Options[OptionAccountSid], os.Getenv("TWILIO_ACCOUNT_SID"))
	apiKey := firstNonEmpty(conf.Options[OptionAPIKey], os.Getenv("TWILIO_API_KEY"))
	secret := passwordSecret(conf)

	username, password := accountSid, secret
	if apiKey != "" {
		username = apiKey
		if password == "" {
			password = os.Getenv("TWILIO_API_SECRET")
		}
	} else if password == "" {
		password = os.Getenv("TWILIO_AUTH_TOKEN")
	}

	if !strings.HasPrefix(accountSid, "AC") {
		return nil, errors.New("a Twilio account SID (AC...) is required (set --account-sid or TWILIO_ACCOUNT_SID)")
	}
	if password == "" {
		if apiKey != "" {
			return nil, errors.New("the API key secret is required (set --api-secret or TWILIO_API_SECRET)")
		}
		return nil, errors.New("a Twilio auth token or API key is required (set --auth-token or TWILIO_AUTH_TOKEN, or --api-key and --api-secret)")
	}

	return &TwilioConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		accountSid: accountSid,
		username:   username,
		password:   password,
		client:     newHTTPClient(minRetryWait),
	}, nil
}

// passwordSecret returns the secret of the last password credential: the
// account's auth token or the API key's secret.
func passwordSecret(conf *inventory.Config) string {
	secret := ""
	for _, cred := range conf.GetCredentials() {
		if cred.GetType() == vault.CredentialType_password && len(cred.GetSecret()) != 0 {
			secret = string(cred.GetSecret())
		}
	}
	return secret
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func (c *TwilioConnection) Name() string {
	return "twilio"
}

func (c *TwilioConnection) Asset() *inventory.Asset {
	return c.asset
}

// AccountSid returns the SID of the scanned account.
func (c *TwilioConnection) AccountSid() string {
	return c.accountSid
}

// SetTestServer points every request at a test server instead of the Twilio
// API hosts. It exists for tests only.
func (c *TwilioConnection) SetTestServer(baseURL string) {
	c.baseURL = strings.TrimSuffix(baseURL, "/")
}
