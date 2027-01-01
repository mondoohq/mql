// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// testSecret returns a value generated for this run, so no credential-shaped
// literal is committed. label keeps failure messages readable.
func testSecret(t *testing.T, label string) string {
	t.Helper()
	b := make([]byte, 12)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return label + "-" + hex.EncodeToString(b)
}

func clearEnv(t *testing.T) {
	t.Helper()
	t.Setenv(EnvUser, "")
	t.Setenv(EnvPassword, "")
	t.Setenv(EnvSharedSecret, "")
	t.Setenv(EnvOTE, "")
}

// Synthetic: the JSON-RPC success example of
// https://account.inwx.de/en/help/apidoc/f/ch01s04.html (1.4 JSON response
// format), the answer to account.login; no target showed this.
const loginNo2FA = `{"code": 1000, "msg": "Command completed successfully", "resData": {"customerId": 10069, "customerNo": 110069, "accountId": 61140, "tfa": "0"}}`

// Synthetic: the login answer above with the tfa method set to GOOGLE-AUTH,
// the tfaMethod value of https://account.inwx.de/en/help/apidoc/f/ch03.html;
// no target showed this.
const loginWith2FA = `{"code": 1000, "msg": "Command completed successfully", "resData": {"customerId": 10069, "customerNo": 110069, "accountId": 61140, "tfa": "GOOGLE-AUTH"}}`

const okNoData = `{"code": 1000, "msg": "Command completed successfully"}`

// Measured: api.ote.domrobot.com/jsonrpc/, 2026-12-20, the answer to
// account.login with an invalid username and password (curl).
const authError = `{"code":2200,"msg":"Authentication error"}`

type rpcCall struct {
	Method string
	Params map[string]any
	Cookie string
}

// fakeDomRobot serves JSON-RPC answers by method and records every call.
type fakeDomRobot struct {
	mu      sync.Mutex
	calls   []rpcCall
	answers map[string]string
	// status, when set, is returned once per method before the answer.
	status map[string][]int
}

func (f *fakeDomRobot) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		var req struct {
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		require.NoError(t, json.Unmarshal(body, &req))
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))

		cookie := ""
		if c, err := r.Cookie("domrobot"); err == nil {
			cookie = c.Value
		}
		f.mu.Lock()
		f.calls = append(f.calls, rpcCall{Method: req.Method, Params: req.Params, Cookie: cookie})
		var status int
		if s := f.status[req.Method]; len(s) > 0 {
			status = s[0]
			f.status[req.Method] = s[1:]
		}
		answer, ok := f.answers[req.Method]
		f.mu.Unlock()

		if status != 0 {
			w.WriteHeader(status)
			return
		}
		if req.Method == "account.login" {
			http.SetCookie(w, &http.Cookie{Name: "domrobot", Value: "session-1", Path: "/"})
		}
		if !ok {
			answer = `{"code": 2000, "msg": "Unknown command"}`
		}
		_, _ = w.Write([]byte(answer))
	}
}

func (f *fakeDomRobot) methods() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.calls))
	for _, c := range f.calls {
		out = append(out, c.Method)
	}
	return out
}

func (f *fakeDomRobot) call(method string) *rpcCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.calls {
		if f.calls[i].Method == method {
			return &f.calls[i]
		}
	}
	return nil
}

func newFake(t *testing.T, answers map[string]string) (*fakeDomRobot, *httptest.Server) {
	t.Helper()
	f := &fakeDomRobot{answers: answers, status: map[string][]int{}}
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	return f, srv
}

func testConfig(srv *httptest.Server, user, pass string) *inventory.Config {
	return &inventory.Config{
		Credentials: []*vault.Credential{vault.NewPasswordCredential(user, pass)},
		Options:     map[string]string{OptionBaseURL: srv.URL},
	}
}

func noSleep(time.Duration) {}

func TestGetCredentials(t *testing.T) {
	t.Run("config credential wins over the environment", func(t *testing.T) {
		clearEnv(t)
		envPass, envSecret := testSecret(t, "env-pass"), testSecret(t, "env-secret")
		flagPass, flagSecret := testSecret(t, "flag-pass"), testSecret(t, "flag-secret")
		t.Setenv(EnvUser, "env-user")
		t.Setenv(EnvPassword, envPass)
		t.Setenv(EnvSharedSecret, envSecret)
		conf := &inventory.Config{
			Credentials: []*vault.Credential{vault.NewPasswordCredential("flag-user", flagPass)},
			Options:     map[string]string{OptionSharedSecret: flagSecret},
		}
		c := GetCredentials(conf)
		assert.Equal(t, "flag-user", c.User)
		assert.Equal(t, flagPass, c.Password)
		assert.Equal(t, flagSecret, c.SharedSecret)
	})

	t.Run("environment fills in when no flag is given", func(t *testing.T) {
		clearEnv(t)
		envPass, envSecret := testSecret(t, "env-pass"), testSecret(t, "env-secret")
		t.Setenv(EnvUser, "env-user")
		t.Setenv(EnvPassword, envPass)
		t.Setenv(EnvSharedSecret, envSecret)
		c := GetCredentials(&inventory.Config{})
		assert.Equal(t, "env-user", c.User)
		assert.Equal(t, envPass, c.Password)
		assert.Equal(t, envSecret, c.SharedSecret)
	})

	t.Run("a flag for the user alone keeps the password from the environment", func(t *testing.T) {
		clearEnv(t)
		envPass := testSecret(t, "env-pass")
		t.Setenv(EnvPassword, envPass)
		conf := &inventory.Config{Credentials: []*vault.Credential{vault.NewPasswordCredential("flag-user", "")}}
		c := GetCredentials(conf)
		assert.Equal(t, "flag-user", c.User)
		assert.Equal(t, envPass, c.Password)
	})
}

func TestGetCredentialsSharedSecret(t *testing.T) {
	// Generated per run, so no credential-shaped literal is committed.
	user := testSecret(t, "user")
	sharedSecretCred := func(secret string) *vault.Credential {
		return vault.NewPasswordCredential(CredentialSharedSecret, secret)
	}

	t.Run("credential wins over the old option and the environment", func(t *testing.T) {
		// Synthetic: all three sources set.
		clearEnv(t)
		credSecret, optSecret, envSecret := testSecret(t, "cred"), testSecret(t, "opt"), testSecret(t, "env")
		t.Setenv(EnvSharedSecret, envSecret)
		pass := testSecret(t, "pass")
		conf := &inventory.Config{
			Credentials: []*vault.Credential{
				vault.NewPasswordCredential(user, pass),
				sharedSecretCred(credSecret),
			},
			Options: map[string]string{OptionSharedSecret: optSecret},
		}
		c := GetCredentials(conf)
		assert.Equal(t, credSecret, c.SharedSecret)
		// The shared-secret credential is not the login.
		assert.Equal(t, user, c.User)
		assert.Equal(t, pass, c.Password)
	})

	t.Run("credential before the login credential does not replace the login", func(t *testing.T) {
		// Synthetic: credential order from a hosted job is not fixed.
		clearEnv(t)
		credSecret, pass := testSecret(t, "cred"), testSecret(t, "pass")
		c := GetCredentials(&inventory.Config{Credentials: []*vault.Credential{
			sharedSecretCred(credSecret),
			vault.NewPasswordCredential(user, pass),
		}})
		assert.Equal(t, user, c.User)
		assert.Equal(t, pass, c.Password)
		assert.Equal(t, credSecret, c.SharedSecret)
	})

	t.Run("old option of an older inventory wins over the environment", func(t *testing.T) {
		// Synthetic: inventory written before the shared secret was a credential.
		clearEnv(t)
		optSecret, envSecret := testSecret(t, "opt"), testSecret(t, "env")
		t.Setenv(EnvSharedSecret, envSecret)
		c := GetCredentials(&inventory.Config{Options: map[string]string{OptionSharedSecret: optSecret}})
		assert.Equal(t, optSecret, c.SharedSecret)
	})

	t.Run("environment when neither credential nor option", func(t *testing.T) {
		// Synthetic.
		clearEnv(t)
		envSecret := testSecret(t, "env")
		t.Setenv(EnvSharedSecret, envSecret)
		c := GetCredentials(&inventory.Config{})
		assert.Equal(t, envSecret, c.SharedSecret)
	})

	t.Run("nil and empty credentials are ignored", func(t *testing.T) {
		// Synthetic: an empty shared-secret credential must not wipe the option,
		// and must not become the login.
		clearEnv(t)
		optSecret := testSecret(t, "opt")
		c := GetCredentials(&inventory.Config{
			Credentials: []*vault.Credential{nil, sharedSecretCred("")},
			Options:     map[string]string{OptionSharedSecret: optSecret},
		})
		assert.Equal(t, optSecret, c.SharedSecret)
		assert.Empty(t, c.User)
		assert.Empty(t, c.Password)
	})

	t.Run("no shared secret anywhere", func(t *testing.T) {
		// Synthetic: account without two-factor authentication.
		clearEnv(t)
		c := GetCredentials(&inventory.Config{Credentials: []*vault.Credential{vault.NewPasswordCredential(user, testSecret(t, "pass"))}})
		assert.Empty(t, c.SharedSecret)
	})
}

func TestBaseURL(t *testing.T) {
	clearEnv(t)
	assert.Equal(t, ProductionBaseURL, BaseURL(&inventory.Config{}))
	assert.Equal(t, OTEBaseURL, BaseURL(&inventory.Config{Options: map[string]string{OptionOTE: "true"}}))
	assert.Equal(t, "http://x", BaseURL(&inventory.Config{Options: map[string]string{OptionOTE: "true", OptionBaseURL: "http://x"}}))

	t.Setenv(EnvOTE, "1")
	assert.Equal(t, OTEBaseURL, BaseURL(&inventory.Config{}))
	t.Setenv(EnvOTE, "no")
	assert.Equal(t, ProductionBaseURL, BaseURL(&inventory.Config{}))
}

func TestNewInwxConnection(t *testing.T) {
	t.Run("errors without credentials and names the flags", func(t *testing.T) {
		clearEnv(t)
		_, err := NewInwxConnection(1, &inventory.Asset{}, &inventory.Config{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--user and --password")
		assert.Contains(t, err.Error(), "INWX_USERNAME")
	})

	t.Run("logs in and sends the session cookie on later calls", func(t *testing.T) {
		clearEnv(t)
		f, srv := newFake(t, map[string]string{
			"account.login": loginNo2FA,
			// Synthetic: a minimal account.info answer; no target showed this.
			"account.info":   `{"code": 1000, "msg": "Command completed successfully", "resData": {"accountId": 61140}}`,
			"account.logout": `{"code": 1500, "msg": "Command completed successfully; ending session"}`,
		})
		pass := testSecret(t, "the-pass")
		conn, err := newConnection(1, &inventory.Asset{}, testConfig(srv, "the-user", pass), time.Now, noSleep)
		require.NoError(t, err)

		login := f.call("account.login")
		require.NotNil(t, login)
		assert.Equal(t, "the-user", login.Params["user"])
		assert.Equal(t, pass, login.Params["pass"])
		assert.Equal(t, "61140", conn.AccountID())
		assert.False(t, conn.Login().TwoFactorEnabled())
		assert.Equal(t, int64(110069), int64(conn.Login().CustomerNo))

		var info struct {
			AccountID Int `json:"accountId"`
		}
		require.NoError(t, conn.Call(context.Background(), "account.info", nil, &info))
		assert.Equal(t, Int(61140), info.AccountID)
		assert.Equal(t, "session-1", f.call("account.info").Cookie)

		// 1500 (ending session) is a success.
		conn.Close()
		assert.Equal(t, []string{"account.login", "account.info", "account.logout"}, f.methods())
	})

	t.Run("unlocks an account with two-factor authentication using the TOTP", func(t *testing.T) {
		clearEnv(t)
		f, srv := newFake(t, map[string]string{
			"account.login":  loginWith2FA,
			"account.unlock": okNoData,
		})
		conf := testConfig(srv, "u", "p")
		// RFC 6238 Appendix B secret, base32 encoded.
		conf.Options[OptionSharedSecret] = rfc6238Seed()
		at := time.Unix(1111111109, 0)
		conn, err := newConnection(1, &inventory.Asset{}, conf, func() time.Time { return at }, noSleep)
		require.NoError(t, err)
		assert.True(t, conn.Login().TwoFactorEnabled())

		unlock := f.call("account.unlock")
		require.NotNil(t, unlock)
		assert.Equal(t, "081804", unlock.Params["tan"])
		assert.Equal(t, "session-1", unlock.Cookie)
	})

	t.Run("two-factor account without a shared secret fails and logs out", func(t *testing.T) {
		clearEnv(t)
		f, srv := newFake(t, map[string]string{
			"account.login":  loginWith2FA,
			"account.logout": okNoData,
		})
		_, err := newConnection(1, &inventory.Asset{}, testConfig(srv, "u", "p"), time.Now, noSleep)
		require.Error(t, err)
		assert.ErrorIs(t, err, llx.ErrUnauthenticated)
		assert.Contains(t, err.Error(), "--shared-secret")
		assert.Contains(t, err.Error(), "GOOGLE-AUTH")
		assert.Equal(t, []string{"account.login", "account.logout"}, f.methods())
	})

	t.Run("a refused TAN fails the connection", func(t *testing.T) {
		clearEnv(t)
		_, srv := newFake(t, map[string]string{
			"account.login":  loginWith2FA,
			"account.unlock": authError,
			"account.logout": okNoData,
		})
		conf := testConfig(srv, "u", "p")
		conf.Options[OptionSharedSecret] = rfc6238Seed()
		_, err := newConnection(1, &inventory.Asset{}, conf, time.Now, noSleep)
		require.Error(t, err)
		assert.ErrorIs(t, err, llx.ErrUnauthenticated)
		assert.Contains(t, err.Error(), "two-factor unlock failed")
	})

	t.Run("missing credentials and an unusable shared secret are login errors", func(t *testing.T) {
		clearEnv(t)
		_, srv := newFake(t, map[string]string{"account.login": loginWith2FA, "account.logout": okNoData})
		_, err := newConnection(1, &inventory.Asset{}, testConfig(srv, "", ""), time.Now, noSleep)
		assert.ErrorIs(t, err, llx.ErrUnauthenticated)

		conf := testConfig(srv, "u", "p")
		conf.Options[OptionSharedSecret] = "not base32!"
		_, err = newConnection(1, &inventory.Asset{}, conf, time.Now, noSleep)
		assert.ErrorIs(t, err, llx.ErrUnauthenticated)
	})

	t.Run("an API that cannot be reached is not a login error", func(t *testing.T) {
		clearEnv(t)
		_, srv := newFake(t, nil)
		conf := testConfig(srv, "u", "p")
		srv.Close()
		_, err := newConnection(1, &inventory.Asset{}, conf, time.Now, noSleep)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(err))
	})

	t.Run("wrong password is a login error that never echoes the password", func(t *testing.T) {
		clearEnv(t)
		_, srv := newFake(t, map[string]string{"account.login": authError})
		pass := testSecret(t, "wrong-pass")
		_, err := newConnection(1, &inventory.Asset{}, testConfig(srv, "u", pass), time.Now, noSleep)
		require.Error(t, err)
		assert.ErrorIs(t, err, llx.ErrUnauthenticated)
		assert.Contains(t, err.Error(), "check the username and password")
		assert.NotContains(t, err.Error(), pass)
	})
}

func TestCall(t *testing.T) {
	login := func(t *testing.T, answers map[string]string) (*fakeDomRobot, *InwxConnection) {
		clearEnv(t)
		answers["account.login"] = loginNo2FA
		f, srv := newFake(t, answers)
		conn, err := newConnection(1, &inventory.Asset{}, testConfig(srv, "u", "p"), time.Now, noSleep)
		require.NoError(t, err)
		return f, conn
	}

	t.Run("error answer is classified", func(t *testing.T) {
		// Synthetic: the JSON-RPC error example of https://account.inwx.de/en/help/apidoc/f/ch01s04.html; no target showed this.
		_, conn := login(t, map[string]string{
			"domain.info":     `{"code": 2003, "msg": "Required parameter missing", "reasonCode": "MISSING_ID", "reason": "The following parameter is missing: id", "details": [{ "code": "PARAM_MISSING", "msg": "The parameter 'id' is missing" }]}`,
			"nameserver.info": `{"code": 2303, "msg": "Object does not exist"}`,
		})
		err := conn.Call(context.Background(), "domain.info", nil, nil)
		var rpcErr *RPCError
		require.ErrorAs(t, err, &rpcErr)
		assert.Equal(t, 2003, rpcErr.Code)
		assert.Contains(t, err.Error(), "The following parameter is missing: id")
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))

		err = conn.Call(context.Background(), "nameserver.info", nil, nil)
		assert.True(t, IsObjectNotFound(err))
		assert.ErrorIs(t, err, llx.ErrNotFound)
	})

	t.Run("gateway errors are retried", func(t *testing.T) {
		f, conn := login(t, map[string]string{"account.info": `{"code": 1000, "resData": {"accountId": 1}}`})
		f.status["account.info"] = []int{http.StatusBadGateway, http.StatusServiceUnavailable}
		require.NoError(t, conn.Call(context.Background(), "account.info", nil, nil))
		assert.Equal(t, []string{"account.login", "account.info", "account.info", "account.info"}, f.methods())
	})

	t.Run("gateway errors give up after the retries", func(t *testing.T) {
		f, conn := login(t, map[string]string{"account.info": `{"code": 1000}`})
		f.status["account.info"] = []int{502, 502, 502, 502}
		err := conn.Call(context.Background(), "account.info", nil, nil)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
		assert.Len(t, f.methods(), 4)
	})

	t.Run("a body that is not JSON is malformed data", func(t *testing.T) {
		_, conn := login(t, map[string]string{"account.info": `<html>maintenance</html>`})
		err := conn.Call(context.Background(), "account.info", nil, nil)
		assert.ErrorIs(t, err, llx.ErrMalformedData)
	})
}
