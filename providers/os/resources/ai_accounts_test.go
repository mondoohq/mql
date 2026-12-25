// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// deniedTreeFs refuses to open or stat anything below a prefix, as another
// user's private home does for an unprivileged scan.
type deniedTreeFs struct {
	afero.Fs
	prefix string
	// err is what it answers with
	err error
}

func (d deniedTreeFs) Stat(name string) (os.FileInfo, error) {
	if strings.HasPrefix(name, d.prefix) {
		return nil, &os.PathError{Op: "stat", Path: name, Err: d.err}
	}
	return d.Fs.Stat(name)
}

func (d deniedTreeFs) Open(name string) (afero.File, error) {
	if strings.HasPrefix(name, d.prefix) {
		return nil, &os.PathError{Op: "open", Path: name, Err: d.err}
	}
	return d.Fs.Open(name)
}

func testAiHome(fs afero.Fs, osFamily, home string) *aiHome {
	return newAiHome(&afero.Afero{Fs: fs}, osFamily, home)
}

// testJWT builds an unsigned token with the given payload.
func testJWT(payload string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(payload)) + ".c2ln"
}

func testHomeUser(name string, uid int64) *mqlUser {
	return &mqlUser{
		Name: plugin.TValue[string]{Data: name, State: plugin.StateIsSet},
		Uid:  plugin.TValue[int64]{Data: uid, State: plugin.StateIsSet},
		Home: plugin.TValue[string]{Data: "/home/" + name, State: plugin.StateIsSet},
	}
}

// Synthetic: accounts written in the formats of the tools' own sources; no
// target showed these values.
func TestAiHomeAccounts(t *testing.T) {
	fs := afero.NewMemMapFs()
	writeMemFSFile(t, fs, "/home/alice/.claude.json", []byte(`{"oauthAccount":{"accountUuid":"acct-1","emailAddress":"alice@example.com",
		"organizationUuid":"org-1","organizationName":"Example","organizationRole":"admin","billingType":"stripe_subscription"},"projects":{}}`))
	writeMemFSFile(t, fs, "/home/alice/.codex/auth.json", []byte(`{"auth_mode":"chatgpt","tokens":{"access_token":"at-secret","refresh_token":"rt-secret",
		"account_id":"ws-1","id_token":"`+testJWT(`{"email":"alice@example.net","https://api.openai.com/auth":{"chatgpt_plan_type":"enterprise","chatgpt_user_id":"user-1"}}`)+`"}}`))
	writeMemFSFile(t, fs, "/home/alice/.gemini/google_accounts.json", []byte(`{"active":"alice@example.org","old":["old@example.org","alice@example.org"]}`))
	writeMemFSFile(t, fs, "/home/alice/.gemini/settings.json", []byte(`{"security":{"auth":{"selectedType":"oauth-personal"}}}`))
	writeMemFSFile(t, fs, "/home/alice/.config/github-copilot/apps.json", []byte(`{"github.com:Iv1.b":{"user":"alice-gh","oauth_token":"gho_secret"},
		"github.com:Iv1.a":{"user":"alice-gh","oauth_token":"gho_secret"}}`))

	h := testAiHome(fs, "linux", "/home/alice")
	assert.Equal(t, []aiAccount{
		{
			tool: "claude-code", email: "alice@example.com", accountID: "acct-1", organizationID: "org-1", organizationName: "Example",
			role: "admin", plan: "stripe_subscription", authMethod: "oauth", configPath: "/home/alice/.claude.json", active: true,
		},
		{
			tool: "openai-codex", email: "alice@example.net", accountID: "user-1", organizationID: "ws-1", plan: "enterprise",
			authMethod: "chatgpt", configPath: "/home/alice/.codex/auth.json", active: true,
		},
		{tool: "gemini-cli", email: "alice@example.org", authMethod: "oauth-personal", configPath: "/home/alice/.gemini/google_accounts.json", active: true},
		{tool: "gemini-cli", email: "old@example.org", configPath: "/home/alice/.gemini/google_accounts.json"},
		{tool: "github-copilot", key: "github.com:Iv1.a", name: "alice-gh", authMethod: "oauth", configPath: "/home/alice/.config/github-copilot/apps.json", active: true},
		{tool: "github-copilot", key: "github.com:Iv1.b", name: "alice-gh", authMethod: "oauth", configPath: "/home/alice/.config/github-copilot/apps.json", active: true},
	}, h.accounts())
	assert.Empty(t, h.unreadable)
}

// Synthetic: homes without a usable record; no target showed these.
func TestAiHomeAccountsAbsentAndMalformed(t *testing.T) {
	t.Run("nothing installed", func(t *testing.T) {
		h := testAiHome(afero.NewMemMapFs(), "linux", "/home/bob")
		assert.Empty(t, h.accounts())
		assert.Empty(t, h.unreadable)
	})
	t.Run("signed out", func(t *testing.T) {
		fs := afero.NewMemMapFs()
		writeMemFSFile(t, fs, "/home/bob/.claude.json", []byte(`{"projects":{}}`))
		writeMemFSFile(t, fs, "/home/bob/.codex/auth.json", []byte(`{}`))
		writeMemFSFile(t, fs, "/home/bob/.gemini/google_accounts.json", []byte(`{"active":null,"old":[]}`))
		h := testAiHome(fs, "linux", "/home/bob")
		assert.Empty(t, h.accounts())
		assert.Empty(t, h.unreadable)
	})
	t.Run("a malformed file is counted and hides nothing else", func(t *testing.T) {
		fs := afero.NewMemMapFs()
		writeMemFSFile(t, fs, "/home/bob/.claude.json", []byte(`{"oauthAccount":`))
		// the live file is unreadable, so its backup is not used in its place
		writeMemFSFile(t, fs, "/home/bob/.claude/backups/.claude.json.backup.1", []byte(`{"oauthAccount":{"emailAddress":"stale@example.com"}}`))
		writeMemFSFile(t, fs, "/home/bob/.codex/auth.json", []byte(`{"auth_mode":"chatgpt","tokens":{"account_id":"ws-1","id_token":"not-a-jwt"}}`))
		h := testAiHome(fs, "linux", "/home/bob")
		assert.Equal(t, []aiAccount{{
			tool: "openai-codex", organizationID: "ws-1", authMethod: "chatgpt",
			configPath: "/home/bob/.codex/auth.json", active: true,
		}}, h.accounts())
		assert.Equal(t, []string{"/home/bob/.claude.json", "/home/bob/.codex/auth.json"}, h.unreadable)
	})
	t.Run("backup without a live file", func(t *testing.T) {
		fs := afero.NewMemMapFs()
		writeMemFSFile(t, fs, "/home/bob/.claude/backups/.claude.json.backup.1", []byte(`{"oauthAccount":{"emailAddress":"old@example.com"}}`))
		writeMemFSFile(t, fs, "/home/bob/.claude/backups/.claude.json.backup.2", []byte(`{"oauthAccount":{"emailAddress":"new@example.com"}}`))
		accounts := testAiHome(fs, "linux", "/home/bob").accounts()
		require.Len(t, accounts, 1)
		assert.Equal(t, "new@example.com", accounts[0].email)
	})
}

// Synthetic: the users table as the Ollama app creates it
// (app/store/database.go), and one from a release without a plan column.
func TestAiHomeOllamaAccounts(t *testing.T) {
	for name, tt := range map[string]struct {
		schema string
		insert string
		want   []aiAccount
	}{
		"current": {
			"CREATE TABLE users (name TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '', plan TEXT NOT NULL DEFAULT '', cached_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)",
			"INSERT INTO users (name, email, plan) VALUES ('alice', 'alice@example.com', 'pro')",
			[]aiAccount{{tool: "ollama", name: "alice", email: "alice@example.com", plan: "pro", configPath: ollamaAppDBPath, active: true}},
		},
		"no plan column": {
			"CREATE TABLE users (name TEXT, email TEXT)",
			"INSERT INTO users VALUES ('alice', NULL)",
			[]aiAccount{{tool: "ollama", name: "alice", configPath: ollamaAppDBPath, active: true}},
		},
		"no users table": {"CREATE TABLE settings (id INTEGER)", "INSERT INTO settings VALUES (1)", nil},
	} {
		t.Run(name, func(t *testing.T) {
			fs := afero.NewMemMapFs()
			for p, content := range ollamaAppDB(t, ollamaAppDBPath, tt.schema, tt.insert) {
				writeMemFSFile(t, fs, p, []byte(content))
			}
			h := testAiHome(fs, "darwin", "/Users/admin")
			assert.Equal(t, tt.want, h.accounts())
			assert.Empty(t, h.unreadable)
		})
	}
}

// Synthetic: three users, one of whose homes the scan may not read. A file
// system that reads through commands calls the files in it absent.
func TestAiAccountsAcrossUsers(t *testing.T) {
	for name, refusal := range map[string]error{"denied": os.ErrPermission, "reported absent": os.ErrNotExist} {
		t.Run(name, func(t *testing.T) { testAiAccountsAcrossUsers(t, refusal) })
	}
}

func testAiAccountsAcrossUsers(t *testing.T, refusal error) {
	mem := afero.NewMemMapFs()
	for _, user := range []string{"alice", "bob", "carol"} {
		writeMemFSFile(t, mem, "/home/"+user+"/.claude.json", []byte(`{"oauthAccount":{"emailAddress":"shared@example.com","accountUuid":"acct-1"}}`))
	}
	runtime := memFSRuntime(t, deniedTreeFs{Fs: mem, prefix: "/home/bob/", err: refusal})
	alice, carol := testHomeUser("alice", 1000), testHomeUser("carol", 1002)
	seedUsersCache(t, runtime, alice, testHomeUser("bob", 1001), carol)

	raw, err := CreateResource(runtime, "ai", nil)
	require.NoError(t, err)
	ai := raw.(*mqlAi)
	accounts := ai.GetAccounts()
	require.NoError(t, accounts.Error)
	// one account used by two users is two rows, not one cached twice
	require.Len(t, accounts.Data, 2)
	first, second := accounts.Data[0].(*mqlAiAccount), accounts.Data[1].(*mqlAiAccount)
	assert.NotEqual(t, first.MqlID(), second.MqlID())
	assert.Same(t, alice, first.GetUser().Data)
	assert.Same(t, carol, second.GetUser().Data)
	assert.True(t, first.Role.IsNull(), "a value the file does not hold is null")

	files := ai.GetUnreadableAccountFiles()
	require.NoError(t, files.Error)
	assert.Contains(t, files.Data, "/home/bob/.claude.json")
	for _, f := range files.Data {
		assert.True(t, strings.HasPrefix(f.(string), "/home/bob/"), f)
	}
}

// Synthetic: tokens in the shape codex-rs/login/src/token_data.rs decodes.
func TestCodexIDToken(t *testing.T) {
	tests := map[string]struct {
		token string
		want  codexIDToken
	}{
		"all claims": {
			testJWT(`{"email":"a@example.com","https://api.openai.com/auth":{"chatgpt_plan_type":"plus","chatgpt_user_id":"u1","user_id":"u2"}}`),
			codexIDToken{email: "a@example.com", plan: "plus", userID: "u1"},
		},
		"fallback claims": {
			testJWT(`{"https://api.openai.com/profile":{"email":"p@example.com"},"https://api.openai.com/auth":{"user_id":"u2"}}`),
			codexIDToken{email: "p@example.com", userID: "u2"},
		},
		"empty":            {"", codexIDToken{}},
		"two parts":        {"a.b", codexIDToken{malformed: true}},
		"not base64":       {"a.!!!.c", codexIDToken{malformed: true}},
		"payload not JSON": {testJWT("nope"), codexIDToken{malformed: true}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			data, err := json.Marshal(map[string]any{"id_token": tt.token, "account_id": "ws"})
			require.NoError(t, err)
			var tokens codexTokensJSON
			require.NoError(t, json.Unmarshal(data, &tokens))
			assert.Equal(t, tt.want, tokens.IDToken)
			assert.Equal(t, "ws", tokens.AccountID)
		})
	}
}
