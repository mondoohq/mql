// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/fsutil"
)

type mqlAiInternal struct {
	accountsOnce sync.Once
	accountList  []aiAccount
	accountFails []string
	accountsErr  error

	schedulesOnce sync.Once
	scheduleList  []aiScheduledTask
	scheduleFails []string
	schedulesErr  error
}

// aiAccount is one account an AI tool recorded in a user's home.
type aiAccount struct {
	tool string
	// key tells accounts of one file apart where their other fields may not
	key              string
	name             string
	email            string
	accountID        string
	organizationID   string
	organizationName string
	role             string
	plan             string
	authMethod       string
	configPath       string
	active           bool
	owner            targetUser
}

// aiHome reads AI tool files of one user's home, collecting the ones that
// exist but could not be read, so that one of them does not hide the others.
type aiHome struct {
	afs        *afero.Afero
	osFamily   string
	home       string
	unreadable []string
	denied     fsutil.DeniedDirs
}

func newAiHome(afs *afero.Afero, osFamily, home string) *aiHome {
	return &aiHome{afs: afs, osFamily: osFamily, home: home, denied: fsutil.DeniedDirs{Fs: afs}}
}

func (h *aiHome) path(elem ...string) string {
	return targetPathJoin(h.osFamily, h.home, elem...)
}

func (h *aiHome) fail(path string, err error) {
	log.Debug().Err(err).Str("path", path).Msg("mql[ai]> cannot read AI tool file")
	if !slices.Contains(h.unreadable, path) {
		h.unreadable = append(h.unreadable, path)
	}
}

// failUnlessAbsent records a file that could not be read, unless it is known
// not to exist.
func (h *aiHome) failUnlessAbsent(path string, err error) {
	if isAbsentPath(err) && (h.osFamily == "windows" || !h.denied.Hides(h.home, path)) {
		return
	}
	h.fail(path, err)
}

// readJSON decodes the JSON file at path, tolerating comments. It reports
// whether v holds the file's content.
func (h *aiHome) readJSON(path string, v any) bool {
	data, err := readBoundedRegularFile(h.afs, path, maxConfigFileSize)
	if err != nil {
		h.failUnlessAbsent(path, err)
		return false
	}
	if err := unmarshalGeminiJSON(data, v); err != nil {
		h.fail(path, err)
		return false
	}
	return true
}

// readSQLite reads columns of one table of the database at path. found is
// false when there is no database or no such table.
func (h *aiHome) readSQLite(path, table string, cols []untrustedSQLiteColumn) (rows []map[string]string, found bool) {
	rows, found, err := readUntrustedSQLiteTable(h.afs, path, table, cols)
	if err != nil {
		h.failUnlessAbsent(path, err)
		return nil, false
	}
	return rows, found
}

// accounts returns the accounts of every tool in the home.
func (h *aiHome) accounts() []aiAccount {
	return slices.Concat(h.claudeAccounts(), h.codexAccounts(), h.geminiAccounts(), h.copilotAccounts(), h.ollamaAccounts())
}

// claudeAccounts reads the login Claude Code records in its state file, or in
// the newest backup of it when there is no state file (see readClaudeState).
func (h *aiHome) claudeAccounts() []aiAccount {
	configDir := h.path(defaultClaudeCodeConfigDir)
	var state struct {
		OAuthAccount *oauthAccount `json:"oauthAccount"`
	}
	path := ""
	failed := len(h.unreadable)
	for _, p := range []string{h.path(defaultClaudeCodeConfigDir, ".claude.json"), h.path(".claude.json")} {
		if h.readJSON(p, &state) {
			path = p
			break
		}
	}
	if path == "" {
		if len(h.unreadable) > failed {
			// there may be a live file, so a backup may be out of date
			return nil
		}
		backup, err := findLatestBackupAfero(h.afs, configDir)
		if err != nil {
			if !isAbsentPath(err) {
				h.fail(h.path(defaultClaudeCodeConfigDir, "backups"), err)
			}
			return nil
		}
		path = h.path(defaultClaudeCodeConfigDir, "backups", backup)
		if !h.readJSON(path, &state) {
			return nil
		}
	}
	a := state.OAuthAccount
	if a == nil || (a.EmailAddress == "" && a.AccountUuid == "") {
		return nil
	}
	return []aiAccount{{
		tool:             "claude-code",
		email:            a.EmailAddress,
		accountID:        a.AccountUuid,
		organizationID:   a.OrganizationUuid,
		organizationName: a.OrganizationName,
		role:             a.OrganizationRole,
		plan:             a.BillingType,
		authMethod:       "oauth",
		configPath:       path,
		active:           true,
	}}
}

// codexAccounts reads the login Codex keeps in auth.json. With
// cli_auth_credentials_store set to the keyring there is no such file.
func (h *aiHome) codexAccounts() []aiAccount {
	path := h.path(defaultCodexConfigDir, "auth.json")
	var auth codexAuthJSON
	if !h.readJSON(path, &auth) {
		return nil
	}
	account := aiAccount{tool: "openai-codex", authMethod: auth.AuthMode, configPath: path, active: true}
	if auth.Tokens != nil {
		if auth.Tokens.IDToken.malformed {
			h.fail(path, fmt.Errorf("cannot decode the id token of %s", path))
		}
		account.email = auth.Tokens.IDToken.email
		account.accountID = auth.Tokens.IDToken.userID
		account.plan = auth.Tokens.IDToken.plan
		account.organizationID = auth.Tokens.AccountID
	}
	if account.authMethod == "" && account.email == "" && account.accountID == "" && account.organizationID == "" {
		return nil
	}
	return []aiAccount{account}
}

// geminiGoogleAccounts is google_accounts.json, where Gemini CLI keeps the
// Google account it is signed in with and the ones used before it
// (packages/core/src/utils/userAccountManager.ts).
type geminiGoogleAccounts struct {
	Active string   `json:"active"`
	Old    []string `json:"old"`
}

const geminiGoogleAccountsFile = "google_accounts.json"

func (h *aiHome) geminiAccounts() []aiAccount {
	path := h.path(defaultGeminiConfigDir, geminiGoogleAccountsFile)
	var accounts geminiGoogleAccounts
	if !h.readJSON(path, &accounts) {
		return nil
	}
	var res []aiAccount
	if accounts.Active != "" {
		var settings geminiSettings
		h.readJSON(h.path(defaultGeminiConfigDir, "settings.json"), &settings)
		res = append(res, aiAccount{
			tool: "gemini-cli", email: accounts.Active, authMethod: settings.authType(),
			configPath: path, active: true,
		})
	}
	for _, email := range accounts.Old {
		if email != "" && email != accounts.Active {
			res = append(res, aiAccount{tool: "gemini-cli", email: email, configPath: path})
		}
	}
	return res
}

func (h *aiHome) copilotAccounts() []aiAccount {
	path := h.path(strings.ReplaceAll(gitHubCopilotConfigDir(h.osFamily), `\`, "/"), "apps.json")
	// no field for the token the file also holds
	var apps map[string]struct {
		User string `json:"user"`
	}
	if !h.readJSON(path, &apps) {
		return nil
	}
	keys := make([]string, 0, len(apps))
	for key := range apps {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	var res []aiAccount
	for _, key := range keys {
		if apps[key].User == "" {
			continue
		}
		res = append(res, aiAccount{
			tool: "github-copilot", key: key, name: apps[key].User, authMethod: "oauth",
			configPath: path, active: true,
		})
	}
	return res
}

// ollamaAppDatabase is where the Ollama app keeps its database, relative to
// the home. The app is released for macOS and Windows only.
func ollamaAppDatabase(osFamily string) string {
	switch osFamily {
	case "darwin":
		return "Library/Application Support/Ollama/db.sqlite"
	case "windows":
		return `AppData\Local\Ollama\db.sqlite`
	}
	return ""
}

// ollamaAccounts reads the ollama.com account the app caches in the users
// table of its database.
func (h *aiHome) ollamaAccounts() []aiAccount {
	rel := ollamaAppDatabase(h.osFamily)
	if rel == "" {
		return nil
	}
	path := h.path(rel)
	rows, _ := h.readSQLite(path, "users", []untrustedSQLiteColumn{{name: "name"}, {name: "email"}, {name: "plan"}})
	var res []aiAccount
	for _, row := range rows {
		if row["name"] == "" && row["email"] == "" {
			continue
		}
		res = append(res, aiAccount{
			tool: "ollama", name: row["name"], email: row["email"], plan: row["plan"],
			configPath: path, active: true,
		})
	}
	return res
}

// eachAiHome calls read for every user home on the target and returns the
// files that could not be read.
func eachAiHome(runtime *plugin.Runtime, read func(targetUser, *aiHome)) ([]string, error) {
	users, err := targetUserHomes(runtime)
	if err != nil {
		return nil, err
	}
	afs := connectionAfs(runtime)
	osFamily := runtimeOSFamily(runtime)
	var unreadable []string
	for _, u := range users {
		h := newAiHome(afs, osFamily, u.home)
		read(u, h)
		unreadable = append(unreadable, h.unreadable...)
	}
	return unreadable, nil
}

func (a *mqlAi) loadAccounts() error {
	a.accountsOnce.Do(func() {
		a.accountFails, a.accountsErr = eachAiHome(a.MqlRuntime, func(u targetUser, h *aiHome) {
			for _, account := range h.accounts() {
				account.owner = u
				a.accountList = append(a.accountList, account)
			}
		})
	})
	return a.accountsErr
}

func (a *mqlAi) accounts() ([]any, error) {
	if err := a.loadAccounts(); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(a.accountList))
	for _, account := range a.accountList {
		r, err := CreateResource(a.MqlRuntime, "ai.account", map[string]*llx.RawData{
			"__id":             llx.StringData(aiChildID("ai.account", account.configPath, account.tool, account.key, account.accountID, account.organizationID, account.name, account.email)),
			"tool":             llx.StringData(account.tool),
			"name":             optString(account.name),
			"email":            optString(account.email),
			"accountId":        optString(account.accountID),
			"organizationId":   optString(account.organizationID),
			"organizationName": optString(account.organizationName),
			"role":             optString(account.role),
			"plan":             optString(account.plan),
			"authMethod":       optString(account.authMethod),
			"active":           llx.BoolData(account.active),
			"configPath":       llx.StringData(account.configPath),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlAiAccount).owner = account.owner
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlAi) unreadableAccountFiles() ([]any, error) {
	if err := a.loadAccounts(); err != nil {
		return nil, err
	}
	return llx.TArr2Raw(a.accountFails), nil
}

type mqlAiAccountInternal struct {
	owner targetUser
}

func (a *mqlAiAccount) user() (*mqlUser, error) {
	return targetUserAccount(a.MqlRuntime, a.owner, &a.User)
}

// targetUserAccount returns the OS account of a home that targetUserHomes
// found, from the listed users. A profile without an account on the target
// (a deleted user, a directory account Windows does not list) is null.
func targetUserAccount(runtime *plugin.Runtime, owner targetUser, field *plugin.TValue[*mqlUser]) (*mqlUser, error) {
	if owner.name == "" && owner.sid == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	users, err := indexedUsers(runtime)
	if err != nil {
		return nil, err
	}
	var user *mqlUser
	if owner.sid != "" {
		user = users.usersBySid[owner.sid]
	} else {
		user = users.usersByName[owner.name]
	}
	if user == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return user, nil
}

// indexedUsers returns the users of the target, listed once per connection,
// with their indexes built.
func indexedUsers(runtime *plugin.Runtime) (*mqlUsers, error) {
	raw, err := CreateResource(runtime, "users", nil)
	if err != nil {
		return nil, err
	}
	users := raw.(*mqlUsers)
	if err := users.refreshCache(nil); err != nil {
		return nil, err
	}
	return users, nil
}

// codexIDToken holds the claims of Codex's id token that identify the
// account. Decoding keeps them and drops the token. The signature is not
// checked, so they say what the file claims.
type codexIDToken struct {
	email  string
	plan   string
	userID string
	// malformed is set for a token that could not be decoded
	malformed bool
}

// UnmarshalJSON decodes the payload of the JWT, as Codex does
// (codex-rs/login/src/token_data.rs). A token it cannot decode does not fail
// the rest of auth.json.
func (t *codexIDToken) UnmarshalJSON(data []byte) error {
	*t = codexIDToken{}
	var token string
	if err := json.Unmarshal(data, &token); err != nil {
		t.malformed = true
		return nil
	}
	if token == "" {
		return nil
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.malformed = true
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		t.malformed = true
		return nil
	}
	var claims struct {
		Email   string `json:"email"`
		Profile struct {
			Email string `json:"email"`
		} `json:"https://api.openai.com/profile"`
		Auth struct {
			PlanType      string `json:"chatgpt_plan_type"`
			ChatGPTUserID string `json:"chatgpt_user_id"`
			UserID        string `json:"user_id"`
		} `json:"https://api.openai.com/auth"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.malformed = true
		return nil
	}
	t.email = claims.Email
	if t.email == "" {
		t.email = claims.Profile.Email
	}
	t.plan = claims.Auth.PlanType
	t.userID = claims.Auth.ChatGPTUserID
	if t.userID == "" {
		t.userID = claims.Auth.UserID
	}
	return nil
}

// stringOrNull returns s for a string field, or marks the field null when s
// is empty.
func stringOrNull(field *plugin.TValue[string], s string) string {
	if s == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s
}
