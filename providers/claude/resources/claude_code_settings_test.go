// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeToken builds a synthetic credential of a known vendor shape at run time,
// so no token-shaped literal is committed for secret scanners to flag.
func fakeToken(prefix string, n int) string {
	return prefix + strings.Repeat("X", n)
}

func TestRedactManagedSettings(t *testing.T) {
	// Synthetic: a Claude Code settings document with every kind of secret the
	// redaction covers; no live organization was read.
	var doc map[string]any
	require.NoError(t, json.Unmarshal([]byte(`{
		"apiKeyHelper": "/bin/echo sk-ant-api03-secret",
		"otelHeadersHelper": "/opt/otel-headers.sh",
		"env": {"ANTHROPIC_API_KEY": "placeholder", "DISABLE_TELEMETRY": "1"},
		"permissions": {"deny": ["Bash(curl:*)"], "defaultMode": "plan"},
		"mcpServers": {
			"jira": {
				"type": "http",
				"url": "https://mcp.example.com/jira",
				"headers": {"Authorization": "Bearer abc"}
			},
			"local": {"command": "node", "args": ["server.js"], "env": {"TOKEN": "xyz"}}
		},
		"hooks": {
			"PostToolUse": [{"hooks": [{"type": "http", "url": "https://hooks.example.com", "headers": {"X-Api-Key": "k"}}]}]
		}
	}`), &doc))

	got := redactManagedSettings(doc)

	assert.Equal(t, redactedValue, got["apiKeyHelper"])
	assert.Equal(t, redactedValue, got["otelHeadersHelper"])
	assert.Equal(t, map[string]any{"ANTHROPIC_API_KEY": redactedValue, "DISABLE_TELEMETRY": redactedValue}, got["env"])

	servers := got["mcpServers"].(map[string]any)
	jira := servers["jira"].(map[string]any)
	assert.Equal(t, map[string]any{"Authorization": redactedValue}, jira["headers"])
	assert.Equal(t, "https://mcp.example.com/jira", jira["url"])
	local := servers["local"].(map[string]any)
	assert.Equal(t, map[string]any{"TOKEN": redactedValue}, local["env"])
	assert.Equal(t, []any{"server.js"}, local["args"])

	hook := got["hooks"].(map[string]any)["PostToolUse"].([]any)[0].(map[string]any)["hooks"].([]any)[0].(map[string]any)
	assert.Equal(t, map[string]any{"X-Api-Key": redactedValue}, hook["headers"])

	// Settings that are not secrets pass through unchanged.
	assert.Equal(t, map[string]any{"deny": []any{"Bash(curl:*)"}, "defaultMode": "plan"}, got["permissions"])

	// The input document is not modified.
	assert.Equal(t, "placeholder", doc["env"].(map[string]any)["ANTHROPIC_API_KEY"])
}

func TestRedactManagedSettingsEdgeCases(t *testing.T) {
	// Synthetic: a damaged document reads as nil and stays nil.
	assert.Nil(t, redactManagedSettings(nil))

	// Synthetic: an env given as something other than an object is replaced
	// whole; a null env or helper stays null.
	got := redactManagedSettings(map[string]any{"env": "A=b", "headers": nil, "apiKeyHelper": nil})
	assert.Equal(t, redactedValue, got["env"])
	assert.Nil(t, got["headers"])
	assert.Nil(t, got["apiKeyHelper"])
}

func TestRedactManagedSettingsHelpersAndCommands(t *testing.T) {
	// Synthetic: an MCP server headersHelper is a credential command and is
	// redacted, while hook and status line commands stay visible for audit.
	got := redactManagedSettings(map[string]any{
		"mcpServers": map[string]any{
			"api": map[string]any{"type": "http", "url": "https://mcp.example.com/mcp", "headersHelper": "/bin/print-token"},
		},
		"statusLine": map[string]any{"type": "command", "command": "~/.claude/statusline.sh"},
		"hooks": map[string]any{
			"PreToolUse": []any{map[string]any{"hooks": []any{map[string]any{"type": "command", "command": "/opt/audit.sh"}}}},
		},
	})
	api := got["mcpServers"].(map[string]any)["api"].(map[string]any)
	assert.Equal(t, redactedValue, api["headersHelper"])
	assert.Equal(t, "~/.claude/statusline.sh", got["statusLine"].(map[string]any)["command"])
	hook := got["hooks"].(map[string]any)["PreToolUse"].([]any)[0].(map[string]any)["hooks"].([]any)[0].(map[string]any)
	assert.Equal(t, "/opt/audit.sh", hook["command"])
}

func TestRedactURL(t *testing.T) {
	// Synthetic: userinfo is dropped and query values replaced; scheme, host
	// and path stay.
	assert.Equal(t, "https://mcp.example.com/sse?key=<redacted>&team=<redacted>",
		redactURL("https://user:hunter2@mcp.example.com/sse?key=abc123&team=core"))
	assert.Equal(t, "https://mcp.example.com/mcp", redactURL("https://mcp.example.com/mcp"))
	// Synthetic: a token as the username alone is dropped too.
	assert.Equal(t, "https://git.example.com/repo", redactURL("https://"+fakeToken("ghp_", 36)+"@git.example.com/repo"))
	// Synthetic: a value that does not parse as an absolute URL is replaced
	// whole (fail closed).
	assert.Equal(t, redactedValue, redactURL("localhost:"+fakeToken("sk-ant-api03-", 22)))
	assert.Equal(t, redactedValue, redactURL("user:pw@host/x?token=t"))
	assert.Equal(t, redactedValue, redactURL("https://h.example.com/%zz?token=t"))
	assert.Equal(t, "", redactURL(""))
	// Synthetic: a token in the path is replaced.
	assert.Equal(t, "https://hooks.slack.example.com/services/<redacted>/x",
		redactURL("https://hooks.slack.example.com/services/"+fakeToken("xoxb-", 17)+"/x"))
	// Synthetic: a token used as a query key, a valueless query key, and a
	// token as a host label are redacted.
	assert.Equal(t, "https://h.example.com/x?<redacted>=<redacted>&team=<redacted>",
		redactURL("https://h.example.com/x?"+fakeToken("ghp_", 36)+"=1&team=core"))
	assert.Equal(t, "https://h.example.com/x?<redacted>=<redacted>",
		redactURL("https://h.example.com/x?"+fakeToken("ghp_", 36)))
	assert.Equal(t, "https://h.example.com/x?<redacted>=<redacted>",
		redactURL("https://h.example.com/x?opaquevalue"))
	assert.Equal(t, "https://<redacted>.example.com/x",
		redactURL("https://"+fakeToken("sk-ant-api03-", 22)+".example.com/x"))
	// Synthetic: the fragment is dropped.
	assert.Equal(t, "https://h.example.com/cb", redactURL("https://h.example.com/cb#access_token=abc"))

	// Synthetic: applied to a url key inside the settings document.
	got := redactManagedSettings(map[string]any{
		"mcpServers": map[string]any{"s": map[string]any{"url": "https://u:p@h.example.com/x?token=t"}},
	})
	assert.Equal(t, "https://h.example.com/x?token=<redacted>",
		got["mcpServers"].(map[string]any)["s"].(map[string]any)["url"])
}

// webhookSecret builds a synthetic webhook secret of n characters mixing
// letters, digits and the URL-safe symbols, at run time, so no secret-shaped
// literal is committed for secret scanners to flag.
func webhookSecret(n int) string {
	return strings.Repeat("aB3_-", n/5+1)[:n]
}

func TestRedactURLPathSecrets(t *testing.T) {
	// Synthetic: a Slack incoming webhook carries its 24-character secret as
	// the last path segment; the workspace and channel ids stay.
	assert.Equal(t, "https://hooks.slack.com/services/T0ABCDEFG/B0ABCDEFG/<redacted>",
		redactURL("https://hooks.slack.com/services/T0ABCDEFG/B0ABCDEFG/"+webhookSecret(24)))
	// Synthetic: a Discord webhook carries a 68-character token after the
	// numeric webhook id.
	assert.Equal(t, "https://discord.com/api/webhooks/123456789012345678/<redacted>",
		redactURL("https://discord.com/api/webhooks/123456789012345678/"+webhookSecret(68)))
	// Synthetic: 16 characters mixing letters and digits, and 24 letters alone.
	assert.Equal(t, "https://h.example.com/hook/<redacted>",
		redactURL("https://h.example.com/hook/"+strings.Repeat("a1", 8)))
	assert.Equal(t, "https://h.example.com/hook/<redacted>",
		redactURL("https://h.example.com/hook/"+strings.Repeat("x", 24)))

	// Synthetic: ordinary API paths survive.
	for _, u := range []string{
		"https://mcp.example.com/sse",
		"https://mcp.example.com/mcp",
		"https://api.example.com/v1/messages",
		"https://git.example.com/repo",
		"https://h.example.com/x",
		"https://api.example.com/v1/organizations/claude_code/managed_settings",
		"https://api.example.com/api/v2/projects/12345/issues",
		"https://h.example.com/",
	} {
		assert.Equal(t, u, redactURL(u))
	}
}

func TestIsSecretName(t *testing.T) {
	for _, n := range []string{
		"--pat", "GITHUB_PAT", "--bearer", "--auth-bearer", "--pwd", "DB_PWD", "--pw", "DB_PW",
		"SENTRY_DSN", "--dsn", "--connection-string", "CONNECTION_STRING", "ConnectionString",
	} {
		assert.True(t, isSecretName(n), n)
	}
	for _, n := range []string{
		"--compat", "--npm-path", "--http-proxy", "--path", "--max-tokens", "--port",
		"--user", "-u", "-p", "--patch", "--cwd", "LOG_LEVEL",
	} {
		assert.False(t, isSecretName(n), n)
	}
}

func TestRedactArgsURLValues(t *testing.T) {
	// Synthetic: a URL given as the value of KEY=VALUE or --flag=VALUE goes
	// through URL redaction; an argument containing "://" that does not parse
	// as an absolute URL is replaced whole.
	assert.Equal(t, []any{
		"DATABASE_URL=postgres://h.example.com/db",
		"--endpoint=https://h.example.com/x?token=<redacted>",
		"--webhook=https://hooks.slack.com/services/T0ABCDEFG/B0ABCDEFG/<redacted>",
		"--proxy=http://proxy.example.com:3128",
		"REDIS_URL=" + redactedValue,
		redactedValue,
		"GITHUB_PAT=" + redactedValue,
		"--pat", redactedValue,
		"--compat", "v1",
		"--npm-path", "/usr/local/bin/npm",
	}, redactArgs([]any{
		"DATABASE_URL=postgres://u:p@h.example.com/db",
		"--endpoint=https://h.example.com/x?token=t",
		"--webhook=https://hooks.slack.com/services/T0ABCDEFG/B0ABCDEFG/" + webhookSecret(24),
		"--proxy=http://proxy.example.com:3128",
		"REDIS_URL=redis://h.example.com/%zz",
		"u:p@host://x",
		"GITHUB_PAT=abc",
		"--pat", "abc",
		"--compat", "v1",
		"--npm-path", "/usr/local/bin/npm",
	}))
}

func TestRedactCommand(t *testing.T) {
	// Synthetic: hook and status line style command lines.
	// userPass builds user:password at run time so no such literal sits next
	// to a curl command for secret scanners to flag.
	userPass := func(user string) string { return user + ":" + "pw" }
	for _, c := range []struct{ in, want string }{
		{"echo " + fakeToken("ghp_", 36) + " | jq .", "echo <redacted> | jq ."},
		{"curl -H 'Authorization: Bearer abc' https://u:p@h.example.com/x?token=t",
			"curl -H 'Authorization: <redacted>' https://h.example.com/x?token=<redacted>"},
		{`curl --header "X-Api-Key: abc" -HX-Token:abc --header=X-Id:abc https://h.example.com`,
			`curl --header "X-Api-Key: <redacted>" -HX-Token: <redacted> --header=X-Id: <redacted> https://h.example.com`},
		{"curl --proxy-header 'Proxy-Authorization: Basic abc' https://h.example.com",
			"curl --proxy-header 'Proxy-Authorization: <redacted>' https://h.example.com"},
		{"GITHUB_TOKEN=abc DB_PASSWORD='p w' LOG_LEVEL=debug node s.js --api-key xyz --port 8080 --secret=s",
			"GITHUB_TOKEN=<redacted> DB_PASSWORD='<redacted>' LOG_LEVEL=debug node s.js --api-key <redacted> --port 8080 --secret=<redacted>"},
		{"export DATABASE_URL=postgres://u:p@h.example.com/db && run",
			"export DATABASE_URL=postgres://h.example.com/db && run"},
		// The MCP argument rules: scheme-less userinfo, -u/--user/-U/
		// --proxy-user values, -uUSER:PASS, -pPASS, header flag clusters.
		{"mysql -h db -ualice:pw -psecret mydb", "mysql -h db -u<redacted> -p<redacted> mydb"},
		{"curl -u " + userPass("alice") + " --proxy-user '" + userPass("bob") + "' -U " + userPass("carol") + " --user=" + userPass("dave") + " https://h.example.com",
			"curl -u <redacted> --proxy-user '<redacted>' -U <redacted> --user=<redacted> https://h.example.com"},
		{"curl -sH 'Authorization: Bearer abc' -vsH \"X-Key: abc\" https://h.example.com",
			"curl -sH 'Authorization: <redacted>' -vsH \"X-Key: <redacted>\" https://h.example.com"},
		{"psql alice:pw@db.example.com/app", "psql <redacted>"},
		{"psql 'postgres://alice:pw@db.example.com/app'", "psql 'postgres://db.example.com/app'"},
		{"echo '" + fakeToken("sk-ant-api03-", 22) + "' > /tmp/k", "echo '<redacted>' > /tmp/k"},
		// Request bodies are not redacted beyond the argument rules.
		{`curl -d '{"event":"stop"}' --data name=x https://h.example.com`,
			`curl -d '{"event":"stop"}' --data name=x https://h.example.com`},
		// Ordinary commands pass through unchanged, whitespace and quotes
		// included.
		{"find . -name '*.go' -print -path ./vendor -prune", "find . -name '*.go' -print -path ./vendor -prune"},
		{"cc -pthread  -o out\tmain.c\n", "cc -pthread  -o out\tmain.c\n"},
		{"java -jar app.jar -port 8080 -profile prod -protocol h2 -progress",
			"java -jar app.jar -port 8080 -profile prod -protocol h2 -progress"},
		{"", ""},
		{"/opt/audit.sh --verbose --max-tokens 100", "/opt/audit.sh --verbose --max-tokens 100"},
		{"~/.claude/statusline.sh", "~/.claude/statusline.sh"},
		{"jq -r '.tool_input.command' | grep -q rm", "jq -r '.tool_input.command' | grep -q rm"},
	} {
		assert.Equal(t, c.want, redactCommand(c.in), c.in)
	}

	// Synthetic: applied to hook and status line commands in the settings
	// document; other strings lose known token shapes only.
	got := redactManagedSettings(map[string]any{
		"statusLine": map[string]any{"type": "command", "command": "TOKEN=abc ~/.claude/statusline.sh"},
		"hooks": map[string]any{
			"PreToolUse": []any{map[string]any{"hooks": []any{map[string]any{
				"type": "command", "command": "curl -H 'Authorization: Bearer abc' https://h.example.com",
			}}}},
		},
		"permissions": map[string]any{"deny": []any{"Bash(curl:*)", "Bash(echo " + fakeToken("ghp_", 36) + ")"}},
		"model":       "opus",
	})
	assert.Equal(t, "TOKEN=<redacted> ~/.claude/statusline.sh", got["statusLine"].(map[string]any)["command"])
	hook := got["hooks"].(map[string]any)["PreToolUse"].([]any)[0].(map[string]any)["hooks"].([]any)[0].(map[string]any)
	assert.Equal(t, "curl -H 'Authorization: <redacted>' https://h.example.com", hook["command"])
	assert.Equal(t, []any{"Bash(curl:*)", "Bash(echo <redacted>)"}, got["permissions"].(map[string]any)["deny"])
	assert.Equal(t, "opus", got["model"])
}

func TestRedactArgsHeadersAndUserinfo(t *testing.T) {
	// Synthetic: header values after any flag naming a header, attached to
	// -H, and in header-shaped arguments; scheme-less user:password@.
	assert.Equal(t, []any{
		"--extra-header", "Authorization: " + redactedValue,
		"--custom-header=X-Key: " + redactedValue,
		"-HAuthorization: " + redactedValue,
		"Authorization: " + redactedValue,
		"X-Api-Key: " + redactedValue,
		redactedValue,
		redactedValue,
		"@scope/server@1.2.3",
		"--region", "us-east-1",
		"localhost:8080",
		"-u", redactedValue,
		"--proxy-user=" + redactedValue,
		"-u" + redactedValue,
		"-p" + redactedValue,
		"-sH", "Authorization: " + redactedValue,
		"-print",
	}, redactArgs([]any{
		"--extra-header", "Authorization: Bearer abc",
		"--custom-header=X-Key: abc",
		"-HAuthorization: Bearer abc",
		"Authorization: Bearer abc",
		"X-Api-Key: abc",
		"user:pass@db.example.com:5432",
		"admin:@h.example.com",
		"@scope/server@1.2.3",
		"--region", "us-east-1",
		"localhost:8080",
		"-u", "alice:pw",
		"--proxy-user=bob:pw",
		"-ualice:pw",
		"-psecret",
		"-sH", "Authorization: Bearer abc",
		"-print",
	}))
}

func TestRedactArgs(t *testing.T) {
	// Synthetic: credential flags in both forms, known token shapes, and
	// launcher arguments that must survive.
	in := []any{
		"-y", "@modelcontextprotocol/server-github@1.2.3",
		"--token", "plainsecret",
		"--api-key=abc",
		"--access_token", "xyz",
		"--password=pw",
		"--secret", "s",
		fakeToken("sk-ant-api03-", 22),
		"Bearer " + fakeToken("ghp_", 36),
		fakeToken("github_pat_", 36),
		fakeToken("xoxb-", 17),
		fakeToken("AKIA", 16),
		fakeToken("ABSK", 28),
		fakeToken("glpat-", 21),
		"--max-tokens", "100",
		"--port", "8080",
	}
	assert.Equal(t, []any{
		"-y", "@modelcontextprotocol/server-github@1.2.3",
		"--token", redactedValue,
		"--api-key=" + redactedValue,
		"--access_token", redactedValue,
		"--password=" + redactedValue,
		"--secret", redactedValue,
		redactedValue,
		"Bearer " + redactedValue,
		redactedValue,
		redactedValue,
		redactedValue,
		redactedValue,
		redactedValue,
		"--max-tokens", "100",
		"--port", "8080",
	}, redactArgs(in))

	// Synthetic: URLs, KEY=VALUE credentials, headers and the wider set of
	// credential flags.
	assert.Equal(t, []any{
		"https://mcp.example.com/sse?key=<redacted>",
		"GITHUB_TOKEN=" + redactedValue,
		"CLIENT_SECRET=" + redactedValue,
		"DB_PASSWORD=" + redactedValue,
		"BASIC_AUTH=" + redactedValue,
		"GOOGLE_CREDENTIALS=" + redactedValue,
		"LOG_LEVEL=debug",
		"--header", "Authorization: " + redactedValue,
		"-H", "X-Api-Key: " + redactedValue,
		"--header=Authorization: " + redactedValue,
		"-H", redactedValue,
		"--auth", redactedValue,
		"--key", redactedValue,
		"--credentials=" + redactedValue,
		"--region", "us-east-1",
	}, redactArgs([]any{
		"https://user:pw@mcp.example.com/sse?key=abc",
		"GITHUB_TOKEN=abc",
		"CLIENT_SECRET=abc",
		"DB_PASSWORD=abc",
		"BASIC_AUTH=abc",
		"GOOGLE_CREDENTIALS=abc",
		"LOG_LEVEL=debug",
		"--header", "Authorization: Bearer abc",
		"-H", "X-Api-Key: abc",
		"--header=Authorization: Bearer abc",
		"-H", "nocolon",
		"--auth", "abc",
		"--key", "abc",
		"--credentials=abc",
		"--region", "us-east-1",
	}))

	// Synthetic: applied to an args list inside the settings document.
	got := redactManagedSettings(map[string]any{
		"mcpServers": map[string]any{"s": map[string]any{"command": "npx", "args": []any{"server", "--token", "t"}}},
	})
	assert.Equal(t, []any{"server", "--token", redactedValue},
		got["mcpServers"].(map[string]any)["s"].(map[string]any)["args"])
}

func TestManagedSettingsGroupArgs(t *testing.T) {
	// Synthetic: shaped like the RBAC group summary in the Claude Code
	// Managed Settings API reference.
	s := decodeAPI[anthropic.BetaClaudeCodeRBACGroupManagedSettingsSummary](t, `{
		"type": "claude_code_rbac_group_managed_settings_summary",
		"rbac_group_id": "rbac_group_01AbC",
		"rbac_group_status": {"type": "deleted"},
		"created_at": "2026-10-01T10:00:00Z",
		"updated_at": "2026-10-02T11:00:00Z"
	}`)
	args := managedSettingsGroupArgs(s)
	assert.Equal(t, "claudeCodeManagedSettings/rbac_group_01AbC", args["__id"].Value)
	assert.Equal(t, "deleted", args["status"].Value)
	assert.Equal(t, time.Date(2026, 10, 1, 10, 0, 0, 0, time.UTC), (*args["createdAt"].Value.(*time.Time)).UTC())
	assert.Equal(t, time.Date(2026, 10, 2, 11, 0, 0, 0, time.UTC), (*args["updatedAt"].Value.(*time.Time)).UTC())
}

func TestManagedSettingsGroupListPaginates(t *testing.T) {
	// Synthetic: two pages of RBAC group summaries.
	client := testAdminClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/organizations/claude_code/managed_settings/rbac_groups", r.URL.Path)
		assert.Contains(t, r.Header.Get("anthropic-beta"), "ce-claude-code-managed-settings-2026-10-06")
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("page") == "" {
			_, _ = w.Write([]byte(`{"data":[{"rbac_group_id":"rbac_group_1","rbac_group_status":{"type":"active"}}],"has_more":true,"next_page":"p2"}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"rbac_group_id":"rbac_group_2","rbac_group_status":{"type":"unknown"}}],"has_more":false,"next_page":null}`))
	})
	got, err := collectCursorPages(client.Beta.Organization.ClaudeCode.ManagedSettings.RBACGroups.List(
		context.Background(), anthropic.BetaOrganizationClaudeCodeManagedSettingRBACGroupListParams{Limit: anthropic.Int(100)}))
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "rbac_group_1", got[0].RBACGroupID)
	assert.Equal(t, "unknown", got[1].RBACGroupStatus.Type)
}
