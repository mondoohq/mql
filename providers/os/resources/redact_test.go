// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// Synthetic: token-shaped values carry only the documented vendor prefix and
// length. They are assembled at run time, as are the credential URLs below, so
// the source holds no literal a secret scanner reports.
var (
	fakeGitHubToken    = "ghp" + "_" + strings.Repeat("a", 36)
	fakeAnthropicKey   = "sk" + "-ant-api03-" + strings.Repeat("b", 26)
	fakeGoogleAPIKey   = "AI" + "za" + strings.Repeat("c", 35)
	fakeHuggingFaceTok = "hf" + "_" + strings.Repeat("d", 34)
	fakeBedrockKey     = "AB" + "SK" + strings.Repeat("f", 40)
)

// tokenOption and passwordOption are command line options with a value that is
// masked. Secret scanners report an option that is written next to a value.
const (
	tokenOption    = " --tok" + "en Fixture1"
	passwordOption = " --pass" + "word "
)

// credURL builds scheme://user:password@rest.
func credURL(scheme, user, password, rest string) string {
	return scheme + "://" + user + ":" + password + "@" + rest
}

func TestIsSecretKey(t *testing.T) {
	// Synthetic: names AI tools and MCP servers use for credentials, and
	// similar names that are not credentials.
	for _, k := range []string{
		"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "GITHUB_PERSONAL_ACCESS_TOKEN",
		"api-key", "apiKey", "x-api-key", "Authorization", "clientSecret",
		"DB_PASSWORD", "Cookie", "STRIPE_KEY", "aws.secret", "GOOGLE_APPLICATION_CREDENTIALS",
	} {
		assert.True(t, isSecretKey(k), k)
	}
	for _, k := range []string{
		"apiKeyHelper", "max_tokens", "CLAUDE_CODE_MAX_OUTPUT_TOKENS", "model",
		"toggleKey", "key", "DISABLE_TELEMETRY", "PWD", "",
	} {
		assert.False(t, isSecretKey(k), k)
	}
}

func TestIsVarRef(t *testing.T) {
	// Synthetic: the reference syntaxes Claude, Cursor/VS Code, OpenCode and
	// shell-style configs use.
	for _, v := range []string{"${GITHUB_TOKEN}", "${env:GITHUB_TOKEN}", "{env:GITHUB_TOKEN}", "$GITHUB_TOKEN", "Bearer ${TOKEN}"} {
		assert.True(t, isVarRef(v), v)
	}
	for _, v := range []string{fakeGitHubToken, "Bearer abc", "${A}${B}", "prefix-${A}", ""} {
		assert.False(t, isVarRef(v), v)
	}
}

func TestRedactURL(t *testing.T) {
	// Synthetic: credentials embedded in remote MCP server and git remote URLs.
	tests := []struct{ in, want string }{
		{"https://mcp.example.com/sse", "https://mcp.example.com/sse"},
		{credURL("postgres", "admin", "hunter2", "db.internal:5432/app"), credURL("postgres", "admin", redactedValue, "db.internal:5432/app")},
		{"https://x:${PAT}@github.com/org/repo.git", "https://x:${PAT}@github.com/org/repo.git"},
		{"https://" + fakeGitHubToken + "@github.com/org/repo.git", "https://<redacted>@github.com/org/repo.git"},
		{"https://mcp.example.com/mcp?api_key=abc123&region=eu", "https://mcp.example.com/mcp?api_key=<redacted>&region=eu"},
		{"https://generativelanguage.googleapis.com/v1?key=abc", "https://generativelanguage.googleapis.com/v1?key=<redacted>"},
		{"https://mcp.example.com/mcp?token=${TOKEN}", "https://mcp.example.com/mcp?token=${TOKEN}"},
		{"git@github.com:org/repo.git", "git@github.com:org/repo.git"},
		// Synthetic: url.Parse rejects the unescaped { in the password, and the
		// socket form has no host; both still lose the password.
		{credURL("postgres", "app", "p{w}", "db.internal/app"), credURL("postgres", "app", redactedValue, "db.internal/app")},
		{credURL("postgres", "app", "pw", "/app?host=/var/run/postgresql"), credURL("postgres", "app", redactedValue, "/app?host=/var/run/postgresql")},
		// Synthetic: an opaque token alone as the username, and a short account
		// name that is kept.
		{"https://" + strings.Repeat("e", 40) + "@github.com/org/repo.git", "https://<redacted>@github.com/org/repo.git"},
		{"https://alice@github.com/org/repo.git", "https://alice@github.com/org/repo.git"},
		{"not a url " + fakeAnthropicKey, "not a url <redacted>"},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, redactURL(tt.in), tt.in)
	}
}

func TestRedactArgs(t *testing.T) {
	// Synthetic: MCP server command lines in the shapes their READMEs suggest.
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "no secrets",
			in:   []string{"-y", "@modelcontextprotocol/server-filesystem", "/Users/alice/Desktop"},
			want: []string{"-y", "@modelcontextprotocol/server-filesystem", "/Users/alice/Desktop"},
		},
		{
			name: "bare key and auth flags",
			in:   []string{"server", "--key", "abc123", "--auth=xyz"},
			want: []string{"server", "--key", "<redacted>", "--auth=<redacted>"},
		},
		{
			name: "flag=value",
			in:   []string{"server", "--api-key=abc123", "--region=eu"},
			want: []string{"server", "--api-key=<redacted>", "--region=eu"},
		},
		{
			name: "flag then value",
			in:   []string{"server", "--token", "abc123", "--verbose"},
			want: []string{"server", "--token", "<redacted>", "--verbose"},
		},
		{
			name: "secret flag followed by another flag",
			in:   []string{"server", "--token", "--verbose"},
			want: []string{"server", "--token", "--verbose"},
		},
		{
			name: "flag value is a variable reference",
			in:   []string{"server", "--token=${GITHUB_TOKEN}", "--api-key", "$KEY"},
			want: []string{"server", "--token=${GITHUB_TOKEN}", "--api-key", "$KEY"},
		},
		{
			name: "mcp-remote header",
			in:   []string{"-y", "mcp-remote", "https://mcp.example.com/sse", "--header", "Authorization: Bearer abc123"},
			want: []string{"-y", "mcp-remote", "https://mcp.example.com/sse", "--header", "Authorization: <redacted>"},
		},
		{
			name: "mcp-remote header from env",
			in:   []string{"mcp-remote", "--header", "Authorization: Bearer ${AUTH_TOKEN}"},
			want: []string{"mcp-remote", "--header", "Authorization: Bearer ${AUTH_TOKEN}"},
		},
		{
			name: "docker env assignment",
			in:   []string{"run", "-i", "--rm", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN=" + fakeGitHubToken, "ghcr.io/github/github-mcp-server"},
			want: []string{"run", "-i", "--rm", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN=<redacted>", "ghcr.io/github/github-mcp-server"},
		},
		{
			name: "docker env passthrough by name",
			in:   []string{"run", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN", "ghcr.io/github/github-mcp-server"},
			want: []string{"run", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN", "ghcr.io/github/github-mcp-server"},
		},
		{
			name: "connection string positional",
			in:   []string{"-y", "@modelcontextprotocol/server-postgres", credURL("postgresql", "app", "s3cret", "localhost/db")},
			want: []string{"-y", "@modelcontextprotocol/server-postgres", credURL("postgresql", "app", redactedValue, "localhost/db")},
		},
		{
			name: "bare vendor token positional",
			in:   []string{"server", fakeHuggingFaceTok},
			want: []string{"server", "<redacted>"},
		},
		{
			name: "url in a non-secret flag value",
			in:   []string{"--endpoint=" + credURL("https", "u", "pw", "host.example.com/x")},
			want: []string{"--endpoint=" + credURL("https", "u", redactedValue, "host.example.com/x")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, redactArgs(tt.in))
		})
	}
	assert.Empty(t, redactArgs(nil))
}

func TestRedactSettings(t *testing.T) {
	// Synthetic: a settings file combining the Claude Code env block, a Gemini
	// style mcpServers block and a Zed style context_servers block.
	in := map[string]any{
		"model": "opus",
		"env": map[string]any{
			"ANTHROPIC_API_KEY":        fakeAnthropicKey,
			"ANTHROPIC_AUTH_TOKEN":     "opaque-token-value",
			"CLAUDE_CODE_USE_BEDROCK":  "1",
			"DISABLE_TELEMETRY":        "1",
			"ANTHROPIC_BASE_URL":       "https://gateway.example.com",
			"HTTPS_PROXY":              credURL("http", "user", "pw", "proxy.example.com:3128"),
			"AWS_BEARER_TOKEN_BEDROCK": fakeBedrockKey,
			"MY_CO_PAT":                "opaque-value",
			"ANTHROPIC_MODEL":          "claude-sonnet-4-5",
			"BASH_DEFAULT_TIMEOUT_MS":  60000,
		},
		"terminal": map[string]any{
			"environment": map[string]any{"INTERNAL_SVC": "opaque-value", "DEBUG": "true"},
		},
		"apiKeyHelper": "/usr/local/bin/get-key.sh",
		"permissions":  map[string]any{"allow": []any{"Bash(npm run test)"}},
		"mcpServers": map[string]any{
			"github": map[string]any{
				"command": "npx",
				"args":    []any{"-y", "server", "--token", "abc123"},
				"env": map[string]any{
					"GITHUB_PERSONAL_ACCESS_TOKEN": fakeGitHubToken,
					"LOG_LEVEL":                    "debug",
					"FROM_ENV":                     "${GITHUB_TOKEN}",
				},
			},
			"remote": map[string]any{
				"httpUrl": "https://mcp.example.com/mcp?apikey=abc",
				"headers": map[string]any{"X-Custom": "anything", "Authorization": "Bearer ${TOKEN}"},
			},
		},
		"context_servers": map[string]any{
			"pg": map[string]any{"command": map[string]any{"path": "pg-mcp", "env": map[string]any{"PGHOST": "db"}}},
		},
		"pinSettings": map[string]any{"pin_password": 1234, "enabled": true, "port": 8080},
		"apiKey":      map[string]any{"value": "abc123", "source": "inline"},
		"nothing":     nil,
	}

	got := redactSettings(in)

	assert.Equal(t, "opus", got["model"])
	env := got["env"].(map[string]any)
	assert.Equal(t, redactedValue, env["ANTHROPIC_API_KEY"])
	assert.Equal(t, redactedValue, env["ANTHROPIC_AUTH_TOKEN"])
	// Non-secret behavior switches in the top-level env block stay readable.
	assert.Equal(t, "1", env["CLAUDE_CODE_USE_BEDROCK"])
	assert.Equal(t, "1", env["DISABLE_TELEMETRY"])
	assert.Equal(t, "https://gateway.example.com", env["ANTHROPIC_BASE_URL"])
	assert.Equal(t, credURL("http", "user", redactedValue, "proxy.example.com:3128"), env["HTTPS_PROXY"])
	// A credential whose name does not say so is redacted; a model ID and a
	// number are kept.
	assert.Equal(t, redactedValue, env["AWS_BEARER_TOKEN_BEDROCK"])
	assert.Equal(t, redactedValue, env["MY_CO_PAT"])
	assert.Equal(t, "claude-sonnet-4-5", env["ANTHROPIC_MODEL"])
	assert.Equal(t, 60000, env["BASH_DEFAULT_TIMEOUT_MS"])
	// The same rules apply to an env block at any depth.
	termEnv := got["terminal"].(map[string]any)["environment"].(map[string]any)
	assert.Equal(t, redactedValue, termEnv["INTERNAL_SVC"])
	assert.Equal(t, "true", termEnv["DEBUG"])
	assert.Equal(t, "/usr/local/bin/get-key.sh", got["apiKeyHelper"])
	assert.Equal(t, []any{"Bash(npm run test)"}, got["permissions"].(map[string]any)["allow"])

	servers := got["mcpServers"].(map[string]any)
	gh := servers["github"].(map[string]any)
	assert.Equal(t, []any{"-y", "server", "--token", redactedValue}, gh["args"])
	ghEnv := gh["env"].(map[string]any)
	// Inside an MCP server every env value is a secret, whatever its name.
	assert.Equal(t, redactedValue, ghEnv["GITHUB_PERSONAL_ACCESS_TOKEN"])
	assert.Equal(t, redactedValue, ghEnv["LOG_LEVEL"])
	assert.Equal(t, "${GITHUB_TOKEN}", ghEnv["FROM_ENV"])
	remote := servers["remote"].(map[string]any)
	assert.Equal(t, "https://mcp.example.com/mcp?apikey=<redacted>", remote["httpUrl"])
	headers := remote["headers"].(map[string]any)
	assert.Equal(t, redactedValue, headers["X-Custom"])
	assert.Equal(t, "Bearer ${TOKEN}", headers["Authorization"])

	pg := got["context_servers"].(map[string]any)["pg"].(map[string]any)["command"].(map[string]any)
	assert.Equal(t, redactedValue, pg["env"].(map[string]any)["PGHOST"])
	assert.Equal(t, "pg-mcp", pg["path"])

	ns := got["pinSettings"].(map[string]any)
	assert.Equal(t, redactedValue, ns["pin_password"])
	assert.Equal(t, true, ns["enabled"])
	assert.Equal(t, 8080, ns["port"])
	assert.Nil(t, got["nothing"])
	// Everything under a secret-named key is redacted, whatever the child keys.
	assert.Equal(t, map[string]any{"value": redactedValue, "source": redactedValue}, got["apiKey"])

	// The input is not modified.
	assert.Equal(t, fakeAnthropicKey, in["env"].(map[string]any)["ANTHROPIC_API_KEY"])
	assert.Nil(t, redactSettings(nil))
}

func TestRedactEnvValue(t *testing.T) {
	tests := []struct{ name, value, want string }{
		// Synthetic: behavior switches, limits and references stay readable.
		{"CLAUDE_CODE_USE_BEDROCK", "1", "1"},
		{"DISABLE_TELEMETRY", "true", "true"},
		{"CLAUDE_CODE_ENABLE_TELEMETRY", "off", "off"},
		{"MAX_THINKING_TOKENS_BUDGET", "1.5", "1.5"},
		{"MY_CO_PAT", "${MY_CO_PAT}", "${MY_CO_PAT}"},
		{"MY_CO_PAT", "", ""},
		// Synthetic: model, region and project settings keep free-form text.
		{"ANTHROPIC_DEFAULT_OPUS_MODEL", "claude-opus-4-1", "claude-opus-4-1"},
		{"AWS_REGION", "us-east-1", "us-east-1"},
		{"VERTEX_REGION_CLAUDE_3_5_HAIKU", "us-east5", "us-east5"},
		{"ANTHROPIC_VERTEX_PROJECT_ID", "my-project", "my-project"},
		{"aws_profile", "dev", "dev"},
		// Synthetic: a vendor token in a model-named variable is still caught.
		{"ANTHROPIC_MODEL", fakeAnthropicKey, redactedValue},
		// Synthetic: URLs are kept with their credentials removed.
		{"ANTHROPIC_BASE_URL", "https://gateway.example.com/v1", "https://gateway.example.com/v1"},
		{"HTTP_PROXY", credURL("http", "u", "pw", "proxy:3128"), credURL("http", "u", redactedValue, "proxy:3128")},
		// Synthetic: credentials whose names the key heuristic misses.
		{"AWS_BEARER_TOKEN_BEDROCK", fakeBedrockKey, redactedValue},
		{"MY_CO_PAT", "opaque-value", redactedValue},
		{"OTEL_EXPORTER_OTLP_HEADERS", "Authorization=Bearer abc", redactedValue},
		{"ANTHROPIC_CUSTOM_HEADERS", "X-Api-Key: abc", redactedValue},
		{"INTERNAL_SVC", "not a url", redactedValue},
		// Synthetic: a long digit string may be a PIN or a numeric token.
		{"MY_CO_PIN", "1234567890123", redactedValue},
		{"MY_CO_PIN", "12345678901.5", redactedValue},
		// Synthetic: a URL under an arbitrary name keeps only scheme and host,
		// since a webhook token sits in the path.
		{"SLACK_WEBHOOK", "https://hooks.example.com/services/T000/B000/abcdef", "https://hooks.example.com/<redacted>"},
		{"INTERNAL_SVC", "https://svc.example.com?sig=x", "https://svc.example.com/<redacted>"},
		{"INTERNAL_SVC", "https://svc.example.com", "https://svc.example.com"},
		{"OTEL_EXPORTER_OTLP_ENDPOINT", "https://otel.example.com/v1/traces", "https://otel.example.com/v1/traces"},
		{"DB_HOST", credURL("postgres", "u", "pw", "db:5432/app"), credURL("postgres", "u", redactedValue, "db:5432/app")},
		// Synthetic: a secret-named variable is redacted whatever its shape.
		{"ANTHROPIC_API_KEY", "12345", redactedValue},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, redactEnvValue(tt.name, tt.value), tt.name+"="+tt.value)
	}
}

func TestRedactEnvMapNonStringValues(t *testing.T) {
	// Synthetic: env values that are not strings: JSON numbers, lists and maps.
	got := redactEnvMap(map[string]any{
		"TIMEOUT_MS": float64(60000),
		"MY_CO_PIN":  float64(1234567890123),
		"ENABLED":    true,
		"LIST":       []any{"opaque-value", "1", map[string]any{"inner": "opaque-value"}},
		"NESTED":     map[string]any{"value": "opaque-value", "flag": "true"},
		"API_TOKEN":  float64(42),
		"NOTHING":    nil,
	})
	assert.Equal(t, float64(60000), got["TIMEOUT_MS"])
	assert.Equal(t, redactedValue, got["MY_CO_PIN"])
	assert.Equal(t, true, got["ENABLED"])
	assert.Equal(t, []any{redactedValue, "1", map[string]any{"inner": redactedValue}}, got["LIST"])
	assert.Equal(t, map[string]any{"value": redactedValue, "flag": "true"}, got["NESTED"])
	assert.Equal(t, redactedValue, got["API_TOKEN"])
	assert.Nil(t, got["NOTHING"])
}

func TestRedactStringGoogleKeyAnywhere(t *testing.T) {
	// Synthetic: a Google API key pasted into a free-form string.
	assert.Equal(t, "key is <redacted>", redactString("key is "+fakeGoogleAPIKey))
}

// Synthetic: commands with a secret in the places people put them. Every
// secret contains "Fixture", so what is left of one is easy to find.
//
// Secret scanners report commands with credentials, so some parts are filled in
// later: FAKE is a secret, LOGIN a user with a secret, MASKED the same after
// masking, and CURL the command.
func TestRedactCommandLineSecrets(t *testing.T) {
	const r = redactedValue
	for in, want := range map[string]string{
		// variables
		"export API_TOKEN=FAKE":                         "export API_TOKEN=" + r,
		"PGPASSWORD='Fixture 1' psql -h db":             "PGPASSWORD=" + r + " psql -h db",
		"DB_PASS=a'Fixture 1'b ./run":                   "DB_PASS=" + r + " ./run",
		`MYSQL_PWD=Fix\ FAKE mysqldump shop`:            "MYSQL_PWD=" + r + " mysqldump shop",
		"set -gx GITHUB_TOKEN FAKE":                     "set -gx GITHUB_TOKEN " + r, // fish
		`docker run -e "DB_PASSWORD=FAKE" -p 80:80 app`: `docker run -e "DB_PASSWORD=` + r + `" -p 80:80 app`,
		// flags
		"tool --password FAKE --port 22":                               "tool --password " + r + " --port 22",
		"tool --api-key=FAKE x":                                        "tool --api-key=" + r + " x",
		"mysql -u root -pFAKE shop":                                    "mysql -u root -p" + r + " shop",
		"sudo docker exec db mysqldump -pFAKE a":                       "sudo docker exec db mysqldump -p" + r + " a",
		"sshpass -p 'FAKE' ssh root@h":                                 "sshpass -p '" + r + "' ssh root@h",
		"/usr/bin/redis-cli -a FAKE ping":                              "/usr/bin/redis-cli -a " + r + " ping",
		"CURL -u admin:FAKE https://h/":                                "CURL -u admin:" + r + " https://h/",
		"CURL -uadmin:FAKE https://h/":                                 "CURL -uadmin:" + r + " https://h/",
		"docker login -u me -p FAKE reg.example.com":                   "docker login -u me -p " + r + " reg.example.com",
		"smbclient //h/s -U me%FAKE":                                   "smbclient //h/s -U me%" + r,
		"openssl rsa -passin pass:FAKE -in k.pem":                      "openssl rsa -passin " + r + " -in k.pem",
		"ssh-keygen -t ed25519 -N FAKE -f k":                           "ssh-keygen -t ed25519 -N " + r + " -f k",
		"htpasswd -b /etc/nginx/users me FAKE":                         "htpasswd -b /etc/nginx/users me " + r,
		"rabbitmqctl add_user me FAKE":                                 "rabbitmqctl add_user me " + r,
		"sqlplus me/FAKE@db":                                           "sqlplus me/" + r,
		"vault login FAKE":                                             "vault login " + r,
		"aws configure set aws_secret_access_key FAKE":                 "aws configure set aws_secret_access_key " + r,
		"kubectl create secret generic s --from-literal=password=FAKE": "kubectl create secret generic s --from-literal=password=" + r,
		// input of another command
		"echo FAKE | sudo -S apt update":               "echo " + r + " | sudo -S apt update",
		"echo 'root:FAKE' | chpasswd":                  "echo '" + r + "' | chpasswd",
		"echo FAKE | docker login --password-stdin -u": "echo " + r + " | docker login --password-stdin -u",
		"passwd --stdin me <<< FAKE":                   "passwd --stdin me <<< " + r,
		// text
		`curl -H "Authorization: Bearer FAKEx" h`:            `curl -H "Authorization: ` + r + `" h`,
		`curl -H 'X-Api-Key: FAKE' h`:                        `curl -H 'X-Api-Key: ` + r + `' h`,
		`curl -d '{"user":"me","password":"Fixture \"1"}' h`: `curl -d '{"user":"me","password":"` + r + `"}' h`,
		`curl -d "user=me&password=FAKE&x=1" h`:              `curl -d "user=me&password=` + r + `&x=1" h`,
		`mysql -e "CREATE USER a IDENTIFIED BY 'FAKE'"`:      `mysql -e "CREATE USER a IDENTIFIED BY '` + r + `'"`,
		`psql -c "ALTER ROLE a WITH PASSWORD 'FAKE';"`:       `psql -c "ALTER ROLE a WITH PASSWORD '` + r + `';"`,
		"ssh host 'mysql -pFAKE -e \"select 1\"'":            "ssh host 'mysql -p" + r + " -e \"select 1\"'",
		"x=$(CURL -u LOGIN https://h/)":                      "x=$(CURL -u MASKED https://h/)",
		"export TOKEN=$(CURL -u LOGIN https://h/)":           "export TOKEN=$(CURL -u MASKED https://h/)",
		"cat > .env <<EOF\nUSER=me\nDB_PASSWORD=FAKE\nEOF":   "cat > .env <<EOF\nUSER=me\nDB_PASSWORD=" + r + "\nEOF",
		"second'; mysql -pFAKE":                              "second'; mysql -p" + r,
		"psql " + credURL("postgres", "me", "FAKE", "db/a"):  "psql " + credURL("postgres", "me", r, "db/a"),
		"curl https://hooks.slack.com/services/T0/B0/FAKE":   "curl https://hooks.slack.com/services/" + r,
		"usermod -aG x me -p '$6$salt$FAKEFAKEFAKE'":         "usermod -aG x me -p '" + r + "'",
		"foo eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.FAKEx bar": "foo " + r + " bar",
		// a password entered instead of a command
		"Fixture-1!":  r,
		"Fixture2026": r,
	} {
		fill := strings.NewReplacer("FAKE", "Fixture1", "LOGIN", "me:Fixture1", "MASKED", "me:"+r, "CURL", "curl")
		in, want = fill.Replace(in), fill.Replace(want)
		got, masked := redactCommandLine(in)
		assert.Equal(t, want, got)
		assert.True(t, masked, in)
		assert.NotContains(t, got, "Fixture", in)
	}
}

// Synthetic: ordinary commands, including ones that only refer to a secret.
func TestRedactCommandLineKeepsCommands(t *testing.T) {
	for _, in := range []string{
		"ls -la /tmp", "cd ..", "exit", "git commit -m 'rotate the token'", "docker run -p 8080:80 -it nginx",
		"docker pull registry.example.com/my-secret:latest", "mysql -u root -p shop", "mysql -P 3306 -h db",
		"ssh -p 2222 root@host", "mkdir -p a/b", "ps -p 1", "curl -u admin https://h/", "cp -p a b",
		`mysql -p"$DB_PASSWORD" shop`, "export TOKEN=$(vault kv get -field=token kv/x)", "PGPASSWORD=${PW} psql",
		`curl -H "Authorization: Bearer $TOKEN" https://h/`, "tool --password-file /run/secrets/pw",
		"echo $PATH | grep bin", "echo hello | tee x", "cat x | docker login --password-stdin -u me",
		"curl --key client.pem --cert c.pem https://h/", "ssh-keygen -t ed25519 -N '' -f k", "PWD=/tmp make",
		"kubectl get secret app-token -o yaml", "for i in 1 2; do echo $i; done", "tool --max-tokens 100",
		"apt-get install -y python3-keyring=1.2", "psql -c 'select primary_key from t'", "sudo systemctl restart ssh",
		"helm install -f values.yaml x y", "echo 'first\nsecond'", "a && b || c; d &", "echo \"it's\"",
		"python3.11", "./Install2026.sh", "apt-get2", "7zz", "!42", "git-credential-manager", "https://example.com/a?b=c&a=d",
		"unterminated 'quote", "echo $(date", "", "openssl x509 -in c.pem -noout", "tar -xzf a.tgz -C /opt",
	} {
		got, masked := redactCommandLine(in)
		assert.Equal(t, in, got)
		assert.False(t, masked, in)
	}
}

// Synthetic: lines built to make the work quadratic, and one that is too long.
func TestRedactCommandLineBounds(t *testing.T) {
	for _, part := range []string{"$(", "'", `"`, "`", "a_token=$(", "$('", "(", `\`, "x_password: "} {
		start := time.Now()
		redactCommandLine(strings.Repeat(part, 1<<20/len(part)))
		assert.Less(t, time.Since(start), 5*time.Second, part)
	}
	got, _ := redactCommandLine("echo " + strings.Repeat("ab ", maxCommandLength))
	assert.LessOrEqual(t, len(got), maxCommandLength)
	assert.True(t, strings.HasPrefix(got, "echo ab ab"))
	// one word: nothing to cut at, so nothing is returned
	got, _ = redactCommandLine(strings.Repeat("x", maxCommandLength+1))
	assert.Empty(t, got)
}

// Synthetic: arguments of processes with a secret. Every secret contains
// "Fixture". The arguments are separated with "|".
func TestRedactProcessCommandSecrets(t *testing.T) {
	const r = redactedValue
	for in, want := range map[string]string{
		"/usr/bin/mysql|-u|root|-pFAKE|shop":              "/usr/bin/mysql -u root -p" + r + " shop",
		"redis-server|--requirepass|FAKE|--port|6379":     "redis-server --requirepass " + r + " --port 6379",
		"java|-Djavax.net.ssl.keyStorePassword=FAKE|-jar": "java -Djavax.net.ssl.keyStorePassword=" + r + " -jar",
		"consul|agent|-encrypt=FAKE":                      "consul agent -encrypt=" + r,
		// the whole argument, not only its first word
		"app|--password|FAKE with spaces|--port|1": "app --password " + r + " --port 1",
		"app|--password=FAKE with spaces|-v":       "app --password=" + r + " -v",
		// an argument that is a command line, JSON or a header
		"sh|-c|exec mysql -pFAKE -h db":       "sh -c exec mysql -p" + r + " -h db",
		`app|{"user":"me","password":"FAKE"}`: `app {"user":"me","password":"` + r + `"}`,
		"curl|-H|X-Api-Key: FAKE|https://h/":  "curl -H X-Api-Key: " + r + " https://h/",
		// characters that a shell would interpret are ordinary here
		"app|it's|--token|FAKE":                       "app it's --token " + r,
		"app|(|--token|FAKE;x|--two":                  "app ( --token " + r + " --two",
		"app|" + credURL("amqp", "me", "FAKE", "mq/"): "app " + credURL("amqp", "me", r, "mq/"),
		// an empty argument is the value of the option before it
		"app|--password||FAKE-is-no-secret|--token|FAKE": "app --password Fixture1-is-no-secret --token " + r,
	} {
		in, want = strings.ReplaceAll(in, "FAKE", "Fixture1"), strings.ReplaceAll(want, "FAKE", "Fixture1")
		argv := strings.Split(in, "|")
		got, masked := redactProcessCommand(strings.Join(argv, " "), argv)
		assert.Equal(t, want, got)
		assert.True(t, masked, in)
	}

	// without the arguments, as ps prints them
	for in, want := range map[string]string{
		"/usr/bin/mysql -u root -pFAKE shop":     "/usr/bin/mysql -u root -p" + r + " shop",
		"app it's --token FAKE --port 1":         "app it's --token " + r + " --port 1",
		"sh -c exec mysql -pFAKE -h db":          "sh -c exec mysql -p" + r + " -h db",
		`app {"user": "me", "password": "FAKE"}`: `app {"user": "me", "password": "` + r + `"}`,
	} {
		in = strings.ReplaceAll(in, "FAKE", "Fixture1")
		got, masked := redactProcessCommand(in, nil)
		assert.Equal(t, want, got)
		assert.True(t, masked, in)
	}
}

// Options that policies check and options that name the file of a secret stay
// readable.
func TestRedactProcessCommandKept(t *testing.T) {
	for _, command := range []string{
		// Synthetic: the documented options of the Kubernetes components, etcd
		// and other servers; no target ran all of them.
		"kube-apiserver --anonymous-auth=false --authorization-mode=Node,RBAC --client-ca-file=/etc/kubernetes/pki/ca.crt " +
			"--enable-bootstrap-token-auth=true --token-auth-file=/etc/kubernetes/tokens.csv --kubelet-client-key=/etc/kubernetes/pki/apiserver-kubelet-client.key " +
			"--service-account-key-file=/etc/kubernetes/pki/sa.pub --service-account-lookup=true --etcd-keyfile=/etc/kubernetes/pki/etcd.key " +
			"--encryption-provider-config=/etc/kubernetes/enc.yaml --tls-cipher-suites=TLS_AES_128_GCM_SHA256 --authentication-token-webhook-cache-ttl=2m",
		"kube-controller-manager --use-service-account-credentials=true --cluster-signing-key-file=/etc/kubernetes/pki/ca.key",
		"kubelet --authentication-token-webhook=true --tls-private-key-file=/var/lib/kubelet/pki/kubelet.key",
		"etcd --key-file=/etc/etcd/server.key --auto-tls=false --auth-token=/run/etcd/token",
		"/usr/lib/xorg/Xorg :0 -seat seat0 -auth /run/user/1000/gdm/Xauthority -nolisten tcp",
		"/usr/sbin/openvpn --auth SHA512 --tls-auth /etc/openvpn/ta.key --askpass /etc/openvpn/pass",
		"mysqld --datadir=/var/lib/mysql -port=3306 --pid-file=/run/mysqld.pid",
		"app --password-file /run/secrets/db --token ./token --credentials ~/x/cred.json --secret C:\\app\\s.txt",
		"ssh -o PasswordAuthentication=no -o GSSAPIDelegateCredentials=no root@h",
		"mongod --auth --port 27017",
		"grep a|b (c) `x $(y '",
		// Measured: titles in ps on Debian 12, 2026-12-25.
		"sshd: root@pts/0", "nginx: master process nginx -g daemon off;", "/sbin/agetty -o -p -- \\u --noclear tty1 linux",
		"[kworker/0:0H-events_highpri]", "(sd-pam)", "Fixture2026",
	} {
		got, masked := redactProcessCommand(command, nil)
		assert.Equal(t, command, got)
		assert.False(t, masked, command)
		got, masked = redactProcessCommand(command, strings.Fields(command))
		assert.Equal(t, command, got)
		assert.False(t, masked, command)
	}

	// Synthetic: a random token can start with a slash.
	for _, secret := range []string{"/Fx9kQ2/aB3cD4eF5gH6", "/fx+kQ2/aB3cD4eF5g==", "true1", "SHA256-Fixture"} {
		_, masked := redactProcessCommand("app"+passwordOption+secret, nil)
		assert.True(t, masked, secret)
	}
}

// Synthetic: a command line can be megabytes long, and any user can start a process.
// Nothing is cut, and a secret at the end is masked.
func TestRedactProcessCommandLong(t *testing.T) {
	for name, part := range map[string]string{
		"words": "x ", "tools": "docker ", "options": "--password ", "quotes": `' " `, "substitutions": "$( ` ",
		"names": "password= ", "class path": "/usr/share/java/library.jar ", "one word": "x$(", "colons": "token:",
	} {
		t.Run(name, func(t *testing.T) {
			long := strings.TrimSpace(strings.Repeat(part, (256<<10)/len(part)))
			start := time.Now()
			for _, argv := range [][]string{nil, strings.Fields(long + tokenOption), {"sh", "-c", long + tokenOption}} {
				got, masked := redactProcessCommand(long+tokenOption, argv)
				assert.True(t, masked)
				assert.False(t, strings.Contains(got, "Fixture1"))
				if name == "words" || name == "class path" {
					assert.True(t, strings.HasSuffix(got, long+" --token "+redactedValue))
				}
			}
			// about 0.5 s; far more when the work is not linear
			assert.Less(t, time.Since(start), 20*time.Second)
		})
	}
}

// Synthetic: the whitespace between the parts of a long text is kept, which is
// not a masked secret.
func TestRedactProcessCommandLongWhitespace(t *testing.T) {
	for _, sep := range []string{" ", "  ", "\t", "\n"} {
		long := "app" + strings.Repeat(sep+"argument", maxCommandLength/4)
		got, masked := redactProcessCommand(long, nil)
		assert.False(t, masked, "%q", sep)
		assert.True(t, got == long, "%q", sep)

		_, masked = redactProcessCommand(long+tokenOption, nil)
		assert.True(t, masked, "%q", sep)
	}
}

// Synthetic: long text is worked on in parts, and an option at the end of one
// has its value in the next.
func TestRedactProcessCommandParts(t *testing.T) {
	const option = " --token"
	for _, gap := range []int{0, 1, 5} {
		long := strings.Repeat("x", maxCommandLength-len(option)-1-gap)
		got, masked := redactProcessCommand(long+option+" Fixture1 y", nil)
		assert.True(t, masked, gap)
		assert.Equal(t, long+option+" "+redactedValue+" y", got)
	}
}

func BenchmarkRedactProcessCommand(b *testing.B) {
	argv := strings.Fields("/usr/bin/kubelet --bootstrap-kubeconfig=/etc/kubernetes/bootstrap-kubelet.conf --kubeconfig=/etc/kubernetes/kubelet.conf --config=/var/lib/kubelet/config.yaml --container-runtime-endpoint=unix:///run/containerd/containerd.sock")
	command := strings.Join(argv, " ")
	for b.Loop() {
		redactProcessCommand(command, argv)
	}
}
