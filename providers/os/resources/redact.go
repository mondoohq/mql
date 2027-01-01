// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"go.mondoo.com/mql/providers/os/resources/shellhistory"
)

// redactedValue replaces a secret read from an AI tool's configuration. The
// key or flag it belonged to is kept, so a policy can still see that a secret
// is configured there.
const redactedValue = "<redacted>"

// urlRedactionPlaceholder stands in for redactedValue while a URL is
// re-encoded, since url.URL would percent-encode the angle brackets.
const urlRedactionPlaceholder = "MQLREDACTEDVALUE"

// secretKeySuffixes are the endings of a key, flag, header or env var name
// that holds a secret, compared after lowercasing and dropping separators. So
// GITHUB_PERSONAL_ACCESS_TOKEN, x-api-key and clientSecret all match, while
// apiKeyHelper (a script path) and max_tokens do not.
var secretKeySuffixes = []string{
	"token",
	"apikey",
	"secret",
	"password",
	"passwd",
	"passphrase",
	"authorization",
	"cookie",
	"privatekey",
	"accesskey",
	"credential",
	"credentials",
	"secrets",
	"apikeys",
}

// secretQueryKeys are URL query parameters that carry a credential even though
// the name alone is too generic to treat as secret elsewhere, such as Google's
// `?key=`.
var secretQueryKeys = map[string]bool{
	"key":       true,
	"auth":      true,
	"sig":       true,
	"signature": true,
	"code":      true,
}

// secretHeaderMapKeys are settings keys whose value maps HTTP header names to
// header values. Every value in them is treated as a secret.
var secretHeaderMapKeys = map[string]bool{
	"headers":          true,
	"http_headers":     true,
	"httpheaders":      true,
	"env_http_headers": true,
}

// mcpServerMapKeys are settings keys under which AI tools declare MCP servers.
// An env block inside one of them is treated like the MCP server env handled
// by mcpServerSpec: every value is a secret.
var mcpServerMapKeys = map[string]bool{
	"mcpservers":      true,
	"mcp_servers":     true,
	"context_servers": true,
}

// knownTokenPattern matches credentials whose vendor prefix identifies them
// regardless of where they appear: OpenAI and Anthropic keys, GitHub, GitLab,
// Slack and Hugging Face tokens, AWS access key IDs and Google API keys.
var knownTokenPattern = regexp.MustCompile(
	`sk-[A-Za-z0-9_-]{20,}` +
		`|gh[pousr]_[A-Za-z0-9]{30,}` +
		`|github_pat_[A-Za-z0-9_]{30,}` +
		`|glpat-[A-Za-z0-9_-]{20,}` +
		`|xox[abposr]-[A-Za-z0-9-]{10,}` +
		`|hf_[A-Za-z0-9]{30,}` +
		`|AKIA[0-9A-Z]{16}` +
		`|AIza[0-9A-Za-z_-]{35}`)

// varRefPattern matches a value that only references a variable, such as
// ${GITHUB_TOKEN}, ${env:GITHUB_TOKEN}, {env:GITHUB_TOKEN} or $GITHUB_TOKEN.
// Such a value is not a secret, and keeping it tells a policy the secret is
// not written into the file.
var varRefPattern = regexp.MustCompile(`^(\$?\{(env:)?[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*)$`)

// userinfoPasswordPattern finds the password in scheme://user:password@ when
// url.Parse rejects the URL (an unescaped character in the password) or it
// has no host (postgres://user:pw@/db). The password runs to the last @ of
// the authority, since an unescaped @ can be part of it.
var userinfoPasswordPattern = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*://[^/?#@:\s]*):([^/?#\s]*)@`)

// minOpaqueUsernameLength is the length from which a username with no
// password is taken to be a token. Services such as GitHub accept a token as
// the username alone, and tokens are far longer than account names.
const minOpaqueUsernameLength = 20

func isSecretKey(name string) bool {
	compact := strings.NewReplacer("-", "", "_", "", ".", "", " ", "").Replace(strings.ToLower(name))
	if compact == "" {
		return false
	}
	for _, s := range secretKeySuffixes {
		if strings.HasSuffix(compact, s) {
			return true
		}
	}
	// A trailing "key" segment (STRIPE_KEY, x-key) names a key. A camelCase
	// "...Key" too often names a shortcut or an identifier, so only the
	// separated form counts.
	segments := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return r == '-' || r == '_' || r == '.'
	})
	return len(segments) > 1 && segments[len(segments)-1] == "key"
}

// isVarRef reports whether a value only references a variable, optionally
// after an HTTP auth scheme such as "Bearer ${TOKEN}".
func isVarRef(v string) bool {
	v = strings.TrimSpace(v)
	if scheme, rest, ok := strings.Cut(v, " "); ok {
		switch strings.ToLower(scheme) {
		case "bearer", "basic", "token":
			v = strings.TrimSpace(rest)
		}
	}
	return varRefPattern.MatchString(v)
}

// redactSecretValue returns redactedValue unless the value only references a
// variable.
func redactSecretValue(v string) string {
	if v == "" || isVarRef(v) {
		return v
	}
	return redactedValue
}

// redactURL removes the password from a URL's userinfo and the values of query
// parameters that carry a credential. A string that is not an absolute URL is
// returned with only known token shapes redacted.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		out := raw
		if m := userinfoPasswordPattern.FindStringSubmatchIndex(raw); m != nil && !isVarRef(raw[m[4]:m[5]]) {
			out = raw[:m[4]] + redactedValue + raw[m[5]:]
		}
		return knownTokenPattern.ReplaceAllString(out, redactedValue)
	}

	changed := false
	if u.User != nil {
		if pw, ok := u.User.Password(); ok && !isVarRef(pw) {
			u.User = url.UserPassword(u.User.Username(), urlRedactionPlaceholder)
			changed = true
		} else if name := u.User.Username(); !ok && !isVarRef(name) &&
			(len(name) >= minOpaqueUsernameLength || knownTokenPattern.MatchString(name)) {
			// A token used as the username, as in https://<token>@github.com.
			u.User = url.User(urlRedactionPlaceholder)
			changed = true
		}
	}

	if u.RawQuery != "" {
		q := u.Query()
		queryChanged := false
		for k, vals := range q {
			secretKey := isSecretKey(k) || secretQueryKeys[strings.ToLower(k)]
			for i, v := range vals {
				if isVarRef(v) {
					continue
				}
				if secretKey || knownTokenPattern.MatchString(v) {
					vals[i] = urlRedactionPlaceholder
					queryChanged = true
				}
			}
		}
		if queryChanged {
			u.RawQuery = q.Encode()
			changed = true
		}
	}

	out := raw
	if changed {
		out = strings.ReplaceAll(u.String(), urlRedactionPlaceholder, redactedValue)
	}
	return knownTokenPattern.ReplaceAllString(out, redactedValue)
}

// redactString redacts the secrets a free-form configuration string can hold:
// an "Authorization: Bearer ..." header line, a KEY=VALUE assignment whose key
// names a secret, credentials in a URL, and tokens with a known vendor prefix.
func redactString(s string) string {
	if name, value, ok := strings.Cut(s, ":"); ok && !strings.Contains(name, "/") && isSecretKey(strings.TrimSpace(name)) {
		if isVarRef(value) {
			return s
		}
		return name + ": " + redactedValue
	}
	if name, value, ok := strings.Cut(s, "="); ok && !strings.ContainsAny(name, " /") && isSecretKey(name) {
		return name + "=" + redactSecretValue(value)
	}
	return redactURL(s)
}

// isSecretFlag reports whether a command-line flag name names a secret. Bare
// --key and --auth count here, unlike in settings keys, since as flags they
// take the credential itself.
func isSecretFlag(name string) bool {
	lower := strings.ToLower(name)
	return isSecretKey(name) || lower == "key" || lower == "auth"
}

// redactArgs redacts the secrets in a command line: the value of a flag whose
// name names a secret, given as --flag=value or as the next argument, plus
// whatever redactString finds in each argument.
func redactArgs(args []string) []string {
	out := make([]string, len(args))
	redactNext := false
	for i, a := range args {
		if redactNext && !strings.HasPrefix(a, "-") {
			out[i] = redactSecretValue(a)
			redactNext = false
			continue
		}
		redactNext = false

		if strings.HasPrefix(a, "-") {
			name, value, hasValue := strings.Cut(strings.TrimLeft(a, "-"), "=")
			switch {
			case isSecretFlag(name) && hasValue:
				out[i] = a[:len(a)-len(value)] + redactSecretValue(value)
			case isSecretFlag(name):
				out[i] = a
				redactNext = true
			case hasValue:
				out[i] = a[:len(a)-len(value)] + redactString(value)
			default:
				out[i] = a
			}
			continue
		}
		out[i] = redactString(a)
	}
	return out
}

// redactSettings returns a copy of a parsed settings file with secret values
// replaced by redactedValue:
//   - values under a key that names a secret (an API key, a token, a password)
//   - every header value, and every env value inside an MCP server definition
//   - credentials in URLs and tokens with a known vendor prefix anywhere
//   - secrets in MCP server args
//
// Values that only reference a variable (${GITHUB_TOKEN}) are kept. Env blocks
// outside an MCP server definition follow redactEnvValue: tools such as Claude
// Code configure non-secret behavior there (CLAUDE_CODE_USE_BEDROCK,
// DISABLE_TELEMETRY), but also credentials whose name says nothing about it.
func redactSettings(settings map[string]any) map[string]any {
	if settings == nil {
		return nil
	}
	return redactSettingsMap(settings, false, false)
}

func redactSettingsMap(m map[string]any, inMcp, allSecret bool) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		lower := strings.ToLower(k)
		if env, ok := v.(map[string]any); ok && !inMcp && !allSecret && !isSecretKey(k) &&
			(lower == "env" || lower == "environment") {
			out[k] = redactEnvMap(env)
			continue
		}
		childInMcp := inMcp || mcpServerMapKeys[lower]
		childAllSecret := allSecret || secretHeaderMapKeys[lower] || isSecretKey(k) ||
			(inMcp && (lower == "env" || lower == "environment"))
		out[k] = redactSettingsValue(k, v, childInMcp, childAllSecret)
	}
	return out
}

func redactSettingsValue(key string, v any, inMcp, allSecret bool) any {
	switch t := v.(type) {
	case map[string]any:
		return redactSettingsMap(t, inMcp, allSecret)
	case []any:
		if strings.EqualFold(key, "args") && allStrings(t) {
			args := make([]string, len(t))
			for i, a := range t {
				args[i] = a.(string)
			}
			redacted := redactArgs(args)
			out := make([]any, len(redacted))
			for i, a := range redacted {
				out[i] = a
			}
			return out
		}
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = redactSettingsValue(key, e, inMcp, allSecret)
		}
		return out
	case string:
		if allSecret || isSecretKey(key) {
			return redactSecretValue(t)
		}
		return redactString(t)
	case nil, bool:
		return v
	default:
		// A number under a secret key (a PIN, a numeric token) is a secret too.
		if allSecret || isSecretKey(key) {
			return redactedValue
		}
		return v
	}
}

// nonSecretEnvNames are env vars that AI coding tools document as taking
// free-form, non-secret text, such as a model ID or a cloud project.
var nonSecretEnvNames = map[string]bool{
	"AWS_PROFILE":                 true,
	"ANTHROPIC_VERTEX_PROJECT_ID": true,
	"GOOGLE_CLOUD_PROJECT":        true,
	"GOOGLE_CLOUD_LOCATION":       true,
	"NO_PROXY":                    true,
	"OTEL_METRICS_EXPORTER":       true,
	"OTEL_LOGS_EXPORTER":          true,
	"OTEL_EXPORTER_OTLP_PROTOCOL": true,
}

// nonSecretEnvSuffixes are name endings of env vars that select a model or a
// region, such as ANTHROPIC_MODEL, CLAUDE_CODE_SUBAGENT_MODEL, AWS_REGION and
// CLOUD_ML_REGION.
var nonSecretEnvSuffixes = []string{"_MODEL", "_REGION"}

func isNonSecretEnvName(name string) bool {
	upper := strings.ToUpper(name)
	if nonSecretEnvNames[upper] || strings.HasPrefix(upper, "VERTEX_REGION_") {
		return true
	}
	for _, s := range nonSecretEnvSuffixes {
		if strings.HasSuffix(upper, s) {
			return true
		}
	}
	return false
}

// envNumberPattern matches a short number. Longer digit strings are as likely
// to be a PIN or a numeric token as a limit.
var envNumberPattern = regexp.MustCompile(`^-?[0-9]{1,9}(\.[0-9]+)?$`)

// isEnvSwitch reports whether an env value is a boolean or a short number,
// the shape of a behavior switch or a limit (DISABLE_TELEMETRY=1,
// BASH_DEFAULT_TIMEOUT_MS=60000).
func isEnvSwitch(v string) bool {
	v = strings.TrimSpace(v)
	switch strings.ToLower(v) {
	case "true", "false", "yes", "no", "on", "off":
		return true
	}
	return envNumberPattern.MatchString(v)
}

// envURLSuffixes are name endings of env vars documented to hold a service
// address, such as ANTHROPIC_BASE_URL, HTTPS_PROXY and
// OTEL_EXPORTER_OTLP_ENDPOINT. Their path is kept.
var envURLSuffixes = []string{"_BASE_URL", "_PROXY", "_ENDPOINT", "_HOST"}

func isEnvURLName(name string) bool {
	upper := strings.ToUpper(name)
	for _, s := range envURLSuffixes {
		if strings.HasSuffix(upper, s) {
			return true
		}
	}
	return false
}

// redactEnvURL redacts a URL held in an env var. A service address keeps its
// path, with credentials removed. Any other URL keeps only scheme://host,
// since tokens often sit in the path or query (webhook URLs).
func redactEnvURL(name, v string) string {
	if isEnvURLName(name) || isNonSecretEnvName(name) {
		return redactURL(v)
	}
	u, err := url.Parse(v)
	if err != nil || u.Host == "" {
		return redactedValue
	}
	if u.User == nil && (u.Path == "" || u.Path == "/") && u.RawQuery == "" && u.Fragment == "" && u.Opaque == "" {
		return u.Scheme + "://" + u.Host + u.Path
	}
	return u.Scheme + "://" + u.Host + "/" + redactedValue
}

// isAbsoluteURL reports whether v is a URL with a scheme and a host, such as a
// base URL or a proxy.
func isAbsoluteURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && u.Scheme != "" && u.Host != "" && strings.Contains(v, "://")
}

// redactEnvValue redacts one value of an env block outside an MCP server
// definition. The name alone cannot tell a credential apart
// (AWS_BEARER_TOKEN_BEDROCK, or any custom name), so a value is kept only when
// its shape or a documented name shows it is not one: a variable reference, a
// boolean or short number, a URL (see redactEnvURL), or a model, region or
// project setting. Everything else is redacted.
func redactEnvValue(name, v string) string {
	switch {
	case isSecretKey(name):
		return redactSecretValue(v)
	case v == "" || isVarRef(v) || isEnvSwitch(v):
		return v
	case isAbsoluteURL(v):
		return redactEnvURL(name, v)
	case isNonSecretEnvName(name):
		return redactString(v)
	default:
		return redactedValue
	}
}

// redactEnvMap redacts an env block outside an MCP server definition, keeping
// every name.
func redactEnvMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = redactEnvAny(k, v)
	}
	return out
}

// redactEnvAny applies redactEnvValue to every string in an env value,
// including those nested in lists and maps, under the env var's name. A
// number is judged by its text like a string.
func redactEnvAny(name string, v any) any {
	switch t := v.(type) {
	case string:
		return redactEnvValue(name, t)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[k] = redactEnvAny(name, e)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = redactEnvAny(name, e)
		}
		return out
	case nil, bool:
		return v
	default:
		if isSecretKey(name) {
			return redactedValue
		}
		if s := strings.TrimSpace(fmt.Sprint(v)); isEnvSwitch(s) || isNonSecretEnvName(name) {
			return v
		}
		return redactedValue
	}
}

func allStrings(in []any) bool {
	for _, e := range in {
		if _, ok := e.(string); !ok {
			return false
		}
	}
	return true
}

// shellTokenPattern matches further credentials that are recognizable wherever
// they are in a command line: JSON web tokens, password hashes, private keys,
// and tokens of Stripe, npm, Docker Hub, PyPI, Vault, Google and age, temporary
// AWS access keys, and the secret part of Slack and Discord webhook URLs.
var shellTokenPattern = regexp.MustCompile(
	`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(\.[A-Za-z0-9_-]*)*` +
		`|\$(?:1|2[abxy]|5|6|7|y|gy|argon2id?|apr1)\$[A-Za-z0-9./$=,+]{20,}` +
		`|-----BEGIN [A-Z ]*PRIVATE KEY-----[^-]*(?:-----END [A-Z ]*PRIVATE KEY-----)?` +
		`|[srw]k_(?:live|test)_[A-Za-z0-9]{16,}` +
		`|npm_[A-Za-z0-9]{30,}` +
		`|dckr_pat_[A-Za-z0-9_-]{20,}` +
		`|pypi-[A-Za-z0-9_-]{30,}` +
		`|hv[sbr]\.[A-Za-z0-9_-]{20,}` +
		`|ya29\.[A-Za-z0-9_-]{20,}` +
		`|AGE-SECRET-KEY-1[A-Z0-9]{20,}` +
		`|ASIA[0-9A-Z]{16}`)

var webhookPattern = regexp.MustCompile(`(hooks\.slack\.com/(?:services|workflows)/|discord(?:app)?\.com/api/webhooks/)[^\s"'?]+`)

// authSchemePattern matches the credential of an HTTP authorization scheme.
var authSchemePattern = regexp.MustCompile(`(?i)\b(bearer|basic)(\s+)([A-Za-z0-9._~+/=-]{8,})`)

// sqlPasswordPattern matches a password in a statement that creates or changes
// a database account.
var sqlPasswordPattern = regexp.MustCompile(`(?i)\b(identified\s+(?:with\s+\S+\s+)?(?:by|as)(?:\s+password)?|password)(\s+)('[^']*'|"[^"]*")`)

// commandURLPattern finds URLs in text that is not split into words.
var commandURLPattern = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>]+`)

// shellSecretSegments are last segments of a variable or flag name that name a
// secret on a command line, in addition to isSecretKey.
var shellSecretSegments = map[string]bool{
	"pass": true, "pwd": true, "pw": true, "pat": true, "passcode": true, "psk": true, "passwort": true,
	"requirepass": true, "masterauth": true, "storepass": true, "keypass": true,
}

// identifierKeySegments precede "key" in names of something that is no secret.
var identifierKeySegments = map[string]bool{
	"public": true, "primary": true, "foreign": true, "sort": true, "partition": true, "gpg": true, "host": true,
}

func isShellSecretName(name string) bool {
	name = strings.TrimLeft(name, "-")
	segments := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == ':' || r == '/'
	})
	if len(segments) == 0 || name == "PWD" || name == "OLDPWD" {
		return false
	}
	last := segments[len(segments)-1]
	if last == "key" && len(segments) > 1 && identifierKeySegments[segments[len(segments)-2]] {
		return false
	}
	return shellSecretSegments[last] || isSecretKey(name)
}

// plainPathPattern matches the path of a file. The first directory has to look
// like one, as a random token can start with a slash.
var plainPathPattern = regexp.MustCompile(`^(?:(?:~|\.\.?)/|/[a-z][a-z0-9_.-]*/|/(?:Users|Library|Applications|System|Volumes)/|[A-Za-z]:[\\/])[^\s=+]*$`)

// digestNamePattern matches the name of a digest: openvpn --auth SHA256.
var digestNamePattern = regexp.MustCompile(`(?i)^(?:rsa-)?(?:sha|md|blake|ripemd)[0-9][0-9a-z-]*$`)

// isPlainValue reports whether the value of something named like a secret is a
// setting rather than a secret: a switch (--use-credentials=true), the path of a
// file that has the secret, or the name of a digest.
func isPlainValue(name, value string) bool {
	switch strings.ToLower(value) {
	case "true", "false", "yes", "no", "on", "off", "null", "none":
		return true
	}
	return plainPathPattern.MatchString(value) || isKeyFile(name, value) ||
		strings.HasSuffix(strings.ToLower(name), "auth") && digestNamePattern.MatchString(value)
}

// isKeyFile reports whether the value of something named a key is the path of a
// file rather than a key.
func isKeyFile(name, value string) bool {
	if !strings.HasSuffix(strings.ToLower(name), "key") {
		return false
	}
	for _, prefix := range []string{"/", "./", "../", "~/", "@", "file:"} {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	for _, suffix := range []string{".pem", ".key", ".pub", ".crt", ".json"} {
		if strings.HasSuffix(value, suffix) {
			return true
		}
	}
	return false
}

// secretTool describes how a command line tool takes a secret, where the name of
// the flag does not say so.
type secretTool struct {
	// attached flags have the secret in the same word: mysql -psecret
	attached []string
	// next flags have the secret in the next word: redis-cli -a secret
	next []string
	// userinfo flags have user:secret in the same or the next word
	userinfo []string
	// separator between user and secret, ":" when empty
	separator string
	// with limits the rule to command lines that also have one of these words
	with []string
	// after are subcommands with the secret among the words that follow: the
	// value is how many words that are no flags come before it
	after map[string]int
}

var mysqlTool = secretTool{attached: []string{"-p"}}

var ldapTool = secretTool{attached: []string{"-w"}, next: []string{"-w"}}

var mongoTool = secretTool{attached: []string{"-p"}, next: []string{"-p"}}

var registryTool = secretTool{attached: []string{"-p"}, next: []string{"-p"}, with: []string{"login"}}

var snmpTool = secretTool{next: []string{"-A", "-X", "-c"}}

var freerdpTool = secretTool{attached: []string{"/p:", "/password:"}}

var secretTools = map[string]secretTool{
	"mysql": mysqlTool, "mysqldump": mysqlTool, "mysqladmin": mysqlTool, "mysqlimport": mysqlTool,
	"mysqlcheck": mysqlTool, "mysqlshow": mysqlTool, "mysqlsh": mysqlTool, "mariadb": mysqlTool,
	"mariadb-dump": mysqlTool, "mariadb-admin": mysqlTool,
	"mongo": mongoTool, "mongosh": mongoTool, "mongodump": mongoTool, "mongorestore": mongoTool,
	"ldapsearch": ldapTool, "ldapmodify": ldapTool, "ldapadd": ldapTool, "ldapdelete": ldapTool,
	"ldappasswd": {attached: []string{"-w", "-s", "-a"}, next: []string{"-w", "-s", "-a"}}, "ldapwhoami": ldapTool,
	"docker": registryTool, "podman": registryTool, "nerdctl": registryTool, "buildah": registryTool,
	"skopeo": registryTool, "helm": registryTool, "oc": registryTool, "az": registryTool, "cf": registryTool,
	"snmpget": snmpTool, "snmpwalk": snmpTool, "snmpset": snmpTool,
	"xfreerdp": freerdpTool, "wlfreerdp": freerdpTool,
	"sshpass":     {attached: []string{"-p"}, next: []string{"-p"}},
	"redis-cli":   {next: []string{"-a"}},
	"ipmitool":    {attached: []string{"-P"}, next: []string{"-P"}},
	"zip":         {next: []string{"-P"}},
	"unzip":       {next: []string{"-P"}},
	"7z":          {attached: []string{"-p"}},
	"7za":         {attached: []string{"-p"}},
	"rar":         {attached: []string{"-p", "-hp"}},
	"unrar":       {attached: []string{"-p"}},
	"useradd":     {next: []string{"-p"}},
	"usermod":     {next: []string{"-p"}},
	"ssh-keygen":  {next: []string{"-N", "-P"}},
	"sqlcmd":      {attached: []string{"-P"}, next: []string{"-P"}},
	"bcp":         {attached: []string{"-P"}, next: []string{"-P"}},
	"openssl":     {next: []string{"-k", "-K", "-pass", "-passin", "-passout"}, after: map[string]int{"passwd": 0}},
	"curl":        {userinfo: []string{"-u", "--user", "-U", "--proxy-user"}},
	"smbclient":   {userinfo: []string{"-U", "--user"}, separator: "%"},
	"rpcclient":   {userinfo: []string{"-U", "--user"}, separator: "%"},
	"sqlplus":     {after: map[string]int{"sqlplus": 0}, separator: "/"},
	"htpasswd":    {after: map[string]int{"htpasswd": 2}},
	"rabbitmqctl": {after: map[string]int{"add_user": 1, "change_password": 1}},
	"vault":       {after: map[string]int{"login": 0}},
	"gh":          {next: []string{"-b"}, with: []string{"secret"}},
	"consul":      {attached: []string{"-encrypt="}, next: []string{"-encrypt"}},
	"nomad":       {attached: []string{"-encrypt="}, next: []string{"-encrypt"}},
	"serf":        {attached: []string{"-encrypt="}, next: []string{"-encrypt"}},
}

// stdinSecretWords are words of a command that reads a secret from its input.
var stdinSecretWords = map[string]bool{
	"chpasswd": true, "--password-stdin": true, "--stdin": true, "--passphrase-fd": true,
	"--with-token": true, "smbpasswd": true, "kinit": true,
}

// maxCommandLength bounds the length of a command line. History can hold a whole
// pasted file.
const maxCommandLength = 16 << 10

// maxCommandNesting bounds how deep quoted command lines are followed.
const maxCommandNesting = 4

// redactCommandLine masks the secrets in a command line as entered at a shell
// prompt, and reports whether there were any. It recognizes
//   - values of variables, flags, headers and JSON fields named like a secret
//   - passwords in URLs, and in flags of common tools (mysql -p, curl -u)
//   - tokens with a known shape
//   - text piped into a command that reads a password
//   - a password entered instead of a command
//
// A reference to a variable or a command is not a secret and is kept. A secret
// that none of these rules describes is not recognized. A line that is longer
// than maxCommandLength is cut.
func redactCommandLine(line string) (string, bool) {
	if len(line) > maxCommandLength {
		// between words, as a part of a token may not be recognized
		line = line[:strings.LastIndexAny(line[:maxCommandLength], " \t\n")+1]
	}
	words := shellhistory.Words(line)
	if len(words) == 1 && !words[0].Operator && looksLikeEnteredPassword(words[0].Value) {
		return redactedValue, true
	}
	out := redactShellText(line, 0)
	return out, out != line
}

// redactProcessCommand masks the secrets in the command line of a process, and
// reports whether there were any. It recognizes what redactCommandLine does,
// except for a password entered instead of a command, and cuts nothing.
//
// argv is the command line split into its arguments, nil when it is not known.
// Then an argument that has spaces cannot be told from several arguments, and
// only the first word of a password with spaces is masked.
func redactProcessCommand(command string, argv []string) (string, bool) {
	if len(argv) < 2 {
		// also a process that replaced its arguments with a title
		out := forLongText(command, func(s string) string {
			return redactKnownText(redactNamedValues(strings.Join(redactArguments(strings.Fields(s)), " ")))
		})
		if slices.Equal(strings.Fields(out), strings.Fields(command)) {
			return command, false
		}
		return out, true
	}

	out := redactArguments(argv)
	changed := false
	kept := out[:0]
	for i, arg := range out {
		arg = redactKnownText(redactNamedValues(arg))
		changed = changed || arg != argv[i]
		// as procfs.ParseProcessCmdline joins them
		if arg = strings.TrimSpace(arg); arg != "" {
			kept = append(kept, arg)
		}
	}
	if !changed {
		return command, false
	}
	return strings.Join(kept, " "), true
}

// redactArguments returns the arguments of one command with the secrets masked
// that redactCommand recognizes.
func redactArguments(args []string) []string {
	line := strings.Join(args, "\x00")
	words := make([]shellhistory.Word, len(args))
	pos := 0
	for i, arg := range args {
		words[i] = shellhistory.Word{Start: pos, End: pos + len(arg), Value: arg}
		pos += len(arg) + 1
	}
	edits := redactCommand(line, words, nil, 0, true)
	out := make([]string, len(args))
	for i, w := range words {
		out[i] = w.Value
		if len(edits) > 0 && edits[0].start == w.Start {
			out[i], edits = edits[0].text, edits[1:]
		}
	}
	return out
}

// forLongText applies f to a text in parts of at most maxCommandLength, split
// between words, as f takes too long for one long text. An option stays in the
// same part as the word after it.
func forLongText(s string, f func(string) string) string {
	var out strings.Builder
	for len(s) > maxCommandLength {
		end := strings.LastIndexAny(s[:maxCommandLength], " \t\n")
		if end <= 0 {
			// one long word
			if end = strings.IndexAny(s[1:], " \t\n") + 1; end == 0 {
				break
			}
		}
		if prev := strings.LastIndexAny(s[:end], " \t\n"); prev > 0 && strings.HasPrefix(s[prev+1:], "-") {
			end = prev
		}
		out.WriteString(f(s[:end]))
		out.WriteByte(s[end])
		s = s[end+1:]
	}
	out.WriteString(f(s))
	return out.String()
}

// looksLikeEnteredPassword reports whether a command of a single word is more
// likely a password entered at the wrong prompt.
func looksLikeEnteredPassword(word string) bool {
	if len(word) < 8 || strings.ContainsAny(word, "/=$(){}`~*?[]") || strings.HasPrefix(word, "!") || strings.HasPrefix(word, "#") {
		return false
	}
	var lower, upper, digit, special bool
	for _, r := range word {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		case strings.ContainsRune("!@#%^&,;", r):
			special = true
		}
	}
	return digit && lower && (upper || special)
}

type redaction struct {
	start, end int
	text       string
}

func redactShellText(s string, depth int) string {
	if depth > 0 {
		s = redactNamedValues(s)
	}
	words := shellhistory.Words(s)
	var edits []redaction
	for i := 0; i < len(words); {
		end := i
		for end < len(words) && !isCommandSeparator(words[end]) {
			end++
		}
		pipedTo := []shellhistory.Word(nil)
		if end < len(words) && words[end].Value == "|" {
			next := end + 1
			for next < len(words) && !isCommandSeparator(words[next]) {
				next++
			}
			pipedTo = words[end+1 : next]
		}
		edits = append(edits, redactCommand(s, words[i:end], pipedTo, depth, false)...)
		i = end + 1
	}

	var out strings.Builder
	pos := 0
	for _, e := range edits {
		out.WriteString(s[pos:e.start])
		out.WriteString(e.text)
		pos = e.end
	}
	out.WriteString(s[pos:])
	return redactKnownText(redactNamedValues(out.String()))
}

func isCommandSeparator(w shellhistory.Word) bool {
	return w.Operator && !strings.ContainsAny(w.Value, "<>")
}

// redactCommand returns the replacements for one command, in order. With argv the
// words are the arguments of a process, which have no quotes.
func redactCommand(s string, words, pipedTo []shellhistory.Word, depth int, argv bool) []redaction {
	var edits []redaction
	var tool secretTool
	applies := map[string]bool{}
	countdown := -1 // words to go until the secret of an "after" rule
	next := ""      // what the next word is: "secret", "userinfo" or nothing
	nextName := ""
	afterSet := false // only flags since "set"
	stdin := readsSecret(words)
	echoed := readsSecret(pipedTo)

	for i, w := range words {
		if w.Operator {
			next = ""
			if w.Value == "<<<" && stdin {
				next = "secret"
			}
			continue
		}
		v := w.Value
		replace := func(text string) {
			if text != v {
				edits = append(edits, redaction{w.Start, w.End, requote(s[w.Start:w.End], text)})
			}
		}

		kind := next
		next = ""
		isFlag := len(v) > 1 && v[0] == '-'
		named := afterSet && !isFlag
		afterSet = v == "set" || afterSet && isFlag
		switch {
		case kind == "secret" && (!isFlag || strings.ContainsAny(v, " ")) && !isPlainValue(nextName, v):
			replace(redactShellSecret(v, depth))
			continue
		case kind == "userinfo" && !isFlag:
			replace(redactUserinfo(v, tool.separator))
			continue
		}

		base := v[strings.LastIndexByte(v, '/')+1:]
		if t, ok := secretTools[base]; ok && !isFlag {
			// once per tool, as this looks at every word
			if _, known := applies[base]; !known {
				applies[base] = toolApplies(t, words)
			}
			if applies[base] {
				tool, countdown = t, -1
			}
		}
		if n, ok := tool.after[base]; ok && countdown < 0 {
			countdown = n
			continue
		}
		if countdown >= 0 && !isFlag {
			countdown--
			if countdown < 0 {
				if tool.separator != "" {
					replace(redactUserinfo(v, tool.separator))
				} else {
					replace(redactShellSecret(v, depth))
				}
				continue
			}
		}
		if echoed && i > 0 && !isFlag && (words[0].Value == "echo" || words[0].Value == "printf") {
			replace(redactShellSecret(v, depth))
			continue
		}

		if slices.Contains(tool.next, v) {
			next, nextName = "secret", v
			continue
		}
		if slices.Contains(tool.userinfo, v) {
			next = "userinfo"
			continue
		}
		if prefix := attachedFlag(tool.attached, v); prefix != "" {
			replace(prefix + redactShellSecret(v[len(prefix):], depth))
			continue
		}
		if prefix := attachedFlag(tool.userinfo, v); prefix != "" && !strings.HasPrefix(v, "--") {
			replace(prefix + redactUserinfo(v[len(prefix):], tool.separator))
			continue
		}

		name, value, assigned := strings.Cut(v, "=")
		switch {
		case assigned && isAssignmentName(name) && (isShellSecretName(name) || isFlag && isSecretFlag(strings.TrimLeft(name, "-"))):
			if !isPlainValue(name, value) {
				replace(name + "=" + redactShellSecret(value, depth))
			}
			continue
		case !assigned && isFlag && (isShellSecretName(v) || isSecretFlag(strings.TrimLeft(v, "-"))):
			next, nextName = "secret", v
			continue
		case !assigned && named && isShellSecretName(v):
			// aws configure set aws_secret_access_key <value>, and in fish
			// set -gx API_TOKEN <value>
			next, nextName = "secret", v
			continue
		}

		if depth >= maxCommandNesting {
			continue
		}
		if s[w.Start:w.End] != v && strings.ContainsAny(v, " \t\n=:") || argv && strings.ContainsAny(v, " \t\n") {
			// a quoted text can be a command line, JSON or a header
			replace(forLongText(v, func(s string) string { return redactShellText(s, depth+1) }))
		} else {
			replace(redactSubstitutions(v, depth))
		}
	}
	return edits
}

func toolApplies(t secretTool, words []shellhistory.Word) bool {
	if len(t.with) == 0 {
		return true
	}
	return slices.ContainsFunc(words, func(w shellhistory.Word) bool { return slices.Contains(t.with, w.Value) })
}

func attachedFlag(flags []string, word string) string {
	for _, f := range flags {
		if len(word) > len(f) && strings.HasPrefix(word, f) {
			return f
		}
	}
	return ""
}

func readsSecret(words []shellhistory.Word) bool {
	sudo := false
	for _, w := range words {
		base := w.Value[strings.LastIndexByte(w.Value, '/')+1:]
		if stdinSecretWords[base] || sudo && w.Value == "-S" {
			return true
		}
		sudo = sudo || base == "sudo"
	}
	return false
}

func isAssignmentName(name string) bool {
	return name != "" && !strings.ContainsAny(name, " \t\n\"'{}()<>?&/")
}

// isShellReference reports whether a value is only a reference to a variable or
// the output of a command.
func isShellReference(v string) bool {
	return isVarRef(v) ||
		strings.HasPrefix(v, "$(") && strings.HasSuffix(v, ")") ||
		len(v) > 1 && strings.HasPrefix(v, "`") && strings.HasSuffix(v, "`") ||
		strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}")
}

func redactShellSecret(v string, depth int) string {
	switch {
	case v == "" || v == "-":
		return v
	case isShellReference(v):
		return redactSubstitutions(v, depth)
	default:
		return redactedValue
	}
}

// redactSubstitutions masks the secrets in the command lines of $(...) and `...`.
func redactSubstitutions(v string, depth int) string {
	if depth >= maxCommandNesting {
		return v
	}
	var out strings.Builder
	unclosed := false
	for i := 0; i < len(v); {
		n := -1
		if !unclosed && (v[i] == '`' || strings.HasPrefix(v[i:], "$(")) {
			n = shellhistory.SubstitutionEnd(v[i:])
			unclosed = n < 0
		}
		if n < 0 {
			out.WriteByte(v[i])
			i++
			continue
		}
		open := 1
		if v[i] == '$' {
			open = 2
		}
		out.WriteString(v[i : i+open])
		out.WriteString(redactShellText(v[i+open:i+n-1], depth+1))
		out.WriteString(v[i+n-1 : i+n])
		i += n
	}
	return out.String()
}

// redactUserinfo masks the secret in user:secret.
func redactUserinfo(v, separator string) string {
	if separator == "" {
		separator = ":"
	}
	user, secret, ok := strings.Cut(v, separator)
	if !ok || secret == "" || isShellReference(secret) {
		return v
	}
	return user + separator + redactedValue
}

// requote puts text into the quotes that surrounded the word before.
func requote(raw, text string) string {
	if n := len(raw); n > 1 && (raw[0] == '\'' || raw[0] == '"') && raw[n-1] == raw[0] {
		return raw[:1] + text + raw[:1]
	}
	return text
}

// namePattern finds a name that is followed by a value: password=x,
// password = x, "password": "x" and Password: x.
var namePattern = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.-]*)(=|[ \t]+=[ \t]+|\\?["'][ \t]*:[ \t]*|:[ \t]+)`)

// redactNamedValues masks the values of names in text that is not made of words,
// such as JSON, form data, HTTP headers and configuration lines.
func redactNamedValues(s string) string {
	var out strings.Builder
	pos := 0
	for pos < len(s) {
		m := namePattern.FindStringSubmatchIndex(s[pos:])
		if m == nil {
			break
		}
		name, start := s[pos+m[2]:pos+m[3]], pos+m[1]
		out.WriteString(s[pos:start])
		pos = start
		if !isShellSecretName(name) || strings.HasPrefix(s[start:], redactedValue) {
			continue
		}
		header := strings.HasSuffix(s[:start], " ") && strings.Contains(s[pos-(m[1]-m[3]):start], ":")
		end := namedValueEnd(s, start, header)
		value := strings.Trim(s[start:end], `"'\`)
		if value == "" || isShellReference(value) || isVarRef(value) || isPlainValue(name, value) {
			continue
		}
		if q := s[start]; q == '"' || q == '\'' {
			out.WriteString(string(q) + redactedValue + string(q))
		} else {
			out.WriteString(redactedValue)
		}
		pos = end
	}
	out.WriteString(s[pos:])
	return out.String()
}

// namedValueEnd returns where the value that starts at start ends. A header
// value goes to the end of the line.
func namedValueEnd(s string, start int, header bool) int {
	if start >= len(s) {
		return start
	}
	if n := shellhistory.SubstitutionEnd(s[start:]); n > 0 {
		return start + n
	}
	if q := s[start]; q == '"' || q == '\'' {
		for i := start + 1; i < len(s); i++ {
			switch s[i] {
			case '\\':
				i++
			case q:
				return i + 1
			}
		}
	}
	stop := " \t\n\"'&;|"
	if header {
		stop = "\n\"'"
	}
	if i := strings.IndexAny(s[start:], stop); i >= 0 {
		return start + i
	}
	return len(s)
}

// redactKnownText masks what is recognizable without its context.
func redactKnownText(s string) string {
	s = commandURLPattern.ReplaceAllStringFunc(s, redactURL)
	s = webhookPattern.ReplaceAllString(s, "${1}"+redactedValue)
	s = authSchemePattern.ReplaceAllString(s, "${1}${2}"+redactedValue)
	s = sqlPasswordPattern.ReplaceAllStringFunc(s, func(m string) string {
		g := sqlPasswordPattern.FindStringSubmatch(m)
		if len(g[3]) <= 2 || strings.Contains(g[3], redactedValue) || isShellReference(g[3][1:len(g[3])-1]) {
			return m
		}
		return g[1] + g[2] + g[3][:1] + redactedValue + g[3][:1]
	})
	s = shellTokenPattern.ReplaceAllString(s, redactedValue)
	return knownTokenPattern.ReplaceAllString(s, redactedValue)
}
