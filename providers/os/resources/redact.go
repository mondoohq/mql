// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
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
