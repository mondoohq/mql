// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const managedSettingsScope = "read:claude_code_managed_settings"

// redactedValue replaces a secret value in a settings document.
const redactedValue = "<redacted>"

// urlRedactionPlaceholder stands in for redactedValue while a URL is
// re-encoded, since url.URL would percent-encode the angle brackets.
const urlRedactionPlaceholder = "MQLREDACTEDVALUE"

// redactedMapKeys name objects whose values are secrets at any depth of a
// Claude Code settings document: environment variables handed to Claude Code,
// hooks and MCP servers, and HTTP headers sent to MCP servers and HTTP hooks.
// Their keys stay readable, so a policy can still check which variables or
// headers are set.
var redactedMapKeys = map[string]bool{
	"env":     true,
	"headers": true,
}

// redactedStringKeys name settings whose value is a command that produces a
// credential, which may carry the credential inline. Hook and status line
// commands are not among them: they run tools rather than produce
// credentials, and auditing them is the reason to read hooks at all.
var redactedStringKeys = map[string]bool{
	"apiKeyHelper":        true,
	"otelHeadersHelper":   true,
	"awsAuthRefresh":      true,
	"awsCredentialExport": true,
	// headersHelper is the MCP server command that prints request headers.
	"headersHelper": true,
}

// secretNameSuffixes are the endings of a flag or variable name whose value
// is a credential, compared after lowercasing and dropping dashes and
// underscores: --token, --api-key, --access-token, --password, --auth,
// GITHUB_TOKEN=, CLIENT_SECRET=, SENTRY_DSN=, --connection-string.
var secretNameSuffixes = []string{
	"token", "key", "password", "passwd", "secret", "auth", "credential", "credentials",
	"bearer", "dsn", "connectionstring",
}

// secretNameWords are short credential names that match only as the whole
// last word of a flag or variable name, split on dashes and underscores, since
// as a bare suffix they end ordinary words: GITHUB_PAT= and --pwd match,
// --compat does not.
var secretNameWords = []string{"pat", "pwd", "pw"}

// secretPathSegment matches a URL path segment that reads as a credential by
// shape alone: at least 24 characters of the URL-safe base64 alphabet, which
// random tokens and webhook secrets are written in.
var secretPathSegment = regexp.MustCompile(`^[A-Za-z0-9_-]{24,}$`)

// headerArgPattern matches an argument shaped like an HTTP header, Name: value.
var headerArgPattern = regexp.MustCompile(`^[A-Za-z0-9-]+:\s`)

// userinfoPattern matches credentials given as user:password@ without a URL
// scheme, as in user:pass@host.
var userinfoPattern = regexp.MustCompile(`[^/\s]+:[^@\s]*@`)

// headerClusterPattern matches a cluster of short flags ending in H, as in
// curl -sH 'Name: value', which takes a header like -H.
var headerClusterPattern = regexp.MustCompile(`^-[A-Za-z]*H$`)

// attachedUserPattern matches user:password attached to -u, as in
// -uUSER:PASS.
var attachedUserPattern = regexp.MustCompile(`^-u\S*:`)

// pFlagWords are single-dash words starting with -p that are not a password
// attached to -p: find primaries, compiler flags and common single-dash long
// options of other tools.
var pFlagWords = map[string]bool{
	"-print": true, "-print0": true, "-printf": true, "-prune": true,
	"-perm": true, "-path": true, "-pthread": true, "-pedantic": true,
	"-pie": true, "-pipe": true, "-port": true, "-parallel": true,
	"-profile": true, "-prefix": true, "-preserve": true, "-progress": true,
	"-protocol": true,
}

// knownTokenPattern matches credentials whose vendor prefix identifies them
// wherever they appear: Anthropic and OpenAI keys, GitHub, GitLab and Slack
// tokens, AWS access key ids and Bedrock API keys.
var knownTokenPattern = regexp.MustCompile(
	`sk-(ant-)?[A-Za-z0-9_-]{16,}` +
		`|gh[pousr]_[A-Za-z0-9]{30,}` +
		`|github_pat_[A-Za-z0-9_]{30,}` +
		`|glpat-[A-Za-z0-9_-]{20,}` +
		`|xox[abposr]-[A-Za-z0-9-]{10,}` +
		`|AKIA[0-9A-Z]{16}` +
		`|ABSK[A-Za-z0-9+/=]{20,}`)

// redactManagedSettings returns a copy of a Claude Code settings document
// with secret values replaced by redactedValue. A nil document stays nil.
func redactManagedSettings(settings map[string]any) map[string]any {
	if settings == nil {
		return nil
	}
	return redactSettingsObject(settings)
}

func redactSettingsObject(obj map[string]any) map[string]any {
	res := make(map[string]any, len(obj))
	for k, v := range obj {
		switch {
		case redactedMapKeys[k]:
			res[k] = redactMapValues(v)
		case redactedStringKeys[k] && v != nil:
			res[k] = redactedValue
		case k == "url":
			if s, ok := v.(string); ok {
				res[k] = redactURL(s)
			} else {
				res[k] = redactSettingsValue(v)
			}
		case k == "command":
			if str, ok := v.(string); ok {
				res[k] = redactCommand(str)
			} else {
				res[k] = redactSettingsValue(v)
			}
		case k == "args":
			if list, ok := v.([]any); ok {
				res[k] = redactArgs(list)
			} else {
				res[k] = redactSettingsValue(v)
			}
		default:
			res[k] = redactSettingsValue(v)
		}
	}
	return res
}

func redactSettingsValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return redactSettingsObject(t)
	case []any:
		res := make([]any, len(t))
		for i := range t {
			res[i] = redactSettingsValue(t[i])
		}
		return res
	case string:
		return knownTokenPattern.ReplaceAllString(t, redactedValue)
	default:
		return v
	}
}

// redactCommand redacts a free-text command line, such as a hook or status
// line command, with the rules redactArgs applies to MCP server arguments.
// This is best-effort: the command is split on whitespace, honoring simple
// '...' and "..." quoting, not parsed as a shell would. A token the rules
// leave alone is kept as written; a changed one keeps its quote character.
func redactCommand(cmd string) string {
	var b strings.Builder
	var r argRedactor
	for _, t := range splitCommand(cmd) {
		b.WriteString(t.gap)
		if t.raw == "" {
			continue
		}
		out := r.redact(t.value)
		if out == t.value {
			b.WriteString(t.raw)
			continue
		}
		if q := strings.IndexAny(t.raw, `'"`); q >= 0 && strings.HasPrefix(out, t.raw[:q]) {
			// Re-quote from where the original quoting began, when the
			// unquoted prefix survived redaction.
			quote := t.raw[q : q+1]
			b.WriteString(out[:q] + quote + out[q:] + quote)
			continue
		}
		b.WriteString(out)
	}
	return b.String()
}

// commandToken is one whitespace-separated word of a command line: the
// whitespace before it, the word as written, and the word with its quotes
// removed.
type commandToken struct {
	gap, raw, value string
}

// splitCommand splits a command line into words on whitespace outside '...'
// and "..." quotes. An unterminated quote runs to the end. Trailing
// whitespace becomes a token with an empty word.
func splitCommand(cmd string) []commandToken {
	var res []commandToken
	var gap, raw, value strings.Builder
	var quote rune
	inWord := false
	flush := func() {
		res = append(res, commandToken{gap: gap.String(), raw: raw.String(), value: value.String()})
		gap.Reset()
		raw.Reset()
		value.Reset()
		inWord = false
	}
	for _, c := range cmd {
		switch {
		case quote != 0:
			raw.WriteRune(c)
			if c == quote {
				quote = 0
			} else {
				value.WriteRune(c)
			}
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			if inWord {
				flush()
			}
			gap.WriteRune(c)
		case c == '\'' || c == '"':
			inWord = true
			quote = c
			raw.WriteRune(c)
		default:
			inWord = true
			raw.WriteRune(c)
			value.WriteRune(c)
		}
	}
	if inWord || gap.Len() > 0 {
		flush()
	}
	return res
}

// redactMapValues keeps the keys of an env or headers object and replaces
// every value. A value of another shape is replaced whole, since its content
// cannot be told apart from a secret.
func redactMapValues(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		if v == nil {
			return nil
		}
		return redactedValue
	}
	res := make(map[string]any, len(m))
	for k := range m {
		res[k] = redactedValue
	}
	return res
}

// redactURL keeps a URL's scheme, host and path, drops its userinfo, replaces
// every query value (keeping the parameter names, except valueless ones and
// those of a known token shape), secret-looking path segments and known token
// shapes anywhere in the result, and drops the fragment. A value that does not parse as an
// absolute URL is replaced whole, since what part of it is a secret cannot be
// told.
func redactURL(raw string) string {
	if raw == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return redactedValue
	}
	u.User = nil
	u.Path = redactURLPath(u.Path)
	u.RawPath = ""
	if u.RawQuery != "" {
		q := url.Values{}
		for k, vs := range u.Query() {
			// A parameter without a value may be the secret itself, as may a
			// key of a known token shape.
			if knownTokenPattern.MatchString(k) || !hasNonEmpty(vs) {
				k = urlRedactionPlaceholder
			}
			q[k] = []string{urlRedactionPlaceholder}
		}
		u.RawQuery = q.Encode()
	}
	u.Fragment = ""
	u.RawFragment = ""
	// Sweep known token shapes over the whole result, since host labels and
	// anything else kept verbatim can carry one too.
	res := strings.ReplaceAll(u.String(), urlRedactionPlaceholder, redactedValue)
	return knownTokenPattern.ReplaceAllString(res, redactedValue)
}

func hasNonEmpty(vs []string) bool {
	for _, v := range vs {
		if v != "" {
			return true
		}
	}
	return false
}

// redactURLPath replaces each path segment that looks like a secret, and
// known token shapes inside the others. Webhook URLs carry their secret as a
// path segment (Slack /services/T…/B…/<secret>, Discord
// /api/webhooks/<id>/<secret>), so the path cannot be kept as written.
func redactURLPath(p string) string {
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if isSecretPathSegment(seg) {
			segs[i] = urlRedactionPlaceholder
		} else {
			segs[i] = knownTokenPattern.ReplaceAllString(seg, urlRedactionPlaceholder)
		}
	}
	return strings.Join(segs, "/")
}

// isSecretPathSegment reports whether a path segment reads as a credential: at
// least 16 characters mixing letters and digits, or at least 24 characters of
// the URL-safe base64 alphabet. Path words (sse, mcp, v1, messages) and
// numeric ids fall below both. Long slugs and UUIDs are replaced too: this
// fails closed, since such a segment cannot be told apart from a secret.
func isSecretPathSegment(seg string) bool {
	if secretPathSegment.MatchString(seg) {
		return true
	}
	if len(seg) < 16 {
		return false
	}
	hasLetter := strings.ContainsFunc(seg, func(r rune) bool { return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') })
	hasDigit := strings.ContainsFunc(seg, func(r rune) bool { return r >= '0' && r <= '9' })
	return hasLetter && hasDigit
}

// isAbsoluteURL reports whether an argument is a URL with a scheme and host.
func isAbsoluteURL(s string) bool {
	if !strings.Contains(s, "://") {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme != "" && u.Host != ""
}

// isSecretName reports whether a flag or variable name holds a credential.
func isSecretName(name string) bool {
	compact := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(name))
	if compact == "" {
		return false
	}
	for _, s := range secretNameSuffixes {
		if strings.HasSuffix(compact, s) {
			return true
		}
	}
	lower := strings.ToLower(name)
	last := lower[strings.LastIndexAny(lower, "-_")+1:]
	for _, w := range secretNameWords {
		if last == w {
			return true
		}
	}
	return false
}

// isSecretFlag reports whether a command-line flag takes a credential.
func isSecretFlag(flag string) bool {
	return strings.HasPrefix(flag, "-") && isSecretName(flag)
}

// isHeaderFlag reports whether a command-line flag takes an HTTP header: -H,
// a short-flag cluster ending in H (-sH), or any flag whose name contains
// "header".
func isHeaderFlag(flag string) bool {
	return headerClusterPattern.MatchString(flag) ||
		(strings.HasPrefix(flag, "-") && strings.Contains(strings.ToLower(flag), "header"))
}

// isUserFlag reports whether a command-line flag takes user:password, as
// curl's -u, --user, -U and --proxy-user do.
func isUserFlag(flag string) bool {
	switch flag {
	case "-u", "--user", "-U", "--proxy-user":
		return true
	}
	return false
}

// redactHeader keeps an HTTP header's name and replaces its value.
func redactHeader(h string) string {
	name, _, found := strings.Cut(h, ":")
	if !found {
		return redactedValue
	}
	return name + ": " + redactedValue
}

// redactArgs redacts an MCP server's command-line arguments: the value after
// a credential flag (--token VALUE and --token=VALUE), header values after
// -H or any flag naming a header (also attached, -HName: value) and in any
// argument shaped like a header, the value after -u, --user, -U and
// --proxy-user and attached to -u (-uUSER:PASS) and -p (-pPASS), credentials
// given as user:password@ without a scheme, credential variables given as KEY=VALUE, credentials in
// URLs (also as the VALUE of KEY=VALUE or --flag=VALUE), and any known token
// shape. An argument containing "://" that does not parse as an absolute URL
// is replaced whole. Every other argument is kept, so a policy
// can still see the launcher and the package version it runs.
func redactArgs(args []any) []any {
	res := make([]any, len(args))
	var r argRedactor
	for i, a := range args {
		s, ok := a.(string)
		if !ok {
			res[i] = redactSettingsValue(a)
			r = argRedactor{}
			continue
		}
		res[i] = r.redact(s)
	}
	return res
}

// argRedactor redacts one argument at a time, remembering whether the
// previous one was a flag whose value comes next.
type argRedactor struct {
	redactNext, headerNext bool
}

func (r *argRedactor) redact(s string) string {
	switch {
	case r.redactNext:
		r.redactNext = false
		return redactedValue
	case r.headerNext:
		r.headerNext = false
		return redactHeader(s)
	}

	name, value, hasValue := strings.Cut(s, "=")
	switch {
	case len(s) > 2 && strings.HasPrefix(s, "-H") && !strings.HasPrefix(s, "-H="):
		// -HName: value, the header attached to the flag.
		return "-H" + redactHeader(s[2:])
	case attachedUserPattern.MatchString(s):
		return "-u" + redactedValue
	case len(s) > 2 && strings.HasPrefix(s, "-p") && !pFlagWords[s]:
		// -pVALUE, a password attached to the flag.
		return "-p" + redactedValue
	case hasValue && isHeaderFlag(name):
		return name + "=" + redactHeader(value)
	case hasValue && (isSecretFlag(name) || isUserFlag(name)):
		return name + "=" + redactedValue
	case isHeaderFlag(s):
		r.headerNext = true
		return s
	case isSecretFlag(s), isUserFlag(s):
		r.redactNext = true
		return s
	case headerArgPattern.MatchString(s):
		return redactHeader(s)
	case isAbsoluteURL(s):
		return redactURL(s)
	case hasValue && !strings.HasPrefix(name, "-") && isSecretName(name):
		return name + "=" + redactedValue
	case hasValue && !strings.Contains(name, "://") && strings.Contains(value, "://"):
		return name + "=" + redactURL(value)
	case strings.Contains(s, "://"), userinfoPattern.MatchString(s):
		return redactedValue
	default:
		return knownTokenPattern.ReplaceAllString(s, redactedValue)
	}
}

// claude.organization.claudeCodeManagedSettings

func (r *mqlClaudeOrganization) claudeCodeManagedSettings() (*mqlClaudeClaudeCodeManagedSettings, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	cfg, err := client.Beta.Organization.ClaudeCode.ManagedSettings.Configuration.Get(
		context.Background(), anthropic.BetaOrganizationClaudeCodeManagedSettingConfigurationGetParams{})
	if err != nil {
		return nil, classifyAdminError(
			fmt.Errorf("reading Claude Code managed settings configuration: %w", err), endpointUnavailable, managedSettingsScope)
	}
	if cfg == nil {
		r.ClaudeCodeManagedSettings.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	res, err := CreateResource(r.MqlRuntime, "claude.claudeCodeManagedSettings", map[string]*llx.RawData{
		"__id":          llx.StringData("claudeCodeManagedSettings"),
		"mode":          llx.StringDataPtr(nullableString(cfg.Mode.Type)),
		"modeUpdatedAt": llx.TimeDataPtr(nullableTime(cfg.ModeUpdatedAt)),
	})
	if err != nil {
		return nil, err
	}
	settings := res.(*mqlClaudeClaudeCodeManagedSettings)
	settings.cacheGroupOrder = cfg.RBACGroupOrder
	return settings, nil
}

// claude.claudeCodeManagedSettings

type mqlClaudeClaudeCodeManagedSettingsInternal struct {
	cacheGroupOrder []string

	defaultOnce  sync.Once
	cacheDefault *anthropic.BetaClaudeCodeRBACGroupDefaultManagedSettings
	defaultErr   error
}

func (r *mqlClaudeClaudeCodeManagedSettings) rbacGroupOrder() ([]any, error) {
	res := []any{}
	for _, id := range r.cacheGroupOrder {
		group, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationRbacGroup](
			r.MqlRuntime, id, (*mqlClaudeOrganization).GetRbacGroups)
		if err != nil {
			return nil, err
		}
		if ok {
			res = append(res, group)
		}
	}
	return res, nil
}

// fetchDefault reads the default settings once for both fields that report
// them.
func (r *mqlClaudeClaudeCodeManagedSettings) fetchDefault() (*anthropic.BetaClaudeCodeRBACGroupDefaultManagedSettings, error) {
	r.defaultOnce.Do(func() {
		client, err := adminSDKClient(r.MqlRuntime)
		if err != nil {
			r.defaultErr = err
			return
		}
		r.cacheDefault, err = client.Beta.Organization.ClaudeCode.ManagedSettings.RBACGroupDefault.Get(
			context.Background(), anthropic.BetaOrganizationClaudeCodeManagedSettingRBACGroupDefaultGetParams{})
		if err != nil {
			r.defaultErr = classifyAdminError(
				fmt.Errorf("reading default Claude Code managed settings: %w", err), endpointUnavailable, managedSettingsScope)
		}
	})
	return r.cacheDefault, r.defaultErr
}

func (r *mqlClaudeClaudeCodeManagedSettings) defaultSettings() (map[string]any, error) {
	d, err := r.fetchDefault()
	if err != nil {
		return nil, err
	}
	if d == nil || d.Settings == nil {
		r.DefaultSettings.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return redactManagedSettings(d.Settings), nil
}

func (r *mqlClaudeClaudeCodeManagedSettings) defaultUpdatedAt() (*time.Time, error) {
	d, err := r.fetchDefault()
	if err != nil {
		return nil, err
	}
	if d == nil || d.UpdatedAt.IsZero() {
		r.DefaultUpdatedAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	t := d.UpdatedAt
	return &t, nil
}

func (r *mqlClaudeClaudeCodeManagedSettings) groups() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	summaries, err := collectCursorPages(client.Beta.Organization.ClaudeCode.ManagedSettings.RBACGroups.List(
		context.Background(), anthropic.BetaOrganizationClaudeCodeManagedSettingRBACGroupListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(
			fmt.Errorf("listing Claude Code managed settings of RBAC groups: %w", err), endpointUnavailable, managedSettingsScope)
	}

	res := make([]any, 0, len(summaries))
	for _, s := range summaries {
		mqlGroup, err := CreateResource(r.MqlRuntime, "claude.claudeCodeManagedSettings.group", managedSettingsGroupArgs(s))
		if err != nil {
			return nil, err
		}
		mqlGroup.(*mqlClaudeClaudeCodeManagedSettingsGroup).cacheRbacGroupID = s.RBACGroupID
		res = append(res, mqlGroup)
	}
	return res, nil
}

// managedSettingsGroupArgs maps a group's settings summary onto resource
// arguments. A group has at most one settings document, so its id keys it.
func managedSettingsGroupArgs(s anthropic.BetaClaudeCodeRBACGroupManagedSettingsSummary) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":      llx.StringData("claudeCodeManagedSettings/" + s.RBACGroupID),
		"status":    llx.StringDataPtr(nullableString(s.RBACGroupStatus.Type)),
		"createdAt": llx.TimeDataPtr(nullableTime(s.CreatedAt)),
		"updatedAt": llx.TimeDataPtr(nullableTime(s.UpdatedAt)),
	}
}

// claude.claudeCodeManagedSettings.group

type mqlClaudeClaudeCodeManagedSettingsGroupInternal struct {
	cacheRbacGroupID string
}

func (r *mqlClaudeClaudeCodeManagedSettingsGroup) rbacGroup() (*mqlClaudeOrganizationRbacGroup, error) {
	group, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationRbacGroup](
		r.MqlRuntime, r.cacheRbacGroupID, (*mqlClaudeOrganization).GetRbacGroups)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.RbacGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return group, nil
}

func (r *mqlClaudeClaudeCodeManagedSettingsGroup) settings() (map[string]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	g, err := client.Beta.Organization.ClaudeCode.ManagedSettings.RBACGroups.Get(
		context.Background(), r.cacheRbacGroupID, anthropic.BetaOrganizationClaudeCodeManagedSettingRBACGroupGetParams{})
	if err != nil {
		// The group was just listed, so a 404 means its settings were
		// deleted since.
		return nil, classifyAdminError(
			fmt.Errorf("reading Claude Code managed settings of RBAC group %s: %w", r.cacheRbacGroupID, err), parentMissing, managedSettingsScope)
	}
	if g == nil || g.Settings == nil {
		r.Settings.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return redactManagedSettings(g.Settings), nil
}
