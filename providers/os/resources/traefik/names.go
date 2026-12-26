// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// NameCase maps a lowercased key (`http.routers.myrouter`) to its last name
// as written (`myRouter`). Keys lose the case of the names of entry points,
// routers and the rest, which Traefik keeps.
type NameCase map[string]string

// Name returns the name as written of the entry `section.<lower>`, lower
// itself when its case is not known (environment variables are uppercase).
func (n NameCase) Name(section, lower string) string {
	if v, ok := n[section+"."+lower]; ok {
		return v
	}
	return lower
}

// NameCaseOf records the case of every name in a configuration tree.
func NameCaseOf(tree map[string]any) NameCase {
	n := NameCase{}
	n.walk("", tree)
	return n
}

func (n NameCase) walk(prefix string, v any) {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			key := strings.ToLower(k)
			if prefix != "" {
				key = prefix + "." + key
			}
			n[key] = k
			n.walk(key, child)
		}
	case []any:
		for i, child := range t {
			n.walk(prefix+"["+strconv.Itoa(i)+"]", child)
		}
	case []map[string]any:
		for i, child := range t {
			n.walk(prefix+"["+strconv.Itoa(i)+"]", child)
		}
	}
}

// NameCaseOfDotted records the case of every name in dotted keys as written,
// such as command-line flags or container labels.
func NameCaseOfDotted(keys []string) NameCase {
	n := NameCase{}
	for _, k := range keys {
		parts := strings.Split(k, ".")
		lower := ""
		for i, p := range parts {
			if i > 0 {
				lower += "."
			}
			lower += strings.ToLower(p)
			n[lower] = p
		}
	}
	return n
}

// FlagNames returns the option names of a command line as written.
func FlagNames(args []string) []string {
	var out []string
	for _, a := range args {
		raw, found := strings.CutPrefix(a, "-")
		if !found {
			continue
		}
		raw = strings.TrimPrefix(raw, "-")
		name, _, _ := strings.Cut(raw, "=")
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

// ParseSeconds reads a Traefik duration, a Go duration ("1m30s") or a bare
// number of seconds, in whole seconds. A positive duration under one second is
// 1, because Traefik enforces it and 0 stands for no limit.
func ParseSeconds(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i, true
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, false
	}
	if d > 0 && d < time.Second {
		return 1, true
	}
	return int64(d / time.Second), true
}

// Redacted replaces a secret in Settings.
const Redacted = "<redacted>"

// secretOptions are options whose value is a credential.
var secretOptions = map[string]bool{
	"password": true, "token": true, "secret": true, "secretaccesskey": true,
	"hmacencoded": true, "apikey": true, "clientsecret": true, "privatekey": true,
	"authorization": true,
}

// htpasswdHash matches the scheme part of an htpasswd hash: `$apr1$`,
// `$2y$10$`, `{SHA}`, kept so the strength of the hash can be checked.
var htpasswdHash = regexp.MustCompile(`^(\$[0-9a-z]+\$(?:[0-9]+\$)?|\{[A-Z0-9]+\})`)

// Settings returns the settings below prefix as a nested map, option names
// as written where known (flags and environment variables give them in
// lowercase), values typed as booleans and integers where they read as such.
// Credentials are replaced with Redacted: passwords, tokens and keys, inline
// private keys, the headers a provider sends, and the hashes of basicAuth and
// digestAuth users, whose scheme (`$apr1$`) is kept.
func (k Keys) Settings(prefix string, names NameCase) map[string]any {
	out := map[string]any{}
	for key, value := range k {
		rest, found := strings.CutPrefix(key, prefix+".")
		if !found {
			continue
		}
		setSetting(out, prefix, strings.Split(rest, "."), value, names)
	}
	return out
}

// setSetting stores one value at its path below m. A `name[N]` part is
// element N of a list.
func setSetting(m map[string]any, prefix string, parts []string, value string, names NameCase) {
	cur := m
	path := prefix
	for i, part := range parts {
		base, idx := splitIndex(part)
		name := names.Name(path, base)
		path += "." + part
		last := i == len(parts)-1
		if idx < 0 {
			if last {
				cur[name] = settingValue(path, base, value)
				return
			}
			next, ok := cur[name].(map[string]any)
			if !ok {
				next = map[string]any{}
				cur[name] = next
			}
			cur = next
			continue
		}
		list, _ := cur[name].([]any)
		for len(list) <= idx {
			list = append(list, nil)
		}
		cur[name] = list
		if last {
			list[idx] = settingValue(path, base, value)
			return
		}
		next, ok := list[idx].(map[string]any)
		if !ok {
			next = map[string]any{}
			list[idx] = next
		}
		cur = next
	}
}

// splitIndex splits `name[3]` into name and 3; a plain name has index -1.
func splitIndex(s string) (string, int) {
	open := strings.LastIndexByte(s, '[')
	if open <= 0 || !strings.HasSuffix(s, "]") {
		return s, -1
	}
	i, err := strconv.Atoi(s[open+1 : len(s)-1])
	if err != nil || i < 0 || i > 10000 {
		return s, -1
	}
	return s[:open], i
}

// secretWords mark an option or header name as a credential wherever they
// appear in it: bearerToken, apiKey, X-Auth-Token.
var secretWords = []string{"password", "passwd", "token", "secret", "apikey", "api-key", "api_key", "credential", "privatekey"}

// secretHeaders are header names whose value is a credential.
var secretHeaders = map[string]bool{
	"authorization": true, "proxy-authorization": true, "cookie": true, "set-cookie": true,
}

func isSecretName(name string) bool {
	if secretOptions[name] {
		return true
	}
	for _, w := range secretWords {
		if strings.Contains(name, w) {
			return true
		}
	}
	return false
}

func settingValue(path, leaf, value string) any {
	if isSecretName(leaf) || strings.Contains(value, "PRIVATE KEY-----") {
		return Redacted
	}
	if strings.HasPrefix(path, "providers.") && strings.Contains(path, ".headers.") {
		return Redacted
	}
	// Headers a middleware or transport sets, such as customRequestHeaders.
	if strings.Contains(strings.TrimSuffix(path, "."+leaf), "headers") && secretHeaders[leaf] {
		return Redacted
	}
	value = RedactURL(value)
	if strings.Contains(path, "basicauth.users") || strings.Contains(path, "digestauth.users") {
		return redactUsers(value)
	}
	switch value {
	case "true":
		return true
	case "false":
		return false
	}
	if i, err := strconv.ParseInt(value, 10, 64); err == nil && (value == "0" || value[0] != '0' && value[0] != '+') {
		return i
	}
	return value
}

var urlScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// RedactURL replaces the user information password of a URL, as in
// redis://user:pass@host, with Redacted. A password can hold any character,
// so this fails closed over the whole value: everything from the first colon
// after the scheme up to the last @ is replaced. A comma-separated list with
// credentials loses the hosts between them, and a value with an @ in its
// query after a port can be over-redacted; no password survives.
func RedactURL(v string) string {
	at := strings.LastIndexByte(v, '@')
	if at < 0 {
		return v
	}
	// Only a scheme that starts the value counts: a `://` later in a list
	// belongs to another element, and taking it would skip a password before
	// it.
	start := 0
	if loc := urlScheme.FindStringIndex(v); loc != nil && loc[1] <= at {
		start = loc[1]
	}
	colon := strings.IndexByte(v[start:at], ':')
	if colon < 0 {
		return v
	}
	return v[:start+colon+1] + Redacted + v[at:]
}

// redactUsers keeps the user name and hash scheme of htpasswd entries,
// `user:hash` (basicAuth) or `user:realm:hash` (digestAuth), comma-separated
// when they come from a flag or label.
func redactUsers(value string) string {
	entries := strings.Split(value, ",")
	for i, e := range entries {
		e = strings.TrimSpace(e)
		j := strings.LastIndexByte(e, ':')
		if j < 0 {
			entries[i] = Redacted
			continue
		}
		scheme := htpasswdHash.FindString(e[j+1:])
		entries[i] = e[:j+1] + scheme + Redacted
	}
	return strings.Join(entries, ",")
}
