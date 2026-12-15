// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package languages

import (
	"net/url"
	"strings"
)

// secretQueryParams are query parameter names that carry a credential or a
// signature. Compared case-insensitively.
var secretQueryParams = map[string]bool{
	"token":                true,
	"access_token":         true,
	"auth":                 true,
	"password":             true,
	"private_token":        true,
	"sig":                  true,
	"signature":            true,
	"x-amz-signature":      true,
	"x-amz-credential":     true,
	"x-amz-security-token": true,
	"x-goog-signature":     true,
	"x-goog-credential":    true,
}

// ScrubURL returns the URL with its userinfo and its secret query parameters
// removed, or "" when it does not parse.
//
// Lockfiles and manifests record the URL a package was fetched from, and that
// URL can carry a credential: a GitHub token as the userinfo of a git URL, a
// pre-signed object storage URL. Anything an extractor puts into a package
// travels into every SBOM rendered from it, so every URL is scrubbed before it
// reaches one. A URL that cannot be parsed cannot be scrubbed, and is dropped
// rather than passed through.
//
// The userinfo is removed even when it is only a user name (`git@` in an SSH
// URL): telling a user name from a token by its shape is guesswork, and the
// name is not needed to identify the source.
func ScrubURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || (u.Host == "" && u.Opaque != "") {
		return ""
	}
	u.User = nil
	if u.RawQuery != "" {
		q := u.Query()
		for name := range q {
			if secretQueryParams[strings.ToLower(name)] {
				q.Del(name)
			}
		}
		u.RawQuery = q.Encode()
	}
	return u.String()
}
