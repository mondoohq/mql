// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package urlx

import (
	"fmt"
	"regexp"
	"strings"
)

// reUserinfo matches the scheme and the user information of a URL. The user
// information reaches to the last @ before the path, query or fragment.
var reUserinfo = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*)://([^/?#\s]*)@`)

// WithoutUserinfo returns text without the user information of the URLs in it,
// for URLs that are displayed, logged or stored. A token can be the user name
// as well as the password of an http or https URL, so both are dropped there.
// Other schemes keep the user name, which is part of an address such as
// ssh://git@example.com/repo, and lose only the password. The text can be one
// URL, a list of URLs or anything else, and it does not have to parse.
func WithoutUserinfo(text string) string {
	if !strings.Contains(text, "@") {
		return text
	}
	return reUserinfo.ReplaceAllStringFunc(text, func(match string) string {
		parts := reUserinfo.FindStringSubmatch(match)
		scheme, userinfo := parts[1], parts[2]
		if strings.Contains(strings.ToLower(scheme), "http") {
			return scheme + "://"
		}
		user, _, _ := strings.Cut(userinfo, ":")
		if user == "" {
			return scheme + "://"
		}
		return scheme + "://" + user + "@"
	})
}

// ParseGitSshUrl retrieves the provider, org, and repo of a git/ssh-url
func ParseGitSshUrl(url string) (string, string, string, error) {
	parts := strings.Split(url, "@")
	if len(parts) != 2 {
		return "", "", "", fmt.Errorf("malformed URL")
	}

	// Get the provider
	providerParts := strings.Split(parts[1], ":")
	if len(providerParts) != 2 {
		return "", "", "", fmt.Errorf("malformed URL")
	}
	provider := providerParts[0]

	// Now split the second part at the slash to separate the org and repo
	orgRepoParts := strings.Split(providerParts[1], "/")

	// The repo name is the last part after the split. It includes .git,
	// so we remove that
	repo := strings.TrimSuffix(orgRepoParts[len(orgRepoParts)-1], ".git")

	return provider, orgRepoParts[0], repo, nil
}
