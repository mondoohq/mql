// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package shared

import (
	"errors"
	"net/url"
	"strings"
)

// NormalizeHost turns an Atlassian site given as a bare hostname or as a URL
// into an https:// URL, so that every connection type accepts the same host
// forms and names the asset the same way whichever form was given.
func NormalizeHost(val string) (string, error) {
	if val == "" {
		return "", errors.New("host cannot be empty")
	}

	if !strings.HasPrefix(val, "http://") && !strings.HasPrefix(val, "https://") {
		val = "https://" + val
	}

	u, err := url.Parse(val)
	if err != nil {
		return "", errors.New("invalid host format")
	}
	if u.Scheme == "" || u.Host == "" {
		return "", errors.New("invalid host format")
	}

	u.Scheme = "https"
	return u.String(), nil
}
