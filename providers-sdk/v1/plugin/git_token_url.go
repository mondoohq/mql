// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/pkg/errors"
)

// EnvGitAllowHTTPToken is the environment variable that, set to "true", lets a
// clone send its token to a git server that only speaks plain http.
const EnvGitAllowHTTPToken = "MONDOO_GIT_ALLOW_HTTP_TOKEN"

// checkGitTokenURL returns an error when a clone of u would send a token over
// plain http to another host. The git server reports the clone URL, so it can be
// http even when the server's API is used over https.
//
// Only the URL a clone starts from needs the check: go-git does not follow a
// redirect from https to http, and drops the credential when a redirect goes to
// another host.
func checkGitTokenURL(u *url.URL) error {
	if u.User == nil || u.Scheme != "http" || isLoopbackHost(u.Hostname()) {
		return nil
	}
	if allowed, _ := strconv.ParseBool(os.Getenv(EnvGitAllowHTTPToken)); allowed {
		return nil
	}
	shown := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
	return errors.Errorf("the token is not sent over http to %s (clone URL %s): "+
		"configure the git server to report https clone URLs, or set %s=true to send the token over http",
		u.Host, shown.String(), EnvGitAllowHTTPToken)
}

// isLoopbackHost reports whether host names the local machine.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
