// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// serveGitHosts makes clones reach the given test servers under made-up host
// names, so a test can clone from a host that is not loopback. TLS certificates
// are not checked, since the test server's own does not name these hosts.
func serveGitHosts(t *testing.T, servers map[string]*httptest.Server) {
	t.Helper()
	resetGitTransport(t)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			srv, ok := servers[addr]
			if !ok {
				return nil, errors.New("no test server for " + addr)
			}
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	for _, scheme := range []string{"http", "https"} {
		client.InstallProtocol(scheme, githttp.NewClient(&http.Client{Transport: tr}))
	}
}

// newTLSFakeGitServer is a standard fake git server that speaks https and
// requires fixtureToken.
func newTLSFakeGitServer(t *testing.T) *fakeGitServer {
	t.Helper()
	f := &fakeGitServer{mode: fakeStandard, token: fixtureToken, storage: newFixtureStorage(t)}
	f.Server = httptest.NewTLSServer(f)
	t.Cleanup(f.Close)
	return f
}

// Synthetic: a git server that is not loopback and reports an http clone URL.
func TestNewGitClone_KeepsTheTokenOffPlainHTTP(t *testing.T) {
	tests := []struct {
		name  string
		url   string
		creds []*vault.Credential
		env   string
	}{
		{"user and token", "http://git.example.com/group/repo.git", []*vault.Credential{passwordCred("oauth2", fixtureToken, "")}, ""},
		{"token only", "http://git.example.com/group/repo.git", []*vault.Credential{passwordCred("", fixtureToken, "")}, ""},
		{"token in the clone URL", "http://oauth2:" + fixtureToken + "@git.example.com/group/repo.git", nil, ""},
		{"upper-case scheme", "HTTP://git.example.com/group/repo.git", []*vault.Credential{passwordCred("oauth2", fixtureToken, "")}, ""},
		{"setting turned off", "http://git.example.com/group/repo.git", []*vault.Credential{passwordCred("oauth2", fixtureToken, "")}, "false"},
		{"setting with an unknown value", "http://git.example.com/group/repo.git", []*vault.Credential{passwordCred("oauth2", fixtureToken, "")}, "maybe"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("MONDOO_GIT_ALLOW_HTTP_TOKEN", tt.env)
			tmp := isolateTempDir(t)
			requests := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests++ }))
			t.Cleanup(srv.Close)
			serveGitHosts(t, map[string]*httptest.Server{"git.example.com:80": srv})

			path, closer, err := NewGitClone(gitAsset(tt.url, tt.creds...))

			require.ErrorContains(t, err, "the token is not sent over http to git.example.com (clone URL http://git.example.com/group/repo.git)")
			require.ErrorContains(t, err, "MONDOO_GIT_ALLOW_HTTP_TOKEN=true")
			require.NotContains(t, err.Error(), fixtureToken)
			require.Empty(t, path)
			require.Nil(t, closer)
			srv.Close()
			require.Zero(t, requests, "nothing was sent")
			require.Empty(t, cloneDirsIn(t, tmp))
		})
	}
}

func TestNewGitClone_SendsTheTokenOverHTTPWhenAllowed(t *testing.T) {
	t.Setenv("MONDOO_GIT_ALLOW_HTTP_TOKEN", "true")
	isolateTempDir(t)
	srv := newFakeGitServer(t, fakeStandard, fixtureToken)
	serveGitHosts(t, map[string]*httptest.Server{"git.example.com:80": srv.Server})

	dir, closer, err := NewGitClone(gitAsset("http://git.example.com/group/repo.git", passwordCred("oauth2", fixtureToken, "")))

	require.NoError(t, err)
	defer closer()
	require.FileExists(t, filepath.Join(dir, "main.tf"))
}

func TestNewGitClone_ClonesOverHTTPWithoutAToken(t *testing.T) {
	isolateTempDir(t)
	srv := newFakeGitServer(t, fakeStandard, "")
	serveGitHosts(t, map[string]*httptest.Server{"git.example.com:80": srv.Server})

	dir, closer, err := NewGitClone(gitAsset("http://git.example.com/group/repo.git"))

	require.NoError(t, err)
	defer closer()
	require.FileExists(t, filepath.Join(dir, "main.tf"))
}

func TestNewGitClone_SendsTheTokenOverHTTPS(t *testing.T) {
	isolateTempDir(t)
	srv := newTLSFakeGitServer(t)
	serveGitHosts(t, map[string]*httptest.Server{"git.example.com:443": srv.Server})

	dir, closer, err := NewGitClone(gitAsset("https://git.example.com/group/repo.git", passwordCred("oauth2", fixtureToken, "")))

	require.NoError(t, err)
	defer closer()
	require.FileExists(t, filepath.Join(dir, "main.tf"))
}

// checkGitTokenURL looks only at the URL a clone starts from. This pins what it
// relies on: go-git does not follow a redirect from https to http.
func TestNewGitClone_ARedirectToHTTPDoesNotGetTheToken(t *testing.T) {
	for _, target := range []string{"git.example.com", "other.example.com"} {
		t.Run(target, func(t *testing.T) {
			isolateTempDir(t)
			plain := newFakeGitServer(t, fakeStandard, "")
			redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "http://"+target+r.URL.RequestURI(), http.StatusFound)
			}))
			t.Cleanup(redirect.Close)
			serveGitHosts(t, map[string]*httptest.Server{
				"git.example.com:443": redirect,
				target + ":80":        plain.Server,
			})

			_, _, err := NewGitClone(gitAsset("https://git.example.com/group/repo.git", passwordCred("oauth2", fixtureToken, "")))

			require.ErrorContains(t, err, `changes scheme from "https" to "http"`)
			require.Empty(t, plain.advertisementHeaders(), "nothing was sent over http")
		})
	}
}

func TestCheckGitTokenURL_LoopbackHosts(t *testing.T) {
	for host, allowed := range map[string]bool{
		"localhost":             true,
		"LOCALHOST:8080":        true,
		"127.0.0.1":             true,
		"127.8.9.10:3000":       true,
		"[::1]:8080":            true,
		"localhost.example.com": false,
		"127.0.0.1.example.com": false,
		"10.0.0.1":              false,
		"[fe80::1]":             false,
		"0.0.0.0":               false,
	} {
		t.Run(host, func(t *testing.T) {
			u, err := url.Parse("http://ci:" + fixtureToken + "@" + host + "/repo.git")
			require.NoError(t, err)
			if allowed {
				require.NoError(t, checkGitTokenURL(u))
			} else {
				require.Error(t, checkGitTokenURL(u))
			}
		})
	}
}
