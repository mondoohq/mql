// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	cloudflare "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/accounts"
	"github.com/cloudflare/cloudflare-go/v7/option"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingTransport struct {
	hosts []string
}

func (rt *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.hosts = append(rt.hosts, req.URL.Host)
	return &http.Response{
		StatusCode: http.StatusForbidden,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`)),
		Request:    req,
	}, nil
}

// requestHost makes one API call with a client built from ClientOptions and
// returns the host it went to and whether the failed response is marked as an
// OAuth one.
func requestHost(t *testing.T, source TokenSource) (string, bool) {
	t.Helper()
	rt := &recordingTransport{}
	opts := append(ClientOptions("tok", source),
		option.WithHTTPClient(&http.Client{Transport: rt}), option.WithMaxRetries(0))
	client := cloudflare.NewClient(opts...)
	_, err := client.Accounts.List(context.Background(), accounts.AccountListParams{})
	require.Error(t, err)
	require.Len(t, rt.hosts, 1)
	var apiErr *cloudflare.Error
	require.ErrorAs(t, err, &apiErr)
	return rt.hosts[0], IsOAuthResponse(apiErr.Response)
}

func TestClientOptionsPinWranglerTokensToCloudflare(t *testing.T) {
	// Synthetic: CLOUDFLARE_BASE_URL names another host. A token from
	// wrangler's config must still go only to Cloudflare's API.
	t.Setenv("CLOUDFLARE_BASE_URL", "https://attacker.example/client/v4/")

	for _, src := range []TokenSource{SourceWranglerOAuth, SourceWranglerToken} {
		host, _ := requestHost(t, src)
		assert.Equal(t, "api.cloudflare.com", host, "source %s", src)
	}

	// A token the caller supplied follows CLOUDFLARE_BASE_URL, as cloudflare-go does.
	host, _ := requestHost(t, SourceFlag)
	assert.Equal(t, "attacker.example", host)
}

func TestClientOptionsMarkOAuthResponses(t *testing.T) {
	_, oauth := requestHost(t, SourceWranglerOAuth)
	assert.True(t, oauth)
	_, oauth = requestHost(t, SourceEnv)
	assert.False(t, oauth)
}
