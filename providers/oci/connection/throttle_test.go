// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/filestorage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: which throttled requests are sent again, and how often.
func TestThrottleRetryTransport(t *testing.T) {
	for _, tc := range []struct {
		name      string
		method    string
		sdkRetry  string
		throttled int32
		status    int
		requests  int32
	}{
		{"succeeds after two refusals", http.MethodGet, "false", 2, 200, 3},
		{"gives up and returns the 429", http.MethodGet, "false", 100, 429, 1 + maxThrottleRetries},
		{"the SDK retries it", http.MethodGet, "true", 100, 429, 1},
		{"not known to be free of SDK retries", http.MethodGet, "", 100, 429, 1},
		{"not a read", http.MethodPost, "false", 100, 429, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if requests.Add(1) <= tc.throttled {
					w.WriteHeader(http.StatusTooManyRequests)
				}
			}))
			defer srv.Close()

			client := &http.Client{Transport: &throttleRetryTransport{
				base:  http.DefaultTransport,
				pause: func(int) time.Duration { return 0 },
			}}
			req, err := http.NewRequest(tc.method, srv.URL, nil)
			require.NoError(t, err)
			req.Header.Set(clientRetriesHeader, tc.sdkRetry)
			resp, err := client.Do(req)
			require.NoError(t, err)
			resp.Body.Close()
			assert.Equal(t, tc.status, resp.StatusCode)
			assert.Equal(t, tc.requests, requests.Load())
		})
	}
}

// Synthetic: a caller that gives up during the pause gets its own error back,
// not the 429 that caused the pause.
func TestThrottleRetryStopsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	transport := &throttleRetryTransport{
		base: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusTooManyRequests, Body: http.NoBody, Request: req}, nil
		}),
		pause: func(int) time.Duration {
			cancel()
			return time.Minute
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com", nil)
	require.NoError(t, err)
	req.Header.Set(clientRetriesHeader, "false")

	resp, err := transport.RoundTrip(req)
	assert.Nil(t, resp)
	assert.ErrorIs(t, err, context.Canceled)
}

// Synthetic: the time of a request runs out after a 429. The caller has to see
// the 429: it takes a timeout for a region without the service and skips it.
func TestThrottleRetryKeepsThrottlingOnTimeout(t *testing.T) {
	for name, pause := range map[string]time.Duration{
		"during the pause": time.Minute,
		"during the retry": 0,
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			client := &http.Client{
				Timeout: 50 * time.Millisecond,
				Transport: &throttleRetryTransport{
					base: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
						calls++
						if calls > 1 {
							<-req.Context().Done()
							return nil, req.Context().Err()
						}
						return &http.Response{
							StatusCode: http.StatusTooManyRequests,
							Body:       io.NopCloser(strings.NewReader("slow down")),
							Request:    req,
						}, nil
					}),
					pause: func(int) time.Duration { return pause },
				},
			}
			req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
			require.NoError(t, err)
			req.Header.Set(clientRetriesHeader, "false")

			resp, err := client.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, "slow down", string(body))
		})
	}
}

// Synthetic: a throttled File Storage listing, which the SDK sends once, goes
// through a real SDK client. It fails if the SDK renames the header that says
// so, or starts to retry the operation itself.
func TestThrottledListingIsRetried(t *testing.T) {
	client, err := testConnection(t).FileStorageClient(regionA)
	require.NoError(t, err)
	var requests int
	client.HTTPClient = &http.Client{Transport: &throttleRetryTransport{
		pause: func(int) time.Duration { return 0 },
		base: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			requests++
			status, body := http.StatusOK, "[]"
			if requests == 1 {
				status, body = http.StatusTooManyRequests, `{"code":"TooManyRequests","message":"slow down"}`
			}
			return &http.Response{
				StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
				Body: io.NopCloser(strings.NewReader(body)), Request: req,
			}, nil
		}),
	}}

	_, err = client.ListFileSystems(t.Context(), filestorage.ListFileSystemsRequest{
		CompartmentId: new(testTenancyOCID), AvailabilityDomain: new("AD-1"),
	})
	require.NoError(t, err)
	assert.Equal(t, 2, requests)
}

func TestClientsRetryThrottledReads(t *testing.T) {
	conn := testConnection(t)
	files, err := conn.FileStorageClient(regionA)
	require.NoError(t, err)
	domains, err := conn.IdentityDomainsClient("https://idcs-aaaa.identity.oraclecloud.com")
	require.NoError(t, err)
	kms, err := conn.KmsManagementClient("https://aaaa-management.kms.us-ashburn-1.oci.oraclecloud.com")
	require.NoError(t, err)

	for name, dispatcher := range map[string]common.HTTPRequestDispatcher{
		"regional": files.HTTPClient, "identity domains": domains.HTTPClient, "kms": kms.HTTPClient,
	} {
		httpClient, ok := dispatcher.(*http.Client)
		require.True(t, ok, name)
		assert.IsType(t, &throttleRetryTransport{}, httpClient.Transport, name)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestThrottlePause(t *testing.T) {
	var longest time.Duration
	for retry := range maxThrottleRetries {
		base := 500 * time.Millisecond << retry
		pause := throttlePause(retry)
		assert.GreaterOrEqual(t, pause, base)
		assert.Less(t, pause, 2*base)
		longest += 2 * base
	}
	// The SDK gives all attempts together 60 seconds.
	assert.LessOrEqual(t, longest, 15*time.Second)
}
