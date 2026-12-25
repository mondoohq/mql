// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"time"

	"github.com/rs/zerolog/log"
)

// maxThrottleRetries bounds how often a throttled request is sent again. All
// attempts share the 60 seconds that the SDK gives one request, and the pauses
// take at most 15 of them.
const maxThrottleRetries = 4

// clientRetriesHeader is set by the SDK on every request, to "false" when the
// operation has no retry policy.
const clientRetriesHeader = "opc-client-retries"

// throttleRetryTransport repeats a read that OCI answered with 429, for the
// operations the SDK does not retry itself. The SDK retries most operations of
// some services and none of others (Compute, File Storage, Load Balancer, Cloud
// Guard, KMS and Database all have some it does not). There a single 429 among
// the requests of a compartment fan-out failed the whole field.
type throttleRetryTransport struct {
	base http.RoundTripper
	// pause returns how long to wait before the given retry, counted from 0.
	pause func(retry int) time.Duration
}

func (t *throttleRetryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if req.Method != http.MethodGet || req.Header.Get(clientRetriesHeader) != "false" {
		return resp, err
	}
	for retry := 0; retry < maxThrottleRetries; retry++ {
		if err != nil || resp.StatusCode != http.StatusTooManyRequests {
			break
		}
		pause := t.pause(retry)
		log.Debug().Str("url", req.URL.Host+req.URL.Path).Dur("pause", pause).
			Msg("oci request throttled, retrying")
		// Read to the end, so that the connection can be used again, and keep the
		// body in case this answer is the one to return.
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		resp.Body = io.NopCloser(bytes.NewReader(body))
		throttled := resp

		timer := time.NewTimer(pause)
		select {
		case <-req.Context().Done():
			timer.Stop()
			resp, err = nil, req.Context().Err()
		case <-timer.C:
			resp, err = t.base.RoundTrip(req.Clone(req.Context()))
		}
		// The service answered, so it exists in this region. A timeout from here
		// would read as a region without it, which is skipped without an error.
		if err != nil && !errors.Is(req.Context().Err(), context.Canceled) {
			log.Debug().Err(err).Msg("oci retry failed, returning the throttled answer")
			return throttled, nil
		}
	}
	return resp, err
}

// throttlePause doubles from half a second, plus up to as much again so that
// the requests of one fan-out do not come back all at once.
func throttlePause(retry int) time.Duration {
	base := 500 * time.Millisecond << retry
	return base + rand.N(base)
}

// retryThrottled makes an SDK client repeat throttled reads. client is a
// pointer to a service client. It wraps the transport the client has, so it
// comes after useSharedTransport.
//
// The AI clients do not need it: failFastOnUnreachableRegion gives every one of
// their operations an SDK retry policy.
func retryThrottled(client any) {
	base := baseClientOf(client)
	if base == nil {
		return
	}
	httpClient, ok := base.HTTPClient.(*http.Client)
	if !ok {
		return
	}
	clone := *httpClient
	clone.Transport = &throttleRetryTransport{base: httpClient.Transport, pause: throttlePause}
	base.HTTPClient = &clone
}
