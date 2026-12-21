// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/googleapis/gax-go/v2"
	"github.com/rs/zerolog/log"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// quotaMaxRetries bounds how often a call rejected for quota is retried.
// Most GCP quotas are counted per minute, so the backoff grows to reach the
// next window, and the bound lets a project that is over quota for good still
// answer with the error.
const quotaMaxRetries = 5

func newQuotaBackoff() *gax.Backoff {
	return &gax.Backoff{Initial: 5 * time.Second, Max: 60 * time.Second, Multiplier: 2}
}

// quotaRetrySleep waits between retries; tests replace it.
var quotaRetrySleep = gax.Sleep

// quotaRetryUnaryInterceptor retries unary gRPC calls that fail with
// ResourceExhausted, which is how GCP reports an exceeded rate quota.
func quotaRetryUnaryInterceptor(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	backoff := newQuotaBackoff()
	for attempt := 0; ; attempt++ {
		err := invoker(ctx, method, req, reply, cc, opts...)
		if !isQuotaExhausted(err) || attempt >= quotaMaxRetries {
			return err
		}
		pause := backoff.Pause()
		log.Debug().Str("method", method).Int("attempt", attempt+1).Dur("pause", pause).
			Msg("gcp> quota exceeded, retrying")
		if sleepErr := quotaRetrySleep(ctx, pause); sleepErr != nil {
			return err
		}
	}
}

// isQuotaExhausted reports whether err is a ResourceExhausted rejection from
// the server. gRPC also reports a response over the client's message size
// limit as ResourceExhausted; retrying that cannot help.
func isQuotaExhausted(err error) bool {
	s, ok := status.FromError(err)
	if !ok || s.Code() != codes.ResourceExhausted {
		return false
	}
	return !strings.Contains(s.Message(), "larger than max")
}

// quotaRetryTransport retries REST calls answered with HTTP 429, the REST
// form of ResourceExhausted. A request whose body cannot be replayed is not
// retried.
type quotaRetryTransport struct {
	base http.RoundTripper
}

func newQuotaRetryTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &quotaRetryTransport{base: base}
}

func (t *quotaRetryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	backoff := newQuotaBackoff()
	for attempt := 0; ; attempt++ {
		resp, err := t.base.RoundTrip(req)
		if err != nil || resp.StatusCode != http.StatusTooManyRequests || attempt >= quotaMaxRetries {
			return resp, err
		}
		if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
			return resp, err
		}
		pause := backoff.Pause()
		log.Debug().Str("url", req.URL.Host+req.URL.Path).Int("attempt", attempt+1).Dur("pause", pause).
			Msg("gcp> quota exceeded, retrying")
		if sleepErr := quotaRetrySleep(req.Context(), pause); sleepErr != nil {
			return resp, err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		next := req.Clone(req.Context())
		if req.GetBody != nil {
			body, bodyErr := req.GetBody()
			if bodyErr != nil {
				return nil, bodyErr
			}
			next.Body = body
		}
		req = next
	}
}
