// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// noQuotaSleep records the pauses instead of sleeping.
func noQuotaSleep(t *testing.T) *[]time.Duration {
	t.Helper()
	var pauses []time.Duration
	orig := quotaRetrySleep
	quotaRetrySleep = func(ctx context.Context, d time.Duration) error {
		pauses = append(pauses, d)
		return ctx.Err()
	}
	t.Cleanup(func() { quotaRetrySleep = orig })
	return &pauses
}

func TestQuotaRetryUnaryInterceptor(t *testing.T) {
	quotaErr := status.Error(codes.ResourceExhausted, "Quota exceeded for quota metric 'Regional resource management (CRUD) requests'")

	invokerFailing := func(failures int, failErr error) (grpc.UnaryInvoker, *int) {
		calls := 0
		return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, opts ...grpc.CallOption) error {
			calls++
			if calls <= failures {
				return failErr
			}
			return nil
		}, &calls
	}

	t.Run("retries until the call succeeds", func(t *testing.T) {
		pauses := noQuotaSleep(t)
		invoker, calls := invokerFailing(2, quotaErr)
		err := quotaRetryUnaryInterceptor(context.Background(), "/m", nil, nil, nil, invoker)
		require.NoError(t, err)
		assert.Equal(t, 3, *calls)
		assert.Len(t, *pauses, 2)
	})

	t.Run("gives up after a bounded number of retries", func(t *testing.T) {
		pauses := noQuotaSleep(t)
		invoker, calls := invokerFailing(100, quotaErr)
		err := quotaRetryUnaryInterceptor(context.Background(), "/m", nil, nil, nil, invoker)
		assert.Equal(t, codes.ResourceExhausted, status.Code(err))
		assert.Equal(t, quotaMaxRetries+1, *calls)
		for _, p := range *pauses {
			assert.LessOrEqual(t, p, 60*time.Second)
		}
	})

	t.Run("does not retry other failures", func(t *testing.T) {
		noQuotaSleep(t)
		for _, failErr := range []error{
			status.Error(codes.PermissionDenied, "denied"),
			status.Error(codes.NotFound, "not found"),
			status.Error(codes.ResourceExhausted, "grpc: received message larger than max (5000000 vs. 4194304)"),
			errors.New("connection reset by peer"),
		} {
			invoker, calls := invokerFailing(1, failErr)
			err := quotaRetryUnaryInterceptor(context.Background(), "/m", nil, nil, nil, invoker)
			assert.Equal(t, failErr, err)
			assert.Equal(t, 1, *calls)
		}
	})

	t.Run("stops when the context is done", func(t *testing.T) {
		noQuotaSleep(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		invoker, calls := invokerFailing(100, quotaErr)
		err := quotaRetryUnaryInterceptor(ctx, "/m", nil, nil, nil, invoker)
		assert.Equal(t, codes.ResourceExhausted, status.Code(err))
		assert.Equal(t, 1, *calls)
	})
}

// sequenceRT answers with the given status codes in order, repeating the last
// one, and records the request bodies it received.
type sequenceRT struct {
	codes  []int
	bodies []string
}

func (s *sequenceRT) RoundTrip(req *http.Request) (*http.Response, error) {
	body := ""
	if req.Body != nil {
		b, _ := io.ReadAll(req.Body)
		body = string(b)
	}
	s.bodies = append(s.bodies, body)
	code := s.codes[0]
	if len(s.codes) > 1 {
		s.codes = s.codes[1:]
	}
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(""))}, nil
}

func TestQuotaRetryTransport(t *testing.T) {
	t.Run("retries 429 and replays the body", func(t *testing.T) {
		pauses := noQuotaSleep(t)
		base := &sequenceRT{codes: []int{http.StatusTooManyRequests, http.StatusTooManyRequests, http.StatusOK}}
		req, err := http.NewRequest(http.MethodPost, "https://aiplatform.googleapis.com/x", strings.NewReader(`{"a":1}`))
		require.NoError(t, err)
		resp, err := newQuotaRetryTransport(base).RoundTrip(req)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, []string{`{"a":1}`, `{"a":1}`, `{"a":1}`}, base.bodies)
		assert.Len(t, *pauses, 2)
	})

	t.Run("gives up after a bounded number of retries", func(t *testing.T) {
		noQuotaSleep(t)
		base := &sequenceRT{codes: []int{http.StatusTooManyRequests}}
		req, err := http.NewRequest(http.MethodGet, "https://aiplatform.googleapis.com/x", nil)
		require.NoError(t, err)
		resp, err := newQuotaRetryTransport(base).RoundTrip(req)
		require.NoError(t, err)
		assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
		assert.Len(t, base.bodies, quotaMaxRetries+1)
	})

	t.Run("does not retry other statuses", func(t *testing.T) {
		noQuotaSleep(t)
		for _, code := range []int{http.StatusOK, http.StatusForbidden, http.StatusInternalServerError} {
			base := &sequenceRT{codes: []int{code}}
			req, err := http.NewRequest(http.MethodGet, "https://aiplatform.googleapis.com/x", nil)
			require.NoError(t, err)
			resp, err := newQuotaRetryTransport(base).RoundTrip(req)
			require.NoError(t, err)
			assert.Equal(t, code, resp.StatusCode)
			assert.Len(t, base.bodies, 1)
		}
	})

	t.Run("does not retry a body it cannot replay", func(t *testing.T) {
		noQuotaSleep(t)
		base := &sequenceRT{codes: []int{http.StatusTooManyRequests, http.StatusOK}}
		req, err := http.NewRequest(http.MethodPost, "https://aiplatform.googleapis.com/x", io.NopCloser(strings.NewReader("x")))
		require.NoError(t, err)
		resp, err := newQuotaRetryTransport(base).RoundTrip(req)
		require.NoError(t, err)
		assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
		assert.Len(t, base.bodies, 1)
	})
}
