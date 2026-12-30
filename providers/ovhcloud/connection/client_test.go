// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/sha1"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

type seenRequest struct {
	path, cursor, size, app, consumer, timestamp, signature string
}

// newSignedTestConn connects with application key authentication to a server
// that answers with handler, after serving /1.0/auth/time.
func newSignedTestConn(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) (*OvhcloudConnection, *httptest.Server, *[]seenRequest) {
	t.Helper()
	clearOVHEnv(t)
	var mu sync.Mutex
	seen := []seenRequest{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/1.0/auth/time" {
			fmt.Fprint(w, time.Now().Unix())
			return
		}
		mu.Lock()
		seen = append(seen, seenRequest{
			path: r.URL.Path, cursor: r.Header.Get("X-Pagination-Cursor"), size: r.Header.Get("X-Pagination-Size"),
			app: r.Header.Get("X-Ovh-Application"), consumer: r.Header.Get("X-Ovh-Consumer"),
			timestamp: r.Header.Get("X-Ovh-Timestamp"), signature: r.Header.Get("X-Ovh-Signature"),
		})
		mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Options: map[string]string{OptionEndpoint: srv.URL + "/1.0", OptionApplicationKey: "ak"},
		Credentials: []*vault.Credential{
			vault.NewPasswordCredential(CredApplicationSecret, "as"),
			vault.NewPasswordCredential(CredConsumerKey, "ck"),
		},
	}
	conn, err := NewOvhcloudConnection(1, &inventory.Asset{Connections: []*inventory.Config{conf}}, conf)
	require.NoError(t, err)
	return conn, srv, &seen
}

func TestGetSignsRequests(t *testing.T) {
	conn, srv, seen := newSignedTestConn(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"nichandle":"xx1111-ovh","email":"ops@example.com"}`)
	})
	acc, err := conn.Account()
	require.NoError(t, err)
	assert.Equal(t, "xx1111-ovh", acc.Nichandle)

	require.Len(t, *seen, 1)
	req := (*seen)[0]
	assert.Equal(t, "ak", req.app)
	assert.Equal(t, "ck", req.consumer)
	// The signature scheme documented for the OVHcloud API:
	// "$1$" + sha1(secret+consumer+method+url+body+timestamp).
	ts, err := strconv.ParseInt(req.timestamp, 10, 64)
	require.NoError(t, err)
	want := fmt.Sprintf("$1$%x", sha1.Sum([]byte(fmt.Sprintf("as+ck+GET+%s/1.0/me++%d", srv.URL, ts))))
	assert.Equal(t, want, req.signature)
}

func TestGetV2ListFollowsCursor(t *testing.T) {
	// Synthetic: v2 list pagination through X-Pagination-Cursor-Next
	// (https://eu.api.ovh.com/v2/iam.json, getAllIamPolicies); no target showed this.
	conn, srv, seen := newSignedTestConn(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Pagination-Cursor") {
		case "":
			w.Header().Set("X-Pagination-Cursor-Next", "c2")
			fmt.Fprint(w, `[{"id":"a"},{"id":"b"}]`)
		case "c2":
			w.Header().Set("X-Pagination-Cursor-Next", "c3")
			fmt.Fprint(w, `[{"id":"c"}]`)
		case "c3":
			fmt.Fprint(w, `[]`)
		}
	})
	_ = srv
	type rec struct {
		ID string `json:"id"`
	}
	items, err := GetV2List[rec](context.Background(), conn, "/v2/iam/policy")
	require.NoError(t, err)
	assert.Equal(t, []rec{{"a"}, {"b"}, {"c"}}, items)
	require.Len(t, *seen, 3)
	assert.Equal(t, "/v2/iam/policy", (*seen)[0].path, "v2 routes drop the /1.0 prefix")
	assert.Equal(t, "100", (*seen)[0].size)
	assert.Equal(t, "c3", (*seen)[2].cursor)
}

func TestGetV2ListStuckCursor(t *testing.T) {
	// Synthetic: a server repeating the same cursor must not loop forever.
	conn, _, seen := newSignedTestConn(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Pagination-Cursor-Next", "same")
		fmt.Fprint(w, `[{"id":"a"}]`)
	})
	type rec struct {
		ID string `json:"id"`
	}
	_, err := GetV2List[rec](context.Background(), conn, "/v2/iam/policy")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not advance")
	assert.Len(t, *seen, 2)
}

func TestGetV2ListRefusal(t *testing.T) {
	conn, _, _ := newSignedTestConn(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)
	})
	type rec struct{}
	_, err := GetV2List[rec](context.Background(), conn, "/v2/iam/policy")
	require.Error(t, err)
	assert.Equal(t, 403, StatusCode(err))
}

func TestNewClientRejectsMixedOrPartialCredentials(t *testing.T) {
	clearOVHEnv(t)
	_, err := NewClient(Credentials{Endpoint: "ovh-eu", ApplicationKey: "ak"})
	require.Error(t, err)
	_, err = NewClient(Credentials{Endpoint: "ovh-eu", ApplicationKey: "ak", ApplicationSecret: "as", ConsumerKey: "ck", ClientID: "id", ClientSecret: "s"})
	require.Error(t, err)
	_, err = NewClient(Credentials{Endpoint: "nowhere", ApplicationKey: "ak", ApplicationSecret: "as", ConsumerKey: "ck"})
	require.Error(t, err)
}

func TestNewClientOAuth2(t *testing.T) {
	clearOVHEnv(t)
	c, err := NewClient(Credentials{Endpoint: "ovh-eu", ClientID: "id", ClientSecret: "secret"})
	require.NoError(t, err)
	assert.Equal(t, "https://api.eu.ovhcloud.com/1.0", c.Endpoint())
	assert.Equal(t, "id", c.ClientID)
}

func TestNewClientAccessTokenSendsBearer(t *testing.T) {
	// Synthetic: an httptest server stands in for the API; no target showed this.
	clearOVHEnv(t)
	var auth, app, signature string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		app = r.Header.Get("X-Ovh-Application")
		signature = r.Header.Get("X-Ovh-Signature")
		fmt.Fprint(w, `{"nichandle":"xx1111-ovh"}`)
	}))
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Options:     map[string]string{OptionEndpoint: srv.URL + "/1.0"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential(CredAccessToken, "token-123")},
	}
	conn, err := NewOvhcloudConnection(1, &inventory.Asset{Connections: []*inventory.Config{conf}}, conf)
	require.NoError(t, err)
	acc, err := conn.Account()
	require.NoError(t, err)
	assert.Equal(t, "xx1111-ovh", acc.Nichandle)
	assert.Equal(t, "Bearer token-123", auth)
	assert.Empty(t, app, "an access token request is not signed")
	assert.Empty(t, signature)
}

// noSleep records the waits send asks for instead of sleeping.
func noSleep(t *testing.T) *[]time.Duration {
	t.Helper()
	waits := []time.Duration{}
	orig := sleep
	sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	t.Cleanup(func() { sleep = orig })
	return &waits
}

func TestSendRetriesTooManyRequests(t *testing.T) {
	// Synthetic: 429 with Retry-After, then 200; no target showed this.
	waits := noSleep(t)
	calls := 0
	conn, _, seen := newSignedTestConn(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, `{"nichandle":"xx1111-ovh"}`)
	})
	acc, err := conn.Account()
	require.NoError(t, err)
	assert.Equal(t, "xx1111-ovh", acc.Nichandle)
	assert.Len(t, *seen, 2)
	assert.Equal(t, []time.Duration{3 * time.Second}, *waits, "Retry-After is honoured")
}

func TestSendRetriesUnavailableTwice(t *testing.T) {
	// Synthetic: 503 then 200, and 503 forever; no target showed this.
	waits := noSleep(t)
	calls := 0
	conn, _, _ := newSignedTestConn(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path == "/1.0/flaky" && calls == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/1.0/down" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, `{}`)
	})
	var out map[string]any
	require.NoError(t, conn.Get(context.Background(), "/flaky", &out))
	assert.Equal(t, []time.Duration{time.Second}, *waits)

	*waits = (*waits)[:0]
	calls = 0
	err := conn.Get(context.Background(), "/down", &out)
	require.Error(t, err)
	assert.Equal(t, http.StatusBadGateway, StatusCode(err))
	assert.Equal(t, 3, calls, "one try plus two retries")
	assert.Equal(t, []time.Duration{time.Second, 2 * time.Second}, *waits)
}

func TestSendGivesUpAfterWaitCap(t *testing.T) {
	// Synthetic: a server that keeps answering 429; no target showed this.
	waits := noSleep(t)
	calls := 0
	conn, _, _ := newSignedTestConn(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Retry-After", "25")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	var out map[string]any
	err := conn.Get(context.Background(), "/me", &out)
	require.Error(t, err)
	assert.Equal(t, http.StatusTooManyRequests, StatusCode(err))
	assert.Equal(t, 3, calls, "25s + 25s fit in 60s, a third wait does not")
	assert.Equal(t, []time.Duration{25 * time.Second, 25 * time.Second}, *waits)
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	assert.Equal(t, 7*time.Second, retryAfter("7", now))
	assert.Equal(t, 10*time.Second, retryAfter(now.Add(10*time.Second).Format(http.TimeFormat), now))
	assert.Equal(t, time.Duration(0), retryAfter("", now))
	assert.Equal(t, time.Duration(0), retryAfter("soon", now))
	assert.Equal(t, time.Duration(0), retryAfter("-1", now))
}

func TestMeDoesNotRememberTransientFailure(t *testing.T) {
	// Synthetic: /me fails with 500 once, then answers; no target showed this.
	noSleep(t)
	fail := true
	conn, _, _ := newSignedTestConn(t, func(w http.ResponseWriter, r *http.Request) {
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, `{"nichandle":"xx1111-ovh"}`)
	})
	_, err := conn.Me()
	require.Error(t, err)
	fail = false
	raw, err := conn.Me()
	require.NoError(t, err, "a 500 is not remembered")
	assert.Contains(t, string(raw), "xx1111-ovh")
}

func TestMeRemembersRefusal(t *testing.T) {
	// Synthetic: a 403 is an answer and is not asked again.
	calls := 0
	conn, _, _ := newSignedTestConn(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"message":"denied"}`)
	})
	_, err := conn.Me()
	require.Error(t, err)
	_, err = conn.Me()
	require.Error(t, err)
	assert.Equal(t, 1, calls)
}
