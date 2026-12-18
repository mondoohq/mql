// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func testConn(baseURL string) *TwilioConnection {
	return &TwilioConnection{
		accountSid: "ACXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
		username:   "SKXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
		password:   "secret",
		baseURL:    baseURL,
		client:     &http.Client{Timeout: 5 * time.Second},
	}
}

type sidRecord struct {
	Sid string `json:"sid"`
}

func TestListFollowsV2010NextPageURI(t *testing.T) {
	// Synthetic: from https://www.twilio.com/docs/usage/twilios-response#pagination
	// (2010-04-01 lists carry a relative next_page_uri at the top level).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		assert.True(t, ok)
		assert.Equal(t, "SKXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX", user)
		assert.Equal(t, "secret", pass)
		switch r.URL.Query().Get("Page") {
		case "":
			assert.Equal(t, "1000", r.URL.Query().Get("PageSize"))
			_, _ = w.Write([]byte(`{"keys":[{"sid":"SK1"},{"sid":"SK2"}],"page":0,
				"next_page_uri":"/2010-04-01/Accounts/AC1/Keys.json?PageSize=1000&Page=1&PageToken=PASK2"}`))
		case "1":
			assert.Equal(t, "PASK2", r.URL.Query().Get("PageToken"))
			_, _ = w.Write([]byte(`{"keys":[{"sid":"SK3"}],"page":1,"next_page_uri":null}`))
		default:
			t.Errorf("unexpected page %q", r.URL.Query().Get("Page"))
		}
	}))
	defer srv.Close()

	keys, err := List[sidRecord](context.Background(), testConn(srv.URL), HostAPI, "/2010-04-01/Accounts/AC1/Keys.json", "keys")
	require.NoError(t, err)
	assert.Equal(t, []sidRecord{{"SK1"}, {"SK2"}, {"SK3"}}, keys)
}

func TestListFollowsMetaNextPageURLOnTheSameHost(t *testing.T) {
	// Synthetic: from https://www.twilio.com/docs/usage/twilios-response#pagination
	// (product APIs carry an absolute meta.next_page_url). The walk must stay
	// on the host it started on, not jump to the URL's host.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("Page") {
		case "":
			_, _ = w.Write([]byte(`{"services":[{"sid":"MG1"}],"meta":{"page":0,"key":"services",
				"next_page_url":"https://messaging.twilio.com/v1/Services?PageSize=1000&Page=1&PageToken=PAMG1"}}`))
		case "1":
			_, _ = w.Write([]byte(`{"services":[{"sid":"MG2"}],"meta":{"page":1,"key":"services","next_page_url":null}}`))
		}
	}))
	defer srv.Close()

	services, err := List[sidRecord](context.Background(), testConn(srv.URL), HostMessaging, "/v1/Services", "services")
	require.NoError(t, err)
	assert.Equal(t, []sidRecord{{"MG1"}, {"MG2"}}, services)
}

func TestListStopsOnARepeatedPage(t *testing.T) {
	// Synthetic: a server that keeps returning the same next page; no target showed this.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[{"sid":"SK1"}],"next_page_uri":"/2010-04-01/Accounts/AC1/Keys.json?Page=1"}`))
	}))
	defer srv.Close()

	_, err := List[sidRecord](context.Background(), testConn(srv.URL), HostAPI, "/2010-04-01/Accounts/AC1/Keys.json", "keys")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already returned")
}

func TestListWithoutTheKeyIsEmpty(t *testing.T) {
	// Synthetic: an empty list; no target showed this.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"next_page_url":null}}`))
	}))
	defer srv.Close()

	items, err := List[sidRecord](context.Background(), testConn(srv.URL), HostVerify, "/v2/Services", "services")
	require.NoError(t, err)
	assert.NotNil(t, items)
	assert.Empty(t, items)
}

func TestClassifyRefusals(t *testing.T) {
	// Synthetic: from https://www.twilio.com/docs/usage/twilios-response#response-formats-exceptions
	tests := []struct {
		status     int
		body       string
		retryAfter string
		want       error
	}{
		{http.StatusUnauthorized, `{"code":20003,"message":"Authenticate","status":401}`, "", llx.ErrUnauthenticated},
		{http.StatusForbidden, `{"code":20003,"message":"Permission Denied","status":403}`, "", llx.ErrForbidden},
		{http.StatusTooManyRequests, `{"code":20429,"message":"Too Many Requests","status":429}`, "3", llx.ErrTooManyRequests},
		{http.StatusServiceUnavailable, `{"code":20503,"message":"Service unavailable","status":503}`, "", llx.ErrTargetUnavailable},
	}
	for _, tt := range tests {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tt.retryAfter != "" {
				w.Header().Set("Retry-After", tt.retryAfter)
			}
			w.WriteHeader(tt.status)
			_, _ = w.Write([]byte(tt.body))
		}))
		var out map[string]any
		err := testConn(srv.URL).Get(context.Background(), HostAPI, "/2010-04-01/Accounts/AC1.json", &out)
		srv.Close()
		require.Error(t, err)

		var apiErr *APIError
		require.True(t, errors.As(err, &apiErr))
		assert.Equal(t, tt.status, apiErr.StatusCode)
		assert.NotZero(t, apiErr.Code)

		classified := Classify(err)
		assert.True(t, errors.Is(classified, tt.want), "status %d: got %v", tt.status, classified)
		if tt.retryAfter != "" {
			assert.Equal(t, 3*time.Second, apiErr.RetryAfter)
		}
	}
}

func TestClassifyLeavesNotFoundAndOtherErrorsUnclassified(t *testing.T) {
	// Synthetic: a 404 means the resource does not exist, not a refusal.
	notFound := &APIError{StatusCode: http.StatusNotFound, Code: 20404}
	assert.True(t, IsNotFound(notFound))
	assert.Same(t, error(notFound), Classify(notFound))
	assert.False(t, errors.Is(Classify(notFound), llx.ErrForbidden))

	plain := errors.New("connection reset")
	assert.False(t, IsNotFound(plain))
	assert.False(t, errors.Is(Classify(plain), llx.ErrForbidden))
}

func TestAllowedURL(t *testing.T) {
	// Synthetic: hosts the connection must and must not send credentials to.
	c := testConn("")
	assert.True(t, c.allowedURL("https://api.twilio.com/2010-04-01/Accounts.json"))
	assert.True(t, c.allowedURL("https://messaging.twilio.com/v1/Services?PageSize=1000"))
	assert.False(t, c.allowedURL("http://api.twilio.com/2010-04-01/Accounts.json"), "plain HTTP")
	assert.False(t, c.allowedURL("https://api.twilio.com.evil.example/x"))
	assert.False(t, c.allowedURL("https://api.twilio.com@evil.example/x"))
	assert.False(t, c.allowedURL("https://eviltwilio.com/x"))
	assert.False(t, c.allowedURL("https://api.twilio.com:8443/x"))
	assert.False(t, c.allowedURL("https://169.254.169.254/latest/meta-data"))

	test := testConn("http://127.0.0.1:1234")
	assert.True(t, test.allowedURL("http://127.0.0.1:1234/v1/Services"))
	assert.False(t, test.allowedURL("http://127.0.0.1:9999/v1/Services"))
	assert.False(t, test.allowedURL("https://api.twilio.com/v1/Services"))
}

func TestListRejectsANextPageURIThatChangesTheHost(t *testing.T) {
	// Synthetic: a next_page_uri without a leading slash; no target showed this.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[{"sid":"SK1"}],"next_page_uri":"@evil.example/2010-04-01/Accounts/AC1/Keys.json"}`))
	}))
	defer srv.Close()

	_, err := List[sidRecord](context.Background(), testConn(srv.URL), HostAPI, "/2010-04-01/Accounts/AC1/Keys.json", "keys")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected next_page_uri")
}

// Measured: GET https://api.twilio.com/2010-04-01/Accounts/<sid>/Keys.json
// with an invalid username, 2026-12-18: HTTP 401, code 20003. Twilio uses the
// same status and code when a Standard API key reads /Keys, which the
// documentation describes and no target here showed.
const measured401 = `{"code":20003,"message":"Authentication Error - invalid username","more_info":"https://www.twilio.com/docs/errors/20003","status":401}`

// Synthetic: a credential that reads phone numbers but gets 401 on /Keys, as
// a Standard API key does. The 401 is a refusal of a valid credential.
func TestConnClassify401WithWorkingCredentialsIsForbidden(t *testing.T) {
	var probes int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/2010-04-01/Accounts/ACXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX/IncomingPhoneNumbers.json" {
			probes++
			assert.Equal(t, "1", r.URL.Query().Get("PageSize"))
			_, _ = w.Write([]byte(`{"incoming_phone_numbers":[],"next_page_uri":null}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(measured401))
	}))
	defer srv.Close()
	conn := testConn(srv.URL)

	var out map[string]any
	err := conn.Get(context.Background(), HostAPI, conn.AccountPath("/Keys.json"), &out)
	require.Error(t, err)
	classified := conn.Classify(err)
	assert.True(t, errors.Is(classified, llx.ErrForbidden), "got %v", classified)
	assert.False(t, errors.Is(classified, llx.ErrUnauthenticated))

	// The probe runs once per connection.
	assert.True(t, errors.Is(conn.Classify(err), llx.ErrForbidden))
	assert.Equal(t, 1, probes)
}

// Synthetic: credentials Twilio rejects everywhere stay Unauthenticated.
func TestConnClassify401WithBadCredentialsIsUnauthenticated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(measured401))
	}))
	defer srv.Close()
	conn := testConn(srv.URL)

	var out map[string]any
	err := conn.Get(context.Background(), HostAPI, conn.AccountPath("/Keys.json"), &out)
	require.Error(t, err)
	classified := conn.Classify(err)
	assert.True(t, errors.Is(classified, llx.ErrUnauthenticated), "got %v", classified)
	assert.False(t, errors.Is(classified, llx.ErrForbidden))
}

// Synthetic: after any successful call, a 401 is Forbidden without a probe.
func TestConnClassify401AfterASuccessSkipsTheProbe(t *testing.T) {
	var probes int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/Services":
			_, _ = w.Write([]byte(`{"services":[],"meta":{"next_page_url":null}}`))
		case "/2010-04-01/Accounts/ACXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX/IncomingPhoneNumbers.json":
			probes++
			_, _ = w.Write([]byte(`{"incoming_phone_numbers":[]}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(measured401))
		}
	}))
	defer srv.Close()
	conn := testConn(srv.URL)

	_, err := List[sidRecord](context.Background(), conn, HostMessaging, "/v1/Services", "services")
	require.NoError(t, err)
	var out map[string]any
	err = conn.Get(context.Background(), HostAPI, "/2010-04-01/Accounts.json", &out)
	require.Error(t, err)
	assert.True(t, errors.Is(conn.Classify(err), llx.ErrForbidden))
	assert.Equal(t, 0, probes)
}

func TestReadBodyRejectsAnOversizedBody(t *testing.T) {
	// Synthetic: a body one byte over the bound; no target showed this.
	_, err := readBody(strings.NewReader(strings.Repeat("x", maxBodyBytes+1)))
	require.Error(t, err)

	body, err := readBody(strings.NewReader(`{"sid":"AC1"}`))
	require.NoError(t, err)
	assert.Equal(t, `{"sid":"AC1"}`, string(body))
}
