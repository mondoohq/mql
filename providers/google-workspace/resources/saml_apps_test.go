// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"golang.org/x/oauth2"
	reports "google.golang.org/api/admin/reports/v1"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

var samlTestNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func newTestReportsService(t *testing.T, handler http.HandlerFunc) *reports.Service {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	svc, err := reports.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/"),
		option.WithoutAuthentication(),
		option.WithHTTPClient(srv.Client()))
	require.NoError(t, err)
	return svc
}

// samlActivityJSON is one activity in the documented shape of activities.list,
// with the documented parameters of the SAML events.
func samlActivityJSON(at, profileID, email, event, app string) string {
	return fmt.Sprintf(`{
  "kind": "admin#reports#activity",
  "id": {"time": %q, "uniqueQualifier": "1", "applicationName": "saml", "customerId": "C012345"},
  "actor": {"callerType": "USER", "email": %q, "profileId": %q},
  "ipAddress": "192.0.2.1",
  "events": [{"type": "login", "name": %q, "parameters": [
    {"name": "orgunit_path", "value": "/"},
    {"name": "initiated_by", "value": "sp"},
    {"name": "application_name", "value": %q},
    {"name": "saml_status_code", "value": "SUCCESS_URI"}
  ]}]
}`, at, email, profileID, event, app)
}

// Synthetic: two pages built from Google's documented response shape and
// parameter names; no target showed this.
func TestFetchSamlAppUsage(t *testing.T) {
	var calls int
	svc := newTestReportsService(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		q := r.URL.Query()
		assert.Equal(t, "/admin/reports/v1/activity/users/all/applications/saml", r.URL.Path)
		assert.Equal(t, "C012345", q.Get("customerId"))
		assert.Equal(t, "login_success", q.Get("eventName"))
		assert.Equal(t, "2026-11-20T12:00:00Z", q.Get("startTime"))
		assert.Equal(t, "2026-12-20T12:00:00Z", q.Get("endTime"))
		assert.Equal(t, "1000", q.Get("maxResults"))
		assert.NotContains(t, q.Get("fields"), "ipAddress")
		w.Header().Set("Content-Type", "application/json")
		switch q.Get("pageToken") {
		case "":
			fmt.Fprintf(w, `{"kind": "admin#reports#activities", "items": [%s,%s,%s], "nextPageToken": "p2"}`,
				samlActivityJSON("2026-12-19T10:00:00.000Z", "1", "a@example.com", "login_success", "Wiki"),
				samlActivityJSON("2026-12-18T10:00:00.000Z", "2", "b@example.com", "login_success", "Wiki"),
				samlActivityJSON("2026-12-17T10:00:00.000Z", "2", "b@example.com", "login_success", "Payroll"))
		case "p2":
			fmt.Fprintf(w, `{"kind": "admin#reports#activities", "items": [%s,%s]}`,
				samlActivityJSON("2026-12-10T10:00:00.000Z", "1", "a@example.com", "login_success", "Wiki"),
				samlActivityJSON("2026-12-19T11:30:00.500Z", "3", "c@example.com", "login_success", "Payroll"))
		default:
			t.Errorf("unexpected page token %q", q.Get("pageToken"))
		}
	})

	usage, err := fetchSamlAppUsage(svc, "C012345", samlTestNow)
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
	assert.False(t, usage.truncated)
	require.Len(t, usage.apps, 2)

	wiki := usage.apps["Wiki"]
	require.NotNil(t, wiki)
	assert.Equal(t, int64(3), wiki.logins)
	assert.Len(t, wiki.people, 2)
	assert.Equal(t, time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC), wiki.lastLogin.UTC())

	payroll := usage.apps["Payroll"]
	require.NotNil(t, payroll)
	assert.Equal(t, int64(2), payroll.logins)
	assert.Len(t, payroll.people, 2)
	assert.Equal(t, time.Date(2026, 12, 19, 11, 30, 0, 500_000_000, time.UTC), payroll.lastLogin.UTC())
}

// Synthetic: a log without sign-ins has no `items`; no target showed this.
func TestFetchSamlAppUsageEmpty(t *testing.T) {
	svc := newTestReportsService(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"kind": "admin#reports#activities"}`)
	})
	usage, err := fetchSamlAppUsage(svc, "C012345", samlTestNow)
	require.NoError(t, err)
	assert.Empty(t, usage.apps)
	assert.False(t, usage.truncated)
}

// Synthetic: walks that end before the log does; no target showed this.
func TestFetchSamlAppUsageTruncated(t *testing.T) {
	page := func(token, item string) string {
		return fmt.Sprintf(`{"items": [%s], "nextPageToken": %q}`, item, token)
	}
	item := samlActivityJSON("2026-12-19T10:00:00.000Z", "1", "a@example.com", "login_success", "Wiki")

	// serve answers call n with a page naming next(n), and fails the test when
	// the walk goes on past maxCalls.
	serve := func(t *testing.T, calls *int, maxCalls int, item string, next func(int) string) *reports.Service {
		return newTestReportsService(t, func(w http.ResponseWriter, r *http.Request) {
			*calls++
			w.Header().Set("Content-Type", "application/json")
			if *calls > maxCalls {
				t.Errorf("walk did not stop after %d calls", maxCalls)
				fmt.Fprint(w, `{}`)
				return
			}
			fmt.Fprint(w, page(next(*calls), item))
		})
	}

	t.Run("repeated page token", func(t *testing.T) {
		var calls int
		svc := serve(t, &calls, 2, item, func(int) string { return "same" })
		usage, err := fetchSamlAppUsage(svc, "C012345", samlTestNow)
		require.NoError(t, err)
		assert.Equal(t, 2, calls)
		assert.True(t, usage.truncated)
	})

	t.Run("page cap", func(t *testing.T) {
		var calls int
		svc := serve(t, &calls, 200, item, strconv.Itoa)
		usage, err := fetchSamlAppUsage(svc, "C012345", samlTestNow)
		require.NoError(t, err)
		assert.Equal(t, 200, calls)
		assert.True(t, usage.truncated)
		assert.Equal(t, int64(200), usage.apps["Wiki"].logins)
		assert.Len(t, usage.apps["Wiki"].people, 1)
	})

	t.Run("no application to report it on", func(t *testing.T) {
		var calls int
		svc := serve(t, &calls, 2, "", func(int) string { return "same" })
		_, err := fetchSamlAppUsage(svc, "C012345", samlTestNow)
		require.Error(t, err)
	})
}

// Synthetic: a refusal on a later page fails the walk instead of returning the
// counts so far; no target showed this.
func TestFetchSamlAppUsageRefused(t *testing.T) {
	svc := newTestReportsService(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("pageToken") == "" {
			fmt.Fprintf(w, `{"items": [%s], "nextPageToken": "p2"}`,
				samlActivityJSON("2026-12-19T10:00:00.000Z", "1", "a@example.com", "login_success", "Wiki"))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error": {"code": 403, "message": "Quota exceeded", "errors": [{"reason": "rateLimitExceeded"}]}}`)
	})
	_, err := fetchSamlAppUsage(svc, "C012345", samlTestNow)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(classifyAuditError(err)))
}

func samlTestActivity(actor *reports.ActivityActor, event, app string) *reports.Activity {
	return &reports.Activity{
		Actor: actor,
		Id:    &reports.ActivityId{Time: "2026-12-19T10:00:00Z"},
		Events: []*reports.ActivityEvents{{
			Name:       event,
			Parameters: []*reports.ActivityEventsParameters{{Name: "application_name", Value: app}},
		}},
	}
}

func TestSamlUsageAdd(t *testing.T) {
	alice := &reports.ActivityActor{ProfileId: "1", Email: "a@example.com"}

	// Synthetic: only successful sign-ins count; no target showed this.
	t.Run("failed sign-in", func(t *testing.T) {
		u := &samlUsage{apps: map[string]*samlAppUsage{}}
		u.add([]*reports.Activity{samlTestActivity(alice, "login_failure", "Wiki")})
		assert.Empty(t, u.apps)
		assert.Zero(t, u.unnamed)
	})

	// Synthetic: a sign-in without an application name makes no app; no target
	// showed this.
	t.Run("no application name", func(t *testing.T) {
		u := &samlUsage{apps: map[string]*samlAppUsage{}}
		noParams := samlTestActivity(alice, "login_success", "")
		noParams.Events[0].Parameters = nil
		u.add([]*reports.Activity{samlTestActivity(alice, "login_success", ""), noParams})
		assert.Empty(t, u.apps)
		assert.Equal(t, int64(2), u.unnamed)
	})

	// Synthetic: absent actor, id and nil entries; no target showed this.
	t.Run("absent parts", func(t *testing.T) {
		u := &samlUsage{apps: map[string]*samlAppUsage{}}
		bare := samlTestActivity(nil, "login_success", "Wiki")
		bare.Id = nil
		bare.Events = append(bare.Events, nil)
		u.add([]*reports.Activity{nil, bare})
		require.Contains(t, u.apps, "Wiki")
		assert.Equal(t, int64(1), u.apps["Wiki"].logins)
		assert.Empty(t, u.apps["Wiki"].people)
		assert.Nil(t, u.apps["Wiki"].lastLogin)
	})
}

// Synthetic: actor shapes the API reference describes; no target showed this.
func TestSamlPersonKey(t *testing.T) {
	key := func(id, email string) string {
		return samlPersonKey(&reports.ActivityActor{ProfileId: id, Email: email})
	}
	assert.Equal(t, key("1", "old@example.com"), key("1", "new@example.com"), "an address change keeps the person")
	assert.NotEqual(t, key("1", ""), key("2", ""))
	assert.NotEqual(t, key("105250506097979753968", "a@example.com"), key("105250506097979753968", "b@example.com"), "the placeholder ID is no person")
	assert.Equal(t, key("", "A@example.com"), key("", "a@example.com"))
	assert.Empty(t, key("105250506097979753968", ""))
	assert.Empty(t, samlPersonKey(nil))
}

// Synthetic: counts become fields; no target showed this.
func TestSamlAppArgs(t *testing.T) {
	at := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	args := samlAppArgs("Wiki", &samlAppUsage{
		people:    map[string]struct{}{"id/1": {}, "id/2": {}},
		logins:    5,
		lastLogin: &at,
	}, true)
	assert.Equal(t, "googleworkspace.samlApp/Wiki", args["__id"].Value)
	assert.Equal(t, "Wiki", args["name"].Value)
	assert.Equal(t, int64(2), args["userCount"].Value)
	assert.Equal(t, int64(5), args["loginCount"].Value)
	assert.Equal(t, &at, args["lastLoginAt"].Value)
	assert.Equal(t, true, args["truncated"].Value)

	assert.Nil(t, samlAppArgs("Wiki", &samlAppUsage{}, false)["lastLoginAt"].Value)
}

func TestClassifyAuditError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want llx.ErrorKind
	}{
		// Synthetic: account without the Reports privilege, message as publicly reported; no target showed this.
		{"401 not authorized to read", &googleapi.Error{Code: 401, Message: "Access denied. You are not authorized to read activity records."}, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		// Synthetic: rejected credential; no target showed this.
		{"401 invalid credentials", &googleapi.Error{Code: 401, Message: "Invalid Credentials"}, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		// Synthetic: missing scope; no target showed this.
		{"403 insufficient scope", &googleapi.Error{Code: 403, Errors: []googleapi.ErrorItem{{Reason: "insufficientPermissions"}}}, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		// Synthetic: Admin SDK not enabled; no target showed this.
		{"403 api disabled", &googleapi.Error{Code: 403, Errors: []googleapi.ErrorItem{{Reason: "accessNotConfigured"}}}, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE},
		// Synthetic: quota as a 403; no target showed this.
		{"403 quota", &googleapi.Error{Code: 403, Errors: []googleapi.ErrorItem{{Reason: "userRateLimitExceeded"}}}, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS},
		// Synthetic: quota as a 429; no target showed this.
		{"429", &googleapi.Error{Code: 429}, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS},
		// Synthetic: backend error; no target showed this.
		{"503", &googleapi.Error{Code: 503}, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		// Synthetic: delegation lacks the scope, wrapped by the HTTP client; no target showed this.
		{"unauthorized_client", fmt.Errorf("Get: %w", &oauth2.RetrieveError{ErrorCode: "unauthorized_client"}), llx.ErrorKind_ERROR_KIND_FORBIDDEN},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyAuditError(tc.err)
			assert.Equal(t, tc.want, llx.KindOf(got))
			assert.ErrorIs(t, got, tc.err)
		})
	}

	// Synthetic: errors that are not refusals stay unclassified; no target showed this.
	for _, err := range []error{
		&googleapi.Error{Code: 400, Message: "Invalid Value"},
		&oauth2.RetrieveError{ErrorCode: "invalid_grant"},
		errors.New("unexpected EOF"),
	} {
		assert.Equal(t, err, classifyAuditError(err))
	}
	assert.NoError(t, classifyAuditError(nil))
}
