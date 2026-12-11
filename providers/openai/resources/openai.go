// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/openai/openai-go/v4"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/openai/connection"
)

func openaiConn(runtime *plugin.Runtime) *connection.OpenaiConnection {
	return runtime.Connection.(*connection.OpenaiConnection)
}

func unixToTime(ts int64) time.Time {
	if ts == 0 {
		return time.Time{}
	}
	return time.Unix(ts, 0)
}

// unixToNullableTime converts a Unix timestamp to a time pointer, returning nil
// for a zero timestamp. The OpenAI API surfaces absent times as 0; wrapping the
// result through llx.TimeDataPtr then emits null instead of a year-1 timestamp.
func unixToNullableTime(ts int64) *time.Time {
	if ts == 0 {
		return nil
	}
	t := unixToTime(ts)
	return &t
}

// emptyToNil maps an empty string to nil so an absent enum reaches MQL as null
// rather than as "". The OpenAI API omits these fields entirely when unset, and
// an empty string would read as a real value the project does not have.
func emptyToNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// stringArg reads a non-empty string init argument. It reports false when the
// argument is absent, null, of another type, or empty, which are the cases an
// init has to hand back to the runtime rather than turn into a lookup.
func stringArg(args map[string]*llx.RawData, name string) (string, bool) {
	raw, ok := args[name]
	if !ok || raw == nil || raw.Value == nil {
		return "", false
	}
	s, ok := raw.Value.(string)
	if !ok || s == "" {
		return "", false
	}
	return s, true
}

// dataPlaneClient returns the project-scoped client used for data-plane
// collections (models, files, vector stores, fine-tuning). It returns a
// descriptive error when the connection was built from an admin key (which
// cannot read data-plane resources), and (nil, nil) when no credentials exist.
func dataPlaneClient(conn *connection.OpenaiConnection, resource string) (*openai.Client, error) {
	if c := conn.Client(); c != nil {
		return c, nil
	}
	if conn.AdminClient() != nil {
		return nil, fmt.Errorf("%s requires a project API key (sk-proj-...); the configured admin key cannot read data-plane resources", resource)
	}
	return nil, nil
}

// adminPlaneClient returns the admin client used for organization collections
// (users, invites, audit logs, projects). It returns a descriptive error when
// the connection was built from a project key (which cannot read organization
// resources), and (nil, nil) when no credentials exist.
func adminPlaneClient(conn *connection.OpenaiConnection, resource string) (*openai.Client, error) {
	if c := conn.AdminClient(); c != nil {
		return c, nil
	}
	if conn.Client() != nil {
		return nil, fmt.Errorf("%s requires an admin API key (sk-admin-...); the configured project key cannot read organization resources", resource)
	}
	return nil, nil
}

func isAccessDenied(err error) bool {
	if err == nil {
		return false
	}
	if apiErr, ok := errors.AsType[*openai.Error](err); ok {
		return apiErr.StatusCode == 401 || apiErr.StatusCode == 403
	}
	return false
}

// classifyError gives a refused API call its ADR 046 kind: a 401 (the key is
// invalid or revoked) is Unauthenticated, a 403 (the key lacks the scope or
// role) is Forbidden, and a 429 (rate limited) is TooManyRequests, carrying
// the Retry-After delay when the response gives one in seconds. Anything else
// is returned unchanged, without a kind.
func classifyError(err error) error {
	if apiErr, ok := errors.AsType[*openai.Error](err); ok {
		switch apiErr.StatusCode {
		case http.StatusUnauthorized:
			return llx.Unauthenticated(err)
		case http.StatusForbidden:
			return llx.Forbidden(err)
		case http.StatusTooManyRequests:
			if d, ok := retryAfter(apiErr.Response); ok {
				return llx.TooManyRequests(err, llx.WithRetryAfter(d))
			}
			return llx.TooManyRequests(err)
		}
	}
	return err
}

// retryAfter reads a Retry-After header given in seconds.
func retryAfter(resp *http.Response) (time.Duration, bool) {
	if resp == nil {
		return 0, false
	}
	secs, err := strconv.Atoi(resp.Header.Get("Retry-After"))
	if err != nil || secs < 0 {
		return 0, false
	}
	return time.Duration(secs) * time.Second, true
}

func (r *mqlOpenai) id() (string, error) {
	return "openai", nil
}

func (r *mqlOpenai) organization() (string, error) {
	return openaiConn(r.MqlRuntime).Organization(), nil
}

func (r *mqlOpenai) projectId() (string, error) {
	return openaiConn(r.MqlRuntime).Project(), nil
}

func (r *mqlOpenai) apiKeyProject() (*mqlOpenaiProject, error) {
	projectID := openaiConn(r.MqlRuntime).Project()
	if projectID == "" {
		r.ApiKeyProject.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	p, err := resolveProject(r.MqlRuntime, projectID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		r.ApiKeyProject.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return p, nil
}
