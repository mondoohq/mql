// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/deploymenttheory/go-api-http-client/response"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/jamf/connection"
)

const listPageSize = 100

// getter requests a Jamf Pro endpoint and decodes the response into out.
type getter func(endpoint string, out any) error

// apiGet returns a getter for the connection. It goes around the SDK's own
// wrappers because those flatten the API error into text, which loses the
// status a refusal is recognized by, and because some of their structs decode
// passwords.
func apiGet(runtime *plugin.Runtime) getter {
	client := runtime.Connection.(*connection.JamfConnection).Client
	return func(endpoint string, out any) error {
		resp, err := client.HTTP.DoRequest(http.MethodGet, endpoint, nil, out)
		if resp != nil && resp.Body != nil {
			defer resp.Body.Close()
		}
		return err
	}
}

// classifyError gives an API error the kind its HTTP status stands for, naming
// the Jamf Pro privilege the call needs on a refusal. An error without a
// status is returned as is.
func classifyError(err error, privilege string) error {
	var apiErr *response.APIError
	if err == nil || !errors.As(err, &apiErr) {
		return err
	}
	switch code := apiErr.StatusCode; {
	case code == http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case code == http.StatusForbidden:
		return llx.Forbidden(err, llx.WithPermissions(privilege))
	case code == http.StatusNotFound:
		return llx.NotFound(err)
	case code == http.StatusTooManyRequests:
		return llx.TooManyRequests(err)
	case code >= http.StatusInternalServerError:
		return llx.Unavailable(err)
	default:
		return err
	}
}

// classifyListError classifies a failed list call. A list endpoint that does
// not exist belongs to a newer Jamf Pro version than the server runs, so its
// 404 is "not applicable" rather than a missing record.
func classifyListError(err error, privilege string) error {
	var apiErr *response.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
		return llx.NotApplicable(err)
	}
	return classifyError(err, privilege)
}

// listPages walks a paginated Jamf Pro API list. Records are keyed so that an
// item shifting between pages during the walk is not reported twice, and a
// page that adds nothing new is an error: the server is not advancing.
func listPages[T any](get getter, path, privilege string, key func(T) string) ([]T, error) {
	out := []T{}
	seen := map[string]bool{}
	received := 0
	for page := 0; ; page++ {
		params := url.Values{}
		params.Set("page", strconv.Itoa(page))
		params.Set("page-size", strconv.Itoa(listPageSize))
		params.Set("sort", "id:asc")

		var body struct {
			TotalCount int `json:"totalCount"`
			Results    []T `json:"results"`
		}
		if err := get(path+"?"+params.Encode(), &body); err != nil {
			return nil, classifyListError(err, privilege)
		}
		if len(body.Results) == 0 {
			return out, nil
		}
		added := 0
		for _, item := range body.Results {
			k := key(item)
			if seen[k] {
				continue
			}
			seen[k] = true
			added++
			out = append(out, item)
		}
		if added == 0 {
			return nil, fmt.Errorf("jamf: pagination of %s is not advancing at page %d", path, page)
		}
		received += len(body.Results)
		if received >= body.TotalCount {
			return out, nil
		}
	}
}

// jamfID is a record id, which the API sends as a number on some endpoints and
// as a string on others. An absent id is empty.
type jamfID string

func (i *jamfID) UnmarshalJSON(data []byte) error {
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	switch v := v.(type) {
	case nil:
		*i = ""
	case string:
		*i = jamfID(v)
	case float64:
		*i = jamfID(strconv.FormatInt(int64(v), 10))
	default:
		return fmt.Errorf("jamf: unexpected id %s", data)
	}
	return nil
}

// ref returns the id of the record this id points at. Jamf Pro uses -1 for "no
// site" and "no directory service", so only a positive id is a reference.
func (i jamfID) ref() (int64, bool) {
	n, err := strconv.ParseInt(string(i), 10, 64)
	return n, err == nil && n > 0
}

// jamfRoot returns the root resource, which caches each list so that
// references resolve without further requests.
func jamfRoot(runtime *plugin.Runtime) (*mqlJamf, error) {
	res, err := CreateResource(runtime, "jamf", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlJamf), nil
}
