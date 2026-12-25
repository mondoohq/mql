// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/shodan/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// fakeAPI answers requests by path and query (without the API key) and records
// them. An unknown request fails like a broken connection.
type fakeAPI struct {
	answers  map[string]fakeAnswer
	requests []string
}

type fakeAnswer struct {
	status int
	body   string
}

func (f *fakeAPI) RoundTrip(r *http.Request) (*http.Response, error) {
	query := r.URL.Query()
	query.Del("key")
	request := r.URL.Path
	if len(query) > 0 {
		request += "?" + query.Encode()
	}
	f.requests = append(f.requests, request)
	answer, ok := f.answers[request]
	if !ok {
		return nil, errors.New("connection refused")
	}
	return &http.Response{StatusCode: answer.status, Body: io.NopCloser(strings.NewReader(answer.body))}, nil
}

func fakeRuntime(t *testing.T, answers map[string]fakeAnswer) (*plugin.Runtime, *fakeAPI) {
	t.Setenv("SHODAN_TOKEN", "SECRETKEY")
	conn, err := connection.NewShodanConnection(1, &inventory.Asset{}, &inventory.Config{})
	require.NoError(t, err)
	api := &fakeAPI{answers: answers}
	conn.Client().HTTP = connection.NewHTTPClient(api)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}, api
}

func fakeHost(t *testing.T, answers map[string]fakeAnswer) (*mqlShodanHost, *fakeAPI) {
	runtime, api := fakeRuntime(t, answers)
	res, err := CreateResource(runtime, "shodan.host", map[string]*llx.RawData{"ip": llx.StringData("203.0.113.7")})
	require.NoError(t, err)
	return res.(*mqlShodanHost), api
}

// Synthetic: the shape is the host answer in the Shodan API documentation.
const hostAnswer = `{
	"ip_str": "203.0.113.7", "org": "Example", "os": null, "tags": ["cdn"],
	"ports": [443], "last_update": "2026-12-01T08:49:35.190817",
	"data": [{"port": 443, "transport": "tcp", "product": "nginx", "ip": 3405803783, "ip_str": "203.0.113.7",
		"timestamp": "2026-12-01T08:49:35.190817", "data": "HTTP/1.1 200 OK"}]
}`

func TestHostIndexed(t *testing.T) {
	const path = "/shodan/host/203.0.113.7"

	t.Run("known address", func(t *testing.T) {
		host, api := fakeHost(t, map[string]fakeAnswer{path: {200, hostAnswer}})
		indexed := host.GetIndexed()
		require.NoError(t, indexed.Error)
		assert.True(t, indexed.Data)
		assert.Equal(t, []any{int64(443)}, host.GetPorts().Data)
		assert.True(t, host.GetIsCdn().Data)
		assert.False(t, host.GetIsTor().Data)
		assert.True(t, host.GetIsInfrastructure().Data)
		assert.Len(t, api.requests, 1)
	})

	t.Run("no information available", func(t *testing.T) {
		host, api := fakeHost(t, map[string]fakeAnswer{path: {404, `{"error": "No information available for that IP."}`}})
		indexed := host.GetIndexed()
		require.NoError(t, indexed.Error)
		assert.True(t, indexed.IsSet())
		assert.False(t, indexed.IsNull())
		assert.False(t, indexed.Data)
		ports := host.GetPorts()
		assert.NoError(t, ports.Error)
		assert.True(t, ports.IsNull())
		assert.Len(t, api.requests, 1)
	})

	t.Run("refused lookup is an error on every field", func(t *testing.T) {
		host, api := fakeHost(t, map[string]fakeAnswer{path: {403, `{"error": "Access denied"}`}})
		assert.ErrorIs(t, host.GetPorts().Error, llx.ErrForbidden)
		assert.ErrorIs(t, host.GetVulns().Error, llx.ErrForbidden)
		assert.ErrorIs(t, host.GetIndexed().Error, llx.ErrForbidden)
		assert.ErrorIs(t, host.GetTags().Error, llx.ErrForbidden)
		assert.ErrorIs(t, host.GetIsCdn().Error, llx.ErrForbidden)
		assert.Len(t, api.requests, 1, "a refused lookup must not be repeated for each field")
	})
}

func TestHostHistory(t *testing.T) {
	const path = "/shodan/host/203.0.113.7?history=true"

	t.Run("keeps port, product and time only", func(t *testing.T) {
		// Synthetic: a repeated port, a banner without product or addresses, and
		// page contents that must not be kept.
		host, _ := fakeHost(t, map[string]fakeAnswer{path: {200, `{"ports": [443], "data": [
			{"port": 443, "transport": "tcp", "product": "nginx", "timestamp": "2026-12-01T08:49:35.190817",
				"data": "Set-Cookie: session=TOPSECRET", "http": {"html": "TOPSECRET"}},
			{"port": 443, "transport": "tcp", "product": "nginx", "timestamp": "2026-11-24T08:49:35.190817", "data": "TOPSECRET"},
			{"port": 6379, "transport": "tcp", "timestamp": "", "data": "TOPSECRET"}
		]}`}})
		history := host.GetHistory()
		require.NoError(t, history.Error)
		require.Len(t, history.Data, 3)

		first := history.Data[0].(*mqlShodanHostObservation)
		assert.Equal(t, int64(443), first.Port.Data)
		assert.Equal(t, "tcp", first.Transport.Data)
		assert.Equal(t, "nginx", first.Product.Data)
		assert.Equal(t, 12, int(first.ObservedAt.Data.Month()))
		second := history.Data[1].(*mqlShodanHostObservation)
		assert.Equal(t, 11, int(second.ObservedAt.Data.Month()))
		third := history.Data[2].(*mqlShodanHostObservation)
		assert.Equal(t, int64(6379), third.Port.Data)
		assert.Empty(t, third.Product.Data)
		assert.True(t, third.ObservedAt.IsNull())

		for _, raw := range history.Data {
			obs := raw.(*mqlShodanHostObservation)
			assert.NotContains(t, obs.MqlID()+obs.Product.Data+obs.Transport.Data, "TOPSECRET")
		}
	})

	t.Run("no information available", func(t *testing.T) {
		host, _ := fakeHost(t, map[string]fakeAnswer{path: {404, `{"error": "No information available for that IP."}`}})
		history := host.GetHistory()
		require.NoError(t, history.Error)
		assert.Empty(t, history.Data)
	})

	t.Run("refused", func(t *testing.T) {
		host, _ := fakeHost(t, map[string]fakeAnswer{path: {403, `{"error": "Access denied"}`}})
		assert.ErrorIs(t, host.GetHistory().Error, llx.ErrForbidden)
	})
}
