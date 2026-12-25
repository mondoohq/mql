// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// All payloads in this file are synthetic. They follow the output fields that
// Microsoft documents for the two cmdlets. No tenant showed them.

// spoofServer answers the first request with page one and the second with page two.
func spoofServer(t *testing.T, wantCmdlet string, pages ...string) *httptest.Server {
	var srv *httptest.Server
	call := 0
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req exchangeCmdletRequest
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		assert.Equal(t, wantCmdlet, req.CmdletInput.CmdletName)
		next := ""
		if call+1 < len(pages) {
			next = fmt.Sprintf(`,"@odata.nextLink":"%s/page%d"`, srv.URL, call+2)
		}
		fmt.Fprintf(w, `{"value":%s%s}`, pages[call], next)
		call++
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSpoofedDomain(t *testing.T) {
	for user, want := range map[string]string{
		"adele@contoso.com":      "contoso.com",
		"Contoso.COM":            "contoso.com",
		`"a@b"@mail.contoso.com`: "mail.contoso.com",
		" adele@contoso.com ":    "contoso.com",
		"*":                      "*",
		"adele@":                 "",
		"":                       "",
	} {
		assert.Equal(t, want, spoofedDomain(user), "%q", user)
	}
}

func TestFetchSpoofIntelligenceInsight(t *testing.T) {
	srv := spoofServer(t, "Get-SpoofIntelligenceInsight",
		`[{"SpoofedUser":"adele@contoso.com","SendingInfrastructure":"example.net","MessageCount":12,"LastSeen":"2026-12-20T00:00:00","SpoofType":"Internal","Action":"Allow"}]`,
		`[{"SpoofedUser":"fabrikam.com","SendingInfrastructure":"192.0.2.0/24","MessageCount":"3","LastSeen":"/Date(1797724800000)/","SpoofType":"External","Action":"Block"},
		  {"SpoofedUser":"contoso.com","SendingInfrastructure":"198.51.100.0/24","SpoofType":"Internal","Action":"Block"}]`)
	senders, err := fetchExchangeSpoofedSenders(context.Background(), testClient(srv.URL), cmdletSpoofIntelligenceInsight)
	require.NoError(t, err)
	require.Len(t, senders, 3, "the second page counts too")

	args := spoofIntelligenceInsightArgs(0, senders[0])
	assert.Equal(t, "adele@contoso.com", args["spoofedUser"].Value)
	assert.Equal(t, "contoso.com", args["spoofedDomain"].Value)
	assert.Equal(t, "example.net", args["sendingInfrastructure"].Value)
	assert.Equal(t, "Internal", args["spoofType"].Value)
	assert.Equal(t, "Allow", args["action"].Value)
	assert.Equal(t, int64(12), args["messageCount"].Value)
	assert.Equal(t, time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), args["lastSeenAt"].Value.(*time.Time).UTC())

	args = spoofIntelligenceInsightArgs(1, senders[1])
	assert.Equal(t, int64(3), args["messageCount"].Value)
	assert.Equal(t, time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), args["lastSeenAt"].Value.(*time.Time).UTC())

	args = spoofIntelligenceInsightArgs(2, senders[2])
	assert.Nil(t, args["messageCount"].Value, "an unknown count is not zero")
	assert.Nil(t, args["lastSeenAt"].Value, "an unknown date is not year one")
}

func TestFetchTenantAllowBlockListSpoofItems(t *testing.T) {
	srv := spoofServer(t, "Get-TenantAllowBlockListSpoofItems",
		`[{"Identity":"3429424b-781a-53c3-17f9-c0b5faa02847","SpoofedUser":"*","SendingInfrastructure":"example.net","SpoofType":"Internal","Action":"Allow"}]`)
	senders, err := fetchExchangeSpoofedSenders(context.Background(), testClient(srv.URL), cmdletTenantAllowBlockListSpoofItems)
	require.NoError(t, err)
	require.Len(t, senders, 1)
	args := tenantAllowBlockListSpoofItemArgs(0, senders[0])
	assert.Equal(t, "3429424b-781a-53c3-17f9-c0b5faa02847", args["identity"].Value)
	assert.Equal(t, "*", args["spoofedDomain"].Value)
	assert.Equal(t, "example.net", args["sendingInfrastructure"].Value)
	assert.Equal(t, "Allow", args["action"].Value)
}

// Two people of one domain, spoofed from one network, have the same visible
// domain. They must stay two entries, and the key must not name either person:
// a key travels with the entry when only the domain was asked for.
func TestSpoofedSendersKeepEveryRow(t *testing.T) {
	runtime := plugin.NewRuntime(nil, nil, false, CreateResource, NewResource, GetData, SetData, nil)
	var got []string
	for i, user := range []string{"adele@contoso.com", "alex@contoso.com"} {
		entry, err := CreateResource(runtime, ResourceMs365ExchangeonlineSpoofIntelligenceInsight,
			spoofIntelligenceInsightArgs(i, ExchangeSpoofedSender{SpoofedUser: user, SendingInfrastructure: "192.0.2.0/24"}))
		require.NoError(t, err)
		insight := entry.(*mqlMs365ExchangeonlineSpoofIntelligenceInsight)
		got = append(got, insight.SpoofedUser.Data)
		assert.NotContains(t, insight.MqlID(), "@")
	}
	assert.Equal(t, []string{"adele@contoso.com", "alex@contoso.com"}, got)
}

func TestFetchExchangeSpoofedSendersErrors(t *testing.T) {
	for status, want := range map[int]llx.ErrorKind{
		http.StatusUnauthorized:       llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED,
		http.StatusForbidden:          llx.ErrorKind_ERROR_KIND_FORBIDDEN,
		http.StatusTooManyRequests:    llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS,
		http.StatusServiceUnavailable: llx.ErrorKind_ERROR_KIND_UNAVAILABLE,
		// what the service means by it is not known, so it is not given a kind
		http.StatusBadRequest: llx.KindOf(assert.AnError),
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			}))
			defer srv.Close()
			senders, err := fetchExchangeSpoofedSenders(context.Background(), testClient(srv.URL), cmdletSpoofIntelligenceInsight)
			require.Error(t, err)
			assert.Nil(t, senders)
			assert.Equal(t, want, llx.KindOf(err))
			assert.Contains(t, err.Error(), "Get-SpoofIntelligenceInsight")
			if status == http.StatusForbidden {
				classified, ok := errors.AsType[*llx.Error](err)
				require.True(t, ok)
				assert.Equal(t, []string{"Exchange.ManageAsApp"}, classified.Permissions)
			}
		})
	}

	t.Run("no spoofed senders is an answer", func(t *testing.T) {
		srv := spoofServer(t, cmdletSpoofIntelligenceInsight, `[]`)
		senders, err := fetchExchangeSpoofedSenders(context.Background(), testClient(srv.URL), cmdletSpoofIntelligenceInsight)
		require.NoError(t, err)
		assert.Empty(t, senders)
	})

	t.Run("a row of another shape is an error without its content", func(t *testing.T) {
		srv := spoofServer(t, cmdletSpoofIntelligenceInsight, `[{"SpoofedUser":["adele@contoso.com"]}]`)
		_, err := fetchExchangeSpoofedSenders(context.Background(), testClient(srv.URL), cmdletSpoofIntelligenceInsight)
		require.Error(t, err)
		assert.ErrorIs(t, err, llx.ErrMalformedData)
		assert.NotContains(t, err.Error(), "adele")
	})
}
