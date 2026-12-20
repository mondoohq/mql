// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/types"
)

func TestURLHostScheme(t *testing.T) {
	// Synthetic: URL shapes chosen to cover the parts that must be dropped.
	cases := map[string][2]string{
		"https://hooks.example.com/services/T000/B000/XXXX": {"hooks.example.com", "https"},
		"https://u:p@hooks.example.com:8443/x?token=abc":    {"hooks.example.com:8443", "https"},
		"  HTTP://events.pagerduty.com/v2/enqueue ":         {"events.pagerduty.com", "http"},
		"ops@example.com":        {"", ""},
		"":                       {"", ""},
		"hooks.example.com/path": {"", ""},
	}
	for in, want := range cases {
		host, scheme := urlHostScheme(in)
		assert.Equal(t, want[0], host, "host of %q", in)
		assert.Equal(t, want[1], scheme, "scheme of %q", in)
	}
}

// Synthetic: from https://docs.newrelic.com/docs/apis/nerdgraph/examples/nerdgraph-api-notifications-destinations/;
// no live account showed this.
func TestNotificationDestinationReducesAuthAndURL(t *testing.T) {
	var page apiNotificationDestinationsPage
	require.NoError(t, json.Unmarshal([]byte(`{"entities":[
	  {"id":"d1","name":"hook","type":"WEBHOOK","auth":{"authType":"TOKEN","prefix":"Bearer"},
	   "properties":[{"key":"headers","value":"{}"},{"key":"url","value":"https://hooks.example.com/T0/B0/SECRETPATH?sig=abc"}]},
	  {"id":"d2","name":"mail","type":"EMAIL","auth":null,
	   "properties":[{"key":"email","value":"ops@example.com"}]},
	  {"id":"d3","name":"no props","type":"SLACK"}
	]}`), &page))
	require.Len(t, page.Entities, 3)

	assert.Equal(t, "TOKEN", string(page.Entities[0].AuthType))
	assert.Equal(t, "hooks.example.com", page.Entities[0].URL.Host)
	assert.Equal(t, "https", page.Entities[0].URL.Scheme)

	assert.Empty(t, string(page.Entities[1].AuthType))
	assert.Empty(t, page.Entities[1].URL.Host, "an email address is not a URL host")
	assert.Empty(t, page.Entities[1].URL.Scheme)

	assert.Empty(t, page.Entities[2].URL.Host)

	out, err := json.Marshal(page)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SECRETPATH")
	assert.NotContains(t, string(out), "sig=abc")
	assert.NotContains(t, string(out), "Bearer")
	assert.NotContains(t, string(out), "ops@example.com")
}

// Synthetic: from the NrqlAlertCondition and AlertsNrqlConditionExpiration
// types in newrelic-client-go v2.93.1, which mirror the NerdGraph schema; no
// live account showed this.
func TestExpirationDurationData(t *testing.T) {
	var withLOS, without apiAlertCondition
	require.NoError(t, json.Unmarshal([]byte(`{"id":"c1","expiration":{"expirationDuration":600,"openViolationOnExpiration":true,"closeViolationsOnExpiration":false}}`), &withLOS))
	require.NoError(t, json.Unmarshal([]byte(`{"id":"c2","expiration":{"expirationDuration":null,"openViolationOnExpiration":false,"closeViolationsOnExpiration":false}}`), &without))

	got := expirationDurationData(withLOS)
	assert.Equal(t, int64(600), got.Value)
	require.NotNil(t, withLOS.Expiration)
	assert.True(t, withLOS.Expiration.OpenViolationOnExpiration)

	none := expirationDurationData(without)
	assert.Nil(t, none.Value, "no loss-of-signal window is null, not zero seconds")
	assert.Equal(t, types.Int, none.Type)

	assert.Nil(t, expirationDurationData(apiAlertCondition{}).Value, "an absent expiration block is null too")
}

// Synthetic: destination list shaped after the aiNotifications destinations
// query; no live account showed this.
func TestNotificationDestinationResourceFields(t *testing.T) {
	runtime := newRoutedRuntime(t, 1234567, map[string]string{
		"destinations(": `{"data":{"actor":{"account":{"aiNotifications":{"destinations":{"nextCursor":null,"entities":[
			{"id":"d1","name":"hook","type":"WEBHOOK","active":true,"status":"DEFAULT","accountId":1234567,
			 "auth":{"authType":"BASIC","user":"svc"},
			 "properties":[{"key":"url","value":"https://hooks.example.com/T0/B0/SECRETPATH"}]}]}}}}}}`,
	})
	root := &mqlNewrelic{MqlRuntime: runtime}

	list, err := root.notificationDestinations()
	require.NoError(t, err)
	require.Len(t, list, 1)
	d := list[0].(*mqlNewrelicNotificationDestination)
	assert.Equal(t, "BASIC", d.AuthType.Data)
	assert.Equal(t, "hooks.example.com", d.UrlHost.Data)
	assert.Equal(t, "https", d.UrlScheme.Data)
}

// Synthetic: two channels on one destination and one on another; no live
// account showed this.
func TestNotificationDestinationChannels(t *testing.T) {
	runtime := newRoutedRuntime(t, 1234567, map[string]string{
		"channels(": `{"data":{"actor":{"account":{"aiNotifications":{"channels":{"nextCursor":null,"entities":[
			{"id":"c1","name":"one","destinationId":"d1","accountId":1234567},
			{"id":"c2","name":"two","destinationId":"d2","accountId":1234567},
			{"id":"c3","name":"three","destinationId":"d1","accountId":1234567}]}}}}}}`,
	})
	channelIDs := func(d string) []string {
		dest := &mqlNewrelicNotificationDestination{MqlRuntime: runtime}
		dest.Id.Data = d
		list, err := dest.channels()
		require.NoError(t, err)
		ids := []string{}
		for _, c := range list {
			ids = append(ids, c.(*mqlNewrelicNotificationChannel).Id.Data)
		}
		return ids
	}
	assert.Equal(t, []string{"c1", "c3"}, channelIDs("d1"))
	assert.Equal(t, []string{"c2"}, channelIDs("d2"))
	assert.Empty(t, channelIDs("d3"), "a destination no channel points at receives nothing")
}

// Synthetic: the same condition ID listed under two accounts; no live account
// showed this.
func TestAlertConditionIDCarriesAccount(t *testing.T) {
	c := apiAlertCondition{ID: "42"}
	assert.NotEqual(t, alertConditionID(1, c), alertConditionID(2, c))
	assert.Equal(t, "nrqlAlertCondition/1/42", alertConditionID(1, c))
}

func TestAlertTermsDict(t *testing.T) {
	threshold := 1.25
	terms := alertTermsDict([]apiAlertTerm{{
		Operator:             "BELOW",
		Priority:             "WARNING",
		Threshold:            &threshold,
		ThresholdDuration:    300,
		ThresholdOccurrences: "AT_LEAST_ONCE",
	}})

	require.Len(t, terms, 1)
	assert.Equal(t, map[string]any{
		"operator":             "BELOW",
		"priority":             "WARNING",
		"threshold":            1.25,
		"thresholdDuration":    int64(300),
		"thresholdOccurrences": "AT_LEAST_ONCE",
	}, terms[0])

	assert.Empty(t, alertTermsDict(nil))

	// Synthetic: a term without a threshold, which the SDK's *float64 allows;
	// no live account showed this.
	absent := alertTermsDict([]apiAlertTerm{{Operator: "ABOVE", Priority: "CRITICAL"}})
	require.Len(t, absent, 1)
	got, ok := absent[0].(map[string]any)["threshold"]
	assert.True(t, ok, "the key is present")
	assert.Nil(t, got, "an absent threshold is null, not 0")
}
