// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/twilio/connection"
	"go.mondoo.com/mql/utils/syncx"
)

func decode[T any](t *testing.T, payload string) T {
	t.Helper()
	var v T
	require.NoError(t, json.Unmarshal([]byte(payload), &v))
	return v
}

func TestParseTime(t *testing.T) {
	// Synthetic: from https://www.twilio.com/docs/usage/twilios-response
	// (2010-04-01 dates are RFC 2822, product API dates are ISO 8601).
	got := parseTime("Thu, 30 Jul 2015 20:00:00 +0000")
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2015, 7, 30, 20, 0, 0, 0, time.UTC), got.UTC())

	got = parseTime("2015-07-30T20:12:31Z")
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2015, 7, 30, 20, 12, 31, 0, time.UTC), got.UTC())

	// Synthetic: absent and malformed dates are null, never year 1.
	assert.Nil(t, parseTime(""))
	assert.Nil(t, parseTime("yesterday"))
}

func TestAllHTTPS(t *testing.T) {
	// Synthetic: webhook URL combinations; no target showed these.
	assert.True(t, allHTTPS("https://example.com/voice", "HTTPS://example.com/sms"))
	assert.True(t, allHTTPS("", "  "), "no webhook configured sends nothing in the clear")
	assert.True(t, allHTTPS())
	assert.False(t, allHTTPS("https://example.com/voice", "http://example.com/fallback"))
	assert.False(t, allHTTPS("ftp://example.com"))
	assert.False(t, allHTTPS("example.com/no-scheme"))
	assert.False(t, allHTTPS("://bad"))
}

const testAccountSid = "ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// fakeTwilio serves the documented list responses for one account. The
// payloads are built from the API reference pages named on each route.

func fakeTwilio(t *testing.T) *httptest.Server {
	srv, _ := fakeTwilioWithHits(t)
	return srv
}

// fakeTwilioWithHits is fakeTwilio that also reports how often a path was
// requested.
func fakeTwilioWithHits(t *testing.T) (*httptest.Server, func(path string) int) {
	acct := "/2010-04-01/Accounts/" + testAccountSid
	routes := map[string]string{
		// Synthetic: from https://www.twilio.com/docs/iam/api/account
		"/2010-04-01/Accounts.json": `{"accounts":[
			{"sid":"` + testAccountSid + `","owner_account_sid":"` + testAccountSid + `","friendly_name":"Main","status":"active","type":"Full","auth_token":"must-not-leak"},
			{"sid":"ACbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","owner_account_sid":"` + testAccountSid + `","friendly_name":"Staging","status":"suspended","type":"Trial","auth_token":"must-not-leak"}
		],"next_page_uri":null}`,
		acct + ".json": `{"sid":"` + testAccountSid + `","owner_account_sid":"` + testAccountSid + `","friendly_name":"Main","status":"active","type":"Full","auth_token":"must-not-leak"}`,
		// Synthetic: from https://www.twilio.com/docs/usage/api/applications
		acct + "/Applications.json": `{"applications":[
			{"sid":"APaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","friendly_name":"IVR","voice_url":"https://user:hunter2@Hooks.Example.com:8443/voice?token=secret"},
			{"sid":"APbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","friendly_name":"SMS bot","sms_url":"http://example.com/sms"}
		],"next_page_uri":null}`,
		// Synthetic: from https://www.twilio.com/docs/phone-numbers/api/incomingphonenumber-resource
		acct + "/IncomingPhoneNumbers.json": `{"incoming_phone_numbers":[
			{"sid":"PNaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","phone_number":"+15005550006","voice_application_sid":"APaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sms_application_sid":"","capabilities":{"voice":true,"sms":true}},
			{"sid":"PNbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","phone_number":"+15005550007","voice_application_sid":"APdeleteddeleteddeleteddeleteddel","sms_url":"http://example.com/sms"}
		],"next_page_uri":null}`,
		// Synthetic: from https://www.twilio.com/docs/voice/sip/api/sip-domain-resource
		acct + "/SIP/Domains.json": `{"domains":[{"sid":"SDaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","domain_name":"office.sip.twilio.com","secure":true}],"next_page_uri":null}`,
		// Synthetic: from https://www.twilio.com/docs/voice/sip/api/sip-credentiallist-resource
		acct + "/SIP/CredentialLists.json": `{"credential_lists":[{"sid":"CLaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","friendly_name":"Phones"},{"sid":"CLbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","friendly_name":"Unused"}],"next_page_uri":null}`,
		// Synthetic: from https://www.twilio.com/docs/voice/sip/api/sip-ipaccesscontrollist-resource
		acct + "/SIP/IpAccessControlLists.json": `{"ip_access_control_lists":[{"sid":"ALaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","friendly_name":"Office"}],"next_page_uri":null}`,
		// Synthetic: from https://www.twilio.com/docs/voice/sip/api/sip-domain-mapping-resource
		acct + "/SIP/Domains/SDaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/Auth/Calls/CredentialListMappings.json":         `{"contents":[{"sid":"CLaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"next_page_uri":null}`,
		acct + "/SIP/Domains/SDaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/Auth/Calls/IpAccessControlListMappings.json":    `{"contents":[{"sid":"ALaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"next_page_uri":null}`,
		acct + "/SIP/Domains/SDaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/Auth/Registrations/CredentialListMappings.json": `{"contents":[],"next_page_uri":null}`,
		// Synthetic: from https://www.twilio.com/docs/voice/sip/api/sip-ipaddress-resource
		acct + "/SIP/IpAccessControlLists/ALaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/IpAddresses.json": `{"ip_addresses":[{"sid":"IPaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ip_address":"192.0.2.0","cidr_prefix_length":24}],"next_page_uri":null}`,
		// Synthetic: from https://www.twilio.com/docs/voice/sip/api/sip-credential-resource
		acct + "/SIP/CredentialLists/CLaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/Credentials.json": `{"credentials":[{"sid":"CRaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","username":"desk-phone"}],"next_page_uri":null}`,
		// Synthetic: from https://www.twilio.com/docs/messaging/api/service-resource
		"/v1/Services": `{"services":[{"sid":"MGaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","friendly_name":"Alerts","validity_period":14400}],"meta":{"next_page_url":null}}`,
		// Synthetic: from https://www.twilio.com/docs/messaging/api/phonenumber-resource
		"/v1/Services/MGaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/PhoneNumbers": `{"phone_numbers":[{"sid":"PNbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},{"sid":"PNothersubaccountothersubaccount1"}],"meta":{"next_page_url":null}}`,
		// Synthetic: from https://www.twilio.com/docs/voice/api/dialingpermissions-country-resource
		"/v1/DialingPermissions/Countries": `{"content":[{"iso_code":"US","name":"United States/Canada","low_risk_numbers_enabled":true},{"iso_code":"LV","name":"Latvia","high_risk_tollfraud_numbers_enabled":true}],"meta":{"next_page_url":null}}`,
		// Synthetic: from https://www.twilio.com/docs/voice/api/dialing-permissions-settings-resource
		"/v1/Settings": `{"dialing_permissions_inheritance":true,"url":"https://voice.twilio.com/v1/Settings"}`,
		// Synthetic: from https://www.twilio.com/docs/messaging/api/geo-permissions-resource
		"/v1/Messaging/GeoPermissions/Inheritance": `{"inheritance":null}`,
		// Synthetic: from https://www.twilio.com/docs/messaging/api/sms-pumping-protection-resource
		"/v1/Messaging/SmsPumpingProtection": `{"protection_mode":"sms-pumping-protection","default_protection_level":"high","message_intent":"otp"}`,
	}
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		body, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":20404,"message":"The requested resource was not found","status":404}`))
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	return srv, func(path string) int {
		mu.Lock()
		defer mu.Unlock()
		return hits[path]
	}
}

func testRuntime(t *testing.T, baseURL string) *plugin.Runtime {
	conf := &inventory.Config{
		Options: map[string]string{
			connection.OptionAccountSid: testAccountSid,
		},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "token")},
	}
	conn, err := connection.NewTwilioConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	conn.SetTestServer(baseURL)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

func testRoot(t *testing.T) *mqlTwilio {
	srv := fakeTwilio(t)
	t.Cleanup(srv.Close)
	root, err := twilioRoot(testRuntime(t, srv.URL))
	require.NoError(t, err)
	return root
}

func sids(t *testing.T, list []any) []string {
	res := []string{}
	for _, item := range list {
		res = append(res, item.(interface{ GetSid() *plugin.TValue[string] }).GetSid().Data)
	}
	return res
}

func TestSetURLKeepsOnlyHostAndScheme(t *testing.T) {
	// Synthetic: webhook URL shapes; no target showed these.
	args := map[string]*llx.RawData{}
	setURL(args, "voice", "https://user:hunter2@Hooks.Example.com:8443/voice?token=secret")
	assert.Equal(t, "hooks.example.com:8443", args["voiceUrlHost"].Value)
	assert.Equal(t, "https", args["voiceUrlScheme"].Value)

	setURL(args, "sms", "HTTP://example.com/sms")
	assert.Equal(t, "example.com", args["smsUrlHost"].Value)
	assert.Equal(t, "http", args["smsUrlScheme"].Value)

	// An unset URL is null, not an empty string.
	setURL(args, "fallback", "  ")
	assert.Same(t, llx.NilData, args["fallbackUrlHost"])
	assert.Same(t, llx.NilData, args["fallbackUrlScheme"])

	// A URL without a scheme has no host either.
	setURL(args, "statusCallback", "example.com/status")
	assert.Same(t, llx.NilData, args["statusCallbackUrlHost"])
	assert.Same(t, llx.NilData, args["statusCallbackUrlScheme"])

	// A URL that does not parse reveals nothing.
	setURL(args, "bad", "https://exa mple.com/%zz")
	assert.Same(t, llx.NilData, args["badUrlHost"])
}

type fakeSidResource struct {
	plugin.Resource
	sid string
}

func TestBuildIndex(t *testing.T) {
	// Synthetic: a list with a duplicate and an empty key; no target showed this.
	a := &fakeSidResource{sid: "A"}
	a2 := &fakeSidResource{sid: "A"}
	b := &fakeSidResource{sid: "B"}
	empty := &fakeSidResource{}
	keyOf := func(r plugin.Resource) string { return r.(*fakeSidResource).sid }

	idx := buildIndex([]any{a, empty, b, a2, "not a resource"}, keyOf)
	assert.Len(t, idx, 2)
	assert.Same(t, a, idx["A"], "the first resource with a key wins")
	assert.Same(t, b, idx["B"])
	assert.NotContains(t, idx, "")
}

func TestIndexIsBuiltOnceAndSkipsFailures(t *testing.T) {
	srv, hits := fakeTwilioWithHits(t)
	defer srv.Close()
	root, err := twilioRoot(testRuntime(t, srv.URL))
	require.NoError(t, err)

	// Synthetic: fakeTwilio's applications, looked up twice through one index.
	calls := 0
	list := func(r *mqlTwilio) *plugin.TValue[[]any] { calls++; return r.GetApplications() }
	for range 2 {
		idx, err := root.index("apps", list, sidOf)
		require.NoError(t, err)
		assert.Len(t, idx, 2)
	}
	assert.Equal(t, 1, calls, "the index is built once")
	assert.Equal(t, 1, hits("/2010-04-01/Accounts/"+testAccountSid+"/Applications.json"))

	// Synthetic: a list that fails is not cached, so the next call tries again.
	_, err = root.index("keys", (*mqlTwilio).GetApiKeys, sidOf)
	require.Error(t, err)
	root.indexLock.Lock()
	_, cached := root.indexes["keys"]
	root.indexLock.Unlock()
	assert.False(t, cached)
}
