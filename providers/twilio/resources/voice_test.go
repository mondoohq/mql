// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestPhoneNumberRecordDecodes(t *testing.T) {
	// Synthetic: from https://www.twilio.com/docs/phone-numbers/api/incomingphonenumber-resource
	list := decode[struct {
		Items []phoneNumberRecord `json:"incoming_phone_numbers"`
	}](t, `{"incoming_phone_numbers":[{
		"account_sid": "ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"address_requirements": "none",
		"api_version": "2010-04-01",
		"beta": false,
		"capabilities": {"voice": true, "sms": false, "mms": true, "fax": false},
		"date_created": "Thu, 30 Jul 2015 23:19:04 +0000",
		"date_updated": "Thu, 30 Jul 2015 23:19:04 +0000",
		"emergency_status": "Active",
		"emergency_address_status": "registered",
		"friendly_name": "(808) 925-5327",
		"origin": "origin",
		"phone_number": "+18089255327",
		"sid": "PNaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"sms_application_sid": "APbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"sms_fallback_method": "POST",
		"sms_fallback_url": "https://example.com/sms-fallback",
		"sms_method": "GET",
		"sms_url": "http://example.com/sms",
		"status_callback": "https://example.com/status",
		"status_callback_method": "POST",
		"voice_application_sid": "APaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"voice_caller_id_lookup": true,
		"voice_fallback_method": "GET",
		"voice_fallback_url": "https://example.com/voice-fallback",
		"voice_method": "POST",
		"voice_receive_mode": "voice",
		"voice_url": "https://example.com/voice",
		"status": "in-use"
	}],"next_page_uri":null}`).Items
	assert.Len(t, list, 1)
	p := list[0]
	assert.Equal(t, "PNaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", p.Sid)
	assert.Equal(t, "+18089255327", p.PhoneNumber)
	assert.Equal(t, "(808) 925-5327", p.FriendlyName)
	assert.Equal(t, "in-use", p.Status)
	assert.Equal(t, map[string]bool{"voice": true, "sms": false, "mms": true, "fax": false}, p.Capabilities)
	assert.Equal(t, "https://example.com/voice", p.VoiceURL)
	assert.Equal(t, "POST", p.VoiceMethod)
	assert.Equal(t, "https://example.com/voice-fallback", p.VoiceFallbackURL)
	assert.Equal(t, "GET", p.VoiceFallbackMethod)
	assert.True(t, p.VoiceCallerIDLookup)
	assert.Equal(t, "voice", p.VoiceReceiveMode)
	assert.Equal(t, "APaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", p.VoiceApplicationSid)
	assert.Equal(t, "http://example.com/sms", p.SmsURL)
	assert.Equal(t, "GET", p.SmsMethod)
	assert.Equal(t, "https://example.com/sms-fallback", p.SmsFallbackURL)
	assert.Equal(t, "APbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", p.SmsApplicationSid)
	assert.Equal(t, "https://example.com/status", p.StatusCallback)
	assert.Equal(t, "Active", p.EmergencyStatus)
	assert.Equal(t, "registered", p.EmergencyAddressStatus)
	assert.Equal(t, "none", p.AddressRequirements)
	// The SMS URL is plain HTTP.
	assert.False(t, p.webhooksUseHTTPS())

	p.SmsURL = "https://example.com/sms"
	assert.True(t, p.webhooksUseHTTPS())
	p.StatusCallback = "http://example.com/status"
	assert.False(t, p.webhooksUseHTTPS(), "the status callback counts")

	// Synthetic: a number with no webhooks; no target showed this.
	assert.True(t, phoneNumberRecord{}.webhooksUseHTTPS())
}

// Synthetic: the capabilities object of the IncomingPhoneNumber resource,
// and an absent one.
func TestCapabilitiesData(t *testing.T) {
	assert.Equal(t, map[string]any{"voice": true, "sms": false}, capabilitiesData(map[string]bool{"voice": true, "sms": false}))
	assert.Equal(t, map[string]any{}, capabilitiesData(nil))
}

func TestApplicationRecordDecodes(t *testing.T) {
	// Synthetic: from https://www.twilio.com/docs/usage/api/applications
	a := decode[applicationRecord](t, `{
		"account_sid": "ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"api_version": "2010-04-01",
		"date_created": "Tue, 18 Aug 2015 16:48:57 +0000",
		"date_updated": "Tue, 18 Aug 2015 16:48:57 +0000",
		"friendly_name": "Application Friendly Name",
		"message_status_callback": "https://example.com/message-status",
		"sid": "APaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"sms_fallback_method": "GET",
		"sms_fallback_url": "https://example.com/sms-fallback",
		"sms_method": "GET",
		"sms_status_callback": "https://example.com/sms-status",
		"sms_url": "https://example.com/sms",
		"status_callback": "https://example.com/status",
		"status_callback_method": "GET",
		"voice_caller_id_lookup": false,
		"voice_fallback_method": "GET",
		"voice_fallback_url": "https://example.com/voice-fallback",
		"voice_method": "GET",
		"voice_url": "https://example.com/voice",
		"public_application_connect_enabled": true
	}`)
	assert.Equal(t, "APaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", a.Sid)
	assert.Equal(t, "Application Friendly Name", a.FriendlyName)
	assert.Equal(t, "2010-04-01", a.APIVersion)
	assert.Equal(t, "https://example.com/voice", a.VoiceURL)
	assert.Equal(t, "https://example.com/voice-fallback", a.VoiceFallbackURL)
	assert.Equal(t, "https://example.com/status", a.StatusCallback)
	assert.Equal(t, "GET", a.StatusCallbackMethod)
	assert.Equal(t, "https://example.com/sms", a.SmsURL)
	assert.Equal(t, "https://example.com/sms-fallback", a.SmsFallbackURL)
	assert.Equal(t, "https://example.com/sms-status", a.SmsStatusCallback)
	assert.Equal(t, "https://example.com/message-status", a.MessageStatusCallback)
	assert.True(t, a.PublicApplicationConnectEnabled)
	assert.False(t, a.VoiceCallerIDLookup)
	assert.True(t, a.webhooksUseHTTPS())

	a.MessageStatusCallback = "http://example.com/message-status"
	assert.False(t, a.webhooksUseHTTPS(), "the message status callback counts")
}

func TestSipDomainRecordDecodes(t *testing.T) {
	// Synthetic: from https://www.twilio.com/docs/voice/sip/api/sip-domain-resource
	d := decode[sipDomainRecord](t, `{
		"account_sid": "ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"api_version": "2010-04-01",
		"auth_type": "IP_ACL,CREDENTIAL_LIST",
		"date_created": "Mon, 20 Jul 2015 17:27:10 +0000",
		"date_updated": "Mon, 20 Jul 2015 17:27:10 +0000",
		"domain_name": "dunder-mifflin-scranton.sip.twilio.com",
		"friendly_name": "Scranton Office",
		"sid": "SDaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"voice_fallback_method": "POST",
		"voice_fallback_url": "https://example.com/fallback",
		"voice_method": "POST",
		"voice_status_callback_method": "POST",
		"voice_status_callback_url": "http://example.com/status",
		"voice_url": "https://example.com/voice",
		"sip_registration": true,
		"emergency_calling_enabled": false,
		"secure": true,
		"byoc_trunk_sid": null,
		"emergency_caller_sid": null
	}`)
	assert.Equal(t, "SDaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", d.Sid)
	assert.Equal(t, "dunder-mifflin-scranton.sip.twilio.com", d.DomainName)
	assert.Equal(t, "Scranton Office", d.FriendlyName)
	assert.Equal(t, "IP_ACL,CREDENTIAL_LIST", d.AuthType)
	assert.Equal(t, "https://example.com/voice", d.VoiceURL)
	assert.Equal(t, "https://example.com/fallback", d.VoiceFallbackURL)
	assert.Equal(t, "http://example.com/status", d.VoiceStatusCallbackURL)
	assert.Equal(t, "POST", d.VoiceStatusCallbackMethod)
	assert.True(t, d.SipRegistration)
	assert.False(t, d.EmergencyCallingEnabled)
	assert.True(t, d.Secure)
	// The status callback is plain HTTP.
	assert.False(t, d.webhooksUseHTTPS())
}

func TestSipMappingsAndListsDecode(t *testing.T) {
	// Synthetic: from https://www.twilio.com/docs/voice/sip/api/sip-domain-mapping-resource
	mappings := decode[struct {
		Contents []mappingRecord `json:"contents"`
	}](t, `{"contents":[{"account_sid":"ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"date_created":"Thu, 30 Jul 2015 20:00:00 +0000","date_updated":"Thu, 30 Jul 2015 20:00:00 +0000",
		"friendly_name":"friendly_name","sid":"CLaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"next_page_uri":null}`).Contents
	assert.Equal(t, []mappingRecord{{Sid: "CLaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}, mappings)

	// Synthetic: from https://www.twilio.com/docs/voice/sip/api/sip-credentiallist-resource
	l := decode[sipListRecord](t, `{"account_sid":"ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"date_created":"Wed, 11 Sep 2013 17:51:38 +0000","date_updated":"Wed, 11 Sep 2013 17:51:39 +0000",
		"friendly_name":"Low Rises","sid":"CLaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`)
	assert.Equal(t, "CLaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", l.Sid)
	assert.Equal(t, "Low Rises", l.FriendlyName)
	assert.Equal(t, "Wed, 11 Sep 2013 17:51:38 +0000", l.DateCreated)
	assert.Equal(t, "Wed, 11 Sep 2013 17:51:39 +0000", l.DateUpdated)

	// Synthetic: from https://www.twilio.com/docs/voice/sip/api/sip-credential-resource
	c := decode[sipCredentialRecord](t, `{"account_sid":"ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"credential_list_sid":"CLaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"date_created":"Wed, 19 Aug 2015 19:48:45 +0000","date_updated":"Wed, 19 Aug 2015 19:48:46 +0000",
		"sid":"CRaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","username":"1440013725.28"}`)
	assert.Equal(t, "CRaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", c.Sid)
	assert.Equal(t, "1440013725.28", c.Username)
	assert.Equal(t, "Wed, 19 Aug 2015 19:48:46 +0000", c.DateUpdated)

	// Synthetic: from https://www.twilio.com/docs/voice/sip/api/sip-ipaddress-resource
	ip := decode[sipIPAddressRecord](t, `{"account_sid":"ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"date_created":"Mon, 20 Jul 2015 17:27:10 +0000","date_updated":"Mon, 20 Jul 2015 17:27:10 +0000",
		"friendly_name":"office","ip_access_control_list_sid":"ALaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"ip_address":"192.0.2.0","cidr_prefix_length":24,"sid":"IPaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`)
	assert.Equal(t, "IPaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ip.Sid)
	assert.Equal(t, "office", ip.FriendlyName)
	assert.Equal(t, "192.0.2.0", ip.IPAddress)
	assert.Equal(t, int64(24), ip.CidrPrefixLength)
}

func TestVoiceDialingPermissionRecordDecodes(t *testing.T) {
	// Synthetic: from https://www.twilio.com/docs/voice/api/dialingpermissions-country-resource
	list := decode[struct {
		Content []voiceDialingPermissionRecord `json:"content"`
	}](t, `{"content":[{
		"iso_code": "LV",
		"name": "Latvia",
		"continent": "EUROPE",
		"country_codes": ["+371"],
		"low_risk_numbers_enabled": true,
		"high_risk_special_numbers_enabled": false,
		"high_risk_tollfraud_numbers_enabled": true,
		"url": "https://voice.twilio.com/v1/DialingPermissions/Countries/LV",
		"links": {}
	}],"meta":{"key":"content","next_page_url":null}}`).Content
	assert.Len(t, list, 1)
	c := list[0]
	assert.Equal(t, "LV", c.IsoCode)
	assert.Equal(t, "Latvia", c.Name)
	assert.Equal(t, "EUROPE", c.Continent)
	assert.Equal(t, []string{"+371"}, c.CountryCodes)
	assert.True(t, c.LowRiskNumbersEnabled)
	assert.False(t, c.HighRiskSpecialNumbersEnabled)
	assert.True(t, c.HighRiskTollFraudNumbersEnabled)
}

func TestRuntimePhoneNumberApplications(t *testing.T) {
	root := testRoot(t)
	numbers := root.GetPhoneNumbers()
	require.NoError(t, numbers.Error)
	require.Len(t, numbers.Data, 2)

	first := numbers.Data[0].(*mqlTwilioPhoneNumber)
	assert.Equal(t, map[string]any{"voice": true, "sms": true}, first.Capabilities.Data)
	assert.True(t, first.WebhooksUseHttps.Data)
	app := first.GetVoiceApplication()
	require.NoError(t, app.Error)
	require.NotNil(t, app.Data)
	assert.Equal(t, "IVR", app.Data.FriendlyName.Data)
	assert.Equal(t, "hooks.example.com:8443", app.Data.VoiceUrlHost.Data, "only the host of a webhook URL is exposed")
	assert.Equal(t, "https", app.Data.VoiceUrlScheme.Data)
	assert.True(t, first.GetVoiceUrlHost().IsNull(), "no voice URL is set")
	smsApp := first.GetSmsApplication()
	require.NoError(t, smsApp.Error)
	assert.Nil(t, smsApp.Data, "no SMS application is set")

	// The second number points at an application the account does not have.
	second := numbers.Data[1].(*mqlTwilioPhoneNumber)
	assert.False(t, second.WebhooksUseHttps.Data)
	assert.Equal(t, "example.com", second.SmsUrlHost.Data)
	assert.Equal(t, "http", second.SmsUrlScheme.Data)
	gone := second.GetVoiceApplication()
	require.NoError(t, gone.Error)
	assert.Nil(t, gone.Data)
}

func TestRuntimeSipDomainMappings(t *testing.T) {
	root := testRoot(t)
	domains := root.GetSipDomains()
	require.NoError(t, domains.Error)
	require.Len(t, domains.Data, 1)
	d := domains.Data[0].(*mqlTwilioSipDomain)
	assert.True(t, d.SecureMediaRequired.Data)

	calls := d.GetAuthCallsCredentialLists()
	require.NoError(t, calls.Error)
	assert.Equal(t, []string{"CLaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, sids(t, calls.Data))

	acls := d.GetAuthCallsIpAccessControlLists()
	require.NoError(t, acls.Error)
	assert.Equal(t, []string{"ALaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, sids(t, acls.Data))

	regs := d.GetAuthRegistrationsCredentialLists()
	require.NoError(t, regs.Error)
	assert.Empty(t, regs.Data)

	acl := acls.Data[0].(*mqlTwilioSipIpAccessControlList)
	addrs := acl.GetIpAddresses()
	require.NoError(t, addrs.Error)
	require.Len(t, addrs.Data, 1)
	addr := addrs.Data[0].(*mqlTwilioSipIpAccessControlListIpAddress)
	assert.Equal(t, "192.0.2.0", addr.IpAddress.Data)
	assert.Equal(t, int64(24), addr.CidrPrefixLength.Data)

	cl := calls.Data[0].(*mqlTwilioSipCredentialList)
	creds := cl.GetCredentials()
	require.NoError(t, creds.Error)
	require.Len(t, creds.Data, 1)
	assert.Equal(t, "desk-phone", creds.Data[0].(*mqlTwilioSipCredentialListCredential).Username.Data)
}

func TestRuntimeApplicationInitByUnknownSid(t *testing.T) {
	srv := fakeTwilio(t)
	defer srv.Close()
	_, err := NewResource(testRuntime(t, srv.URL), "twilio.application", map[string]*llx.RawData{
		"sid": llx.StringData("APnotthere"),
	})
	assert.ErrorContains(t, err, "not found")
}

// Synthetic: fakeTwilio's lists. A lookup by sid returns the resource the
// list created, and an unknown sid is a not-found error.
func TestRuntimeInitBySid(t *testing.T) {
	srv := fakeTwilio(t)
	defer srv.Close()
	runtime := testRuntime(t, srv.URL)
	root, err := twilioRoot(runtime)
	require.NoError(t, err)

	cases := []struct {
		resource string
		key      string
		value    string
		list     func() []any
	}{
		{"twilio.phoneNumber", "sid", "PNaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", func() []any { return root.GetPhoneNumbers().Data }},
		{"twilio.sipDomain", "sid", "SDaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", func() []any { return root.GetSipDomains().Data }},
		{"twilio.sipCredentialList", "sid", "CLbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", func() []any { return root.GetSipCredentialLists().Data }},
		{"twilio.sipIpAccessControlList", "sid", "ALaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", func() []any { return root.GetSipIpAccessControlLists().Data }},
		{"twilio.messagingService", "sid", "MGaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", func() []any { return root.GetMessagingServices().Data }},
	}
	for _, c := range cases {
		t.Run(c.resource, func(t *testing.T) {
			got, err := NewResource(runtime, c.resource, map[string]*llx.RawData{c.key: llx.StringData(c.value)})
			require.NoError(t, err)
			var want any
			for _, item := range c.list() {
				if item.(sidResource).GetSid().Data == c.value {
					want = item
				}
			}
			require.NotNil(t, want)
			assert.Same(t, want, got)

			_, err = NewResource(runtime, c.resource, map[string]*llx.RawData{c.key: llx.StringData("XXnotthere")})
			assert.ErrorContains(t, err, "not found")
		})
	}

	lv, err := NewResource(runtime, "twilio.voiceDialingPermission", map[string]*llx.RawData{"isoCode": llx.StringData("LV")})
	require.NoError(t, err)
	assert.True(t, lv.(*mqlTwilioVoiceDialingPermission).HighRiskTollFraudNumbersEnabled.Data)
	_, err = NewResource(runtime, "twilio.voiceDialingPermission", map[string]*llx.RawData{"isoCode": llx.StringData("ZZ")})
	assert.ErrorContains(t, err, "not found")

	// The 404 of a list the fake does not serve surfaces, not a not-found.
	_, err = NewResource(runtime, "twilio.apiKey", map[string]*llx.RawData{"sid": llx.StringData("SK1")})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "with sid")
}
