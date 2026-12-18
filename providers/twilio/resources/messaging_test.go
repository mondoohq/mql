// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/twilio/connection"
)

func TestMessagingServiceRecordDecodes(t *testing.T) {
	// Synthetic: from https://www.twilio.com/docs/messaging/api/service-resource
	list := decode[struct {
		Services []messagingServiceRecord `json:"services"`
	}](t, `{"services":[{
		"account_sid": "ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"area_code_geomatch": true,
		"date_created": "2015-07-30T20:12:31Z",
		"date_updated": "2015-07-30T20:12:33Z",
		"fallback_method": "POST",
		"fallback_to_long_code": true,
		"fallback_url": "https://www.example.com/fallback",
		"friendly_name": "My Service!",
		"inbound_method": "POST",
		"inbound_request_url": "https://www.example.com/",
		"mms_converter": true,
		"scan_message_content": "inherit",
		"sid": "MGaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"smart_encoding": false,
		"status_callback": "http://www.example.com/status",
		"sticky_sender": true,
		"synchronous_validation": true,
		"validity_period": 600,
		"usecase": "marketing",
		"us_app_to_person_registered": false,
		"use_inbound_webhook_on_number": true
	}],"meta":{"key":"services","next_page_url":null}}`).Services
	assert.Len(t, list, 1)
	m := list[0]
	assert.Equal(t, "MGaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", m.Sid)
	assert.Equal(t, "My Service!", m.FriendlyName)
	assert.Equal(t, "https://www.example.com/", m.InboundRequestURL)
	assert.Equal(t, "POST", m.InboundMethod)
	assert.Equal(t, "https://www.example.com/fallback", m.FallbackURL)
	assert.Equal(t, "http://www.example.com/status", m.StatusCallback)
	assert.True(t, m.UseInboundWebhookOnNumber)
	assert.True(t, m.StickySender)
	assert.True(t, m.MmsConverter)
	assert.False(t, m.SmartEncoding)
	assert.Equal(t, "inherit", m.ScanMessageContent)
	assert.True(t, m.FallbackToLongCode)
	assert.True(t, m.AreaCodeGeomatch)
	assert.True(t, m.SynchronousValidation)
	assert.Equal(t, int64(600), m.ValidityPeriod)
	assert.Equal(t, "marketing", m.Usecase)
	assert.False(t, m.UsAppToPersonRegistered)
	assert.Equal(t, "2015-07-30T20:12:31Z", m.DateCreated)
	// The status callback is plain HTTP.
	assert.False(t, m.webhooksUseHTTPS())
}

func TestMessagingServicePhoneNumbersDecode(t *testing.T) {
	// Synthetic: from https://www.twilio.com/docs/messaging/api/phonenumber-resource
	list := decode[struct {
		PhoneNumbers []mappingRecord `json:"phone_numbers"`
	}](t, `{"phone_numbers":[{"sid":"PNaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"service_sid":"MGaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","phone_number":"+987654321","country_code":"US",
		"capabilities":["MMS","SMS","Voice"]}],"meta":{"key":"phone_numbers","next_page_url":null}}`).PhoneNumbers
	assert.Equal(t, []mappingRecord{{Sid: "PNaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}, list)
}

func TestVerifyServiceRecordDecodes(t *testing.T) {
	// Synthetic: from https://www.twilio.com/docs/verify/api/service
	v := decode[verifyServiceRecord](t, `{
		"sid": "VAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"account_sid": "ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"friendly_name": "name",
		"code_length": 6,
		"lookup_enabled": true,
		"psd2_enabled": false,
		"skip_sms_to_landlines": true,
		"dtmf_input_required": true,
		"tts_name": "name",
		"do_not_share_warning_enabled": true,
		"custom_code_enabled": false,
		"verify_event_subscription_enabled": true,
		"push": {"include_date": false, "apn_credential_sid": "CRaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "fcm_credential_sid": null},
		"totp": {"issuer": "test-issuer", "time_step": 30, "code_length": 3, "skew": 2},
		"default_template_sid": "HJaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"date_created": "2015-07-30T20:00:00Z",
		"date_updated": "2015-07-30T20:00:00Z"
	}`)
	assert.Equal(t, "VAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", v.Sid)
	assert.Equal(t, "name", v.FriendlyName)
	assert.Equal(t, int64(6), v.CodeLength)
	assert.True(t, v.LookupEnabled)
	assert.False(t, v.Psd2Enabled)
	assert.True(t, v.SkipSmsToLandlines)
	assert.True(t, v.DtmfInputRequired)
	assert.Equal(t, "name", v.TtsName)
	assert.True(t, v.DoNotShareWarningEnabled)
	assert.False(t, v.CustomCodeEnabled)
	assert.True(t, v.VerifyEventSubscriptionEnabled)
	assert.Equal(t, "test-issuer", v.Totp["issuer"])
	assert.Equal(t, float64(30), v.Totp["time_step"])
	assert.Equal(t, "CRaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", v.Push["apn_credential_sid"])
}

// Synthetic: an absent push or totp object and an empty one.
func TestDictOrNilKeepsAbsence(t *testing.T) {
	assert.Same(t, llx.NilData, dictOrNil(nil))
	assert.Equal(t, map[string]any{}, dictOrNil(map[string]any{}).Value)
}

func TestMessagingGeoPermissionsAndPumpingProtectionDecode(t *testing.T) {
	// Synthetic: from https://www.twilio.com/docs/messaging/api/geo-permissions-resource
	geo := decode[struct {
		Permissions []messagingGeoPermissionRecord `json:"permissions"`
	}](t, `{"permissions":[
		{"country_code":"US","type":"country","enabled":true,"error_code":0,"error_messages":[]},
		{"country_code":"CU","type":"country","enabled":false,"error_code":0,"error_messages":[]}
	]}`).Permissions
	assert.Equal(t, []messagingGeoPermissionRecord{
		{IsoCode: "US", Type: "country", Enabled: true},
		{IsoCode: "CU", Type: "country", Enabled: false},
	}, geo)

	// Synthetic: from https://www.twilio.com/docs/messaging/api/sms-pumping-protection-resource
	p := decode[smsPumpingProtectionRecord](t, `{
		"protection_mode": "sms-pumping-protection",
		"default_protection_level": "medium",
		"message_intent": "otp",
		"country_specific_protection_level": {"US": "high"}
	}`)
	assert.Equal(t, "sms-pumping-protection", p.ProtectionMode)
	assert.Equal(t, "medium", p.DefaultProtectionLevel)
	assert.Equal(t, "otp", p.MessageIntent)
	assert.Equal(t, map[string]any{"US": "high"}, p.CountrySpecificProtectionLvls)

	// Synthetic: protection disabled leaves the other settings absent.
	off := decode[smsPumpingProtectionRecord](t, `{"protection_mode":"disabled","default_protection_level":null,"message_intent":null}`)
	assert.Equal(t, "disabled", off.ProtectionMode)
	assert.Empty(t, off.DefaultProtectionLevel)
	assert.Nil(t, off.CountrySpecificProtectionLvls)
}

func TestRuntimeMessagingServiceSenderPool(t *testing.T) {
	root := testRoot(t)
	services := root.GetMessagingServices()
	require.NoError(t, services.Error)
	require.Len(t, services.Data, 1)
	svc := services.Data[0].(*mqlTwilioMessagingService)
	assert.Equal(t, int64(14400), svc.ValidityPeriodSeconds.Data)
	// The fake's sender pool also holds a number of another account, which
	// is skipped with a warning instead of failing the pool.
	pool := svc.GetPhoneNumbers()
	require.NoError(t, pool.Error)
	assert.Equal(t, []string{"PNbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, sids(t, pool.Data))
}

func TestRuntimeAccountSettings(t *testing.T) {
	root := testRoot(t)

	voice := root.GetInheritsVoiceDialingPermissions()
	require.NoError(t, voice.Error)
	assert.True(t, voice.Data)

	// A null inheritance stays null rather than reading as false.
	sms := root.GetInheritsMessagingGeoPermissions()
	require.NoError(t, sms.Error)
	assert.True(t, sms.IsNull())

	mode := root.GetSmsPumpingProtectionMode()
	require.NoError(t, mode.Error)
	assert.Equal(t, "sms-pumping-protection", mode.Data)
	assert.Equal(t, "high", root.GetSmsPumpingProtectionDefaultLevel().Data)
	assert.Equal(t, "otp", root.GetSmsPumpingProtectionMessageIntent().Data)
	levels := root.GetSmsPumpingProtectionCountryLevels()
	require.NoError(t, levels.Error)
	assert.True(t, levels.IsNull())

	// An endpoint the fake does not serve fails with the API's 404.
	keys := root.GetApiKeys()
	require.Error(t, keys.Error)
	assert.True(t, connection.IsNotFound(keys.Error))
}

func TestRuntimeMessagingGeoPermissionsFollowPages(t *testing.T) {
	// Synthetic: the GeoPermissions answer split over two pages with
	// meta.next_page_url, in the paging shape of the accounts.twilio.com
	// list endpoints; no target showed a paged answer.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/Messaging/GeoPermissions" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("Page") == "1" {
			_, _ = w.Write([]byte(`{"permissions":[{"country_code":"CU","type":"country","enabled":false}],"meta":{"next_page_url":null}}`))
			return
		}
		_, _ = w.Write([]byte(`{"permissions":[{"country_code":"US","type":"country","enabled":true}],
			"meta":{"next_page_url":"https://accounts.twilio.com/v1/Messaging/GeoPermissions?PageSize=1000&Page=1"}}`))
	}))
	defer srv.Close()
	root, err := twilioRoot(testRuntime(t, srv.URL))
	require.NoError(t, err)

	perms := root.GetMessagingGeoPermissions()
	require.NoError(t, perms.Error)
	require.Len(t, perms.Data, 2)
	assert.Equal(t, "US", perms.Data[0].(*mqlTwilioMessagingGeoPermission).IsoCode.Data)
	cu := perms.Data[1].(*mqlTwilioMessagingGeoPermission)
	assert.Equal(t, "CU", cu.IsoCode.Data)
	assert.False(t, cu.Enabled.Data)

	got, err := NewResource(root.MqlRuntime, "twilio.messagingGeoPermission", map[string]*llx.RawData{"isoCode": llx.StringData("CU")})
	require.NoError(t, err)
	assert.Same(t, cu, got)
}
