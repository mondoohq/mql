// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"

	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/twilio/connection"
)

// --- messaging services ----------------------------------------------------

type messagingServiceRecord struct {
	Sid                       string `json:"sid"`
	FriendlyName              string `json:"friendly_name"`
	InboundRequestURL         string `json:"inbound_request_url"`
	InboundMethod             string `json:"inbound_method"`
	FallbackURL               string `json:"fallback_url"`
	FallbackMethod            string `json:"fallback_method"`
	StatusCallback            string `json:"status_callback"`
	UseInboundWebhookOnNumber bool   `json:"use_inbound_webhook_on_number"`
	StickySender              bool   `json:"sticky_sender"`
	MmsConverter              bool   `json:"mms_converter"`
	SmartEncoding             bool   `json:"smart_encoding"`
	ScanMessageContent        string `json:"scan_message_content"`
	FallbackToLongCode        bool   `json:"fallback_to_long_code"`
	AreaCodeGeomatch          bool   `json:"area_code_geomatch"`
	SynchronousValidation     bool   `json:"synchronous_validation"`
	ValidityPeriod            int64  `json:"validity_period"`
	Usecase                   string `json:"usecase"`
	UsAppToPersonRegistered   bool   `json:"us_app_to_person_registered"`
	DateCreated               string `json:"date_created"`
	DateUpdated               string `json:"date_updated"`
}

func (m messagingServiceRecord) webhooksUseHTTPS() bool {
	return allHTTPS(m.InboundRequestURL, m.FallbackURL, m.StatusCallback)
}

func initTwilioMessagingService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initBySid(runtime, args, "twilio.messagingService", (*mqlTwilio).GetMessagingServices)
}

func (m *mqlTwilioMessagingService) id() (string, error) {
	return m.Sid.Data, nil
}

func (r *mqlTwilio) messagingServices() ([]any, error) {
	conn := twilioConn(r.MqlRuntime)
	services, err := listOf[messagingServiceRecord](context.Background(), conn, connection.HostMessaging, "/v1/Services", "services")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, m := range services {
		args := map[string]*llx.RawData{
			"__id":                         llx.StringData(m.Sid),
			"sid":                          llx.StringData(m.Sid),
			"friendlyName":                 llx.StringData(m.FriendlyName),
			"inboundMethod":                llx.StringData(m.InboundMethod),
			"fallbackMethod":               llx.StringData(m.FallbackMethod),
			"useInboundWebhookOnNumber":    llx.BoolData(m.UseInboundWebhookOnNumber),
			"stickySenderEnabled":          llx.BoolData(m.StickySender),
			"mmsConverterEnabled":          llx.BoolData(m.MmsConverter),
			"smartEncodingEnabled":         llx.BoolData(m.SmartEncoding),
			"scanMessageContent":           llx.StringData(m.ScanMessageContent),
			"fallbackToLongCodeEnabled":    llx.BoolData(m.FallbackToLongCode),
			"areaCodeGeomatchEnabled":      llx.BoolData(m.AreaCodeGeomatch),
			"synchronousValidationEnabled": llx.BoolData(m.SynchronousValidation),
			"validityPeriodSeconds":        llx.IntData(m.ValidityPeriod),
			"useCase":                      llx.StringData(m.Usecase),
			"usAppToPersonRegistered":      llx.BoolData(m.UsAppToPersonRegistered),
			"webhooksUseHttps":             llx.BoolData(m.webhooksUseHTTPS()),
			"createdAt":                    llx.TimeDataPtr(parseTime(m.DateCreated)),
			"updatedAt":                    llx.TimeDataPtr(parseTime(m.DateUpdated)),
		}
		setURL(args, "inboundRequest", m.InboundRequestURL)
		setURL(args, "fallback", m.FallbackURL)
		setURL(args, "statusCallback", m.StatusCallback)
		obj, err := CreateResource(r.MqlRuntime, "twilio.messagingService", args)
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// phoneNumbers resolves the sender pool of the service against the account's
// phone numbers. A sender pool entry's sid is the SID of the phone number. An
// entry the account's list does not hold is skipped with a warning.
func (m *mqlTwilioMessagingService) phoneNumbers() ([]any, error) {
	conn := twilioConn(m.MqlRuntime)
	entries, err := listOf[mappingRecord](context.Background(), conn, connection.HostMessaging, "/v1/Services/"+url.PathEscape(m.Sid.Data)+"/PhoneNumbers", "phone_numbers")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, e := range entries {
		n, err := bySid[*mqlTwilioPhoneNumber](m.MqlRuntime, "twilio.phoneNumber", (*mqlTwilio).GetPhoneNumbers, e.Sid)
		if err != nil {
			return nil, err
		}
		if n == nil {
			// A sender pool can hold a number of another account (a
			// subaccount's), which the account's own list does not have.
			log.Warn().Str("service", m.Sid.Data).Str("phoneNumber", e.Sid).
				Msg("twilio> messaging service sender is not in the account's phone numbers, skipping it")
			continue
		}
		res = append(res, n)
	}
	return res, nil
}

// --- Verify services -------------------------------------------------------

type verifyServiceRecord struct {
	Sid                            string         `json:"sid"`
	FriendlyName                   string         `json:"friendly_name"`
	CodeLength                     int64          `json:"code_length"`
	LookupEnabled                  bool           `json:"lookup_enabled"`
	Psd2Enabled                    bool           `json:"psd2_enabled"`
	SkipSmsToLandlines             bool           `json:"skip_sms_to_landlines"`
	DtmfInputRequired              bool           `json:"dtmf_input_required"`
	TtsName                        string         `json:"tts_name"`
	DoNotShareWarningEnabled       bool           `json:"do_not_share_warning_enabled"`
	CustomCodeEnabled              bool           `json:"custom_code_enabled"`
	VerifyEventSubscriptionEnabled bool           `json:"verify_event_subscription_enabled"`
	Push                           map[string]any `json:"push"`
	Totp                           map[string]any `json:"totp"`
	DateCreated                    string         `json:"date_created"`
	DateUpdated                    string         `json:"date_updated"`
}

func initTwilioVerifyService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initBySid(runtime, args, "twilio.verifyService", (*mqlTwilio).GetVerifyServices)
}

func (v *mqlTwilioVerifyService) id() (string, error) {
	return v.Sid.Data, nil
}

// dictOrNil keeps an absent object null, so "not configured" stays apart from
// "configured empty".
func dictOrNil(m map[string]any) *llx.RawData {
	if m == nil {
		return llx.NilData
	}
	return llx.DictData(m)
}

func (r *mqlTwilio) verifyServices() ([]any, error) {
	conn := twilioConn(r.MqlRuntime)
	services, err := listOf[verifyServiceRecord](context.Background(), conn, connection.HostVerify, "/v2/Services", "services")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, v := range services {
		obj, err := CreateResource(r.MqlRuntime, "twilio.verifyService", map[string]*llx.RawData{
			"__id":                           llx.StringData(v.Sid),
			"sid":                            llx.StringData(v.Sid),
			"friendlyName":                   llx.StringData(v.FriendlyName),
			"codeLength":                     llx.IntData(v.CodeLength),
			"lookupEnabled":                  llx.BoolData(v.LookupEnabled),
			"psd2Enabled":                    llx.BoolData(v.Psd2Enabled),
			"skipSmsToLandlines":             llx.BoolData(v.SkipSmsToLandlines),
			"dtmfInputRequired":              llx.BoolData(v.DtmfInputRequired),
			"ttsName":                        llx.StringData(v.TtsName),
			"doNotShareWarningEnabled":       llx.BoolData(v.DoNotShareWarningEnabled),
			"customCodeEnabled":              llx.BoolData(v.CustomCodeEnabled),
			"verifyEventSubscriptionEnabled": llx.BoolData(v.VerifyEventSubscriptionEnabled),
			"push":                           dictOrNil(v.Push),
			"totp":                           dictOrNil(v.Totp),
			"createdAt":                      llx.TimeDataPtr(parseTime(v.DateCreated)),
			"updatedAt":                      llx.TimeDataPtr(parseTime(v.DateUpdated)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// --- SMS geo permissions and pumping protection ----------------------------

type messagingGeoPermissionRecord struct {
	IsoCode string `json:"country_code"`
	Type    string `json:"type"`
	Enabled bool   `json:"enabled"`
}

func initTwilioMessagingGeoPermission(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	return initByKey(runtime, args, "twilio.messagingGeoPermission", "isoCode", (*mqlTwilio).GetMessagingGeoPermissions,
		func(r plugin.Resource) string {
			if p, ok := r.(*mqlTwilioMessagingGeoPermission); ok {
				return p.IsoCode.Data
			}
			return ""
		})
}

func (p *mqlTwilioMessagingGeoPermission) id() (string, error) {
	return p.Type.Data + "/" + p.IsoCode.Data, nil
}

// messagingGeoPermissions reads the permissions through the list walk, which
// follows meta.next_page_url when the API pages them and reads the one page
// otherwise, so a paged answer is never cut to its first page.
func (r *mqlTwilio) messagingGeoPermissions() ([]any, error) {
	permissions, err := listOf[messagingGeoPermissionRecord](context.Background(), twilioConn(r.MqlRuntime), connection.HostAccounts, "/v1/Messaging/GeoPermissions", "permissions")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, p := range permissions {
		obj, err := CreateResource(r.MqlRuntime, "twilio.messagingGeoPermission", map[string]*llx.RawData{
			"__id":    llx.StringData(p.Type + "/" + p.IsoCode),
			"isoCode": llx.StringData(p.IsoCode),
			"type":    llx.StringData(p.Type),
			"enabled": llx.BoolData(p.Enabled),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

func (r *mqlTwilio) inheritsMessagingGeoPermissions() (bool, error) {
	var body struct {
		Inheritance *bool `json:"inheritance"`
	}
	if err := twilioConn(r.MqlRuntime).Get(context.Background(), connection.HostAccounts, "/v1/Messaging/GeoPermissions/Inheritance", &body); err != nil {
		return false, twilioConn(r.MqlRuntime).Classify(err)
	}
	if body.Inheritance == nil {
		r.InheritsMessagingGeoPermissions.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *body.Inheritance, nil
}

type smsPumpingProtectionRecord struct {
	ProtectionMode                string         `json:"protection_mode"`
	DefaultProtectionLevel        string         `json:"default_protection_level"`
	MessageIntent                 string         `json:"message_intent"`
	CountrySpecificProtectionLvls map[string]any `json:"country_specific_protection_level"`
}

// smsPumpingProtection reads the SMS pumping protection settings once for the
// fields that report them.
func (r *mqlTwilio) smsPumpingProtection() (*smsPumpingProtectionRecord, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.smsPumpingFetched {
		return r.smsPumping, nil
	}
	var rec smsPumpingProtectionRecord
	if err := twilioConn(r.MqlRuntime).Get(context.Background(), connection.HostAccounts, "/v1/Messaging/SmsPumpingProtection", &rec); err != nil {
		return nil, twilioConn(r.MqlRuntime).Classify(err)
	}
	r.smsPumping = &rec
	r.smsPumpingFetched = true
	return r.smsPumping, nil
}

func (r *mqlTwilio) smsPumpingProtectionMode() (string, error) {
	rec, err := r.smsPumpingProtection()
	if err != nil {
		return "", err
	}
	return rec.ProtectionMode, nil
}

func (r *mqlTwilio) smsPumpingProtectionDefaultLevel() (string, error) {
	rec, err := r.smsPumpingProtection()
	if err != nil {
		return "", err
	}
	return rec.DefaultProtectionLevel, nil
}

func (r *mqlTwilio) smsPumpingProtectionMessageIntent() (string, error) {
	rec, err := r.smsPumpingProtection()
	if err != nil {
		return "", err
	}
	return rec.MessageIntent, nil
}

func (r *mqlTwilio) smsPumpingProtectionCountryLevels() (any, error) {
	rec, err := r.smsPumpingProtection()
	if err != nil {
		return nil, err
	}
	if rec.CountrySpecificProtectionLvls == nil {
		r.SmsPumpingProtectionCountryLevels.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return rec.CountrySpecificProtectionLvls, nil
}
