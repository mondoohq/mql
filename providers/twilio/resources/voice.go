// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/twilio/connection"
	"go.mondoo.com/mql/types"
)

// --- phone numbers ---------------------------------------------------------

type phoneNumberRecord struct {
	Sid                    string          `json:"sid"`
	PhoneNumber            string          `json:"phone_number"`
	FriendlyName           string          `json:"friendly_name"`
	Origin                 string          `json:"origin"`
	Status                 string          `json:"status"`
	Beta                   bool            `json:"beta"`
	Capabilities           map[string]bool `json:"capabilities"`
	VoiceURL               string          `json:"voice_url"`
	VoiceMethod            string          `json:"voice_method"`
	VoiceFallbackURL       string          `json:"voice_fallback_url"`
	VoiceFallbackMethod    string          `json:"voice_fallback_method"`
	VoiceCallerIDLookup    bool            `json:"voice_caller_id_lookup"`
	VoiceReceiveMode       string          `json:"voice_receive_mode"`
	VoiceApplicationSid    string          `json:"voice_application_sid"`
	SmsURL                 string          `json:"sms_url"`
	SmsMethod              string          `json:"sms_method"`
	SmsFallbackURL         string          `json:"sms_fallback_url"`
	SmsFallbackMethod      string          `json:"sms_fallback_method"`
	SmsApplicationSid      string          `json:"sms_application_sid"`
	StatusCallback         string          `json:"status_callback"`
	StatusCallbackMethod   string          `json:"status_callback_method"`
	EmergencyStatus        string          `json:"emergency_status"`
	EmergencyAddressStatus string          `json:"emergency_address_status"`
	AddressRequirements    string          `json:"address_requirements"`
	DateCreated            string          `json:"date_created"`
	DateUpdated            string          `json:"date_updated"`
}

func (p phoneNumberRecord) webhooksUseHTTPS() bool {
	return allHTTPS(p.VoiceURL, p.VoiceFallbackURL, p.SmsURL, p.SmsFallbackURL, p.StatusCallback)
}

func capabilitiesData(c map[string]bool) map[string]any {
	res := make(map[string]any, len(c))
	for k, v := range c {
		res[k] = v
	}
	return res
}

type mqlTwilioPhoneNumberInternal struct {
	cacheVoiceApplicationSid string
	cacheSmsApplicationSid   string
}

func initTwilioPhoneNumber(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initBySid(runtime, args, "twilio.phoneNumber", (*mqlTwilio).GetPhoneNumbers)
}

func (p *mqlTwilioPhoneNumber) id() (string, error) {
	return p.Sid.Data, nil
}

func (r *mqlTwilio) phoneNumbers() ([]any, error) {
	conn := twilioConn(r.MqlRuntime)
	numbers, err := listOf[phoneNumberRecord](context.Background(), conn, connection.HostAPI, conn.AccountPath("/IncomingPhoneNumbers.json"), "incoming_phone_numbers")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, p := range numbers {
		args := map[string]*llx.RawData{
			"__id":                   llx.StringData(p.Sid),
			"sid":                    llx.StringData(p.Sid),
			"phoneNumber":            llx.StringData(p.PhoneNumber),
			"friendlyName":           llx.StringData(p.FriendlyName),
			"origin":                 llx.StringData(p.Origin),
			"status":                 llx.StringData(p.Status),
			"beta":                   llx.BoolData(p.Beta),
			"capabilities":           llx.MapData(capabilitiesData(p.Capabilities), types.Bool),
			"voiceMethod":            llx.StringData(p.VoiceMethod),
			"voiceFallbackMethod":    llx.StringData(p.VoiceFallbackMethod),
			"voiceCallerIdLookup":    llx.BoolData(p.VoiceCallerIDLookup),
			"voiceReceiveMode":       llx.StringData(p.VoiceReceiveMode),
			"smsMethod":              llx.StringData(p.SmsMethod),
			"smsFallbackMethod":      llx.StringData(p.SmsFallbackMethod),
			"statusCallbackMethod":   llx.StringData(p.StatusCallbackMethod),
			"webhooksUseHttps":       llx.BoolData(p.webhooksUseHTTPS()),
			"emergencyStatus":        llx.StringData(p.EmergencyStatus),
			"emergencyAddressStatus": llx.StringData(p.EmergencyAddressStatus),
			"addressRequirements":    llx.StringData(p.AddressRequirements),
			"createdAt":              llx.TimeDataPtr(parseTime(p.DateCreated)),
			"updatedAt":              llx.TimeDataPtr(parseTime(p.DateUpdated)),
		}
		setURL(args, "voice", p.VoiceURL)
		setURL(args, "voiceFallback", p.VoiceFallbackURL)
		setURL(args, "sms", p.SmsURL)
		setURL(args, "smsFallback", p.SmsFallbackURL)
		setURL(args, "statusCallback", p.StatusCallback)
		obj, err := CreateResource(r.MqlRuntime, "twilio.phoneNumber", args)
		if err != nil {
			return nil, err
		}
		num := obj.(*mqlTwilioPhoneNumber)
		num.cacheVoiceApplicationSid = p.VoiceApplicationSid
		num.cacheSmsApplicationSid = p.SmsApplicationSid
		res = append(res, num)
	}
	return res, nil
}

// applicationBySid resolves an application SID against the account's
// applications list, which the runtime reads once.
func applicationBySid(runtime *plugin.Runtime, sid string) (*mqlTwilioApplication, error) {
	return bySid[*mqlTwilioApplication](runtime, "twilio.application", (*mqlTwilio).GetApplications, sid)
}

func (p *mqlTwilioPhoneNumber) voiceApplication() (*mqlTwilioApplication, error) {
	app, err := applicationBySid(p.MqlRuntime, p.cacheVoiceApplicationSid)
	if err != nil {
		return nil, err
	}
	if app == nil {
		p.VoiceApplication.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return app, nil
}

func (p *mqlTwilioPhoneNumber) smsApplication() (*mqlTwilioApplication, error) {
	app, err := applicationBySid(p.MqlRuntime, p.cacheSmsApplicationSid)
	if err != nil {
		return nil, err
	}
	if app == nil {
		p.SmsApplication.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return app, nil
}

// --- TwiML apps ------------------------------------------------------------

type applicationRecord struct {
	Sid                             string `json:"sid"`
	FriendlyName                    string `json:"friendly_name"`
	APIVersion                      string `json:"api_version"`
	VoiceURL                        string `json:"voice_url"`
	VoiceMethod                     string `json:"voice_method"`
	VoiceFallbackURL                string `json:"voice_fallback_url"`
	VoiceFallbackMethod             string `json:"voice_fallback_method"`
	VoiceCallerIDLookup             bool   `json:"voice_caller_id_lookup"`
	StatusCallback                  string `json:"status_callback"`
	StatusCallbackMethod            string `json:"status_callback_method"`
	SmsURL                          string `json:"sms_url"`
	SmsMethod                       string `json:"sms_method"`
	SmsFallbackURL                  string `json:"sms_fallback_url"`
	SmsFallbackMethod               string `json:"sms_fallback_method"`
	SmsStatusCallback               string `json:"sms_status_callback"`
	MessageStatusCallback           string `json:"message_status_callback"`
	PublicApplicationConnectEnabled bool   `json:"public_application_connect_enabled"`
	DateCreated                     string `json:"date_created"`
	DateUpdated                     string `json:"date_updated"`
}

func (a applicationRecord) webhooksUseHTTPS() bool {
	return allHTTPS(a.VoiceURL, a.VoiceFallbackURL, a.StatusCallback, a.SmsURL,
		a.SmsFallbackURL, a.SmsStatusCallback, a.MessageStatusCallback)
}

func (a *mqlTwilioApplication) id() (string, error) {
	return a.Sid.Data, nil
}

func initTwilioApplication(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	sidArg, ok := args["sid"]
	if !ok {
		return nil, nil, errors.New("twilio.application requires a sid")
	}
	sid, _ := sidArg.Value.(string)
	app, err := applicationBySid(runtime, sid)
	if err != nil {
		return nil, nil, err
	}
	if app == nil {
		return nil, nil, fmt.Errorf("twilio.application with sid %q not found", sid)
	}
	return nil, app, nil
}

func (r *mqlTwilio) applications() ([]any, error) {
	conn := twilioConn(r.MqlRuntime)
	apps, err := listOf[applicationRecord](context.Background(), conn, connection.HostAPI, conn.AccountPath("/Applications.json"), "applications")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, a := range apps {
		args := map[string]*llx.RawData{
			"__id":                            llx.StringData(a.Sid),
			"sid":                             llx.StringData(a.Sid),
			"friendlyName":                    llx.StringData(a.FriendlyName),
			"apiVersion":                      llx.StringData(a.APIVersion),
			"voiceMethod":                     llx.StringData(a.VoiceMethod),
			"voiceFallbackMethod":             llx.StringData(a.VoiceFallbackMethod),
			"voiceCallerIdLookup":             llx.BoolData(a.VoiceCallerIDLookup),
			"statusCallbackMethod":            llx.StringData(a.StatusCallbackMethod),
			"smsMethod":                       llx.StringData(a.SmsMethod),
			"smsFallbackMethod":               llx.StringData(a.SmsFallbackMethod),
			"publicApplicationConnectEnabled": llx.BoolData(a.PublicApplicationConnectEnabled),
			"webhooksUseHttps":                llx.BoolData(a.webhooksUseHTTPS()),
			"createdAt":                       llx.TimeDataPtr(parseTime(a.DateCreated)),
			"updatedAt":                       llx.TimeDataPtr(parseTime(a.DateUpdated)),
		}
		setURL(args, "voice", a.VoiceURL)
		setURL(args, "voiceFallback", a.VoiceFallbackURL)
		setURL(args, "statusCallback", a.StatusCallback)
		setURL(args, "sms", a.SmsURL)
		setURL(args, "smsFallback", a.SmsFallbackURL)
		setURL(args, "smsStatusCallback", a.SmsStatusCallback)
		setURL(args, "messageStatusCallback", a.MessageStatusCallback)
		obj, err := CreateResource(r.MqlRuntime, "twilio.application", args)
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// --- SIP -------------------------------------------------------------------

type sipDomainRecord struct {
	Sid                       string `json:"sid"`
	DomainName                string `json:"domain_name"`
	FriendlyName              string `json:"friendly_name"`
	AuthType                  string `json:"auth_type"`
	VoiceURL                  string `json:"voice_url"`
	VoiceMethod               string `json:"voice_method"`
	VoiceFallbackURL          string `json:"voice_fallback_url"`
	VoiceFallbackMethod       string `json:"voice_fallback_method"`
	VoiceStatusCallbackURL    string `json:"voice_status_callback_url"`
	VoiceStatusCallbackMethod string `json:"voice_status_callback_method"`
	SipRegistration           bool   `json:"sip_registration"`
	EmergencyCallingEnabled   bool   `json:"emergency_calling_enabled"`
	Secure                    bool   `json:"secure"`
	DateCreated               string `json:"date_created"`
	DateUpdated               string `json:"date_updated"`
}

func (d sipDomainRecord) webhooksUseHTTPS() bool {
	return allHTTPS(d.VoiceURL, d.VoiceFallbackURL, d.VoiceStatusCallbackURL)
}

func initTwilioSipDomain(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initBySid(runtime, args, "twilio.sipDomain", (*mqlTwilio).GetSipDomains)
}

func (d *mqlTwilioSipDomain) id() (string, error) {
	return d.Sid.Data, nil
}

func (r *mqlTwilio) sipDomains() ([]any, error) {
	conn := twilioConn(r.MqlRuntime)
	domains, err := listOf[sipDomainRecord](context.Background(), conn, connection.HostAPI, conn.AccountPath("/SIP/Domains.json"), "domains")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, d := range domains {
		args := map[string]*llx.RawData{
			"__id":                      llx.StringData(d.Sid),
			"sid":                       llx.StringData(d.Sid),
			"domainName":                llx.StringData(d.DomainName),
			"friendlyName":              llx.StringData(d.FriendlyName),
			"authType":                  llx.StringData(d.AuthType),
			"voiceMethod":               llx.StringData(d.VoiceMethod),
			"voiceFallbackMethod":       llx.StringData(d.VoiceFallbackMethod),
			"voiceStatusCallbackMethod": llx.StringData(d.VoiceStatusCallbackMethod),
			"sipRegistrationEnabled":    llx.BoolData(d.SipRegistration),
			"emergencyCallingEnabled":   llx.BoolData(d.EmergencyCallingEnabled),
			"secureMediaRequired":       llx.BoolData(d.Secure),
			"webhooksUseHttps":          llx.BoolData(d.webhooksUseHTTPS()),
			"createdAt":                 llx.TimeDataPtr(parseTime(d.DateCreated)),
			"updatedAt":                 llx.TimeDataPtr(parseTime(d.DateUpdated)),
		}
		setURL(args, "voice", d.VoiceURL)
		setURL(args, "voiceFallback", d.VoiceFallbackURL)
		setURL(args, "voiceStatusCallback", d.VoiceStatusCallbackURL)
		obj, err := CreateResource(r.MqlRuntime, "twilio.sipDomain", args)
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// mappingRecord is a credential list or IP access control list mapped to a SIP
// domain. Its sid is the SID of the mapped list.
type mappingRecord struct {
	Sid string `json:"sid"`
}

// mappedLists reads a SIP domain's mappings and resolves each against the
// account's list of that kind. A mapping to a list the account list does not
// hold is skipped with a warning naming its sid, so a shorter list is never
// silent.
func (d *mqlTwilioSipDomain) mappedLists(suffix, name string, all func(*mqlTwilio) *plugin.TValue[[]any]) ([]any, error) {
	conn := twilioConn(d.MqlRuntime)
	path := conn.AccountPath("/SIP/Domains/" + url.PathEscape(d.Sid.Data) + suffix)
	mappings, err := listOf[mappingRecord](context.Background(), conn, connection.HostAPI, path, "contents")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, m := range mappings {
		item, err := bySid[plugin.Resource](d.MqlRuntime, name, all, m.Sid)
		if err != nil {
			return nil, err
		}
		if item == nil {
			log.Warn().Str("domain", d.Sid.Data).Str("mapping", m.Sid).Str("path", suffix).
				Msg("twilio> SIP domain maps a list that is not in the account's list, skipping it")
			continue
		}
		res = append(res, item)
	}
	return res, nil
}

func (d *mqlTwilioSipDomain) authCallsCredentialLists() ([]any, error) {
	return d.mappedLists("/Auth/Calls/CredentialListMappings.json", "twilio.sipCredentialList", (*mqlTwilio).GetSipCredentialLists)
}

func (d *mqlTwilioSipDomain) authCallsIpAccessControlLists() ([]any, error) {
	return d.mappedLists("/Auth/Calls/IpAccessControlListMappings.json", "twilio.sipIpAccessControlList", (*mqlTwilio).GetSipIpAccessControlLists)
}

func (d *mqlTwilioSipDomain) authRegistrationsCredentialLists() ([]any, error) {
	return d.mappedLists("/Auth/Registrations/CredentialListMappings.json", "twilio.sipCredentialList", (*mqlTwilio).GetSipCredentialLists)
}

type sipListRecord struct {
	Sid          string `json:"sid"`
	FriendlyName string `json:"friendly_name"`
	DateCreated  string `json:"date_created"`
	DateUpdated  string `json:"date_updated"`
}

func initTwilioSipCredentialList(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initBySid(runtime, args, "twilio.sipCredentialList", (*mqlTwilio).GetSipCredentialLists)
}

func (l *mqlTwilioSipCredentialList) id() (string, error) {
	return l.Sid.Data, nil
}

func (r *mqlTwilio) sipCredentialLists() ([]any, error) {
	conn := twilioConn(r.MqlRuntime)
	lists, err := listOf[sipListRecord](context.Background(), conn, connection.HostAPI, conn.AccountPath("/SIP/CredentialLists.json"), "credential_lists")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, l := range lists {
		obj, err := CreateResource(r.MqlRuntime, "twilio.sipCredentialList", map[string]*llx.RawData{
			"__id":         llx.StringData(l.Sid),
			"sid":          llx.StringData(l.Sid),
			"friendlyName": llx.StringData(l.FriendlyName),
			"createdAt":    llx.TimeDataPtr(parseTime(l.DateCreated)),
			"updatedAt":    llx.TimeDataPtr(parseTime(l.DateUpdated)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// sipCredentialRecord is a SIP credential. The API never returns the
// password, and it is not decoded if it ever did.
type sipCredentialRecord struct {
	Sid         string `json:"sid"`
	Username    string `json:"username"`
	DateCreated string `json:"date_created"`
	DateUpdated string `json:"date_updated"`
}

func (c *mqlTwilioSipCredentialListCredential) id() (string, error) {
	return c.Sid.Data, nil
}

func (l *mqlTwilioSipCredentialList) credentials() ([]any, error) {
	conn := twilioConn(l.MqlRuntime)
	creds, err := listOf[sipCredentialRecord](context.Background(), conn, connection.HostAPI,
		conn.AccountPath("/SIP/CredentialLists/"+url.PathEscape(l.Sid.Data)+"/Credentials.json"), "credentials")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, c := range creds {
		obj, err := CreateResource(l.MqlRuntime, "twilio.sipCredentialList.credential", map[string]*llx.RawData{
			"__id":      llx.StringData(c.Sid),
			"sid":       llx.StringData(c.Sid),
			"username":  llx.StringData(c.Username),
			"createdAt": llx.TimeDataPtr(parseTime(c.DateCreated)),
			"updatedAt": llx.TimeDataPtr(parseTime(c.DateUpdated)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

func initTwilioSipIpAccessControlList(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initBySid(runtime, args, "twilio.sipIpAccessControlList", (*mqlTwilio).GetSipIpAccessControlLists)
}

func (l *mqlTwilioSipIpAccessControlList) id() (string, error) {
	return l.Sid.Data, nil
}

func (r *mqlTwilio) sipIpAccessControlLists() ([]any, error) {
	conn := twilioConn(r.MqlRuntime)
	lists, err := listOf[sipListRecord](context.Background(), conn, connection.HostAPI, conn.AccountPath("/SIP/IpAccessControlLists.json"), "ip_access_control_lists")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, l := range lists {
		obj, err := CreateResource(r.MqlRuntime, "twilio.sipIpAccessControlList", map[string]*llx.RawData{
			"__id":         llx.StringData(l.Sid),
			"sid":          llx.StringData(l.Sid),
			"friendlyName": llx.StringData(l.FriendlyName),
			"createdAt":    llx.TimeDataPtr(parseTime(l.DateCreated)),
			"updatedAt":    llx.TimeDataPtr(parseTime(l.DateUpdated)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

type sipIPAddressRecord struct {
	Sid              string `json:"sid"`
	FriendlyName     string `json:"friendly_name"`
	IPAddress        string `json:"ip_address"`
	CidrPrefixLength int64  `json:"cidr_prefix_length"`
	DateCreated      string `json:"date_created"`
	DateUpdated      string `json:"date_updated"`
}

func (a *mqlTwilioSipIpAccessControlListIpAddress) id() (string, error) {
	return a.Sid.Data, nil
}

func (l *mqlTwilioSipIpAccessControlList) ipAddresses() ([]any, error) {
	conn := twilioConn(l.MqlRuntime)
	addrs, err := listOf[sipIPAddressRecord](context.Background(), conn, connection.HostAPI,
		conn.AccountPath("/SIP/IpAccessControlLists/"+url.PathEscape(l.Sid.Data)+"/IpAddresses.json"), "ip_addresses")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, a := range addrs {
		obj, err := CreateResource(l.MqlRuntime, "twilio.sipIpAccessControlList.ipAddress", map[string]*llx.RawData{
			"__id":             llx.StringData(a.Sid),
			"sid":              llx.StringData(a.Sid),
			"friendlyName":     llx.StringData(a.FriendlyName),
			"ipAddress":        llx.StringData(a.IPAddress),
			"cidrPrefixLength": llx.IntData(a.CidrPrefixLength),
			"createdAt":        llx.TimeDataPtr(parseTime(a.DateCreated)),
			"updatedAt":        llx.TimeDataPtr(parseTime(a.DateUpdated)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// --- voice dialing permissions ---------------------------------------------

type voiceDialingPermissionRecord struct {
	IsoCode                         string   `json:"iso_code"`
	Name                            string   `json:"name"`
	Continent                       string   `json:"continent"`
	CountryCodes                    []string `json:"country_codes"`
	LowRiskNumbersEnabled           bool     `json:"low_risk_numbers_enabled"`
	HighRiskSpecialNumbersEnabled   bool     `json:"high_risk_special_numbers_enabled"`
	HighRiskTollFraudNumbersEnabled bool     `json:"high_risk_tollfraud_numbers_enabled"`
}

func initTwilioVoiceDialingPermission(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	return initByKey(runtime, args, "twilio.voiceDialingPermission", "isoCode", (*mqlTwilio).GetVoiceDialingPermissions,
		func(r plugin.Resource) string {
			if p, ok := r.(*mqlTwilioVoiceDialingPermission); ok {
				return p.IsoCode.Data
			}
			return ""
		})
}

func (p *mqlTwilioVoiceDialingPermission) id() (string, error) {
	return p.IsoCode.Data, nil
}

func (r *mqlTwilio) voiceDialingPermissions() ([]any, error) {
	conn := twilioConn(r.MqlRuntime)
	countries, err := listOf[voiceDialingPermissionRecord](context.Background(), conn, connection.HostVoice, "/v1/DialingPermissions/Countries", "content")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, c := range countries {
		codes := make([]any, 0, len(c.CountryCodes))
		for _, cc := range c.CountryCodes {
			codes = append(codes, cc)
		}
		obj, err := CreateResource(r.MqlRuntime, "twilio.voiceDialingPermission", map[string]*llx.RawData{
			"__id":                            llx.StringData(c.IsoCode),
			"isoCode":                         llx.StringData(c.IsoCode),
			"name":                            llx.StringData(c.Name),
			"continent":                       llx.StringData(c.Continent),
			"countryCodes":                    llx.ArrayData(codes, types.String),
			"lowRiskNumbersEnabled":           llx.BoolData(c.LowRiskNumbersEnabled),
			"highRiskSpecialNumbersEnabled":   llx.BoolData(c.HighRiskSpecialNumbersEnabled),
			"highRiskTollFraudNumbersEnabled": llx.BoolData(c.HighRiskTollFraudNumbersEnabled),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

func (r *mqlTwilio) inheritsVoiceDialingPermissions() (bool, error) {
	var settings struct {
		DialingPermissionsInheritance *bool `json:"dialing_permissions_inheritance"`
	}
	if err := twilioConn(r.MqlRuntime).Get(context.Background(), connection.HostVoice, "/v1/Settings", &settings); err != nil {
		return false, twilioConn(r.MqlRuntime).Classify(err)
	}
	if settings.DialingPermissionsInheritance == nil {
		r.InheritsVoiceDialingPermissions.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *settings.DialingPermissionsInheritance, nil
}
