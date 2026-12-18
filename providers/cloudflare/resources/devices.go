// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1
package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	cloudflare "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/zero_trust"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/cloudflare/connection"
	"go.mondoo.com/mql/types"
)

func (c *mqlCloudflareOneDevice) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

// teamsDevice is the response shape of the legacy WARP device inventory endpoint
// (`/accounts/{id}/devices`). cloudflare-go marks its typed device list as
// deprecated in favor of newer, differently-shaped endpoints, so we read the
// legacy endpoint via the client's generic Get to preserve the MQL schema.
type teamsDevice struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	DeviceType       string `json:"device_type"`
	Model            string `json:"model"`
	Manufacturer     string `json:"manufacturer"`
	SerialNumber     string `json:"serial_number"`
	MacAddress       string `json:"mac_address"`
	IP               string `json:"ip"`
	OSVersion        string `json:"os_version"`
	OSDistroName     string `json:"os_distro_name"`
	OSDistroRevision string `json:"os_distro_revision"`
	Version          string `json:"version"`
	Deleted          bool   `json:"deleted"`
	Created          string `json:"created"`
	Updated          string `json:"updated"`
	LastSeen         string `json:"last_seen"`
	RevokedAt        string `json:"revoked_at"`
}

func (c *mqlCloudflareOne) devices() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	records, err := cfGetPaged[teamsDevice](conn, fmt.Sprintf("accounts/%s/devices", c.AccountID))
	if err != nil {
		return degradedList(err)
	}

	var result []any
	for i := range records {
		rec := records[i]

		res, err := NewResource(c.MqlRuntime, "cloudflare.one.device", map[string]*llx.RawData{
			"id":               llx.StringData(rec.ID),
			"name":             llx.StringData(rec.Name),
			"deviceType":       llx.StringData(rec.DeviceType),
			"model":            llx.StringData(rec.Model),
			"manufacturer":     llx.StringData(rec.Manufacturer),
			"serialNumber":     llx.StringData(rec.SerialNumber),
			"macAddress":       llx.StringData(rec.MacAddress),
			"ip":               llx.StringData(rec.IP),
			"osVersion":        llx.StringData(rec.OSVersion),
			"osDistroName":     llx.StringData(rec.OSDistroName),
			"osDistroRevision": llx.StringData(rec.OSDistroRevision),
			"version":          llx.StringData(rec.Version),
			"deleted":          llx.BoolData(rec.Deleted),
			"created":          timeOrNil(parseRFC3339(rec.Created)),
			"updated":          timeOrNil(parseRFC3339(rec.Updated)),
			"lastSeen":         timeOrNil(parseRFC3339(rec.LastSeen)),
			"revokedAt":        timeOrNil(parseRFC3339(rec.RevokedAt)),
		})
		if err != nil {
			return nil, err
		}

		result = append(result, res)
	}

	return result, nil
}

func (c *mqlCloudflareOneDevicePostureRule) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

func (c *mqlCloudflareOne) devicePostureRules() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	var result []any
	iter := conn.Cf.ZeroTrust.Devices.Posture.ListAutoPaging(context.TODO(), zero_trust.DevicePostureListParams{
		AccountID: cloudflare.F(c.AccountID),
	})
	for iter.Next() {
		rec := iter.Current()

		res, err := NewResource(c.MqlRuntime, "cloudflare.one.devicePostureRule", map[string]*llx.RawData{
			"id":          llx.StringData(rec.ID),
			"name":        llx.StringData(rec.Name),
			"type":        llx.StringData(string(rec.Type)),
			"description": llx.StringData(rec.Description),
			"schedule":    llx.StringData(rec.Schedule),
			"expiration":  llx.StringData(rec.Expiration),
			"enabled":     boolOrNil(rec.Enabled, rec.JSON.Enabled.IsNull()),
			"input":       rawJSONDict(rec.JSON.Input.Raw()),
			"platforms":   devicePostureRulePlatforms(rec),
		})
		if err != nil {
			return nil, err
		}

		result = append(result, res)
	}
	if err := iter.Err(); err != nil {
		return degradedList(err)
	}

	return result, nil
}

// devicePostureRulePlatforms lists the operating systems a posture rule
// matches, or null when the rule reports no match list.
func devicePostureRulePlatforms(rec zero_trust.DevicePostureRule) *llx.RawData {
	if rec.JSON.Match.IsNull() {
		return llx.NilData
	}
	out := make([]any, 0, len(rec.Match))
	for _, m := range rec.Match {
		if m.Platform != "" {
			out = append(out, string(m.Platform))
		}
	}
	return llx.ArrayData(out, types.String)
}

func (c *mqlCloudflareOneDevicePostureIntegration) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

func (c *mqlCloudflareOne) devicePostureIntegrations() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	var result []any
	iter := conn.Cf.ZeroTrust.Devices.Posture.Integrations.ListAutoPaging(context.TODO(), zero_trust.DevicePostureIntegrationListParams{
		AccountID: cloudflare.F(c.AccountID),
	})
	for iter.Next() {
		rec := iter.Current()

		res, err := NewResource(c.MqlRuntime, "cloudflare.one.devicePostureIntegration", map[string]*llx.RawData{
			"id":       llx.StringData(rec.ID),
			"name":     llx.StringData(rec.Name),
			"type":     llx.StringData(string(rec.Type)),
			"interval": llx.StringData(rec.Interval),
		})
		if err != nil {
			return nil, err
		}

		result = append(result, res)
	}
	if err := iter.Err(); err != nil {
		return degradedList(err)
	}

	return result, nil
}

// parseRFC3339 parses an RFC3339 timestamp string, returning zero time for empty strings.
func parseRFC3339(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

// deviceSettingsProfileRecord is a WARP settings profile, decoded from the raw
// JSON of the SDK's default and custom profile responses, which are two
// distinct types with the same fields. Pointers keep a setting the API omits
// null rather than false or zero.
type deviceSettingsProfileRecord struct {
	PolicyID                             *string  `json:"policy_id"`
	Name                                 *string  `json:"name"`
	Description                          *string  `json:"description"`
	Default                              *bool    `json:"default"`
	Enabled                              *bool    `json:"enabled"`
	Precedence                           *float64 `json:"precedence"`
	Match                                *string  `json:"match"`
	SwitchLocked                         *bool    `json:"switch_locked"`
	AllowModeSwitch                      *bool    `json:"allow_mode_switch"`
	AllowedToLeave                       *bool    `json:"allowed_to_leave"`
	AllowUpdates                         *bool    `json:"allow_updates"`
	AutoConnect                          *float64 `json:"auto_connect"`
	CaptivePortal                        *float64 `json:"captive_portal"`
	DisableAutoFallback                  *bool    `json:"disable_auto_fallback"`
	TunnelProtocol                       *string  `json:"tunnel_protocol"`
	ExcludeOfficeIPs                     *bool    `json:"exclude_office_ips"`
	EnableNetbt                          *bool    `json:"enable_netbt"`
	LANAllowMinutes                      *float64 `json:"lan_allow_minutes"`
	LANAllowSubnetSize                   *float64 `json:"lan_allow_subnet_size"`
	EnableDeviceCredentialAuthentication *bool    `json:"enable_device_credential_authentication"`
	UninstallProtection                  *bool    `json:"uninstall_protection"`
	SupportURL                           *string  `json:"support_url"`
	ServiceModeV2                        *struct {
		Mode *string `json:"mode"`
	} `json:"service_mode_v2"`
	Include []splitTunnelEntry `json:"include"`
	Exclude []splitTunnelEntry `json:"exclude"`
}

// splitTunnelEntry is one split tunnel destination: an address or a host.
type splitTunnelEntry struct {
	Address     *string `json:"address"`
	Host        *string `json:"host"`
	Description *string `json:"description"`
}

// floatAsIntOrNil converts a whole-number setting the API types as a JSON
// number into int data, null when absent.
func floatAsIntOrNil(f *float64) *llx.RawData {
	if f == nil {
		return llx.NilData
	}
	return llx.IntData(int64(*f))
}

// splitTunnelDicts converts split tunnel entries into dicts, keeping only the
// keys each entry carries. A nil list reads as null.
func splitTunnelDicts(in []splitTunnelEntry) *llx.RawData {
	if in == nil {
		return llx.NilData
	}
	out := make([]any, 0, len(in))
	for _, e := range in {
		m := map[string]any{}
		if e.Address != nil {
			m["address"] = *e.Address
		}
		if e.Host != nil {
			m["host"] = *e.Host
		}
		if e.Description != nil {
			m["description"] = *e.Description
		}
		out = append(out, m)
	}
	return llx.ArrayData(out, types.Dict)
}

// args maps a profile onto resource fields. isDefault is passed in because the
// default profile's response may omit its own `default` flag.
func (p deviceSettingsProfileRecord) args(accountID string, isDefault bool) map[string]*llx.RawData {
	key := "default"
	if !isDefault && p.PolicyID != nil {
		key = *p.PolicyID
	}
	serviceMode := llx.NilData
	if p.ServiceModeV2 != nil {
		serviceMode = stringPtrOrNil(p.ServiceModeV2.Mode)
	}
	id := stringPtrOrNil(p.PolicyID)
	precedence := floatAsIntOrNil(p.Precedence)
	match := stringPtrOrNil(p.Match)
	if isDefault {
		id, precedence, match = llx.NilData, llx.NilData, llx.NilData
	}
	return map[string]*llx.RawData{
		"__id":                                 llx.StringData("cloudflare.one.deviceSettingsProfile@" + accountID + "/" + key),
		"id":                                   id,
		"name":                                 llx.StringData(derefString(p.Name)),
		"description":                          llx.StringData(derefString(p.Description)),
		"isDefault":                            llx.BoolData(isDefault),
		"enabled":                              llx.BoolDataPtr(p.Enabled),
		"precedence":                           precedence,
		"match":                                match,
		"switchLocked":                         llx.BoolDataPtr(p.SwitchLocked),
		"allowModeSwitch":                      llx.BoolDataPtr(p.AllowModeSwitch),
		"allowedToLeave":                       llx.BoolDataPtr(p.AllowedToLeave),
		"allowUpdates":                         llx.BoolDataPtr(p.AllowUpdates),
		"autoConnect":                          floatAsIntOrNil(p.AutoConnect),
		"captivePortal":                        floatAsIntOrNil(p.CaptivePortal),
		"disableAutoFallback":                  llx.BoolDataPtr(p.DisableAutoFallback),
		"tunnelProtocol":                       stringPtrOrNil(p.TunnelProtocol),
		"excludeOfficeIps":                     llx.BoolDataPtr(p.ExcludeOfficeIPs),
		"enableNetbt":                          llx.BoolDataPtr(p.EnableNetbt),
		"lanAllowMinutes":                      floatAsIntOrNil(p.LANAllowMinutes),
		"lanAllowSubnetSize":                   floatAsIntOrNil(p.LANAllowSubnetSize),
		"enableDeviceCredentialAuthentication": llx.BoolDataPtr(p.EnableDeviceCredentialAuthentication),
		"uninstallProtection":                  llx.BoolDataPtr(p.UninstallProtection),
		"supportUrl":                           stringPtrOrNil(p.SupportURL),
		"serviceMode":                          serviceMode,
		"include":                              splitTunnelDicts(p.Include),
		"exclude":                              splitTunnelDicts(p.Exclude),
	}
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// isDefaultProfile reports whether a profile from the custom list is the
// account's default profile.
func isDefaultProfile(rec, def deviceSettingsProfileRecord) bool {
	if rec.Default != nil && *rec.Default {
		return true
	}
	return rec.PolicyID != nil && def.PolicyID != nil && *rec.PolicyID == *def.PolicyID
}

func decodeDeviceSettingsProfile(raw string) (deviceSettingsProfileRecord, error) {
	var rec deviceSettingsProfileRecord
	err := json.Unmarshal([]byte(raw), &rec)
	return rec, err
}

// deviceSettingsProfiles lists the account's default WARP settings profile
// followed by its custom profiles.
func (c *mqlCloudflareOne) deviceSettingsProfiles() ([]any, error) {
	if c.AccountID == "" {
		return nil, errNoAccountBound
	}
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	def, err := conn.Cf.ZeroTrust.Devices.Policies.Default.Get(context.TODO(), zero_trust.DevicePolicyDefaultGetParams{
		AccountID: cloudflare.F(c.AccountID),
	})
	if err != nil {
		return degradedList(err)
	}
	defRec, err := decodeDeviceSettingsProfile(def.JSON.RawJSON())
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(c.MqlRuntime, ResourceCloudflareOneDeviceSettingsProfile, defRec.args(c.AccountID, true))
	if err != nil {
		return nil, err
	}
	result := []any{res}

	iter := conn.Cf.ZeroTrust.Devices.Policies.Custom.ListAutoPaging(context.TODO(), zero_trust.DevicePolicyCustomListParams{
		AccountID: cloudflare.F(c.AccountID),
	})
	for iter.Next() {
		rec, err := decodeDeviceSettingsProfile(iter.Current().JSON.RawJSON())
		if err != nil {
			return nil, err
		}
		// The custom profile list includes the default profile too, flagged
		// `default: true`. It is already listed above.
		if isDefaultProfile(rec, defRec) {
			continue
		}
		res, err := CreateResource(c.MqlRuntime, ResourceCloudflareOneDeviceSettingsProfile, rec.args(c.AccountID, false))
		if err != nil {
			return nil, err
		}
		result = append(result, res)
	}
	if err := iter.Err(); err != nil {
		return degradedList(err)
	}
	return result, nil
}
