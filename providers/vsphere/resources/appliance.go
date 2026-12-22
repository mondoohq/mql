// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"

	ssoadmintypes "github.com/vmware/govmomi/ssoadmin/types"
	"github.com/vmware/govmomi/vapi/appliance/access/ssh"
	"github.com/vmware/govmomi/vapi/rest"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/vsphere/connection"
	"go.mondoo.com/mql/types"
)

const (
	appliancePathLocalAccountsPolicy = "/api/appliance/local-accounts/global-policy"
	appliancePathTimeSync            = "/api/appliance/timesync"
	appliancePathNtp                 = "/api/appliance/ntp"
	appliancePathTlsGlobalProfile    = "/api/appliance/tls/profiles/global"
	appliancePathTlsProfiles         = "/api/appliance/tls/profiles/"
	appliancePathBackupSchedules     = "/api/appliance/recovery/backup/schedules"
	appliancePathTlsManualGlobal     = "/api/appliance/tls/manual-parameters/global"
)

// applianceLocalAccountsPolicyResponse is the body of
// GET /api/appliance/local-accounts/global-policy. Every field is optional in
// the API; a missing one is reported as 0.
type applianceLocalAccountsPolicyResponse struct {
	MaxDays  int64 `json:"max_days"`
	MinDays  int64 `json:"min_days"`
	WarnDays int64 `json:"warn_days"`
}

// applianceBackupSchedule is one value of the map that
// GET /api/appliance/recovery/backup/schedules returns by schedule ID. The API
// also names the backup location and its user, which are not decoded.
type applianceBackupSchedule struct {
	Enable         *bool `json:"enable"`
	RecurrenceInfo *struct {
		Days   []string `json:"days"`
		Hour   *int64   `json:"hour"`
		Minute *int64   `json:"minute"`
	} `json:"recurrence_info"`
}

func (v *mqlVsphere) applianceBackupSchedules() ([]any, error) {
	conn := v.MqlRuntime.Connection.(*connection.VsphereConnection)
	ctx := context.Background()

	// The appliance management API exists only on the vCenter Server Appliance.
	if !conn.Client().IsVC() {
		v.ApplianceBackupSchedules.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	rc, err := conn.RestClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to vAPI: %w", err)
	}
	var schedules map[string]applianceBackupSchedule
	if err := restGet(ctx, rc, appliancePathBackupSchedules, &schedules); err != nil {
		return nil, fmt.Errorf("failed to get appliance backup schedules: %w", classifyRestError(err))
	}

	res := make([]any, 0, len(schedules))
	for _, id := range slices.Sorted(maps.Keys(schedules)) {
		schedule, err := CreateResource(v.MqlRuntime, "vsphere.appliance.backupSchedule", applianceBackupScheduleArgs(id, schedules[id]))
		if err != nil {
			return nil, err
		}
		res = append(res, schedule)
	}
	return res, nil
}

func applianceBackupScheduleArgs(id string, s applianceBackupSchedule) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":    llx.StringData("vsphere.appliance.backupSchedule/" + id),
		"id":      llx.StringData(id),
		"enabled": llx.BoolDataPtr(s.Enable),
		"days":    llx.NilData,
		"hour":    llx.NilData,
		"minute":  llx.NilData,
	}
	if r := s.RecurrenceInfo; r != nil {
		if len(r.Days) > 0 {
			args["days"] = llx.ArrayData(convert.SliceAnyToInterface(r.Days), types.String)
		}
		args["hour"] = llx.IntDataPtr(r.Hour)
		args["minute"] = llx.IntDataPtr(r.Minute)
	}
	return args
}

func (v *mqlVsphere) ssoPasswordPolicy() (*mqlVsphereSsoPasswordPolicy, error) {
	conn := v.MqlRuntime.Connection.(*connection.VsphereConnection)
	ctx := context.Background()

	// SSO is a vCenter-only service; see ssoLockoutPolicy.
	if !conn.Client().IsVC() {
		v.SsoPasswordPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	admin, err := conn.SsoAdminClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to SSO admin: %w", err)
	}

	policy, err := admin.GetLocalPasswordPolicy(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get SSO password policy: %w", err)
	}

	res, err := CreateResource(v.MqlRuntime, "vsphere.sso.passwordPolicy", ssoPasswordPolicyArgs(policy))
	if err != nil {
		return nil, err
	}
	return res.(*mqlVsphereSsoPasswordPolicy), nil
}

func ssoPasswordPolicyArgs(policy *ssoadmintypes.AdminPasswordPolicy) map[string]*llx.RawData {
	format := policy.PasswordFormat
	return map[string]*llx.RawData{
		"__id":                             llx.StringData("vsphere.sso.passwordPolicy"),
		"description":                      llx.StringData(policy.Description),
		"passwordLifetimeDays":             llx.IntData(int64(policy.PasswordLifetimeDays)),
		"prohibitedPreviousPasswordsCount": llx.IntData(int64(policy.ProhibitedPreviousPasswordsCount)),
		"minLength":                        llx.IntData(int64(format.LengthRestriction.MinLength)),
		"maxLength":                        llx.IntData(int64(format.LengthRestriction.MaxLength)),
		"minAlphabeticCount":               llx.IntData(int64(format.AlphabeticRestriction.MinAlphabeticCount)),
		"minUppercaseCount":                llx.IntData(int64(format.AlphabeticRestriction.MinUppercaseCount)),
		"minLowercaseCount":                llx.IntData(int64(format.AlphabeticRestriction.MinLowercaseCount)),
		"minNumericCount":                  llx.IntData(int64(format.MinNumericCount)),
		"minSpecialCharCount":              llx.IntData(int64(format.MinSpecialCharCount)),
		"maxIdenticalAdjacentCharacters":   llx.IntData(int64(format.MaxIdenticalAdjacentCharacters)),
	}
}

func (v *mqlVsphere) applianceSshEnabled() (bool, error) {
	conn := v.MqlRuntime.Connection.(*connection.VsphereConnection)
	ctx := context.Background()

	// The appliance management API exists only on the vCenter Server Appliance.
	if !conn.Client().IsVC() {
		v.ApplianceSshEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}

	rc, err := conn.RestClient(ctx)
	if err != nil {
		return false, fmt.Errorf("failed to connect to vAPI: %w", err)
	}

	enabled, err := ssh.NewManager(rc).Get(ctx)
	if err != nil {
		return false, fmt.Errorf("failed to get appliance SSH access: %w", err)
	}
	return enabled, nil
}

func (v *mqlVsphere) applianceLocalAccountsPolicy() (*mqlVsphereApplianceLocalAccountsPolicy, error) {
	conn := v.MqlRuntime.Connection.(*connection.VsphereConnection)
	ctx := context.Background()

	if !conn.Client().IsVC() {
		v.ApplianceLocalAccountsPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	rc, err := conn.RestClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to vAPI: %w", err)
	}

	var policy applianceLocalAccountsPolicyResponse
	if err := restGet(ctx, rc, appliancePathLocalAccountsPolicy, &policy); err != nil {
		return nil, fmt.Errorf("failed to get appliance local accounts policy: %w", err)
	}

	res, err := CreateResource(v.MqlRuntime, "vsphere.appliance.localAccountsPolicy", map[string]*llx.RawData{
		"__id":     llx.StringData("vsphere.appliance.localAccountsPolicy"),
		"maxDays":  llx.IntData(policy.MaxDays),
		"minDays":  llx.IntData(policy.MinDays),
		"warnDays": llx.IntData(policy.WarnDays),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlVsphereApplianceLocalAccountsPolicy), nil
}

func (v *mqlVsphere) applianceTimeSync() (string, error) {
	conn := v.MqlRuntime.Connection.(*connection.VsphereConnection)
	ctx := context.Background()

	if !conn.Client().IsVC() {
		v.ApplianceTimeSync.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}

	rc, err := conn.RestClient(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to connect to vAPI: %w", err)
	}

	// The response body is a bare JSON string: "NTP", "HOST" or "DISABLED".
	var mode string
	if err := restGet(ctx, rc, appliancePathTimeSync, &mode); err != nil {
		return "", fmt.Errorf("failed to get appliance time synchronization mode: %w", err)
	}
	return mode, nil
}

func (v *mqlVsphere) applianceNtpServers() ([]any, error) {
	conn := v.MqlRuntime.Connection.(*connection.VsphereConnection)
	ctx := context.Background()

	if !conn.Client().IsVC() {
		v.ApplianceNtpServers.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	rc, err := conn.RestClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to vAPI: %w", err)
	}

	var servers []string
	if err := restGet(ctx, rc, appliancePathNtp, &servers); err != nil {
		return nil, fmt.Errorf("failed to get appliance NTP servers: %w", err)
	}

	res := make([]any, 0, len(servers))
	for _, s := range servers {
		res = append(res, s)
	}
	return res, nil
}

// applianceTlsGlobalProfileResponse is the body of
// GET /api/appliance/tls/profiles/global.
type applianceTlsGlobalProfileResponse struct {
	Profile string `json:"profile"`
}

// applianceTlsParameters is the body of GET /api/appliance/tls/profiles/{profile}
// and the spec of the manual parameters.
type applianceTlsParameters struct {
	ProtocolVersions []applianceTlsProtocolVersion `json:"protocol_versions"`
	Curves           []string                      `json:"curves"`
}

type applianceTlsProtocolVersion struct {
	Version string   `json:"version"`
	Ciphers []string `json:"ciphers"`
}

// applianceTlsManualGlobalResponse is the body of
// GET /api/appliance/tls/manual-parameters/global.
type applianceTlsManualGlobalResponse struct {
	ManualActive bool                   `json:"manual_active"`
	Spec         applianceTlsParameters `json:"spec"`
}

// effectiveApplianceTlsParameters returns the TLS parameters the appliance
// serves: the manual spec when it is active, otherwise the profile's.
func effectiveApplianceTlsParameters(manual applianceTlsManualGlobalResponse, profile applianceTlsParameters) applianceTlsParameters {
	if manual.ManualActive {
		return manual.Spec
	}
	return profile
}

// classifyRestError turns a vAPI refusal into a classified error: 401 is
// Unauthenticated, 403 is Forbidden. Anything else is returned unchanged.
func classifyRestError(err error) error {
	switch {
	case err == nil:
		return nil
	case rest.IsStatusError(err, http.StatusUnauthorized):
		return llx.Unauthenticated(err)
	case rest.IsStatusError(err, http.StatusForbidden):
		return llx.Forbidden(err)
	}
	return err
}

// applianceTlsProfileToFetch names the TLS profile whose parameters are in
// effect, or "" when manual parameters override the profile. A vCenter that
// serves the TLS API always names a global profile, so an empty name with no
// manual parameters is a malformed answer rather than an empty configuration.
func applianceTlsProfileToFetch(global applianceTlsGlobalProfileResponse, manual applianceTlsManualGlobalResponse) (string, error) {
	if manual.ManualActive {
		return "", nil
	}
	if global.Profile == "" {
		return "", llx.MalformedData(errors.New("vCenter global TLS profile names no profile and manual TLS parameters are not active"))
	}
	return global.Profile, nil
}

func (v *mqlVsphere) applianceTls() (*mqlVsphereApplianceTls, error) {
	conn := v.MqlRuntime.Connection.(*connection.VsphereConnection)
	ctx := context.Background()

	if !conn.Client().IsVC() {
		v.ApplianceTls.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	rc, err := conn.RestClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to vAPI: %w", err)
	}

	// The TLS profile API was added in vCenter 8.0 Update 3; older versions
	// answer 404 because they have no such configuration.
	var global applianceTlsGlobalProfileResponse
	if err := restGet(ctx, rc, appliancePathTlsGlobalProfile, &global); err != nil {
		if rest.IsStatusError(err, http.StatusNotFound) {
			v.ApplianceTls.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, fmt.Errorf("failed to get appliance global TLS profile: %w", classifyRestError(err))
	}

	var manual applianceTlsManualGlobalResponse
	if err := restGet(ctx, rc, appliancePathTlsManualGlobal, &manual); err != nil {
		return nil, fmt.Errorf("failed to get appliance manual TLS parameters: %w", classifyRestError(err))
	}

	profileName, err := applianceTlsProfileToFetch(global, manual)
	if err != nil {
		return nil, err
	}
	var profile applianceTlsParameters
	if profileName != "" {
		if err := restGet(ctx, rc, appliancePathTlsProfiles+url.PathEscape(profileName), &profile); err != nil {
			return nil, fmt.Errorf("failed to get appliance TLS profile %q: %w", profileName, classifyRestError(err))
		}
	}
	params := effectiveApplianceTlsParameters(manual, profile)

	versions := make([]any, 0, len(params.ProtocolVersions))
	for _, pv := range params.ProtocolVersions {
		r, err := CreateResource(v.MqlRuntime, "vsphere.appliance.tls.protocolVersion", map[string]*llx.RawData{
			"__id":    llx.StringData("vsphere.appliance.tls.protocolVersion/" + pv.Version),
			"version": llx.StringData(pv.Version),
			"ciphers": llx.ArrayData(stringsToAny(pv.Ciphers), types.String),
		})
		if err != nil {
			return nil, err
		}
		versions = append(versions, r)
	}

	res, err := CreateResource(v.MqlRuntime, "vsphere.appliance.tls", map[string]*llx.RawData{
		"__id":             llx.StringData("vsphere.appliance.tls"),
		"profile":          llx.StringData(global.Profile),
		"manualActive":     llx.BoolData(manual.ManualActive),
		"protocolVersions": llx.ArrayData(versions, types.Resource("vsphere.appliance.tls.protocolVersion")),
		"curves":           llx.ArrayData(stringsToAny(params.Curves), types.String),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlVsphereApplianceTls), nil
}
