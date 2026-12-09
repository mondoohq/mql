// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	ssoadmintypes "github.com/vmware/govmomi/ssoadmin/types"
	"github.com/vmware/govmomi/vapi/appliance/access/ssh"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/vsphere/connection"
)

const (
	appliancePathLocalAccountsPolicy = "/api/appliance/local-accounts/global-policy"
	appliancePathTimeSync            = "/api/appliance/timesync"
	appliancePathNtp                 = "/api/appliance/ntp"
)

// applianceLocalAccountsPolicyResponse is the body of
// GET /api/appliance/local-accounts/global-policy. Every field is optional in
// the API; a missing one is reported as 0.
type applianceLocalAccountsPolicyResponse struct {
	MaxDays  int64 `json:"max_days"`
	MinDays  int64 `json:"min_days"`
	WarnDays int64 `json:"warn_days"`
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
