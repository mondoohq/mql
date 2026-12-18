// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/auth0/go-auth0/v3/management"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/auth0/connection"
)

// initAuth0Guardian reads the tenant-wide multi-factor authentication policy and
// the set of enabled MFA factors. It is queried directly (auth0.guardian); its
// cache key is the tenant domain, since there is exactly one Guardian
// configuration per tenant.
func initAuth0Guardian(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}

	conn := runtime.Connection.(*connection.Auth0Connection)
	client := conn.Client()
	ctx := context.Background()

	factors, err := client.Guardian.Factors.List(ctx)
	if err != nil {
		return nil, nil, classifyAuth0Error(err, "read:guardian_factors")
	}
	enabled := guardianFactorsEnabled(factors)

	pols, err := client.Guardian.Policies.List(ctx)
	if err != nil {
		return nil, nil, classifyAuth0Error(err, "read:mfa_policies")
	}

	args["__id"] = llx.StringData(conn.Domain())
	args["policy"] = llx.StringData(guardianPolicy(pols))
	args["otpEnabled"] = llx.BoolData(enabled["otp"])
	args["webAuthnPlatformEnabled"] = llx.BoolData(enabled["webauthn-platform"])
	args["webAuthnRoamingEnabled"] = llx.BoolData(enabled["webauthn-roaming"])
	args["pushEnabled"] = llx.BoolData(enabled["push-notification"])
	args["duoEnabled"] = llx.BoolData(enabled["duo"])
	args["phoneEnabled"] = llx.BoolData(enabled["sms"])
	args["emailEnabled"] = llx.BoolData(enabled["email"])
	args["recoveryCodeEnabled"] = llx.BoolData(enabled["recovery-code"])
	// The WebAuthn factor settings endpoints are not part of the Management
	// API the SDK is generated from, so the user-verification requirement can
	// no longer be read. Both fields are deprecated.
	args["webAuthnPlatformUserVerification"] = llx.NilData
	args["webAuthnRoamingUserVerification"] = llx.NilData
	return args, nil, nil
}

// guardianFactorsEnabled maps each factor's enabled state by its Guardian
// factor name. Factors the API does not return read as false through the map's
// zero value, so a disabled factor never reads null.
func guardianFactorsEnabled(factors []*management.GuardianFactor) map[string]bool {
	enabled := map[string]bool{}
	for _, f := range factors {
		if f == nil || f.Name == nil {
			continue
		}
		enabled[string(*f.Name)] = f.Enabled
	}
	return enabled
}

// guardianPolicy returns the tenant's MFA enrollment policy: never when no
// policy is set, otherwise the first recognized policy.
func guardianPolicy(pols []management.MfaPolicyEnum) string {
	for _, p := range pols {
		switch p {
		case management.MfaPolicyEnumAllApplications, management.MfaPolicyEnumConfidenceScore:
			return string(p)
		}
	}
	return "never"
}
