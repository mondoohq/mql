// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"slices"

	"github.com/linode/linodego"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/sshutil"
	"go.mondoo.com/mql/types"
)

func (r *mqlLinode) profile() (*mqlLinodeProfile, error) {
	res, err := NewResource(r.MqlRuntime, "linode.profile", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlLinodeProfile), nil
}

// initLinodeProfile reads the profile of the user the token belongs to. The
// Linode API has no profile of another user, so there is nothing to select.
func initLinodeProfile(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	p, err := conn(runtime).Client().GetProfile(ctx())
	if err != nil {
		return nil, nil, classifyError(err, scopeAccount)
	}
	if p == nil {
		return nil, nil, fmt.Errorf("linode.profile: the API returned no profile")
	}
	for k, v := range profileArgs(p) {
		args[k] = v
	}
	return args, nil, nil
}

func profileArgs(p *linodego.Profile) map[string]*llx.RawData {
	// p.IPWhitelistEnabled is not read: the API documents the setting as
	// deprecated and impossible to enable.
	return map[string]*llx.RawData{
		"__id":                   llx.StringData("linode.profile/" + p.Username),
		"username":               llx.StringData(p.Username),
		"email":                  llx.StringData(p.Email),
		"restricted":             llx.BoolData(p.Restricted),
		"twoFactorEnabled":       llx.BoolData(p.TwoFactorAuth),
		"authenticationType":     optString(p.AuthenticationType),
		"hasVerifiedPhoneNumber": llx.BoolData(p.VerifiedPhoneNumber != ""),
		"lishAuthMethod":         optString(string(p.LishAuthMethod)),
		"lishAuthorizedKeys":     llx.ArrayData(lishKeyDicts(p.AuthorizedKeys), types.Dict),
	}
}

// lishKeyDicts describes the public keys authorized for Lish. The key
// material itself is left out; the fingerprint identifies a key. A line that
// holds no readable key keeps its place in the list with null values, so the
// number of authorized keys stays right.
func lishKeyDicts(keys []string) []any {
	out := make([]any, 0, len(keys))
	for _, line := range keys {
		entry := map[string]any{"algorithm": nil, "bits": nil, "fingerprint": nil, "comment": nil}
		if key, ok := sshutil.ParsePublicKeyLine(line); ok {
			entry["algorithm"] = key.Algorithm
			entry["bits"] = key.Bits
			entry["fingerprint"] = key.Fingerprint
			if key.Comment != "" {
				entry["comment"] = key.Comment
			}
		}
		out = append(out, entry)
	}
	return out
}

func (r *mqlLinodeProfile) id() (string, error) {
	return "linode.profile/" + r.Username.Data, nil
}

func (r *mqlLinodeProfile) user() (*mqlLinodeUser, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := rt.userIndex()
	if err != nil {
		return nil, err
	}
	u, ok := idx[r.Username.Data]
	if !ok {
		r.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return u, nil
}

func (r *mqlLinodeProfile) trustedDevices() ([]any, error) {
	devices, err := conn(r.MqlRuntime).Client().ListProfileDevices(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeAccount)
	}
	out := make([]any, 0, len(devices))
	for i := range devices {
		d := devices[i]
		res, err := CreateResource(r.MqlRuntime, "linode.profile.trustedDevice", map[string]*llx.RawData{
			"__id":                llx.StringData(fmt.Sprintf("linode.profile.trustedDevice/%d", d.ID)),
			"id":                  llx.IntData(d.ID),
			"userAgent":           llx.StringData(d.UserAgent),
			"lastRemoteAddress":   optString(d.LastRemoteAddr),
			"createdAt":           llx.TimeDataPtr(d.Created),
			"lastAuthenticatedAt": llx.TimeDataPtr(d.LastAuthenticated),
			"expiresAt":           llx.TimeDataPtr(d.Expiry),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlLinodeProfileTrustedDevice) id() (string, error) {
	return fmt.Sprintf("linode.profile.trustedDevice/%d", r.Id.Data), nil
}

func (r *mqlLinodeProfile) authorizedApps() ([]any, error) {
	apps, err := conn(r.MqlRuntime).Client().ListProfileApps(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeAccount)
	}
	out := make([]any, 0, len(apps))
	for i := range apps {
		a := apps[i]
		scopes := tokenScopes(a.Scopes)
		res, err := CreateResource(r.MqlRuntime, "linode.profile.authorizedApp", map[string]*llx.RawData{
			"__id":          llx.StringData(fmt.Sprintf("linode.profile.authorizedApp/%d", a.ID)),
			"id":            llx.IntData(a.ID),
			"label":         llx.StringData(a.Label),
			"scopes":        strArrayData(scopes),
			"hasFullAccess": llx.BoolData(slices.Contains(scopes, "*")),
			"website":       optString(a.Website),
			"createdAt":     llx.TimeDataPtr(a.Created),
			"expiresAt":     llx.TimeDataPtr(a.Expiry),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlLinodeProfileAuthorizedApp) id() (string, error) {
	return fmt.Sprintf("linode.profile.authorizedApp/%d", r.Id.Data), nil
}

func (r *mqlLinodeProfile) sshKeys() ([]any, error) {
	keys, err := conn(r.MqlRuntime).Client().ListSSHKeys(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeAccount)
	}
	out := make([]any, 0, len(keys))
	for i := range keys {
		k := keys[i]
		algorithm, bits, fingerprint := llx.NilData, llx.NilData, llx.NilData
		if key, ok := sshutil.ParsePublicKeyLine(k.SSHKey); ok {
			algorithm = llx.StringData(key.Algorithm)
			bits = llx.IntData(key.Bits)
			fingerprint = llx.StringData(key.Fingerprint)
		}
		res, err := CreateResource(r.MqlRuntime, "linode.profile.sshKey", map[string]*llx.RawData{
			"__id":        llx.StringData(fmt.Sprintf("linode.profile.sshKey/%d", k.ID)),
			"id":          llx.IntData(k.ID),
			"label":       llx.StringData(k.Label),
			"algorithm":   algorithm,
			"bits":        bits,
			"fingerprint": fingerprint,
			"createdAt":   llx.TimeDataPtr(k.Created),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlLinodeProfileSshKey) id() (string, error) {
	return fmt.Sprintf("linode.profile.sshKey/%d", r.Id.Data), nil
}
