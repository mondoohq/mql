// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/auth0/connection"
)

// connections lists every identity connection available in the tenant.
func (a *mqlAuth0) connections() ([]any, error) {
	ctx := context.Background()
	page, err := a.conn().Client().Connections.List(ctx, &management.ListConnectionsQueryParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		return nil, classifyAuth0Error(err, "read:connections")
	}

	all := make([]any, 0, len(list))
	for _, c := range list {
		if c == nil {
			continue
		}
		r, err := newMqlAuth0Connection(a.MqlRuntime, c.ID, c.Name, c.Strategy, c.IsDomainConnection, c.Options)
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, nil
}

// databaseOptions holds the settings promoted to typed fields from a database
// (auth0 strategy) connection's options. A nil pointer means the API did not
// return the value.
type databaseOptions struct {
	passwordPolicy                                                    *string
	disableSignup, requiresUsername, bruteForceProtection             *bool
	passwordDictionaryEnabled, passwordHistoryEnabled, noPersonalInfo *bool
	mfaActive, mfaReturnEnrollSettings                                *bool
	passwordHistorySize                                               *int64
	otp                                                               otpChannelSettings
}

// connectionDatabaseOptions reads the typed database-connection settings from
// a connection's options. They exist only for the auth0 (database) strategy;
// other strategies carry a different options shape, so their fields stay null.
func connectionDatabaseOptions(strategy *string, opts map[string]any) databaseOptions {
	var res databaseOptions
	if strategy == nil || *strategy != "auth0" || opts == nil {
		return res
	}
	res.passwordPolicy = mapString(opts, "passwordPolicy")
	res.disableSignup = mapBool(opts, "disable_signup")
	res.requiresUsername = mapBool(opts, "requires_username")
	res.bruteForceProtection = mapBool(opts, "brute_force_protection")
	res.passwordDictionaryEnabled = mapBool(mapDict(opts, "password_dictionary"), "enable")
	history := mapDict(opts, "password_history")
	res.passwordHistoryEnabled = mapBool(history, "enable")
	res.passwordHistorySize = mapInt(history, "size")
	res.noPersonalInfo = mapBool(mapDict(opts, "password_no_personal_info"), "enable")
	mfa := mapDict(opts, "mfa")
	res.mfaActive = mapBool(mfa, "active")
	res.mfaReturnEnrollSettings = mapBool(mfa, "return_enroll_settings")
	res.otp = otpSettings(mapDict(opts, "otp_settings"))
	return res
}

// oidcOptions holds the settings promoted to typed fields from an OIDC or Okta
// connection's options. A nil value means the API did not return it.
type oidcOptions struct {
	tokenEndpointAuthMethod, tokenEndpointAuthSigningAlgorithm  *string
	dpopSigningAlgorithm                                        *string
	idTokenSigningAlgorithms                                    []any
	pushedAuthorizationRequestsEnabled, backChannelNonceEnabled *bool

	idTokenEncryptionRequired          *bool
	idTokenEncryptionAlgorithm         *string
	idTokenContentEncryptionAlgorithms []any

	userinfoEncryptionRequired          *bool
	userinfoEncryptionAlgorithm         *string
	userinfoContentEncryptionAlgorithms []any
	userinfoSigningRequired             *bool
	userinfoSigningAlgorithms           []any
}

// connectionOidcOptions reads the typed token and userinfo settings from an
// OIDC or Okta connection's options. Other strategies carry a different
// options shape, so their fields stay null. The userinfo settings exist for
// the oidc strategy only.
func connectionOidcOptions(strategy *string, opts map[string]any) oidcOptions {
	var res oidcOptions
	if strategy == nil || opts == nil || (*strategy != "oidc" && *strategy != "okta") {
		return res
	}
	res.tokenEndpointAuthMethod = mapString(opts, "token_endpoint_auth_method")
	res.tokenEndpointAuthSigningAlgorithm = mapString(opts, "token_endpoint_auth_signing_alg")
	res.dpopSigningAlgorithm = mapString(opts, "dpop_signing_alg")
	res.idTokenSigningAlgorithms = mapStrings(opts, "id_token_signed_response_algs")
	res.pushedAuthorizationRequestsEnabled = mapBool(opts, "enable_pushed_authorization_requests")
	res.backChannelNonceEnabled = mapBool(opts, "send_back_channel_nonce")
	res.idTokenEncryptionRequired = mapBool(opts, "require_id_token_encrypted_response")
	res.idTokenEncryptionAlgorithm = mapString(opts, "id_token_encrypted_response_alg")
	res.idTokenContentEncryptionAlgorithms = mapStrings(opts, "id_token_encrypted_response_encs")
	if *strategy != "oidc" {
		return res
	}
	res.userinfoEncryptionRequired = mapBool(opts, "require_userinfo_encrypted_response")
	res.userinfoEncryptionAlgorithm = mapString(opts, "userinfo_encrypted_response_alg")
	res.userinfoContentEncryptionAlgorithms = mapStrings(opts, "userinfo_encrypted_response_encs")
	res.userinfoSigningRequired = mapBool(opts, "require_userinfo_signed_response")
	res.userinfoSigningAlgorithms = mapStrings(opts, "userinfo_signed_response_algs")
	return res
}

// newMqlAuth0Connection maps a single SDK connection to its MQL resource,
// promoting the database-strategy password and MFA options and the OIDC/Okta
// token settings to typed fields.
func newMqlAuth0Connection(runtime *plugin.Runtime, id, name, strategy *string, isDomain *bool, options *management.ConnectionOptions) (plugin.Resource, error) {
	var opts map[string]any
	if options != nil {
		opts = *options
	}
	db := connectionDatabaseOptions(strategy, opts)
	oidc := connectionOidcOptions(strategy, opts)

	var optionsDict any
	if opts != nil {
		optionsDict = opts
	}

	r, err := CreateResource(runtime, "auth0.connection", map[string]*llx.RawData{
		"id":                        llx.StringDataPtr(id),
		"name":                      llx.StringDataPtr(name),
		"strategy":                  llx.StringDataPtr(strategy),
		"isDomainConnection":        llx.BoolDataPtr(isDomain),
		"disableSignup":             llx.BoolDataPtr(db.disableSignup),
		"requiresUsername":          llx.BoolDataPtr(db.requiresUsername),
		"passwordPolicy":            llx.StringDataPtr(db.passwordPolicy),
		"passwordDictionaryEnabled": llx.BoolDataPtr(db.passwordDictionaryEnabled),
		"passwordHistoryEnabled":    llx.BoolDataPtr(db.passwordHistoryEnabled),
		"passwordHistorySize":       llx.IntDataPtr(db.passwordHistorySize),
		"passwordNoPersonalInfo":    llx.BoolDataPtr(db.noPersonalInfo),
		"mfaActive":                 llx.BoolDataPtr(db.mfaActive),
		"mfaReturnEnrollSettings":   llx.BoolDataPtr(db.mfaReturnEnrollSettings),
		"bruteForceProtection":      llx.BoolDataPtr(db.bruteForceProtection),
		"options":                   llx.DictData(optionsDict),
		"otpEmailLength":            llx.IntDataPtr(db.otp.emailLength),
		"otpEmailExpiry":            llx.IntDataPtr(db.otp.emailExpiry),
		"otpPhoneLength":            llx.IntDataPtr(db.otp.phoneLength),
		"otpPhoneExpiry":            llx.IntDataPtr(db.otp.phoneExpiry),

		"tokenEndpointAuthMethod":             llx.StringDataPtr(oidc.tokenEndpointAuthMethod),
		"tokenEndpointAuthSigningAlgorithm":   llx.StringDataPtr(oidc.tokenEndpointAuthSigningAlgorithm),
		"dpopSigningAlgorithm":                llx.StringDataPtr(oidc.dpopSigningAlgorithm),
		"idTokenSigningAlgorithms":            stringListData(oidc.idTokenSigningAlgorithms),
		"pushedAuthorizationRequestsEnabled":  llx.BoolDataPtr(oidc.pushedAuthorizationRequestsEnabled),
		"backChannelNonceEnabled":             llx.BoolDataPtr(oidc.backChannelNonceEnabled),
		"idTokenEncryptionRequired":           llx.BoolDataPtr(oidc.idTokenEncryptionRequired),
		"idTokenEncryptionAlgorithm":          llx.StringDataPtr(oidc.idTokenEncryptionAlgorithm),
		"idTokenContentEncryptionAlgorithms":  stringListData(oidc.idTokenContentEncryptionAlgorithms),
		"userinfoEncryptionRequired":          llx.BoolDataPtr(oidc.userinfoEncryptionRequired),
		"userinfoEncryptionAlgorithm":         llx.StringDataPtr(oidc.userinfoEncryptionAlgorithm),
		"userinfoContentEncryptionAlgorithms": stringListData(oidc.userinfoContentEncryptionAlgorithms),
		"userinfoSigningRequired":             llx.BoolDataPtr(oidc.userinfoSigningRequired),
		"userinfoSigningAlgorithms":           stringListData(oidc.userinfoSigningAlgorithms),
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

// initAuth0Connection resolves an identity connection by its ID on demand.
func initAuth0Connection(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	idArg, ok := args["id"]
	if !ok {
		return nil, nil, fmt.Errorf("auth0.connection requires an id argument")
	}
	id, ok := idArg.Value.(string)
	if !ok || id == "" {
		return nil, nil, fmt.Errorf("auth0.connection requires a valid id")
	}

	conn := runtime.Connection.(*connection.Auth0Connection)
	c, err := conn.Client().Connections.Get(context.Background(), id, &management.GetConnectionRequestParameters{})
	if err != nil {
		return nil, nil, fmt.Errorf("auth0.connection with id %q not found: %w", id, classifyAuth0Error(err, "read:connections"))
	}

	res, err := newMqlAuth0Connection(runtime, c.ID, c.Name, c.Strategy, c.IsDomainConnection, c.Options)
	if err != nil {
		return nil, nil, err
	}
	return args, res, nil
}

// enabledClients resolves the applications enabled on this connection into
// typed auth0.client references.
func (c *mqlAuth0Connection) enabledClients() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.Auth0Connection)
	ctx := context.Background()

	page, err := conn.Client().Connections.Clients.Get(ctx, c.Id.Data, &management.GetConnectionEnabledClientsRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		return nil, classifyAuth0Error(err, "read:connections")
	}

	result := []any{}
	for _, ec := range list {
		if ec == nil || ec.ClientID == "" {
			continue
		}
		r, err := NewResource(c.MqlRuntime, "auth0.client",
			map[string]*llx.RawData{"id": llx.StringData(ec.ClientID)})
		if err != nil {
			// A stale or deleted client ID should not fail the whole connection.
			log.Debug().Err(err).Str("client", ec.ClientID).Msg("auth0> unable to resolve enabled client")
			continue
		}
		result = append(result, r)
	}
	return result, nil
}

func (r *mqlAuth0Connection) id() (string, error) {
	return "auth0.connection/" + r.Id.Data, nil
}

// otpChannelSettings holds the per-channel one-time password settings of a
// database connection. A nil pointer means the API did not return the value.
type otpChannelSettings struct {
	emailLength, emailExpiry *int64
	phoneLength, phoneExpiry *int64
}

// otpSettings reads the per-channel one-time password settings from the
// otp_settings object of a database connection's options.
func otpSettings(o map[string]any) otpChannelSettings {
	var res otpChannelSettings
	if o == nil {
		return res
	}
	if email := mapDict(o, "email"); email != nil {
		res.emailLength = mapInt(email, "otp_length")
		res.emailExpiry = mapInt(email, "otp_expiry")
	}
	if phone := mapDict(o, "phone"); phone != nil {
		res.phoneLength = mapInt(phone, "otp_length")
		res.phoneExpiry = mapInt(phone, "otp_expiry")
	}
	return res
}
