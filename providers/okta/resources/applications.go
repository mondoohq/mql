// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"time"

	"github.com/okta/okta-sdk-golang/v6/okta"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/okta/connection"
	"go.mondoo.com/mql/types"
)

// oktaApplicationRaw captures the fields we expose from Okta's polymorphic
// application response. It is decoded from the response body, not from the
// SDK's union (ListApplications200ResponseInner): that union requires
// properties Okta does not return for every application, and one such
// application fails the decode of the whole response.
type oktaApplicationRaw struct {
	Id          string          `json:"id,omitempty"`
	Name        string          `json:"name,omitempty"`
	Label       string          `json:"label,omitempty"`
	Created     *time.Time      `json:"created,omitempty"`
	LastUpdated *time.Time      `json:"lastUpdated,omitempty"`
	SignOnMode  string          `json:"signOnMode,omitempty"`
	Status      string          `json:"status,omitempty"`
	Features    []string        `json:"features,omitempty"`
	Credentials json.RawMessage `json:"credentials,omitempty"`
	Licensing   json.RawMessage `json:"licensing,omitempty"`
	Profile     json.RawMessage `json:"profile,omitempty"`
	Settings    json.RawMessage `json:"settings,omitempty"`
	Visibility  json.RawMessage `json:"visibility,omitempty"`

	UniversalLogout *oktaUniversalLogoutRaw `json:"universalLogout,omitempty"`
}

// oktaUniversalLogoutRaw is the application's Universal Logout block. It is
// absent on applications Okta cannot sign the user out of, which is why the
// pointer is kept rather than flattened: the whole block missing and every
// value within it being empty are the same reading, but only one of them is
// worth telling apart from a value the API declined to report.
type oktaUniversalLogoutRaw struct {
	IdentityStack string `json:"identityStack,omitempty"`
	Protocol      string `json:"protocol,omitempty"`
	Status        string `json:"status,omitempty"`
	SupportType   string `json:"supportType,omitempty"`
}

// oktaAppCryptoSettings holds the algorithm choices and certificates read out
// of an application's settings and credentials. Only SAML apps carry signOn
// with these keys, and only OAuth 2.0 clients carry oauthClient, so every value
// is absent on the other kinds of application.
type oktaAppCryptoSettings struct {
	Settings struct {
		SignOn struct {
			SignatureAlgorithm  string `json:"signatureAlgorithm"`
			DigestAlgorithm     string `json:"digestAlgorithm"`
			AssertionEncryption struct {
				Enabled               bool     `json:"enabled"`
				EncryptionAlgorithm   string   `json:"encryptionAlgorithm"`
				KeyTransportAlgorithm string   `json:"keyTransportAlgorithm"`
				X5c                   []string `json:"x5c"`
			} `json:"assertionEncryption"`
			SpCertificate struct {
				X5c []string `json:"x5c"`
			} `json:"spCertificate"`
		} `json:"signOn"`
		OauthClient struct {
			IdTokenEncryptedResponseAlg string `json:"id_token_encrypted_response_alg"`
			RequestObjectSigningAlg     string `json:"request_object_signing_alg"`
		} `json:"oauthClient"`
	}
	Credentials struct {
		OauthClient struct {
			TokenEndpointAuthMethod string `json:"token_endpoint_auth_method"`
		} `json:"oauthClient"`
	}
}

// decodeOktaAppCryptoSettings reads the algorithm settings out of the raw
// settings and credentials blocks. A block that is absent leaves its values
// empty. A block whose shape is not the expected one is logged and left empty
// too, so one unusual application does not take the whole application list
// down with it.
func decodeOktaAppCryptoSettings(id string, settings, credentials json.RawMessage) *oktaAppCryptoSettings {
	res := &oktaAppCryptoSettings{}
	if len(settings) > 0 {
		if err := json.Unmarshal(settings, &res.Settings); err != nil {
			log.Warn().Err(err).Str("application", id).Msg("okta> cannot read algorithm settings of application")
			res.Settings = oktaAppCryptoSettings{}.Settings
		}
	}
	if len(credentials) > 0 {
		if err := json.Unmarshal(credentials, &res.Credentials); err != nil {
			log.Warn().Err(err).Str("application", id).Msg("okta> cannot read OAuth client credentials of application")
			res.Credentials = oktaAppCryptoSettings{}.Credentials
		}
	}
	return res
}

// oktaDecodeResponse decodes the body of an SDK call into out, in place of the
// SDK's own result. The SDK still issues the request, so authorization, rate
// limiting and the proxy settings apply, and it keeps the body readable whether
// or not it could decode it. sdkErr is returned when the request itself failed
// or the body is not usable either.
func oktaDecodeResponse(resp *okta.APIResponse, sdkErr error, out any) error {
	if resp == nil || resp.Response == nil || resp.StatusCode >= http.StatusMultipleChoices {
		return sdkErr
	}
	// The SDK (v6) replaces resp.Body with a buffer of the bytes it read, so the
	// full payload is still here.
	body, err := io.ReadAll(resp.Body)
	if err != nil || len(body) == 0 {
		return errors.Join(sdkErr, err)
	}
	if err := json.Unmarshal(body, out); err != nil {
		if sdkErr != nil {
			return sdkErr
		}
		return err
	}
	return nil
}

// oktaApplicationPages reads every page of an application listing, given the
// outcome of the SDK call for its first page.
func oktaApplicationPages(resp *okta.APIResponse, sdkErr error) ([]*oktaApplicationRaw, error) {
	var apps []*oktaApplicationRaw
	if err := oktaDecodeResponse(resp, sdkErr, &apps); err != nil {
		return nil, err
	}

	for resp != nil && resp.HasNextPage() {
		// Not the SDK's union type, on purpose: Next decodes into what it is
		// given, so the later pages skip the union as the first one does.
		var page []*oktaApplicationRaw
		var err error
		resp, err = resp.Next(&page)
		if err != nil {
			return nil, err
		}
		apps = append(apps, page...)
	}
	return apps, nil
}

func (o *mqlOkta) applications() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.OktaConnection)
	client := conn.Client()

	ctx := context.Background()
	_, resp, sdkErr := client.ApplicationAPI.ListApplications(ctx).Limit(queryLimit).Execute()
	apps, err := oktaApplicationPages(resp, sdkErr)
	if err != nil {
		return nil, err
	}

	if len(apps) == 0 {
		return nil, nil
	}

	list := []any{}
	for _, app := range apps {
		r, err := newMqlOktaApplication(o.MqlRuntime, app)
		if err != nil {
			return nil, err
		}
		list = append(list, r)
	}
	return list, nil
}

func initOktaApplication(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	// If we already have the full set of fields, no fetch needed.
	if len(args) > 1 {
		return args, nil, nil
	}

	idArg, ok := args["id"]
	if !ok || idArg == nil || idArg.Value == nil {
		// Bare resource construction (no id) is a valid empty state.
		return args, nil, nil
	}
	id, ok := idArg.Value.(string)
	if !ok || id == "" {
		return args, nil, nil
	}

	conn := runtime.Connection.(*connection.OktaConnection)
	client := conn.Client()
	ctx := context.Background()
	_, resp, sdkErr := client.ApplicationAPI.GetApplication(ctx, id).Execute()
	var app *oktaApplicationRaw
	if err := oktaDecodeResponse(resp, sdkErr, &app); err != nil {
		if isOktaNotFound(resp) {
			return nil, nil, fmt.Errorf("%w: okta.application %q", errOktaResourceNotFound, id)
		}
		return nil, nil, err
	}
	if app == nil {
		return args, nil, nil
	}
	appArgs, err := oktaApplicationArgs(app)
	if err != nil {
		return nil, nil, err
	}
	maps.Copy(args, appArgs)
	return args, nil, nil
}

func oktaApplicationArgs(entry *oktaApplicationRaw) (map[string]*llx.RawData, error) {
	credentials, err := convert.JsonToDict(entry.Credentials)
	if err != nil {
		return nil, err
	}

	licensing, err := convert.JsonToDict(entry.Licensing)
	if err != nil {
		return nil, err
	}

	profile, err := convert.JsonToDict(entry.Profile)
	if err != nil {
		return nil, err
	}

	settings, err := convert.JsonToDict(entry.Settings)
	if err != nil {
		return nil, err
	}

	// An application without the block reports empty rather than null, which
	// matches how every other absent string on this resource reads.
	ul := entry.UniversalLogout
	if ul == nil {
		ul = &oktaUniversalLogoutRaw{}
	}

	visibility, err := convert.JsonToDict(entry.Visibility)
	if err != nil {
		return nil, err
	}

	crypto := decodeOktaAppCryptoSettings(entry.Id, entry.Settings, entry.Credentials)
	signOn := crypto.Settings.SignOn

	return map[string]*llx.RawData{
		"id":                                    llx.StringData(entry.Id),
		"name":                                  llx.StringData(entry.Name),
		"label":                                 llx.StringData(entry.Label),
		"created":                               llx.TimeDataPtr(entry.Created),
		"lastUpdated":                           llx.TimeDataPtr(entry.LastUpdated),
		"credentials":                           llx.DictData(credentials),
		"features":                              llx.ArrayData(convert.SliceAnyToInterface(entry.Features), types.String),
		"licensing":                             llx.DictData(licensing),
		"profile":                               llx.DictData(profile),
		"settings":                              llx.DictData(settings),
		"signOnMode":                            llx.StringData(entry.SignOnMode),
		"status":                                llx.StringData(entry.Status),
		"visibility":                            llx.DictData(visibility),
		"universalLogoutStatus":                 llx.StringData(ul.Status),
		"universalLogoutSupportType":            llx.StringData(ul.SupportType),
		"universalLogoutProtocol":               llx.StringData(ul.Protocol),
		"universalLogoutIdentityStack":          llx.StringData(ul.IdentityStack),
		"samlSignatureAlgorithm":                llx.StringData(signOn.SignatureAlgorithm),
		"samlDigestAlgorithm":                   llx.StringData(signOn.DigestAlgorithm),
		"samlAssertionEncryptionEnabled":        llx.BoolData(signOn.AssertionEncryption.Enabled),
		"samlAssertionEncryptionAlgorithm":      llx.StringData(signOn.AssertionEncryption.EncryptionAlgorithm),
		"samlKeyTransportAlgorithm":             llx.StringData(signOn.AssertionEncryption.KeyTransportAlgorithm),
		"oidcIdTokenEncryptedResponseAlgorithm": llx.StringData(crypto.Settings.OauthClient.IdTokenEncryptedResponseAlg),
		"oidcRequestObjectSigningAlgorithm":     llx.StringData(crypto.Settings.OauthClient.RequestObjectSigningAlg),
		"oauthTokenEndpointAuthMethod":          llx.StringData(crypto.Credentials.OauthClient.TokenEndpointAuthMethod),
	}, nil
}

func newMqlOktaApplication(runtime *plugin.Runtime, entry *oktaApplicationRaw) (any, error) {
	args, err := oktaApplicationArgs(entry)
	if err != nil {
		return nil, err
	}
	return CreateResource(runtime, "okta.application", args)
}

func (o *mqlOktaApplication) id() (string, error) {
	return "okta.application/" + o.Id.Data, o.Id.Error
}

// signingKeys returns the X.509 signing certificates / JWKs published for this app.
// These are used to sign SAML assertions and OIDC tokens, so checking expiresAt and
// status is essential for catching expired/about-to-expire signing certs.
func (o *mqlOktaApplication) signingKeys() ([]any, error) {
	if o.Id.Error != nil {
		return nil, o.Id.Error
	}
	if o.Id.Data == "" {
		return []any{}, nil
	}

	conn := o.MqlRuntime.Connection.(*connection.OktaConnection)
	client := conn.Client()

	ctx := context.Background()
	keys, resp, err := client.ApplicationSSOCredentialKeyAPI.ListApplicationKeys(ctx, o.Id.Data).Execute()
	if err != nil {
		return nil, err
	}

	list := []any{}
	appendKeys := func(entries []okta.JsonWebKey) error {
		for i := range entries {
			k := entries[i]
			r, err := CreateResource(o.MqlRuntime, "okta.application.key", map[string]*llx.RawData{
				"applicationId": llx.StringData(o.Id.Data),
				"kid":           llx.StringData(oktaStr(k.Kid)),
				"status":        llx.StringDataPtr(oktaStrPtrFrom(k.AdditionalProperties["status"])),
				"alg":           llx.StringDataPtr(oktaStrPtrFrom(k.AdditionalProperties["alg"])),
				"kty":           llx.StringData(oktaStr(k.Kty)),
				"use":           llx.StringData(oktaStr(k.Use)),
				"keyOps":        oktaStrListDataFrom(k.AdditionalProperties["key_ops"]),
				"created":       llx.TimeDataPtr(k.Created),
				"lastUpdated":   llx.TimeDataPtr(k.LastUpdated),
				"expiresAt":     llx.TimeDataPtr(k.ExpiresAt),
				"x5c":           llx.ArrayData(convert.SliceAnyToInterface(k.X5c), types.String),
				"x5t":           llx.StringDataPtr(oktaStrPtrFrom(k.AdditionalProperties["x5t"])),
				"x5tS256":       llx.StringData(oktaStr(k.X5tS256)),
				"n":             llx.StringData(oktaStr(k.N)),
				"e":             llx.StringData(oktaStr(k.E)),
			})
			if err != nil {
				return err
			}
			list = append(list, r)
		}
		return nil
	}

	if err := appendKeys(keys); err != nil {
		return nil, err
	}

	for resp != nil && resp.HasNextPage() {
		var page []okta.JsonWebKey
		resp, err = resp.Next(&page)
		if err != nil {
			return nil, err
		}
		if err := appendKeys(page); err != nil {
			return nil, err
		}
	}
	return list, nil
}

func (o *mqlOktaApplicationKey) id() (string, error) {
	return "okta.application.key/" + o.ApplicationId.Data + "/" + o.Kid.Data, o.Kid.Error
}

// appSettingsX5c reads an x5c list at the given path of the settings dict.
func appSettingsX5c(settings any, path ...string) []string {
	cur := settings
	for _, key := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[key]
	}
	list, ok := cur.([]any)
	if !ok {
		return nil
	}
	return oktaStringList(list)
}

func (o *mqlOktaApplication) samlAssertionEncryptionCertificates() ([]any, error) {
	if o.Settings.Error != nil {
		return nil, o.Settings.Error
	}
	return oktaCertificates(o.MqlRuntime, appSettingsX5c(o.Settings.Data, "signOn", "assertionEncryption", "x5c"))
}

func (o *mqlOktaApplication) samlSpCertificate() (plugin.Resource, error) {
	if o.Settings.Error != nil {
		return nil, o.Settings.Error
	}
	cert, err := oktaFirstCertificate(o.MqlRuntime, appSettingsX5c(o.Settings.Data, "signOn", "spCertificate", "x5c"))
	if err != nil {
		return nil, err
	}
	if cert == nil {
		o.SamlSpCertificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return cert, nil
}
