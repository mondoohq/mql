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

	// unreadable holds the properties whose value could not be decoded, keyed by
	// their name in the response.
	unreadable map[string]error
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

// decodeOktaApplication decodes one application of a response. A property whose
// value is not of the documented type is recorded in unreadable and the rest of
// the application is kept, so its own field reports the failure and nothing
// else does. The error is for an element that is not an application with an id:
// without one it cannot be told apart from any other.
func decodeOktaApplication(raw json.RawMessage) (*oktaApplicationRaw, error) {
	app := &oktaApplicationRaw{}
	if err := json.Unmarshal(raw, app); err != nil {
		var props map[string]json.RawMessage
		if err := json.Unmarshal(raw, &props); err != nil {
			return nil, err
		}

		app = &oktaApplicationRaw{unreadable: map[string]error{}}
		for name, value := range props {
			doc, err := json.Marshal(map[string]json.RawMessage{name: value})
			if err != nil {
				return nil, err
			}
			// Decoded into a copy, because a failed decode can leave a partial
			// value behind.
			next := *app
			if err := json.Unmarshal(doc, &next); err != nil {
				app.unreadable[name] = err
				continue
			}
			*app = next
		}
	}

	if app.Id == "" {
		if err := app.unreadable["id"]; err != nil {
			return nil, err
		}
		return nil, errors.New("application has no id")
	}
	return app, nil
}

// oktaApplicationPages reads every page of an application listing, given the
// outcome of the SDK call for its first page. The elements stay undecoded, so
// that each one is decoded on its own. scope is the OAuth scope the listing
// needs.
func oktaApplicationPages(resp *okta.APIResponse, sdkErr error, scope string) ([]json.RawMessage, error) {
	var apps []json.RawMessage
	if err := oktaDecodeResponse(resp, sdkErr, &apps); err != nil {
		return nil, oktaClassifiedError(resp, err, scope)
	}

	for resp != nil && resp.HasNextPage() {
		// Not the SDK's union type, on purpose: Next decodes into what it is
		// given, so the later pages skip the union as the first one does.
		var page []json.RawMessage
		var err error
		resp, err = resp.Next(&page)
		if err != nil {
			return nil, oktaClassifiedError(resp, err, scope)
		}
		apps = append(apps, page...)
	}
	return apps, nil
}

// oktaApplicationList builds the resources of an application listing, given the
// outcome of the SDK call for its first page. An element that cannot be read as
// an application is missing from the list, so the list is returned as partial
// (ADR 046 section 8), with a coverage gap that says how many are missing.
func oktaApplicationList(runtime *plugin.Runtime, resp *okta.APIResponse, sdkErr error, scope string) ([]any, error) {
	entries, err := oktaApplicationPages(resp, sdkErr, scope)
	if err != nil {
		return nil, err
	}

	list := []any{}
	missing := 0
	var firstErr error
	for i, raw := range entries {
		app, err := decodeOktaApplication(raw)
		if err != nil {
			// The element has no usable id, so its position identifies it.
			log.Warn().Err(err).Int("position", i+1).Msg("okta> cannot read application, it is missing from the list")
			missing++
			if firstErr == nil {
				firstErr = fmt.Errorf("application at position %d: %w", i+1, err)
			}
			continue
		}
		r, err := newMqlOktaApplication(runtime, app)
		if err != nil {
			return nil, err
		}
		list = append(list, r)
	}
	if missing > 0 {
		return list, llx.Partial(llx.MalformedData(
			fmt.Errorf("cannot read %d of %d applications: %w", missing, len(entries), firstErr)))
	}
	return list, nil
}

func (o *mqlOkta) applications() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.OktaConnection)
	client := conn.Client()

	ctx := context.Background()
	_, resp, sdkErr := client.ApplicationAPI.ListApplications(ctx).Limit(queryLimit).Execute()
	list, err := oktaApplicationList(o.MqlRuntime, resp, sdkErr, "okta.apps.read")
	if err == nil && len(list) == 0 {
		return nil, nil
	}
	return list, err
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
	var raw json.RawMessage
	if err := oktaDecodeResponse(resp, sdkErr, &raw); err != nil {
		if isOktaNotFound(resp) {
			return nil, nil, fmt.Errorf("%w: okta.application %q", errOktaResourceNotFound, id)
		}
		return nil, nil, oktaClassifiedError(resp, err, "okta.apps.read")
	}
	app, err := decodeOktaApplication(raw)
	if err != nil {
		return nil, nil, llx.MalformedData(fmt.Errorf("cannot read okta.application %q: %w", id, err))
	}
	maps.Copy(args, oktaApplicationArgs(app))
	return args, nil, nil
}

// oktaApplicationDerivedFields maps a property of the response to the fields
// computed from it, besides the field of the same name.
var oktaApplicationDerivedFields = map[string][]string{
	"settings": {
		"samlSignatureAlgorithm",
		"samlDigestAlgorithm",
		"samlAssertionEncryptionEnabled",
		"samlAssertionEncryptionAlgorithm",
		"samlKeyTransportAlgorithm",
		"oidcIdTokenEncryptedResponseAlgorithm",
		"oidcRequestObjectSigningAlgorithm",
	},
	"credentials": {"oauthTokenEndpointAuthMethod"},
	"universalLogout": {
		"universalLogoutStatus",
		"universalLogoutSupportType",
		"universalLogoutProtocol",
		"universalLogoutIdentityStack",
	},
}

// oktaApplicationArgs maps an application to the fields of okta.application. A
// property that could not be read is an error on the fields that come from it,
// not an empty value, which would state that the application has none.
func oktaApplicationArgs(entry *oktaApplicationRaw) map[string]*llx.RawData {
	unreadable := map[string]error{}
	maps.Copy(unreadable, entry.unreadable)
	// block reads an object of the response, and returns no raw value for one it
	// cannot read, so that nothing is computed from it.
	block := func(name string, raw json.RawMessage) (*llx.RawData, json.RawMessage) {
		dict, err := convert.JsonToDict(raw)
		if err != nil {
			unreadable[name] = err
			return llx.DictData(nil), nil
		}
		return llx.DictData(dict), raw
	}
	settings, settingsRaw := block("settings", entry.Settings)
	credentials, credentialsRaw := block("credentials", entry.Credentials)
	licensing, _ := block("licensing", entry.Licensing)
	profile, _ := block("profile", entry.Profile)
	visibility, _ := block("visibility", entry.Visibility)

	// An application without the block reports empty rather than null, which
	// matches how every other absent string on this resource reads.
	ul := entry.UniversalLogout
	if ul == nil {
		ul = &oktaUniversalLogoutRaw{}
	}

	crypto := decodeOktaAppCryptoSettings(entry.Id, settingsRaw, credentialsRaw)
	signOn := crypto.Settings.SignOn

	args := map[string]*llx.RawData{
		"id":                                    llx.StringData(entry.Id),
		"name":                                  llx.StringData(entry.Name),
		"label":                                 llx.StringData(entry.Label),
		"created":                               llx.TimeDataPtr(entry.Created),
		"lastUpdated":                           llx.TimeDataPtr(entry.LastUpdated),
		"credentials":                           credentials,
		"features":                              llx.ArrayData(convert.SliceAnyToInterface(entry.Features), types.String),
		"licensing":                             licensing,
		"profile":                               profile,
		"settings":                              settings,
		"signOnMode":                            llx.StringData(entry.SignOnMode),
		"status":                                llx.StringData(entry.Status),
		"visibility":                            visibility,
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
	}

	for name, err := range unreadable {
		log.Warn().Err(err).Str("application", entry.Id).Str("property", name).Msg("okta> cannot read property of application")
		err = llx.MalformedData(fmt.Errorf("cannot read %s of application %s: %w", name, entry.Id, err))
		for _, field := range append([]string{name}, oktaApplicationDerivedFields[name]...) {
			if arg, ok := args[field]; ok {
				args[field] = &llx.RawData{Type: arg.Type, Error: err}
			}
		}
	}
	return args
}

func newMqlOktaApplication(runtime *plugin.Runtime, entry *oktaApplicationRaw) (any, error) {
	return CreateResource(runtime, "okta.application", oktaApplicationArgs(entry))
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
