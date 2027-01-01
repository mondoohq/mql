// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"

	cam "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cam/v20190116"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// ssoStatusEnabled is the status code CAM reports for an identity provider or
// single sign-on configuration that is turned on. The others are 0 (not set)
// and 2 (disabled).
const ssoStatusEnabled = 11

// ssoEnabled reports whether a status code says enabled. An absent status is
// null, not false.
func ssoEnabled(status *uint64) *llx.RawData {
	if status == nil {
		return llx.NilData
	}
	return llx.BoolData(*status == ssoStatusEnabled)
}

// ssoStatus narrows a status code to an MQL integer, null when absent.
func ssoStatus(status *uint64) *llx.RawData {
	if status == nil {
		return llx.NilData
	}
	return llx.IntData(int64(*status))
}

// keyRotationEnabled decodes AutoRotateKey: 1 is on, 0 is off. Anything else,
// and an absent value, is null.
func keyRotationEnabled(v *uint64) *llx.RawData {
	if v == nil {
		return llx.NilData
	}
	switch *v {
	case 0:
		return llx.BoolData(false)
	case 1:
		return llx.BoolData(true)
	}
	return llx.NilData
}

// present reports whether a value the provider does not expose, such as a
// signing key or a metadata document, is stored.
func present(s *string) bool {
	return s != nil && strings.TrimSpace(*s) != ""
}

// urlHostScheme splits a URL into its lower-cased host (without the port) and
// scheme. An absent URL, one that does not parse, and one without a host
// yield nil for both, so a path, a query, and credentials in the URL are
// never exposed.
func urlHostScheme(raw *string) (host, scheme *string) {
	if raw == nil {
		return nil, nil
	}
	u, err := url.Parse(strings.TrimSpace(*raw))
	if err != nil || u.Hostname() == "" || u.Scheme == "" {
		return nil, nil
	}
	h, s := strings.ToLower(u.Hostname()), strings.ToLower(u.Scheme)
	return &h, &s
}

// samlMetadataXML returns the XML text of a SAML metadata document. CAM takes
// the document base64 encoded, so an answer that does not start with a tag
// is decoded first. Nil when there is no document or it is neither.
func samlMetadataXML(doc *string) []byte {
	if !present(doc) {
		return nil
	}
	text := strings.TrimSpace(*doc)
	if strings.HasPrefix(text, "<") {
		return []byte(text)
	}
	decoded, err := base64.StdEncoding.DecodeString(text)
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(decoded)), "<") {
		return nil
	}
	return decoded
}

// samlEntityID reads the entityID attribute of the first EntityDescriptor
// element of a SAML metadata document. Nil when there is no document, it is
// not XML, or no such element carries the attribute before the XML breaks.
func samlEntityID(doc *string) *string {
	data := samlMetadataXML(doc)
	if data == nil {
		return nil
	}
	dec := xml.NewDecoder(strings.NewReader(string(data)))
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil
		}
		el, ok := tok.(xml.StartElement)
		if !ok || el.Name.Local != "EntityDescriptor" {
			continue
		}
		for _, a := range el.Attr {
			if a.Name.Local == "entityID" && a.Value != "" {
				id := a.Value
				return &id
			}
		}
		return nil
	}
}

// federatedProvider matches a federated principal that names an identity
// provider, such as qcs::cam::uin/100000000001:saml-provider/corp. The groups
// are the account, the kind (saml or oidc), and the provider name.
var federatedProvider = regexp.MustCompile(`^qcs::cam::uin/([0-9]+):(saml|oidc)-provider/(.+)$`)

// federatedProviderNames returns the names of the identity providers of one
// kind (saml or oidc) that the principals name in the given account, each
// once, in the order given.
func federatedProviderNames(principals []string, kind, ownUin string) []string {
	res := []string{}
	seen := map[string]bool{}
	for _, p := range principals {
		m := federatedProvider.FindStringSubmatch(p)
		if m == nil || m[1] != ownUin || m[2] != kind || seen[m[3]] {
			continue
		}
		seen[m[3]] = true
		res = append(res, m[3])
	}
	return res
}

type mqlTencentcloudCamSamlProviderInternal struct {
	metadataLock sync.Mutex
	metadataDone bool
	metadata     *string
}

// fetchMetadata reads the provider's metadata document once; both fields
// derived from it share the answer. Nil when the provider has none.
func (r *mqlTencentcloudCamSamlProvider) fetchMetadata() (*string, error) {
	r.metadataLock.Lock()
	defer r.metadataLock.Unlock()
	if r.metadataDone {
		return r.metadata, nil
	}
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	p, err := fetchCamSamlProvider(client, r.Name.Data)
	if err != nil {
		return nil, classifyError(err, "cam:GetSAMLProvider")
	}
	if p != nil {
		r.metadata = p.SAMLMetadata
	}
	r.metadataDone = true
	return r.metadata, nil
}

func (r *mqlTencentcloudCamSamlProvider) metadataPresent() (bool, error) {
	doc, err := r.fetchMetadata()
	if err != nil {
		return false, err
	}
	return present(doc), nil
}

func (r *mqlTencentcloudCamSamlProvider) entityId() (string, error) {
	doc, err := r.fetchMetadata()
	if err != nil {
		return "", err
	}
	id := samlEntityID(doc)
	if id == nil {
		r.EntityId.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *id, nil
}

func camOidcProviderArgs(name string, p *cam.DescribeOIDCConfigResponseParams) map[string]*llx.RawData {
	host, scheme := urlHostScheme(p.IdentityUrl)
	return map[string]*llx.RawData{
		"__id":                      llx.StringData("tencentcloud.cam.oidcProvider/" + name),
		"name":                      llx.StringData(name),
		"description":               llx.StringDataPtr(p.Description),
		"status":                    ssoStatus(p.Status),
		"enabled":                   ssoEnabled(p.Status),
		"issuerUrlHost":             llx.StringDataPtr(host),
		"issuerUrlScheme":           llx.StringDataPtr(scheme),
		"clientIds":                 llx.ArrayData(strSlice(p.ClientId), types.String),
		"signingKeyPresent":         llx.BoolData(present(p.IdentityKey)),
		"signingKeyRotationEnabled": keyRotationEnabled(p.AutoRotateKey),
	}
}

// oidcProvider resolves an OIDC identity provider by name, one call per name
// for the whole scan. Nil when no provider has the name.
func (r *mqlTencentcloudCam) oidcProvider(name string) (*mqlTencentcloudCamOidcProvider, error) {
	r.oidcLock.Lock()
	defer r.oidcLock.Unlock()
	if p, ok := r.oidcProviders[name]; ok {
		return p, nil
	}
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	cfg, err := fetchCamOIDCProvider(client, name)
	if err != nil {
		return nil, classifyError(err, "cam:DescribeOIDCConfig")
	}
	var provider *mqlTencentcloudCamOidcProvider
	if cfg != nil {
		res, err := CreateResource(r.MqlRuntime, "tencentcloud.cam.oidcProvider", camOidcProviderArgs(name, cfg))
		if err != nil {
			return nil, err
		}
		provider = res.(*mqlTencentcloudCamOidcProvider)
	}
	if r.oidcProviders == nil {
		r.oidcProviders = map[string]*mqlTencentcloudCamOidcProvider{}
	}
	r.oidcProviders[name] = provider
	return provider, nil
}

// initTencentcloudCamOidcProvider resolves an OIDC identity provider by name.
// CAM has no call that lists them, so the lookup is one call per name.
func initTencentcloudCamOidcProvider(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	nameArg := args["name"]
	if nameArg == nil || nameArg.Value == nil {
		return nil, nil, fmt.Errorf("tencentcloud.cam.oidcProvider requires name")
	}
	name, ok := nameArg.Value.(string)
	if !ok || name == "" {
		return nil, nil, fmt.Errorf("tencentcloud.cam.oidcProvider requires name")
	}
	root, err := camRoot(runtime)
	if err != nil {
		return nil, nil, err
	}
	provider, err := root.oidcProvider(name)
	if err != nil {
		return nil, nil, err
	}
	if provider == nil {
		return nil, nil, fmt.Errorf("tencentcloud.cam.oidcProvider with name %q not found", name)
	}
	return nil, provider, nil
}

func camSamlUserSsoArgs(c *cam.DescribeUserSAMLConfigResponseParams) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":            llx.StringData("tencentcloud.cam.samlUserSso"),
		"status":          ssoStatus(c.Status),
		"enabled":         ssoEnabled(c.Status),
		"auxiliaryDomain": llx.StringDataPtr(c.AuxiliaryDomain),
		"metadataPresent": llx.BoolData(present(c.SAMLMetadata)),
		"entityId":        llx.StringDataPtr(samlEntityID(c.SAMLMetadata)),
	}
}

func camOidcUserSsoArgs(c *cam.DescribeUserOIDCConfigResponseParams) map[string]*llx.RawData {
	issuerHost, issuerScheme := urlHostScheme(c.IdentityUrl)
	authHost, authScheme := urlHostScheme(c.AuthorizationEndpoint)
	return map[string]*llx.RawData{
		"__id":                        llx.StringData("tencentcloud.cam.oidcUserSso"),
		"status":                      ssoStatus(c.Status),
		"enabled":                     ssoEnabled(c.Status),
		"description":                 llx.StringDataPtr(c.Description),
		"issuerUrlHost":               llx.StringDataPtr(issuerHost),
		"issuerUrlScheme":             llx.StringDataPtr(issuerScheme),
		"authorizationEndpointHost":   llx.StringDataPtr(authHost),
		"authorizationEndpointScheme": llx.StringDataPtr(authScheme),
		"clientId":                    llx.StringDataPtr(c.ClientId),
		"scopes":                      llx.ArrayData(strSlice(c.Scope), types.String),
		"responseType":                llx.StringDataPtr(c.ResponseType),
		"responseMode":                llx.StringDataPtr(c.ResponseMode),
		"mappingField":                llx.StringDataPtr(c.MappingFiled),
		"signingKeyPresent":           llx.BoolData(present(c.IdentityKey)),
		"signingKeyRotationEnabled":   keyRotationEnabled(c.AutoRotateKey),
	}
}

func (r *mqlTencentcloudCam) userSamlSso() (*mqlTencentcloudCamSamlUserSso, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	cfg, err := fetchCamUserSamlConfig(client)
	if err != nil {
		return nil, classifyError(err, "cam:DescribeUserSAMLConfig")
	}
	if cfg == nil {
		r.UserSamlSso.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(r.MqlRuntime, "tencentcloud.cam.samlUserSso", camSamlUserSsoArgs(cfg))
	if err != nil {
		return nil, err
	}
	return res.(*mqlTencentcloudCamSamlUserSso), nil
}

func (r *mqlTencentcloudCam) userOidcSso() (*mqlTencentcloudCamOidcUserSso, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	cfg, err := fetchCamUserOIDCConfig(client)
	if err != nil {
		return nil, classifyError(err, "cam:DescribeUserOIDCConfig")
	}
	if cfg == nil {
		r.UserOidcSso.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(r.MqlRuntime, "tencentcloud.cam.oidcUserSso", camOidcUserSsoArgs(cfg))
	if err != nil {
		return nil, err
	}
	return res.(*mqlTencentcloudCamOidcUserSso), nil
}

// trustedProviderNames returns the names of the identity providers of one
// kind that the role's trust policy names in the account of the role.
func (r *mqlTencentcloudCamRole) trustedProviderNames(stmts []trustStatement, kind string) ([]string, error) {
	own := camAccountUin(r.Arn.Data)
	if own == "" {
		// Without the role's own account no principal can be matched to it.
		return nil, llx.MalformedData(fmt.Errorf("cannot read the account of the role from its arn %q", r.Arn.Data))
	}
	return federatedProviderNames(trustedBy(stmts, federatedPrincipals), kind, own), nil
}

func (r *mqlTencentcloudCamRole) samlProviders() ([]any, error) {
	return r.trustList(&r.SamlProviders, func(stmts []trustStatement) ([]any, error) {
		names, err := r.trustedProviderNames(stmts, "saml")
		if err != nil {
			return nil, err
		}
		if len(names) == 0 {
			return []any{}, nil
		}
		listed, err := camList(r.MqlRuntime, (*mqlTencentcloudCam).GetSamlProviders)()
		if err != nil {
			return nil, err
		}
		return pickSamlProviders(listed, names), nil
	})
}

// pickSamlProviders returns the listed SAML providers that carry one of the
// names, in the order of the names. A name no provider has is left out.
func pickSamlProviders(listed []any, names []string) []any {
	byName := map[string]*mqlTencentcloudCamSamlProvider{}
	for _, it := range listed {
		if p, ok := it.(*mqlTencentcloudCamSamlProvider); ok {
			byName[p.Name.Data] = p
		}
	}
	res := []any{}
	for _, n := range names {
		if p, ok := byName[n]; ok {
			res = append(res, p)
		}
	}
	return res
}

func (r *mqlTencentcloudCamRole) oidcProviders() ([]any, error) {
	return r.trustList(&r.OidcProviders, func(stmts []trustStatement) ([]any, error) {
		names, err := r.trustedProviderNames(stmts, "oidc")
		if err != nil {
			return nil, err
		}
		if len(names) == 0 {
			return []any{}, nil
		}
		root, err := camRoot(r.MqlRuntime)
		if err != nil {
			return nil, err
		}
		res := []any{}
		for _, n := range names {
			p, err := root.oidcProvider(n)
			if err != nil {
				return nil, err
			}
			if p != nil {
				res = append(res, p)
			}
		}
		return res, nil
	})
}
