// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"crypto/sha256"
	"encoding/hex"

	"github.com/microsoftgraph/msgraph-sdk-go/directory"
	"github.com/microsoftgraph/msgraph-sdk-go/models"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/ms365/connection"
	"go.mondoo.com/mql/types"
)

const (
	permPublicKeyInfrastructureReadAll = "PublicKeyInfrastructure.Read.All"
	permOrganizationReadAll            = "Organization.Read.All"
)

// certificateBasedAuthPkis lists the tenant's certificate-based authentication
// PKI configurations with their certificate authorities, which Graph returns
// only when expanded.
func (a *mqlMicrosoftIdentityAndAccess) certificateBasedAuthPkis() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.Ms365Connection)
	graphClient, err := conn.GraphClient()
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	resp, err := graphClient.Directory().PublicKeyInfrastructure().CertificateBasedAuthConfigurations().Get(ctx,
		&directory.PublicKeyInfrastructureCertificateBasedAuthConfigurationsRequestBuilderGetRequestConfiguration{
			QueryParameters: &directory.PublicKeyInfrastructureCertificateBasedAuthConfigurationsRequestBuilderGetQueryParameters{
				Expand: []string{"certificateAuthorities"},
			},
		})
	if err != nil {
		return nil, classifyGraphError(err, permPublicKeyInfrastructureReadAll)
	}
	if resp == nil {
		return []any{}, nil
	}
	pkis, err := iterate[models.CertificateBasedAuthPkiable](ctx, resp, graphClient.GetAdapter(), models.CreateCertificateBasedAuthPkiCollectionResponseFromDiscriminatorValue)
	if err != nil {
		return nil, classifyGraphError(err, permPublicKeyInfrastructureReadAll)
	}

	res := []any{}
	for _, pki := range pkis {
		if pki == nil {
			continue
		}
		authorities := []any{}
		for _, ca := range pki.GetCertificateAuthorities() {
			if ca == nil {
				continue
			}
			mqlCa, err := CreateResource(a.MqlRuntime, ResourceMicrosoftIdentityAndAccessCertificateAuthorityDetail,
				certificateAuthorityDetailArgs(convert.ToValue(pki.GetId()), ca))
			if err != nil {
				return nil, err
			}
			mqlCa.(*mqlMicrosoftIdentityAndAccessCertificateAuthorityDetail).certData = ca.GetCertificate()
			authorities = append(authorities, mqlCa)
		}
		mqlPki, err := CreateResource(a.MqlRuntime, ResourceMicrosoftIdentityAndAccessCertificateBasedAuthPki, map[string]*llx.RawData{
			"__id":                   llx.StringData("certificateBasedAuthPki/" + convert.ToValue(pki.GetId())),
			"id":                     llx.StringDataPtr(pki.GetId()),
			"displayName":            llx.StringDataPtr(pki.GetDisplayName()),
			"status":                 llx.StringDataPtr(pki.GetStatus()),
			"statusDetails":          llx.StringDataPtr(pki.GetStatusDetails()),
			"lastModifiedDateTime":   graphTimeData(pki.GetLastModifiedDateTime()),
			"certificateAuthorities": llx.ArrayData(authorities, types.Resource(ResourceMicrosoftIdentityAndAccessCertificateAuthorityDetail)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlPki)
	}
	return res, nil
}

// certificateAuthorityDetailArgs maps one certificate authority of a PKI
// configuration onto the arguments of its resource. The authority's id is
// unique only within its PKI, so the PKI id is part of the cache key.
func certificateAuthorityDetailArgs(pkiID string, ca models.CertificateAuthorityDetailable) map[string]*llx.RawData {
	caType := llx.NilData
	if t := ca.GetCertificateAuthorityType(); t != nil {
		caType = llx.StringData(t.String())
	}
	return map[string]*llx.RawData{
		"__id":                              llx.StringData("certificateBasedAuthPki/" + pkiID + "/certificateAuthority/" + convert.ToValue(ca.GetId())),
		"id":                                llx.StringDataPtr(ca.GetId()),
		"displayName":                       llx.StringDataPtr(ca.GetDisplayName()),
		"certificateAuthorityType":          caType,
		"issuer":                            llx.StringDataPtr(ca.GetIssuer()),
		"issuerSubjectKeyIdentifier":        llx.StringDataPtr(ca.GetIssuerSubjectKeyIdentifier()),
		"thumbprint":                        llx.StringDataPtr(ca.GetThumbprint()),
		"expirationDateTime":                graphTimeData(ca.GetExpirationDateTime()),
		"createdDateTime":                   graphTimeData(ca.GetCreatedDateTime()),
		"isIssuerHintEnabled":               llx.BoolDataPtr(ca.GetIsIssuerHintEnabled()),
		"certificateRevocationListUrl":      llx.StringDataPtr(ca.GetCertificateRevocationListUrl()),
		"deltaCertificateRevocationListUrl": llx.StringDataPtr(ca.GetDeltaCertificateRevocationListUrl()),
	}
}

type mqlMicrosoftIdentityAndAccessCertificateAuthorityDetailInternal struct {
	// certData is the DER certificate Graph returned for the authority
	certData []byte
}

func (a *mqlMicrosoftIdentityAndAccessCertificateAuthorityDetail) certificate() (plugin.Resource, error) {
	res, err := certificateFromDER(a.MqlRuntime, a.certData, "certificate authority "+a.Id.Data)
	if err != nil || res != nil {
		return res, err
	}
	return setNullCertificate(&a.Certificate)
}

// certificateAuthorities lists the certificate authorities of the tenant's
// classic certificate-based authentication store.
func (a *mqlMicrosoftIdentityAndAccess) certificateAuthorities() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.Ms365Connection)
	graphClient, err := conn.GraphClient()
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	resp, err := graphClient.Organization().ByOrganizationId(conn.TenantId()).CertificateBasedAuthConfiguration().Get(ctx, nil)
	if err != nil {
		return nil, classifyGraphError(err, permOrganizationReadAll)
	}
	if resp == nil {
		return []any{}, nil
	}
	configs, err := iterate[models.CertificateBasedAuthConfigurationable](ctx, resp, graphClient.GetAdapter(), models.CreateCertificateBasedAuthConfigurationCollectionResponseFromDiscriminatorValue)
	if err != nil {
		return nil, classifyGraphError(err, permOrganizationReadAll)
	}

	res := []any{}
	for _, config := range configs {
		if config == nil {
			continue
		}
		for _, ca := range config.GetCertificateAuthorities() {
			if ca == nil {
				continue
			}
			mqlCa, err := CreateResource(a.MqlRuntime, ResourceMicrosoftIdentityAndAccessCertificateAuthority, certificateAuthorityArgs(ca))
			if err != nil {
				return nil, err
			}
			mqlCa.(*mqlMicrosoftIdentityAndAccessCertificateAuthority).certData = ca.GetCertificate()
			res = append(res, mqlCa)
		}
	}
	return res, nil
}

// certificateAuthorityArgs maps one certificate authority of the classic store
// onto the arguments of its resource. The authority has no identifier of its
// own, so the cache key is a hash of its certificate, issuer and issuer key
// identifier.
func certificateAuthorityArgs(ca models.CertificateAuthorityable) map[string]*llx.RawData {
	h := sha256.New()
	h.Write(ca.GetCertificate())
	h.Write([]byte("\x00" + convert.ToValue(ca.GetIssuerSki()) + "\x00" + convert.ToValue(ca.GetIssuer())))
	return map[string]*llx.RawData{
		"__id":                              llx.StringData("certificateAuthority/" + hex.EncodeToString(h.Sum(nil))),
		"isRootAuthority":                   llx.BoolDataPtr(ca.GetIsRootAuthority()),
		"issuer":                            llx.StringDataPtr(ca.GetIssuer()),
		"issuerSki":                         llx.StringDataPtr(ca.GetIssuerSki()),
		"certificateRevocationListUrl":      llx.StringDataPtr(ca.GetCertificateRevocationListUrl()),
		"deltaCertificateRevocationListUrl": llx.StringDataPtr(ca.GetDeltaCertificateRevocationListUrl()),
	}
}

type mqlMicrosoftIdentityAndAccessCertificateAuthorityInternal struct {
	// certData is the DER certificate Graph returned for the authority
	certData []byte
}

func (a *mqlMicrosoftIdentityAndAccessCertificateAuthority) certificate() (plugin.Resource, error) {
	res, err := certificateFromDER(a.MqlRuntime, a.certData, "certificate authority "+a.Issuer.Data)
	if err != nil || res != nil {
		return res, err
	}
	return setNullCertificate(&a.Certificate)
}
