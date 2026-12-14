// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"strconv"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	apim "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/apimanagement/armapimanagement/v3"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/azure/connection"
)

type mqlAzureSubscriptionApiManagementServiceServiceHostnameConfigurationInternal struct {
	cacheKeyVaultSecretURL string
}

type mqlAzureSubscriptionApiManagementServiceServiceCertificateInternal struct {
	cacheKeyVaultSecretURL string
}

// apimCertificateInfoArgs sets the subject, thumbprint and expiry fields named
// by the three keys from the certificate information, or null when the
// service reports none.
func apimCertificateInfoArgs(args map[string]*llx.RawData, info *apim.CertificateInformation, subjectKey, thumbprintKey, expiryKey string) {
	args[subjectKey] = llx.NilData
	args[thumbprintKey] = llx.NilData
	args[expiryKey] = llx.NilData
	if info == nil {
		return
	}
	args[subjectKey] = llx.StringDataPtr(info.Subject)
	args[thumbprintKey] = llx.StringDataPtr(info.Thumbprint)
	args[expiryKey] = llx.TimeDataPtr(info.Expiry)
}

// apimHostnameConfigurationArgs builds the args of one hostname configuration
// and returns the Key Vault secret URL its certificate is read from. The
// certificate and its password are write-only in the API and never copied.
func apimHostnameConfigurationArgs(serviceID string, idx int, hc *apim.HostnameConfiguration) (map[string]*llx.RawData, string) {
	hostType := ""
	if hc.Type != nil {
		hostType = string(*hc.Type)
	}
	hostName := ""
	if hc.HostName != nil {
		hostName = *hc.HostName
	}
	id := serviceID + "/hostnameConfigurations/" + hostType + "/" + hostName
	if hostType == "" && hostName == "" {
		id = serviceID + "/hostnameConfigurations/" + strconv.Itoa(idx)
	}
	args := map[string]*llx.RawData{
		"__id":                       llx.StringData(id),
		"type":                       llx.StringDataPtr(stringEnumPtr(hc.Type)),
		"hostName":                   llx.StringDataPtr(hc.HostName),
		"certificateSource":          llx.StringDataPtr(stringEnumPtr(hc.CertificateSource)),
		"certificateStatus":          llx.StringDataPtr(stringEnumPtr(hc.CertificateStatus)),
		"defaultSslBinding":          llx.BoolDataPtr(hc.DefaultSSLBinding),
		"negotiateClientCertificate": llx.BoolDataPtr(hc.NegotiateClientCertificate),
	}
	apimCertificateInfoArgs(args, hc.Certificate, "certificateSubject", "certificateThumbprint", "certificateExpiry")
	keyVaultURL := ""
	if hc.KeyVaultID != nil {
		keyVaultURL = *hc.KeyVaultID
	}
	return args, keyVaultURL
}

// apimCACertificateArgs builds the args of one CA certificate installed on
// the service.
func apimCACertificateArgs(serviceID string, idx int, c *apim.CertificateConfiguration) map[string]*llx.RawData {
	storeName := ""
	if c.StoreName != nil {
		storeName = string(*c.StoreName)
	}
	id := serviceID + "/caCertificates/" + strconv.Itoa(idx)
	if c.Certificate != nil && c.Certificate.Thumbprint != nil && *c.Certificate.Thumbprint != "" {
		id = serviceID + "/caCertificates/" + storeName + "/" + *c.Certificate.Thumbprint
	}
	args := map[string]*llx.RawData{
		"__id":      llx.StringData(id),
		"storeName": llx.StringDataPtr(stringEnumPtr(c.StoreName)),
	}
	apimCertificateInfoArgs(args, c.Certificate, "subject", "thumbprint", "expiry")
	return args
}

// apimCertificateArgs builds the args of one uploaded certificate and returns
// the Key Vault secret URL it is read from.
func apimCertificateArgs(c *apim.CertificateContract) (map[string]*llx.RawData, string) {
	args := map[string]*llx.RawData{
		"id":             llx.StringDataPtr(c.ID),
		"name":           llx.StringDataPtr(c.Name),
		"subject":        llx.NilData,
		"thumbprint":     llx.NilData,
		"expirationDate": llx.NilData,
	}
	p := c.Properties
	if p == nil {
		return args, ""
	}
	args["subject"] = llx.StringDataPtr(p.Subject)
	args["thumbprint"] = llx.StringDataPtr(p.Thumbprint)
	args["expirationDate"] = llx.TimeDataPtr(p.ExpirationDate)
	keyVaultURL := ""
	if p.KeyVault != nil && p.KeyVault.SecretIdentifier != nil {
		keyVaultURL = *p.KeyVault.SecretIdentifier
	}
	return args, keyVaultURL
}

func (a *mqlAzureSubscriptionApiManagementServiceService) hostnameConfigurations() ([]any, error) {
	res := []any{}
	for i, hc := range a.cacheHostnameConfigurations {
		if hc == nil {
			continue
		}
		args, keyVaultURL := apimHostnameConfigurationArgs(a.Id.Data, i, hc)
		r, err := CreateResource(a.MqlRuntime, ResourceAzureSubscriptionApiManagementServiceServiceHostnameConfiguration, args)
		if err != nil {
			return nil, err
		}
		r.(*mqlAzureSubscriptionApiManagementServiceServiceHostnameConfiguration).cacheKeyVaultSecretURL = keyVaultURL
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlAzureSubscriptionApiManagementServiceService) caCertificates() ([]any, error) {
	res := []any{}
	for i, c := range a.cacheCACertificates {
		if c == nil {
			continue
		}
		r, err := CreateResource(a.MqlRuntime, ResourceAzureSubscriptionApiManagementServiceServiceCaCertificate, apimCACertificateArgs(a.Id.Data, i, c))
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlAzureSubscriptionApiManagementServiceService) certificates() ([]any, error) {
	conn, ok := a.MqlRuntime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not an Azure connection")
	}
	subID, rg, serviceName, err := apimServiceCoordinates(a.Id.Data)
	if err != nil {
		return nil, err
	}
	client, err := apim.NewCertificateClient(subID, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	pager := client.NewListByServicePager(rg, serviceName, &apim.CertificateClientListByServiceOptions{})
	res := []any{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, classifyAzureRefusal(err, "Microsoft.ApiManagement/service/certificates/read")
		}
		for _, c := range page.Value {
			if c == nil || c.ID == nil {
				continue
			}
			args, keyVaultURL := apimCertificateArgs(c)
			r, err := CreateResource(a.MqlRuntime, ResourceAzureSubscriptionApiManagementServiceServiceCertificate, args)
			if err != nil {
				return nil, err
			}
			r.(*mqlAzureSubscriptionApiManagementServiceServiceCertificate).cacheKeyVaultSecretURL = keyVaultURL
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAzureSubscriptionApiManagementServiceServiceCertificate) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionApiManagementServiceServiceHostnameConfiguration) keyVaultSecret() (*mqlAzureSubscriptionKeyVaultServiceSecret, error) {
	if a.cacheKeyVaultSecretURL == "" {
		a.KeyVaultSecret.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newKeyVaultSecretResource(a.MqlRuntime, a.cacheKeyVaultSecretURL)
}

func (a *mqlAzureSubscriptionApiManagementServiceServiceCertificate) keyVaultSecret() (*mqlAzureSubscriptionKeyVaultServiceSecret, error) {
	if a.cacheKeyVaultSecretURL == "" {
		a.KeyVaultSecret.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newKeyVaultSecretResource(a.MqlRuntime, a.cacheKeyVaultSecretURL)
}
