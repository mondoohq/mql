// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	azruntime "github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/automation/armautomation"
	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/azure/connection"
	"go.mondoo.com/mql/types"
)

func initAzureSubscriptionAutomationService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}
	conn, ok := runtime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, nil, errors.New("invalid connection provided, it is not an Azure connection")
	}
	args["subscriptionId"] = llx.StringData(conn.SubId())
	return args, nil, nil
}

func (a *mqlAzureSubscriptionAutomationService) id() (string, error) {
	return "azure.subscription.automationService/" + a.SubscriptionId.Data, nil
}

func (a *mqlAzureSubscriptionAutomationServiceAccount) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionAutomationServiceAccountVariable) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionAutomationServiceAccountCredential) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionAutomationServiceAccountCertificate) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionAutomationService) accounts() ([]any, error) {
	conn, ok := a.MqlRuntime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not an Azure connection")
	}
	ctx := context.Background()
	client, err := armautomation.NewAccountClient(a.SubscriptionId.Data, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}

	pager := client.NewListPager(nil)
	res := []any{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			var respErr *azcore.ResponseError
			if errors.As(err, &respErr) && respErr.StatusCode == http.StatusForbidden {
				log.Warn().Err(err).Msg("could not list Automation accounts due to access denied")
				return res, nil
			}
			return nil, err
		}
		for _, acct := range page.Value {
			if acct == nil {
				continue
			}
			mqlAcct, err := automationAccountToMql(a.MqlRuntime, acct)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlAcct)
		}
	}
	return res, nil
}

func automationAccountToMql(runtime *plugin.Runtime, acct *armautomation.Account) (*mqlAzureSubscriptionAutomationServiceAccount, error) {
	identity, err := convert.JsonToDict(acct.Identity)
	if err != nil {
		return nil, err
	}

	var publicNetworkAccess *bool
	var disableLocalAuth bool
	var creationTime, lastModifiedTime *llx.RawData
	if p := acct.Properties; p != nil {
		publicNetworkAccess = p.PublicNetworkAccess
		disableLocalAuth = convert.ToValue(p.DisableLocalAuth)
		creationTime = llx.TimeDataPtr(p.CreationTime)
		lastModifiedTime = llx.TimeDataPtr(p.LastModifiedTime)
	}
	if creationTime == nil {
		creationTime = llx.NilData
	}
	if lastModifiedTime == nil {
		lastModifiedTime = llx.NilData
	}

	accountArgs := map[string]*llx.RawData{
		"id":                  llx.StringDataPtr(acct.ID),
		"name":                llx.StringDataPtr(acct.Name),
		"location":            llx.StringDataPtr(acct.Location),
		"tags":                llx.MapData(convert.PtrMapStrToInterface(acct.Tags), types.String),
		"identity":            llx.DictData(identity),
		"publicNetworkAccess": llx.BoolDataPtr(publicNetworkAccess),
		"disableLocalAuth":    llx.BoolData(disableLocalAuth),
		"creationTime":        creationTime,
		"lastModifiedTime":    lastModifiedTime,
	}
	acctIdentity := orZero(acct.Identity)
	if err := setResourceIdentity(runtime, accountArgs, sortedUserAssignedIdentityIDs(acctIdentity.UserAssignedIdentities),
		identityType(acctIdentity.Type), identityPrincipalId(acctIdentity.PrincipalID), identityTenantId(acctIdentity.TenantID)); err != nil {
		return nil, err
	}

	res, err := CreateResource(runtime, "azure.subscription.automationService.account", accountArgs)
	if err != nil {
		return nil, err
	}
	mqlAccount := res.(*mqlAzureSubscriptionAutomationServiceAccount)
	sysData, err := convert.JsonToDict(acct.SystemData)
	if err != nil {
		return nil, err
	}
	mqlAccount.cacheSystemData = sysData
	return mqlAccount, nil
}

type mqlAzureSubscriptionAutomationServiceAccountInternal struct {
	cacheSystemData any
	detailOnce      sync.Once
	detail          automationAccountDetail
	detailErr       error
}

// automationAccountDetail is the part of an Automation account that only the
// single-account GET returns: the list omits sku, state and encryption. It is
// decoded from the raw body because the service spells the key vault block
// "keyvaultProperties" while the SDK only accepts "keyVaultProperties" and
// drops it; encoding/json matches keys case-insensitively.
type automationAccountDetail struct {
	Properties struct {
		SKU        *armautomation.SKU `json:"sku"`
		State      string             `json:"state"`
		Encryption struct {
			KeySource          string `json:"keySource"`
			KeyVaultProperties struct {
				KeyName     string `json:"keyName"`
				KeyVersion  string `json:"keyVersion"`
				KeyvaultURI string `json:"keyvaultUri"`
			} `json:"keyVaultProperties"`
		} `json:"encryption"`
	} `json:"properties"`
}

func decodeAutomationAccountDetail(body []byte) (automationAccountDetail, error) {
	var d automationAccountDetail
	err := json.Unmarshal(body, &d)
	return d, err
}

func (a *mqlAzureSubscriptionAutomationServiceAccount) fetchDetail() (*automationAccountDetail, error) {
	a.detailOnce.Do(func() {
		a.detailErr = a.loadDetail()
	})
	return &a.detail, a.detailErr
}

func (a *mqlAzureSubscriptionAutomationServiceAccount) loadDetail() error {
	conn, ok := a.MqlRuntime.Connection.(*connection.AzureConnection)
	if !ok {
		return errors.New("invalid connection provided, it is not an Azure connection")
	}
	resourceID, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return err
	}
	name, err := resourceID.Component("automationAccounts")
	if err != nil {
		return err
	}
	client, err := armautomation.NewAccountClient(resourceID.SubscriptionID, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return err
	}
	var raw *http.Response
	ctx := policy.WithCaptureResponse(context.Background(), &raw)
	if _, err := client.Get(ctx, resourceID.ResourceGroup, name, nil); err != nil {
		return err
	}
	body, err := azruntime.Payload(raw)
	if err != nil {
		return err
	}
	a.detail, err = decodeAutomationAccountDetail(body)
	return err
}

func (a *mqlAzureSubscriptionAutomationServiceAccount) sku() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return convert.JsonToDict(d.Properties.SKU)
}

func (a *mqlAzureSubscriptionAutomationServiceAccount) skuData() (*mqlAzureSubscriptionResourceSku, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	sku := orZero(d.Properties.SKU)
	data, err := skuDataFor(a.MqlRuntime, a.Id.Data, skuName(sku.Name), skuFamily(sku.Family), skuCapacity(sku.Capacity))
	if err != nil {
		return nil, err
	}
	res, ok := data.Value.(*mqlAzureSubscriptionResourceSku)
	if !ok {
		a.SkuData.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return res, nil
}

func (a *mqlAzureSubscriptionAutomationServiceAccount) state() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return d.Properties.State, nil
}

func (a *mqlAzureSubscriptionAutomationServiceAccount) cmkKeySource() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return d.Properties.Encryption.KeySource, nil
}

func (a *mqlAzureSubscriptionAutomationServiceAccount) cmkKeyName() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return d.Properties.Encryption.KeyVaultProperties.KeyName, nil
}

func (a *mqlAzureSubscriptionAutomationServiceAccount) cmkKeyVaultUri() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return d.Properties.Encryption.KeyVaultProperties.KeyvaultURI, nil
}

func (a *mqlAzureSubscriptionAutomationServiceAccount) cmkKey() (*mqlAzureSubscriptionKeyVaultServiceKey, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	kv := d.Properties.Encryption.KeyVaultProperties
	return keyVaultKeyField(a.MqlRuntime, keyVaultKeyURI(kv.KeyvaultURI, kv.KeyName, kv.KeyVersion), &a.CmkKey)
}

type mqlAzureSubscriptionAutomationServiceAccountVariableInternal struct {
	cacheSystemData any
}

type mqlAzureSubscriptionAutomationServiceAccountCredentialInternal struct {
	cacheSystemData any
}

type mqlAzureSubscriptionAutomationServiceAccountCertificateInternal struct {
	cacheSystemData any
}

func (a *mqlAzureSubscriptionAutomationServiceAccount) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func (a *mqlAzureSubscriptionAutomationServiceAccountVariable) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func (a *mqlAzureSubscriptionAutomationServiceAccountCredential) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

func (a *mqlAzureSubscriptionAutomationServiceAccountCertificate) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

// accountScope parses the resource group and account name out of the
// account's ARM resource ID, which sub-resource list calls require.
func (a *mqlAzureSubscriptionAutomationServiceAccount) accountScope() (resourceGroup string, accountName string, err error) {
	resourceID, err := ParseResourceID(a.Id.Data)
	if err != nil {
		return "", "", err
	}
	accountName, err = resourceID.Component("automationAccounts")
	if err != nil {
		return "", "", err
	}
	return resourceID.ResourceGroup, accountName, nil
}

func (a *mqlAzureSubscriptionAutomationServiceAccount) variables() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	rg, name, err := a.accountScope()
	if err != nil {
		return nil, err
	}
	client, err := armautomation.NewVariableClient(conn.SubId(), conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	pager := client.NewListByAutomationAccountPager(rg, name, nil)
	res := []any{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			if isAzureNotConfigured(err) {
				log.Warn().Err(err).Msg("could not list azure variables, returning partial results")
				return res, nil
			}
			return nil, err
		}
		for _, v := range page.Value {
			if v == nil {
				continue
			}
			var description string
			var isEncrypted bool
			creationTime := llx.NilData
			lastModifiedTime := llx.NilData
			if p := v.Properties; p != nil {
				description = convert.ToValue(p.Description)
				isEncrypted = convert.ToValue(p.IsEncrypted)
				creationTime = llx.TimeDataPtr(p.CreationTime)
				lastModifiedTime = llx.TimeDataPtr(p.LastModifiedTime)
			}
			mqlVar, err := CreateResource(a.MqlRuntime, "azure.subscription.automationService.account.variable",
				map[string]*llx.RawData{
					"id":               llx.StringDataPtr(v.ID),
					"name":             llx.StringDataPtr(v.Name),
					"isEncrypted":      llx.BoolData(isEncrypted),
					"description":      llx.StringData(description),
					"creationTime":     creationTime,
					"lastModifiedTime": lastModifiedTime,
				})
			if err != nil {
				return nil, err
			}
			sysData, err := convert.JsonToDict(v.SystemData)
			if err != nil {
				return nil, err
			}
			mqlVar.(*mqlAzureSubscriptionAutomationServiceAccountVariable).cacheSystemData = sysData
			res = append(res, mqlVar)
		}
	}
	return res, nil
}

func (a *mqlAzureSubscriptionAutomationServiceAccount) credentials() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	rg, name, err := a.accountScope()
	if err != nil {
		return nil, err
	}
	client, err := armautomation.NewCredentialClient(conn.SubId(), conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	pager := client.NewListByAutomationAccountPager(rg, name, nil)
	res := []any{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			if isAzureNotConfigured(err) {
				log.Warn().Err(err).Msg("could not list azure credentials, returning partial results")
				return res, nil
			}
			return nil, err
		}
		for _, c := range page.Value {
			if c == nil {
				continue
			}
			var userName, description string
			creationTime := llx.NilData
			lastModifiedTime := llx.NilData
			if p := c.Properties; p != nil {
				userName = convert.ToValue(p.UserName)
				description = convert.ToValue(p.Description)
				creationTime = llx.TimeDataPtr(p.CreationTime)
				lastModifiedTime = llx.TimeDataPtr(p.LastModifiedTime)
			}
			mqlCred, err := CreateResource(a.MqlRuntime, "azure.subscription.automationService.account.credential",
				map[string]*llx.RawData{
					"id":               llx.StringDataPtr(c.ID),
					"name":             llx.StringDataPtr(c.Name),
					"userName":         llx.StringData(userName),
					"description":      llx.StringData(description),
					"creationTime":     creationTime,
					"lastModifiedTime": lastModifiedTime,
				})
			if err != nil {
				return nil, err
			}
			sysData, err := convert.JsonToDict(c.SystemData)
			if err != nil {
				return nil, err
			}
			mqlCred.(*mqlAzureSubscriptionAutomationServiceAccountCredential).cacheSystemData = sysData
			res = append(res, mqlCred)
		}
	}
	return res, nil
}

func (a *mqlAzureSubscriptionAutomationServiceAccount) certificates() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AzureConnection)
	rg, name, err := a.accountScope()
	if err != nil {
		return nil, err
	}
	client, err := armautomation.NewCertificateClient(conn.SubId(), conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	pager := client.NewListByAutomationAccountPager(rg, name, nil)
	res := []any{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			if isAzureNotConfigured(err) {
				log.Warn().Err(err).Msg("could not list azure certificates, returning partial results")
				return res, nil
			}
			return nil, err
		}
		for _, c := range page.Value {
			if c == nil {
				continue
			}
			var thumbprint, description string
			var isExportable bool
			expiryTime := llx.NilData
			creationTime := llx.NilData
			if p := c.Properties; p != nil {
				thumbprint = convert.ToValue(p.Thumbprint)
				description = convert.ToValue(p.Description)
				isExportable = convert.ToValue(p.IsExportable)
				expiryTime = llx.TimeDataPtr(p.ExpiryTime)
				creationTime = llx.TimeDataPtr(p.CreationTime)
			}
			mqlCert, err := CreateResource(a.MqlRuntime, "azure.subscription.automationService.account.certificate",
				map[string]*llx.RawData{
					"id":           llx.StringDataPtr(c.ID),
					"name":         llx.StringDataPtr(c.Name),
					"thumbprint":   llx.StringData(thumbprint),
					"expiryTime":   expiryTime,
					"isExportable": llx.BoolData(isExportable),
					"description":  llx.StringData(description),
					"creationTime": creationTime,
				})
			if err != nil {
				return nil, err
			}
			sysData, err := convert.JsonToDict(c.SystemData)
			if err != nil {
				return nil, err
			}
			mqlCert.(*mqlAzureSubscriptionAutomationServiceAccountCertificate).cacheSystemData = sysData
			res = append(res, mqlCert)
		}
	}
	return res, nil
}
