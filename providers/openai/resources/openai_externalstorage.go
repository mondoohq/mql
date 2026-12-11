// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/openai/openai-go/v4"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// openai.externalStorage

type mqlOpenaiExternalStorageInternal struct {
	cacheProjectId string
}

// externalStorageArgs maps an external storage configuration onto resource
// arguments. Each cloud fills a different set of location fields and leaves
// the others out, so a field the cloud does not use reads as null. The AWS
// external id the role trust policy checks and the signing secret of a custom
// endpoint are not reported; only the hint naming that secret is.
func externalStorageArgs(c openai.ExternalStorageConfiguration) map[string]*llx.RawData {
	p := c.Provider
	return map[string]*llx.RawData{
		"__id":                          llx.StringData(c.ID),
		"id":                            llx.StringData(c.ID),
		"provider":                      llx.StringDataPtr(emptyToNil(p.Type)),
		"status":                        llx.StringDataPtr(emptyToNil(string(c.Status))),
		"geography":                     llx.StringDataPtr(emptyToNil(c.Geography)),
		"bucket":                        llx.StringDataPtr(emptyToNil(p.Bucket)),
		"region":                        llx.StringDataPtr(emptyToNil(p.Region)),
		"accountId":                     llx.StringDataPtr(emptyToNil(p.AccountID)),
		"roleArn":                       llx.StringDataPtr(emptyToNil(p.RoleArn)),
		"accountName":                   llx.StringDataPtr(emptyToNil(p.AccountName)),
		"container":                     llx.StringDataPtr(emptyToNil(p.Container)),
		"resourceGroup":                 llx.StringDataPtr(emptyToNil(p.ResourceGroup)),
		"subscriptionId":                llx.StringDataPtr(emptyToNil(p.SubscriptionID)),
		"tenantId":                      llx.StringDataPtr(emptyToNil(p.TenantID)),
		"audience":                      llx.StringDataPtr(emptyToNil(p.Audience)),
		"workloadIdentityProjectNumber": llx.StringDataPtr(emptyToNil(p.WorkloadIdentityProjectNumber)),
		"workloadIdentityPoolId":        llx.StringDataPtr(emptyToNil(p.WorkloadIdentityPoolID)),
		"workloadIdentityProviderId":    llx.StringDataPtr(emptyToNil(p.WorkloadIdentityProviderID)),
		"tenancyOcid":                   llx.StringDataPtr(emptyToNil(p.TenancyOcid)),
		"endpointUrl":                   llx.StringDataPtr(emptyToNil(p.EndpointURL)),
		"signingSecretHint":             llx.StringDataPtr(emptyToNil(p.SigningSecretHint)),
		"createdAt":                     llx.TimeDataPtr(unixToNullableTime(c.CreatedAt)),
	}
}

func (r *mqlOpenai) externalStorageConfigurations() ([]any, error) {
	conn := openaiConn(r.MqlRuntime)
	client, err := adminPlaneClient(conn, "openai.externalStorageConfigurations")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}
	ctx := context.Background()

	res := []any{}
	err = walkPages(
		client.Admin.Organization.ExternalStorage.ListAutoPaging(ctx, openai.AdminOrganizationExternalStorageListParams{}),
		func(c openai.ExternalStorageConfiguration) string { return c.ID },
		func(c openai.ExternalStorageConfiguration) error {
			mqlStorage, err := CreateResource(r.MqlRuntime, "openai.externalStorage", externalStorageArgs(c))
			if err != nil {
				return err
			}
			mqlStorage.(*mqlOpenaiExternalStorage).cacheProjectId = c.ProjectID
			res = append(res, mqlStorage)
			return nil
		})
	if err != nil {
		return nil, classifyReportError(err, "external storage list")
	}
	return res, nil
}

func (r *mqlOpenaiExternalStorage) project() (*mqlOpenaiProject, error) {
	if r.cacheProjectId == "" {
		r.Project.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	p, err := resolveProject(r.MqlRuntime, r.cacheProjectId)
	if err != nil {
		return nil, err
	}
	if p == nil {
		r.Project.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return p, nil
}
