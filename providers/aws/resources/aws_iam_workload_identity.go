// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
)

// workloadIdentityErr classifies an error from an IAM workload identity call.
func workloadIdentityErr(err error, permission string) error {
	if Is400AccessDeniedError(err) {
		return llx.Forbidden(err, llx.WithPermissions(permission))
	}
	return err
}

// --- providers ---

type mqlAwsIamWorkloadIdentityProviderInternal struct {
	detailLock    sync.Mutex
	detailFetched bool
	detail        *iam.GetWorkloadIdentityProviderOutput
}

func workloadIdentityProviderArgs(arnVal, providerId, name, description *string, scope iamtypes.WorkloadIdentityProviderScopeType,
	scheme iamtypes.WorkloadIdentityProviderSchemeType, domain *string, created *time.Time,
) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                   llx.StringDataPtr(arnVal),
		"arn":                    llx.StringDataPtr(arnVal),
		"id":                     llx.StringDataPtr(providerId),
		"name":                   llx.StringDataPtr(name),
		"description":            llx.StringDataPtr(description),
		"resourceScope":          llx.StringData(string(scope)),
		"scheme":                 llx.StringData(string(scheme)),
		"workloadIdentityDomain": llx.StringDataPtr(domain),
		"createdAt":              llx.TimeDataPtr(created),
	}
}

func (a *mqlAwsIam) workloadIdentityProviders() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Iam("")
	ctx := context.Background()

	res := []any{}
	paginator := iam.NewListWorkloadIdentityProvidersPaginator(svc, &iam.ListWorkloadIdentityProvidersInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, workloadIdentityErr(err, "iam:ListWorkloadIdentityProviders")
		}
		for _, p := range page.WorkloadIdentityProviders {
			if p.Arn == nil {
				continue
			}
			r, err := CreateResource(a.MqlRuntime, ResourceAwsIamWorkloadIdentityProvider,
				workloadIdentityProviderArgs(p.Arn, p.ProviderId, p.ProviderName, p.Description, p.ResourceScope, p.Scheme, p.WorkloadIdentityDomain, p.CreateDate))
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAwsIam) workloadIdentityTemplates() ([]any, error) {
	providers := a.GetWorkloadIdentityProviders()
	if providers.Error != nil {
		return nil, providers.Error
	}
	res := []any{}
	for _, raw := range providers.Data {
		p := raw.(*mqlAwsIamWorkloadIdentityProvider)
		templates := p.GetTemplates()
		if templates.Error != nil {
			return nil, templates.Error
		}
		res = append(res, templates.Data...)
	}
	return res, nil
}

func initAwsIamWorkloadIdentityProvider(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if args["arn"] == nil {
		return nil, nil, errors.New("arn required to fetch aws.iam.workloadIdentityProvider")
	}
	arnVal, ok := args["arn"].Value.(string)
	if !ok || arnVal == "" {
		return nil, nil, errors.New("arn required to fetch aws.iam.workloadIdentityProvider")
	}

	obj, err := CreateResource(runtime, ResourceAwsIam, map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	list := obj.(*mqlAwsIam).GetWorkloadIdentityProviders()
	if list.Error == nil {
		for _, raw := range list.Data {
			if p := raw.(*mqlAwsIamWorkloadIdentityProvider); p.Arn.Data == arnVal {
				return nil, p, nil
			}
		}
	}

	// Not an account-scoped provider of this account (for example an
	// organization-scoped one): read it directly.
	conn := runtime.Connection.(*connection.AwsConnection)
	out, err := conn.Iam("").GetWorkloadIdentityProvider(context.Background(), &iam.GetWorkloadIdentityProviderInput{
		WorkloadIdentityProviderArn: &arnVal,
	})
	if err != nil {
		if isResourceNotFoundError(err) {
			return nil, nil, fmt.Errorf("aws.iam.workloadIdentityProvider with arn %q not found", arnVal)
		}
		return nil, nil, workloadIdentityErr(err, "iam:GetWorkloadIdentityProvider")
	}
	r, err := CreateResource(runtime, ResourceAwsIamWorkloadIdentityProvider,
		workloadIdentityProviderArgs(&arnVal, out.ProviderId, out.ProviderName, out.Description, out.ResourceScope, out.Scheme, out.WorkloadIdentityDomain, out.CreateDate))
	if err != nil {
		return nil, nil, err
	}
	p := r.(*mqlAwsIamWorkloadIdentityProvider)
	p.detailLock.Lock()
	if !p.detailFetched {
		p.detail = out
		p.detailFetched = true
	}
	p.detailLock.Unlock()
	return nil, p, nil
}

func (a *mqlAwsIamWorkloadIdentityProvider) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsIamWorkloadIdentityProvider) fetchDetail() (*iam.GetWorkloadIdentityProviderOutput, error) {
	a.detailLock.Lock()
	defer a.detailLock.Unlock()
	if a.detailFetched {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	arnVal := a.Arn.Data
	out, err := conn.Iam("").GetWorkloadIdentityProvider(context.Background(), &iam.GetWorkloadIdentityProviderInput{
		WorkloadIdentityProviderArn: &arnVal,
	})
	if err != nil {
		return nil, workloadIdentityErr(err, "iam:GetWorkloadIdentityProvider")
	}
	a.detail = out
	a.detailFetched = true
	return out, nil
}

func (a *mqlAwsIamWorkloadIdentityProvider) oidcIssuerUri() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.OutboundSigners == nil || d.OutboundSigners.OidcIssuerUri == nil {
		a.OidcIssuerUri.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *d.OutboundSigners.OidcIssuerUri, nil
}

func (a *mqlAwsIamWorkloadIdentityProvider) bundleEndpointUrl() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.OutboundSigners == nil || d.OutboundSigners.BundleEndpointUrl == nil {
		a.BundleEndpointUrl.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *d.OutboundSigners.BundleEndpointUrl, nil
}

func (a *mqlAwsIamWorkloadIdentityProvider) tags() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return iamTagsToMap(d.Tags), nil
}

func (a *mqlAwsIamWorkloadIdentityProvider) policy() (any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	arnVal := a.Arn.Data
	out, err := conn.Iam("").GetWorkloadIdentityProviderResourcePolicy(context.Background(), &iam.GetWorkloadIdentityProviderResourcePolicyInput{
		WorkloadIdentityProviderArn: &arnVal,
	})
	if err != nil {
		// NoSuchEntity also answers a provider that has no resource policy.
		if isResourceNotFoundError(err) {
			a.Policy.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, workloadIdentityErr(err, "iam:GetWorkloadIdentityProviderResourcePolicy")
	}
	return decodeWorkloadIdentityPolicy(out.PolicyDocument, "resource policy of "+arnVal)
}

// decodeWorkloadIdentityPolicy parses a policy document IAM returned. A nil
// document is null; a document that doesn't parse is malformed data.
func decodeWorkloadIdentityPolicy(doc *string, what string) (any, error) {
	if doc == nil {
		return nil, nil
	}
	parsed, err := parseIamPolicyDocument(*doc)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("%s: %w", what, err))
	}
	return parsed, nil
}

func (a *mqlAwsIamWorkloadIdentityProvider) templates() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	arnVal := a.Arn.Data
	res := []any{}
	paginator := iam.NewListWorkloadIdentityTemplatesPaginator(conn.Iam(""), &iam.ListWorkloadIdentityTemplatesInput{
		WorkloadIdentityProviderArn: &arnVal,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, workloadIdentityErr(err, "iam:ListWorkloadIdentityTemplates")
		}
		for _, t := range page.WorkloadIdentityTemplates {
			if t.Arn == nil {
				continue
			}
			r, err := CreateResource(a.MqlRuntime, ResourceAwsIamWorkloadIdentityTemplate,
				workloadIdentityTemplateArgs(t.Arn, t.Name, t.Description, t.PathPattern, t.PathPrefix, t.ResourceScope, t.CreateDate))
			if err != nil {
				return nil, err
			}
			tmpl := r.(*mqlAwsIamWorkloadIdentityTemplate)
			tmpl.cacheProviderArn = convert.ToValue(t.WorkloadIdentityProviderArn)
			res = append(res, tmpl)
		}
	}
	return res, nil
}

// --- outbound signers ---

type mqlAwsIamWorkloadIdentityProviderOutboundSignerInternal struct {
	cacheCaAccountId string
	cacheCaId        string
}

// outboundSignerArgs turns a listed outbound signer into resource arguments,
// returning the certificate authority of an X.509 signer alongside.
func outboundSignerArgs(providerArn string, s iamtypes.WorkloadIdentityOutboundSignerSummary) (map[string]*llx.RawData, *iamtypes.WorkloadIdentityPrivateCa) {
	var keyAlgorithm *string
	var ca *iamtypes.WorkloadIdentityPrivateCa
	switch c := s.Configuration.(type) {
	case *iamtypes.WorkloadIdentityOutboundSignerDetailConfigurationMemberJwt:
		keyAlgorithm = c.Value.KeyAlgorithm
	case *iamtypes.WorkloadIdentityOutboundSignerDetailConfigurationMemberX509:
		v := c.Value
		ca = &v
	}

	status := llx.StringData(string(s.Status))
	if s.Status == "" {
		status = llx.NilData
	}

	idParts := []string{providerArn, string(s.SignerType)}
	if s.StartSigningTime != nil {
		idParts = append(idParts, s.StartSigningTime.UTC().Format(time.RFC3339Nano))
	}
	// A provider has one JWT signer per signing algorithm, all starting when
	// the provider was created, so the algorithm tells them apart.
	if s.SigningAlgorithm != nil {
		idParts = append(idParts, *s.SigningAlgorithm)
	}
	var caId, caAccount *string
	if ca != nil {
		caId, caAccount = ca.CertificateAuthorityId, ca.AccountId
		idParts = append(idParts, convert.ToValue(caAccount), convert.ToValue(caId))
	}

	return map[string]*llx.RawData{
		"__id":                          llx.StringData(strings.Join(idParts, "/")),
		"type":                          llx.StringData(string(s.SignerType)),
		"status":                        status,
		"startSigningTime":              llx.TimeDataPtr(s.StartSigningTime),
		"endSigningTime":                llx.TimeDataPtr(s.EndSigningTime),
		"discoveryExpirationTime":       llx.TimeDataPtr(s.DiscoveryExpirationTime),
		"signingAlgorithm":              llx.StringDataPtr(s.SigningAlgorithm),
		"keyAlgorithm":                  llx.StringDataPtr(keyAlgorithm),
		"certificateAuthorityId":        llx.StringDataPtr(caId),
		"certificateAuthorityAccountId": llx.StringDataPtr(caAccount),
	}, ca
}

func (a *mqlAwsIamWorkloadIdentityProvider) outboundSigners() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	arnVal := a.Arn.Data
	res := []any{}
	paginator := iam.NewListWorkloadIdentityProviderOutboundSignersPaginator(conn.Iam(""), &iam.ListWorkloadIdentityProviderOutboundSignersInput{
		WorkloadIdentityProviderArn: &arnVal,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, workloadIdentityErr(err, "iam:ListWorkloadIdentityProviderOutboundSigners")
		}
		for _, s := range page.OutboundSigners {
			args, ca := outboundSignerArgs(arnVal, s)
			r, err := CreateResource(a.MqlRuntime, ResourceAwsIamWorkloadIdentityProviderOutboundSigner, args)
			if err != nil {
				return nil, err
			}
			signer := r.(*mqlAwsIamWorkloadIdentityProviderOutboundSigner)
			if ca != nil {
				signer.cacheCaAccountId = convert.ToValue(ca.AccountId)
				signer.cacheCaId = convert.ToValue(ca.CertificateAuthorityId)
			}
			res = append(res, signer)
		}
	}
	return res, nil
}

// isPrivateCaArn reports whether caArn names the AWS Private CA certificate
// authority with the given ID in the given account. IAM identifies a
// signer's certificate authority by account and ID only, without its ARN.
func isPrivateCaArn(caArn, accountId, caId string) bool {
	if accountId == "" || caId == "" {
		return false
	}
	parsed, err := arn.Parse(caArn)
	if err != nil {
		return false
	}
	return parsed.Service == "acm-pca" &&
		parsed.AccountID == accountId &&
		parsed.Resource == "certificate-authority/"+caId
}

func (a *mqlAwsIamWorkloadIdentityProviderOutboundSigner) certificateAuthority() (*mqlAwsPrivatecaCertificateAuthority, error) {
	if a.cacheCaId == "" {
		a.CertificateAuthority.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsPrivateca, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	cas := obj.(*mqlAwsPrivateca).GetCertificateAuthorities()
	if cas.Error != nil {
		return nil, cas.Error
	}
	for _, raw := range cas.Data {
		if ca, ok := raw.(*mqlAwsPrivatecaCertificateAuthority); ok && isPrivateCaArn(ca.Arn.Data, a.cacheCaAccountId, a.cacheCaId) {
			return ca, nil
		}
	}
	a.CertificateAuthority.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// --- templates ---

type mqlAwsIamWorkloadIdentityTemplateInternal struct {
	cacheProviderArn string
	detailLock       sync.Mutex
	detailFetched    bool
	detail           *iam.GetWorkloadIdentityTemplateOutput
}

func workloadIdentityTemplateArgs(arnVal, name, description, pathPattern, pathPrefix *string,
	scope iamtypes.WorkloadIdentityResourceScopeType, created *time.Time,
) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":          llx.StringDataPtr(arnVal),
		"arn":           llx.StringDataPtr(arnVal),
		"name":          llx.StringDataPtr(name),
		"description":   llx.StringDataPtr(description),
		"pathPattern":   llx.StringDataPtr(pathPattern),
		"pathPrefix":    llx.StringDataPtr(pathPrefix),
		"resourceScope": llx.StringData(string(scope)),
		"createdAt":     llx.TimeDataPtr(created),
	}
}

func initAwsIamWorkloadIdentityTemplate(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if args["arn"] == nil {
		return nil, nil, errors.New("arn required to fetch aws.iam.workloadIdentityTemplate")
	}
	arnVal, ok := args["arn"].Value.(string)
	if !ok || arnVal == "" {
		return nil, nil, errors.New("arn required to fetch aws.iam.workloadIdentityTemplate")
	}

	obj, err := CreateResource(runtime, ResourceAwsIam, map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	list := obj.(*mqlAwsIam).GetWorkloadIdentityTemplates()
	if list.Error == nil {
		for _, raw := range list.Data {
			if t := raw.(*mqlAwsIamWorkloadIdentityTemplate); t.Arn.Data == arnVal {
				return nil, t, nil
			}
		}
	}

	// Not under an account-scoped provider of this account (for example an
	// organization-scoped template): read it directly.
	conn := runtime.Connection.(*connection.AwsConnection)
	out, err := conn.Iam("").GetWorkloadIdentityTemplate(context.Background(), &iam.GetWorkloadIdentityTemplateInput{
		WorkloadIdentityTemplateArn: &arnVal,
	})
	if err != nil {
		if isResourceNotFoundError(err) {
			return nil, nil, fmt.Errorf("aws.iam.workloadIdentityTemplate with arn %q not found", arnVal)
		}
		return nil, nil, workloadIdentityErr(err, "iam:GetWorkloadIdentityTemplate")
	}
	r, err := CreateResource(runtime, ResourceAwsIamWorkloadIdentityTemplate,
		workloadIdentityTemplateArgs(&arnVal, out.Name, out.Description, out.PathPattern, out.PathPrefix, out.ResourceScope, out.CreateDate))
	if err != nil {
		return nil, nil, err
	}
	t := r.(*mqlAwsIamWorkloadIdentityTemplate)
	t.detailLock.Lock()
	if !t.detailFetched {
		t.cacheProviderArn = convert.ToValue(out.WorkloadIdentityProviderArn)
		t.detail = out
		t.detailFetched = true
	}
	t.detailLock.Unlock()
	return nil, t, nil
}

func (a *mqlAwsIamWorkloadIdentityTemplate) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsIamWorkloadIdentityTemplate) fetchDetail() (*iam.GetWorkloadIdentityTemplateOutput, error) {
	a.detailLock.Lock()
	defer a.detailLock.Unlock()
	if a.detailFetched {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	arnVal := a.Arn.Data
	out, err := conn.Iam("").GetWorkloadIdentityTemplate(context.Background(), &iam.GetWorkloadIdentityTemplateInput{
		WorkloadIdentityTemplateArn: &arnVal,
	})
	if err != nil {
		return nil, workloadIdentityErr(err, "iam:GetWorkloadIdentityTemplate")
	}
	a.detail = out
	a.detailFetched = true
	return out, nil
}

func (a *mqlAwsIamWorkloadIdentityTemplate) templateId() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.TemplateId == nil {
		a.TemplateId.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *d.TemplateId, nil
}

func (a *mqlAwsIamWorkloadIdentityTemplate) tags() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return iamTagsToMap(d.Tags), nil
}

func (a *mqlAwsIamWorkloadIdentityTemplate) provider() (*mqlAwsIamWorkloadIdentityProvider, error) {
	if a.cacheProviderArn == "" {
		a.Provider.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(a.MqlRuntime, ResourceAwsIamWorkloadIdentityProvider,
		map[string]*llx.RawData{"arn": llx.StringData(a.cacheProviderArn)})
	if err != nil {
		return nil, err
	}
	return r.(*mqlAwsIamWorkloadIdentityProvider), nil
}

func (a *mqlAwsIamWorkloadIdentityTemplate) attestationPolicy() (any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	arnVal := a.Arn.Data
	out, err := conn.Iam("").GetWorkloadIdentityTemplateAttestationPolicy(context.Background(), &iam.GetWorkloadIdentityTemplateAttestationPolicyInput{
		WorkloadIdentityTemplateArn: &arnVal,
	})
	if err != nil {
		// NoSuchEntity also answers a template that holds no policy.
		if isResourceNotFoundError(err) {
			a.AttestationPolicy.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, workloadIdentityErr(err, "iam:GetWorkloadIdentityTemplateAttestationPolicy")
	}
	return decodeWorkloadIdentityPolicy(out.AttestationPolicy, "attestation policy of "+arnVal)
}

// workloadIdentityTemplateByArn resolves a template ARN stored on another
// resource. It returns nil for an empty ARN.
func workloadIdentityTemplateByArn(runtime *plugin.Runtime, arnVal *string) (*mqlAwsIamWorkloadIdentityTemplate, error) {
	if arnVal == nil || *arnVal == "" {
		return nil, nil
	}
	r, err := NewResource(runtime, ResourceAwsIamWorkloadIdentityTemplate,
		map[string]*llx.RawData{"arn": llx.StringData(*arnVal)})
	if err != nil {
		return nil, err
	}
	return r.(*mqlAwsIamWorkloadIdentityTemplate), nil
}

// workloadIdentityProviderByArn resolves a provider ARN stored on another
// resource. It returns nil for an empty ARN.
func workloadIdentityProviderByArn(runtime *plugin.Runtime, arnVal *string) (*mqlAwsIamWorkloadIdentityProvider, error) {
	if arnVal == nil || *arnVal == "" {
		return nil, nil
	}
	r, err := NewResource(runtime, ResourceAwsIamWorkloadIdentityProvider,
		map[string]*llx.RawData{"arn": llx.StringData(*arnVal)})
	if err != nil {
		return nil, err
	}
	return r.(*mqlAwsIamWorkloadIdentityProvider), nil
}
