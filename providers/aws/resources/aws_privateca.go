// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/acmpca"
	acmpcatypes "github.com/aws/aws-sdk-go-v2/service/acmpca/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
)

func (a *mqlAwsPrivateca) id() (string, error) {
	return "aws.privateca", nil
}

func (a *mqlAwsPrivateca) certificateAuthorities() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getCertificateAuthorities(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsPrivateca) getCertificateAuthorities(conn *connection.AwsConnection) []*jobpool.Job {
	tasks := make([]*jobpool.Job, 0)
	regions, err := conn.Regions()
	if err != nil {
		return []*jobpool.Job{{Err: err}}
	}

	for _, region := range regions {
		f := func() (jobpool.JobResult, error) {
			svc := conn.Acmpca(region)
			ctx := context.Background()
			res := []any{}

			paginator := acmpca.NewListCertificateAuthoritiesPaginator(svc, &acmpca.ListCertificateAuthoritiesInput{})
			for paginator.HasMorePages() {
				page, err := paginator.NextPage(ctx)
				if err != nil {
					if Is400AccessDeniedError(err) {
						log.Warn().Str("region", region).Msg("error accessing region for AWS API")
						return res, nil
					}
					if IsServiceNotAvailableInRegionError(err) {
						log.Debug().Str("region", region).Msg("acm-pca is not available in region")
						return res, nil
					}
					return nil, err
				}

				for _, ca := range page.CertificateAuthorities {
					mqlCA, err := newMqlPrivatecaCertificateAuthority(a.MqlRuntime, ca, region)
					if err != nil {
						return nil, err
					}
					res = append(res, mqlCA)
				}
			}
			res = filterByTags(ctx, conn.Filters.General, res, func(item any) (map[string]any, error) {
				return item.(*mqlAwsPrivatecaCertificateAuthority).tags()
			})
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

// initAwsPrivatecaCertificateAuthority resolves a CA from its ARN. A discovered
// aws-privateca-certificateauthority asset supplies the ARN itself.
func initAwsPrivatecaCertificateAuthority(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if len(args) == 0 {
		if assetArn := getAssetIdentifier(runtime, connection.PlatformPrivatecaAuthority); assetArn != "" {
			args["arn"] = llx.StringData(assetArn)
		}
	}
	if args["arn"] == nil {
		return nil, nil, errors.New("arn required to fetch aws privateca certificate authority")
	}
	arnVal, ok := args["arn"].Value.(string)
	if !ok {
		return nil, nil, errors.New("arn must be a string")
	}
	if cached := cachedByArn(runtime, ResourceAwsPrivatecaCertificateAuthority, arnVal); cached != nil {
		return nil, cached, nil
	}
	region, err := GetRegionFromArn(arnVal)
	if err != nil {
		return nil, nil, err
	}

	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.Acmpca(region)
	resp, err := svc.DescribeCertificateAuthority(context.Background(), &acmpca.DescribeCertificateAuthorityInput{CertificateAuthorityArn: &arnVal})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, nil, llx.Forbidden(err, llx.WithPermissions("acm-pca:DescribeCertificateAuthority"))
		}
		return nil, nil, err
	}
	if resp.CertificateAuthority == nil {
		return nil, nil, fmt.Errorf("aws.privateca.certificateAuthority with arn %q not found", arnVal)
	}
	ca, err := newMqlPrivatecaCertificateAuthority(runtime, *resp.CertificateAuthority, region)
	if err != nil {
		return nil, nil, err
	}
	return nil, ca, nil
}

// privatecaDisplayName names a CA by the common name of its subject, or by its
// ARN when the subject has none.
func privatecaDisplayName(ca *mqlAwsPrivatecaCertificateAuthority) string {
	if subject, ok := ca.Subject.Data.(map[string]any); ok {
		if cn, ok := subject["CommonName"].(string); ok && cn != "" {
			return cn
		}
	}
	return ca.Arn.Data
}

func newMqlPrivatecaCertificateAuthority(runtime *plugin.Runtime, ca acmpcatypes.CertificateAuthority, region string) (*mqlAwsPrivatecaCertificateAuthority, error) {
	var subject any
	if ca.CertificateAuthorityConfiguration != nil {
		subject, _ = convert.JsonToDict(ca.CertificateAuthorityConfiguration.Subject)
	}
	var revConfig any
	if ca.RevocationConfiguration != nil {
		revConfig, _ = convert.JsonToDict(ca.RevocationConfiguration)
	}

	var keyAlgorithm, signingAlgorithm string
	if ca.CertificateAuthorityConfiguration != nil {
		keyAlgorithm = string(ca.CertificateAuthorityConfiguration.KeyAlgorithm)
		signingAlgorithm = string(ca.CertificateAuthorityConfiguration.SigningAlgorithm)
	}

	res, err := CreateResource(runtime, "aws.privateca.certificateAuthority",
		map[string]*llx.RawData{
			"__id":                       llx.StringDataPtr(ca.Arn),
			"arn":                        llx.StringDataPtr(ca.Arn),
			"region":                     llx.StringData(region),
			"status":                     llx.StringData(string(ca.Status)),
			"type":                       llx.StringData(string(ca.Type)),
			"usageMode":                  llx.StringData(string(ca.UsageMode)),
			"serial":                     llx.StringDataPtr(ca.Serial),
			"keyAlgorithm":               llx.StringData(keyAlgorithm),
			"signingAlgorithm":           llx.StringData(signingAlgorithm),
			"subject":                    llx.DictData(subject),
			"revocationConfiguration":    llx.DictData(revConfig),
			"keyStorageSecurityStandard": llx.StringData(string(ca.KeyStorageSecurityStandard)),
			"ownerAccount":               llx.StringDataPtr(ca.OwnerAccount),
			"notBefore":                  llx.TimeDataPtr(ca.NotBefore),
			"notAfter":                   llx.TimeDataPtr(ca.NotAfter),
			"createdAt":                  llx.TimeDataPtr(ca.CreatedAt),
			"lastStateChangeAt":          llx.TimeDataPtr(ca.LastStateChangeAt),
			"failureReason":              llx.StringData(string(ca.FailureReason)),
			"multiRegionType":            llx.StringDataPtr(privatecaMultiRegionType(ca.MultiRegionConfiguration)),
			"serviceAffiliationCode":     llx.StringDataPtr(privatecaServiceAffiliationCode(ca.ServiceAffiliation)),
		})
	if err != nil {
		return nil, err
	}
	mqlCA := res.(*mqlAwsPrivatecaCertificateAuthority)
	mqlCA.cacheRegion = region
	return mqlCA, nil
}

// privatecaMultiRegionType returns PRIMARY or REPLICA for a CA that is part of
// a multi-Region CA, and nil for a single-Region CA.
func privatecaMultiRegionType(cfg *acmpcatypes.MultiRegionConfiguration) *string {
	if cfg == nil {
		return nil
	}
	return nonEmptyEnum(cfg.MultiRegionType)
}

// privatecaServiceAffiliationCode returns the code of the service a CA is
// affiliated with, and nil when the CA is not service-affiliated.
func privatecaServiceAffiliationCode(sa *acmpcatypes.ServiceAffiliation) *string {
	if sa == nil || sa.ServiceAffiliationCode == nil || *sa.ServiceAffiliationCode == "" {
		return nil
	}
	return sa.ServiceAffiliationCode
}

type mqlAwsPrivatecaCertificateAuthorityInternal struct {
	cacheRegion   string
	fetchedCert   bool
	certLock      sync.Mutex
	certData      string
	certChainData string
}

func (a *mqlAwsPrivatecaCertificateAuthority) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsPrivatecaCertificateAuthority) fetchCertificate() error {
	if a.fetchedCert {
		return nil
	}
	a.certLock.Lock()
	defer a.certLock.Unlock()
	if a.fetchedCert {
		return nil
	}

	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Acmpca(a.cacheRegion)
	ctx := context.Background()

	arn := a.Arn.Data
	resp, err := svc.GetCertificateAuthorityCertificate(ctx, &acmpca.GetCertificateAuthorityCertificateInput{
		CertificateAuthorityArn: &arn,
	})
	if err != nil {
		// CA may not have a certificate yet (PENDING_CERTIFICATE state), which
		// the API reports as not found or as an invalid state.
		if _, ok := errors.AsType[*acmpcatypes.ResourceNotFoundException](err); ok {
			a.fetchedCert = true
			return nil
		}
		if _, ok := errors.AsType[*acmpcatypes.InvalidStateException](err); ok {
			a.fetchedCert = true
			return nil
		}
		return err
	}

	if resp.Certificate != nil {
		a.certData = *resp.Certificate
	}
	if resp.CertificateChain != nil {
		a.certChainData = *resp.CertificateChain
	}
	a.fetchedCert = true
	return nil
}

func (a *mqlAwsPrivatecaCertificateAuthority) certificate() (string, error) {
	if err := a.fetchCertificate(); err != nil {
		return "", err
	}
	return a.certData, nil
}

func (a *mqlAwsPrivatecaCertificateAuthority) certificateChain() (string, error) {
	if err := a.fetchCertificate(); err != nil {
		return "", err
	}
	return a.certChainData, nil
}

func (a *mqlAwsPrivatecaCertificateAuthority) caCertificate() (plugin.Resource, error) {
	if err := a.fetchCertificate(); err != nil {
		return nil, err
	}
	res, err := encodedCertificate(a.MqlRuntime, a.certData)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.CaCertificate.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func (a *mqlAwsPrivatecaCertificateAuthority) caCertificateChain() ([]any, error) {
	if err := a.fetchCertificate(); err != nil {
		return nil, err
	}
	return encodedCertificates(a.MqlRuntime, a.certChainData)
}

func (a *mqlAwsPrivatecaCertificateAuthority) tags() (map[string]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Acmpca(a.cacheRegion)
	ctx := context.Background()

	arn := a.Arn.Data
	res := map[string]any{}
	var nextToken *string
	for {
		resp, err := svc.ListTags(ctx, &acmpca.ListTagsInput{
			CertificateAuthorityArn: &arn,
			NextToken:               nextToken,
		})
		if err != nil {
			if Is400AccessDeniedError(err) {
				log.Warn().Str("arn", arn).Msg("access denied listing tags for private CA")
				return nil, nil
			}
			return nil, err
		}
		for _, tag := range resp.Tags {
			if tag.Key != nil && tag.Value != nil {
				res[*tag.Key] = *tag.Value
			}
		}
		if resp.NextToken == nil {
			break
		}
		nextToken = resp.NextToken
	}
	return res, nil
}

func (a *mqlAwsPrivatecaCertificateAuthority) replicas() ([]any, error) {
	// Only the primary of a multi-Region CA has replicas to list.
	if a.MultiRegionType.Data != string(acmpcatypes.MultiRegionTypePrimary) {
		return []any{}, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Acmpca(a.cacheRegion)
	ctx := context.Background()

	caArn := a.Arn.Data
	res := []any{}
	paginator := acmpca.NewListCertificateAuthorityReplicasPaginator(svc, &acmpca.ListCertificateAuthorityReplicasInput{
		CertificateAuthorityArn: &caArn,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("acm-pca:ListCertificateAuthorityReplicas"))
			}
			return nil, err
		}
		for _, r := range page.Replicas {
			mqlReplica, err := CreateResource(a.MqlRuntime, ResourceAwsPrivatecaCertificateAuthorityReplica, privatecaReplicaArgs(caArn, r))
			if err != nil {
				return nil, err
			}
			res = append(res, mqlReplica)
		}
	}
	return res, nil
}

// privatecaReplicaArgs builds the resource args for one replica of a primary
// CA. A replica that failed may have no ARN, so its id falls back to the
// primary's ARN and the replica region, which is unique per primary.
func privatecaReplicaArgs(primaryArn string, r acmpcatypes.Replica) map[string]*llx.RawData {
	id := convert.ToValue(r.Arn)
	if id == "" {
		id = primaryArn + "/replica/" + convert.ToValue(r.Region)
	}
	return map[string]*llx.RawData{
		"__id":          llx.StringData(id),
		"arn":           llx.StringDataPtr(r.Arn),
		"region":        llx.StringDataPtr(r.Region),
		"status":        llx.StringDataPtr(nonEmptyEnum(r.Status)),
		"failureReason": llx.StringDataPtr(nonEmptyEnum(r.FailureReason)),
	}
}

func (a *mqlAwsPrivatecaCertificateAuthorityReplica) certificateAuthority() (*mqlAwsPrivatecaCertificateAuthority, error) {
	replicaArn := a.Arn.Data
	if replicaArn == "" || a.Status.Data == string(acmpcatypes.CertificateAuthorityStatusFailed) {
		a.CertificateAuthority.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	// Match against the already listed CAs instead of a lookup per replica. A
	// replica in a region outside the scan has no CA to resolve to.
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsPrivateca, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	cas := obj.(*mqlAwsPrivateca).GetCertificateAuthorities()
	if cas.Error != nil {
		return nil, cas.Error
	}
	for _, raw := range cas.Data {
		if ca, ok := raw.(*mqlAwsPrivatecaCertificateAuthority); ok && ca.Arn.Data == replicaArn {
			return ca, nil
		}
	}
	a.CertificateAuthority.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlAwsPrivatecaCertificateAuthority) associations() ([]any, error) {
	// Only a service-affiliated CA has associations to list.
	if a.UsageMode.Data != string(acmpcatypes.CertificateAuthorityUsageModeServiceAffiliated) && a.ServiceAffiliationCode.Data == "" {
		return []any{}, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Acmpca(a.cacheRegion)
	ctx := context.Background()

	caArn := a.Arn.Data
	res := []any{}
	paginator := acmpca.NewListCertificateAuthorityAssociationsPaginator(svc, &acmpca.ListCertificateAuthorityAssociationsInput{
		CertificateAuthorityArn: &caArn,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("acm-pca:ListCertificateAuthorityAssociations"))
			}
			return nil, err
		}
		for _, assoc := range page.Associations {
			resourceArn := convert.ToValue(assoc.AssociatedResourceArn)
			mqlAssoc, err := CreateResource(a.MqlRuntime, ResourceAwsPrivatecaCertificateAuthorityAssociation,
				map[string]*llx.RawData{
					"__id":        llx.StringData(caArn + "/association/" + resourceArn),
					"resourceArn": llx.StringData(resourceArn),
					"createdAt":   llx.TimeDataPtr(assoc.CreatedAt),
				})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlAssoc)
		}
	}
	return res, nil
}

func (a *mqlAwsPrivatecaCertificateAuthority) policy() (string, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Acmpca(a.cacheRegion)
	ctx := context.Background()

	arn := a.Arn.Data
	resp, err := svc.GetPolicy(ctx, &acmpca.GetPolicyInput{
		ResourceArn: &arn,
	})
	if err != nil {
		if _, ok := errors.AsType[*acmpcatypes.ResourceNotFoundException](err); ok {
			return "", nil
		}
		if Is400AccessDeniedError(err) {
			log.Warn().Str("arn", arn).Msg("access denied fetching policy for private CA")
			return "", nil
		}
		return "", err
	}
	if resp.Policy != nil {
		return *resp.Policy, nil
	}
	return "", nil
}
