// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/opensearch"
	opensearch_types "github.com/aws/aws-sdk-go-v2/service/opensearch/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsOpensearch) id() (string, error) {
	return "aws.opensearch", nil
}

func (a *mqlAwsOpensearch) domains() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getDomains(conn), 5)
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

func (a *mqlAwsOpensearch) getDomains(conn *connection.AwsConnection) []*jobpool.Job {
	tasks := make([]*jobpool.Job, 0)
	regions, err := conn.Regions()
	if err != nil {
		return []*jobpool.Job{{Err: err}}
	}

	for _, region := range regions {
		f := func() (jobpool.JobResult, error) {
			log.Debug().Msgf("opensearch>getDomains>calling aws with region %s", region)

			svc := conn.OpenSearch(region)
			ctx := context.Background()
			res := []any{}

			// List all domain names first
			listResp, err := svc.ListDomainNames(ctx, &opensearch.ListDomainNamesInput{})
			if err != nil {
				if Is400AccessDeniedError(err) || IsServiceNotAvailableInRegionError(err) {
					log.Warn().Str("region", region).Msg("error accessing region for AWS API")
					return res, nil
				}
				return nil, err
			}

			if len(listResp.DomainNames) == 0 {
				return res, nil
			}

			// Get domain names for describe call
			domainNames := make([]string, 0, len(listResp.DomainNames))
			for _, d := range listResp.DomainNames {
				if d.DomainName != nil {
					domainNames = append(domainNames, *d.DomainName)
				}
			}

			// Describe domains in batches of 5 (API limit)
			for batch := range slices.Chunk(domainNames, 5) {
				descResp, err := svc.DescribeDomains(ctx, &opensearch.DescribeDomainsInput{
					DomainNames: batch,
				})
				if err != nil {
					return nil, err
				}

				for _, domain := range descResp.DomainStatusList {
					mqlDomain, err := newMqlAwsOpensearchDomain(a.MqlRuntime, region, conn.AccountId(), domain)
					if err != nil {
						return nil, err
					}
					res = append(res, mqlDomain)
				}
			}

			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

func (a *mqlAwsOpensearchDomain) id() (string, error) {
	return a.Arn.Data, nil
}

func initAwsOpensearchDomain(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	// Get asset identifier if no args provided
	if len(args) == 0 {
		if assetArn := getAssetIdentifier(runtime, connection.PlatformOpensearchDomain); assetArn != "" {
			args["arn"] = llx.StringData(assetArn)
		}
	}

	if args["arn"] == nil && args["name"] == nil {
		return nil, nil, errors.New("arn or name required to fetch opensearch domain")
	}

	if cached := cachedArgByArn(runtime, ResourceAwsOpensearchDomain, args); cached != nil {
		return args, cached, nil
	}

	// If we have an ARN but missing region or name, extract from ARN
	// ARN format: arn:aws:es:REGION:ACCOUNT:domain/DOMAIN_NAME
	if args["arn"] != nil && (args["region"] == nil || args["name"] == nil) {
		arnVal := args["arn"].Value.(string)
		parsedArn, err := arn.Parse(arnVal)
		if err != nil {
			return nil, nil, errors.New("invalid arn for opensearch domain")
		}
		if args["region"] == nil {
			args["region"] = llx.StringData(parsedArn.Region)
		}
		if args["name"] == nil {
			args["name"] = llx.StringData(strings.TrimPrefix(parsedArn.Resource, "domain/"))
		}
	}

	if args["name"] == nil || args["region"] == nil {
		return nil, nil, errors.New("arn, or name and region required to fetch opensearch domain")
	}

	name := args["name"].Value.(string)
	region := args["region"].Value.(string)

	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.OpenSearch(region)
	ctx := context.Background()

	// Describe the specific domain
	descResp, err := svc.DescribeDomains(ctx, &opensearch.DescribeDomainsInput{
		DomainNames: []string{name},
	})
	if err != nil {
		return nil, nil, err
	}

	if len(descResp.DomainStatusList) == 0 {
		return nil, nil, errors.New("opensearch domain not found")
	}

	domain := descResp.DomainStatusList[0]
	mqlDomain, err := newMqlAwsOpensearchDomain(runtime, region, conn.AccountId(), domain)
	if err != nil {
		return nil, nil, err
	}

	return nil, mqlDomain, nil
}

type mqlAwsOpensearchDomainInternal struct {
	cacheEncryptionAtRestKmsKeyId string
	cacheCatalogKmsKeyArn         string
	cacheVpcId                    string
	securityGroupIdHandler
	region                         string
	subnetIds                      []string
	cacheCustomEndpointCertificate *string

	cacheAuditLogGroupArn       *string
	cacheIndexSlowLogGroupArn   *string
	cacheSearchSlowLogGroupArn  *string
	cacheApplicationLogGroupArn *string

	cacheCognitoUserPoolId     string
	cacheCognitoIdentityPoolId string
	cacheCognitoRoleArn        string
}

func newMqlAwsOpensearchDomain(runtime *plugin.Runtime, region string, accountID string, domain opensearch_types.DomainStatus) (*mqlAwsOpensearchDomain, error) {
	// Convert security group IDs to ARNs
	sgArns := []string{}
	subnetIds := []string{}
	var vpcId string
	var vpcEgressEnabled bool
	if domain.VPCOptions != nil {
		for _, sgId := range domain.VPCOptions.SecurityGroupIds {
			sgArns = append(sgArns, NewSecurityGroupArn(region, accountID, sgId))
		}
		subnetIds = domain.VPCOptions.SubnetIds
		vpcId = convert.ToValue(domain.VPCOptions.VPCId)
		vpcEgressEnabled = convert.ToValue(domain.VPCOptions.EgressEnabled)
	}

	// Get endpoint
	var endpoint string
	if domain.Endpoint != nil {
		endpoint = *domain.Endpoint
	}

	// Encryption at rest options
	var encryptionAtRestEnabled bool
	var encryptionAtRestKmsKeyId string
	var encryptionAtRestMode *string
	if domain.EncryptionAtRestOptions != nil {
		encryptionAtRestEnabled = convert.ToValue(domain.EncryptionAtRestOptions.Enabled)
		encryptionAtRestKmsKeyId = convert.ToValue(domain.EncryptionAtRestOptions.KmsKeyId)
		encryptionAtRestMode = nonEmptyEnum(domain.EncryptionAtRestOptions.EncryptionMode)
	}

	// Node-to-node encryption
	var nodeToNodeEncryptionEnabled bool
	if domain.NodeToNodeEncryptionOptions != nil {
		nodeToNodeEncryptionEnabled = convert.ToValue(domain.NodeToNodeEncryptionOptions.Enabled)
	}

	// Cluster config
	var dedicatedMasterEnabled bool
	var dedicatedMasterType string
	var dedicatedMasterCount int
	var instanceType string
	var instanceCount int
	var zoneAwarenessEnabled bool
	var availabilityZoneCount int
	var warmEnabled bool
	var warmType string
	var warmCount int
	var coldStorageEnabled bool
	if domain.ClusterConfig != nil {
		dedicatedMasterEnabled = convert.ToValue(domain.ClusterConfig.DedicatedMasterEnabled)
		dedicatedMasterType = string(domain.ClusterConfig.DedicatedMasterType)
		if domain.ClusterConfig.DedicatedMasterCount != nil {
			dedicatedMasterCount = int(*domain.ClusterConfig.DedicatedMasterCount)
		}
		instanceType = string(domain.ClusterConfig.InstanceType)
		if domain.ClusterConfig.InstanceCount != nil {
			instanceCount = int(*domain.ClusterConfig.InstanceCount)
		}
		zoneAwarenessEnabled = convert.ToValue(domain.ClusterConfig.ZoneAwarenessEnabled)
		if domain.ClusterConfig.ZoneAwarenessConfig != nil && domain.ClusterConfig.ZoneAwarenessConfig.AvailabilityZoneCount != nil {
			availabilityZoneCount = int(*domain.ClusterConfig.ZoneAwarenessConfig.AvailabilityZoneCount)
		}
		warmEnabled = convert.ToValue(domain.ClusterConfig.WarmEnabled)
		warmType = string(domain.ClusterConfig.WarmType)
		if domain.ClusterConfig.WarmCount != nil {
			warmCount = int(*domain.ClusterConfig.WarmCount)
		}
		if domain.ClusterConfig.ColdStorageOptions != nil {
			coldStorageEnabled = convert.ToValue(domain.ClusterConfig.ColdStorageOptions.Enabled)
		}
	}

	// EBS options
	var ebsEnabled bool
	var ebsVolumeType string
	var ebsVolumeSize int
	var ebsIops int
	var ebsThroughput int
	if domain.EBSOptions != nil {
		ebsEnabled = convert.ToValue(domain.EBSOptions.EBSEnabled)
		ebsVolumeType = string(domain.EBSOptions.VolumeType)
		if domain.EBSOptions.VolumeSize != nil {
			ebsVolumeSize = int(*domain.EBSOptions.VolumeSize)
		}
		if domain.EBSOptions.Iops != nil {
			ebsIops = int(*domain.EBSOptions.Iops)
		}
		if domain.EBSOptions.Throughput != nil {
			ebsThroughput = int(*domain.EBSOptions.Throughput)
		}
	}

	// Domain endpoint options
	var enforceHTTPS bool
	var tlsSecurityPolicy string
	var customEndpointEnabled bool
	var customEndpoint string
	var customEndpointCertArn *string
	if domain.DomainEndpointOptions != nil {
		enforceHTTPS = convert.ToValue(domain.DomainEndpointOptions.EnforceHTTPS)
		tlsSecurityPolicy = string(domain.DomainEndpointOptions.TLSSecurityPolicy)
		customEndpointEnabled = convert.ToValue(domain.DomainEndpointOptions.CustomEndpointEnabled)
		customEndpoint = convert.ToValue(domain.DomainEndpointOptions.CustomEndpoint)
		customEndpointCertArn = domain.DomainEndpointOptions.CustomEndpointCertificateArn
	}

	// Advanced security options
	var advancedSecurityEnabled bool
	var samlEnabled bool
	var jwtEnabled bool
	var jwksUrl string
	var anonymousAuthEnabled bool
	var internalUserDatabaseEnabled bool
	if domain.AdvancedSecurityOptions != nil {
		advancedSecurityEnabled = convert.ToValue(domain.AdvancedSecurityOptions.Enabled)
		anonymousAuthEnabled = convert.ToValue(domain.AdvancedSecurityOptions.AnonymousAuthEnabled)
		internalUserDatabaseEnabled = convert.ToValue(domain.AdvancedSecurityOptions.InternalUserDatabaseEnabled)
		if domain.AdvancedSecurityOptions.SAMLOptions != nil {
			samlEnabled = convert.ToValue(domain.AdvancedSecurityOptions.SAMLOptions.Enabled)
		}
		if domain.AdvancedSecurityOptions.JWTOptions != nil {
			jwtEnabled = convert.ToValue(domain.AdvancedSecurityOptions.JWTOptions.Enabled)
			jwksUrl = convert.ToValue(domain.AdvancedSecurityOptions.JWTOptions.JwksUrl)
		}
	}

	// Auto-tune options
	var autoTuneState string
	if domain.AutoTuneOptions != nil {
		autoTuneState = string(domain.AutoTuneOptions.State)
	}

	// Log publishing options
	auditLogEnabled, auditLogArn := parseLogPublishingOption(domain.LogPublishingOptions, "AUDIT_LOGS")
	indexSlowLogEnabled, indexSlowLogArn := parseLogPublishingOption(domain.LogPublishingOptions, "INDEX_SLOW_LOGS")
	searchSlowLogEnabled, searchSlowLogArn := parseLogPublishingOption(domain.LogPublishingOptions, "SEARCH_SLOW_LOGS")
	applicationLogEnabled, applicationLogArn := parseLogPublishingOption(domain.LogPublishingOptions, "ES_APPLICATION_LOGS")

	// Service software options
	var serviceSoftwareCurrentVersion, serviceSoftwareNewVersion, serviceSoftwareUpdateStatus string
	var serviceSoftwareUpdateAvailable, serviceSoftwareCancellable bool
	serviceSoftwareAutomatedUpdateDate := llx.NilData
	if s := domain.ServiceSoftwareOptions; s != nil {
		serviceSoftwareCurrentVersion = convert.ToValue(s.CurrentVersion)
		serviceSoftwareNewVersion = convert.ToValue(s.NewVersion)
		serviceSoftwareUpdateAvailable = convert.ToValue(s.UpdateAvailable)
		serviceSoftwareCancellable = convert.ToValue(s.Cancellable)
		serviceSoftwareUpdateStatus = string(s.UpdateStatus)
		// AWS returns the Unix epoch when no automated update is scheduled;
		// surface that sentinel as null rather than a 1970 timestamp.
		if d := s.AutomatedUpdateDate; d != nil && d.Unix() > 0 {
			serviceSoftwareAutomatedUpdateDate = llx.TimeDataPtr(d)
		}
	}

	// Last configuration change progress (change provenance: who initiated the
	// most recent change and when).
	var lastConfigChangeId, lastConfigChangeInitiatedBy, lastConfigChangeStatus string
	lastConfigChangeStartedAt := llx.NilData
	lastConfigChangeUpdatedAt := llx.NilData
	if cpd := domain.ChangeProgressDetails; cpd != nil {
		lastConfigChangeId = convert.ToValue(cpd.ChangeId)
		lastConfigChangeInitiatedBy = string(cpd.InitiatedBy)
		lastConfigChangeStatus = string(cpd.ConfigChangeStatus)
		lastConfigChangeStartedAt = llx.TimeDataPtr(cpd.StartTime)
		lastConfigChangeUpdatedAt = llx.TimeDataPtr(cpd.LastUpdatedTime)
	}

	// Software update options
	var autoSoftwareUpdateEnabled bool
	if domain.SoftwareUpdateOptions != nil {
		autoSoftwareUpdateEnabled = convert.ToValue(domain.SoftwareUpdateOptions.AutoSoftwareUpdateEnabled)
	}

	// Off-peak window options
	var offPeakWindowEnabled bool
	if domain.OffPeakWindowOptions != nil {
		offPeakWindowEnabled = convert.ToValue(domain.OffPeakWindowOptions.Enabled)
	}

	// Automated snapshot pause options
	var automatedSnapshotPauseEnabled bool
	var automatedSnapshotPauseState string
	automatedSnapshotPauseStartTime := llx.NilData
	automatedSnapshotPauseEndTime := llx.NilData
	if domain.AutomatedSnapshotPauseOptions != nil {
		automatedSnapshotPauseEnabled = convert.ToValue(domain.AutomatedSnapshotPauseOptions.Enabled)
		automatedSnapshotPauseState = string(domain.AutomatedSnapshotPauseOptions.State)
		automatedSnapshotPauseStartTime = llx.TimeDataPtr(domain.AutomatedSnapshotPauseOptions.StartTime)
		automatedSnapshotPauseEndTime = llx.TimeDataPtr(domain.AutomatedSnapshotPauseOptions.EndTime)
	}

	// Created timestamp
	var createdAt *llx.RawData
	if domain.Created != nil && *domain.Created {
		// OpenSearch doesn't return creation time directly, using nil
		createdAt = llx.NilData
	} else {
		createdAt = llx.NilData
	}

	catalog := opensearchDomainCatalog(domain.CatalogOptions)
	catalogArgs := catalog.args()
	aiml := opensearchDomainAIML(domain.AIMLOptions)
	resource, err := CreateResource(runtime, ResourceAwsOpensearchDomain,
		map[string]*llx.RawData{
			"naturalLanguageQueryGenerationDesiredState": llx.StringDataPtr(aiml.nlqDesiredState),
			"naturalLanguageQueryGenerationState":        llx.StringDataPtr(aiml.nlqState),
			"s3VectorsEngineEnabled":                     llx.BoolDataPtr(aiml.s3VectorsEngineEnabled),
			"serverlessVectorAccelerationEnabled":        llx.BoolDataPtr(aiml.vectorAccelerationEnabled),
			"catalogEnabled":                             catalogArgs["catalogEnabled"],
			"catalogType":                                catalogArgs["catalogType"],
			"catalogEncryptionEnabled":                   catalogArgs["catalogEncryptionEnabled"],
			"arn":                                        llx.StringDataPtr(domain.ARN),
			"name":                                       llx.StringDataPtr(domain.DomainName),
			"domainId":                                   llx.StringDataPtr(domain.DomainId),
			"region":                                     llx.StringData(region),
			"engineVersion":                              llx.StringDataPtr(domain.EngineVersion),
			"endpoint":                                   llx.StringData(endpoint),
			"endpoints":                                  llx.MapData(convert.MapToInterfaceMap(domain.Endpoints), types.String),
			"encryptionAtRestEnabled":                    llx.BoolData(encryptionAtRestEnabled),
			"encryptionAtRestMode":                       llx.StringDataPtr(encryptionAtRestMode),
			"nodeToNodeEncryptionEnabled":                llx.BoolData(nodeToNodeEncryptionEnabled),
			"dedicatedMasterEnabled":                     llx.BoolData(dedicatedMasterEnabled),
			"dedicatedMasterType":                        llx.StringData(dedicatedMasterType),
			"dedicatedMasterCount":                       llx.IntData(dedicatedMasterCount),
			"instanceType":                               llx.StringData(instanceType),
			"instanceCount":                              llx.IntData(instanceCount),
			"zoneAwarenessEnabled":                       llx.BoolData(zoneAwarenessEnabled),
			"availabilityZoneCount":                      llx.IntData(availabilityZoneCount),
			"warmEnabled":                                llx.BoolData(warmEnabled),
			"warmType":                                   llx.StringData(warmType),
			"warmCount":                                  llx.IntData(warmCount),
			"coldStorageEnabled":                         llx.BoolData(coldStorageEnabled),
			"ebsEnabled":                                 llx.BoolData(ebsEnabled),
			"ebsVolumeType":                              llx.StringData(ebsVolumeType),
			"ebsVolumeSize":                              llx.IntData(ebsVolumeSize),
			"ebsIops":                                    llx.IntData(ebsIops),
			"ebsThroughput":                              llx.IntData(ebsThroughput),
			"vpcEgressEnabled":                           llx.BoolData(vpcEgressEnabled),
			"enforceHTTPS":                               llx.BoolData(enforceHTTPS),
			"tlsSecurityPolicy":                          llx.StringData(tlsSecurityPolicy),
			"accessPolicies":                             llx.StringDataPtr(domain.AccessPolicies),
			"customEndpointEnabled":                      llx.BoolData(customEndpointEnabled),
			"customEndpoint":                             llx.StringData(customEndpoint),
			"samlEnabled":                                llx.BoolData(samlEnabled),
			"jwtEnabled":                                 llx.BoolData(jwtEnabled),
			"jwksUrl":                                    llx.StringData(jwksUrl),
			"anonymousAuthEnabled":                       llx.BoolData(anonymousAuthEnabled),
			"internalUserDatabaseEnabled":                llx.BoolData(internalUserDatabaseEnabled),
			"advancedSecurityEnabled":                    llx.BoolData(advancedSecurityEnabled),
			"cognitoEnabled":                             llx.BoolData(domain.CognitoOptions != nil && convert.ToValue(domain.CognitoOptions.Enabled)),
			"identityCenterEnabled":                      llx.BoolData(domain.IdentityCenterOptions != nil && convert.ToValue(domain.IdentityCenterOptions.EnabledAPIAccess)),
			"processing":                                 llx.BoolDataPtr(domain.Processing),
			"upgradeProcessing":                          llx.BoolDataPtr(domain.UpgradeProcessing),
			"createdAt":                                  createdAt,
			"autoTuneState":                              llx.StringData(autoTuneState),
			"auditLogEnabled":                            llx.BoolData(auditLogEnabled),
			"indexSlowLogEnabled":                        llx.BoolData(indexSlowLogEnabled),
			"searchSlowLogEnabled":                       llx.BoolData(searchSlowLogEnabled),
			"applicationLogEnabled":                      llx.BoolData(applicationLogEnabled),
			"ipAddressType":                              llx.StringData(string(domain.IPAddressType)),
			"serviceSoftwareNewVersion":                  llx.StringData(serviceSoftwareNewVersion),
			"serviceSoftwareCurrentVersion":              llx.StringData(serviceSoftwareCurrentVersion),
			"serviceSoftwareUpdateAvailable":             llx.BoolData(serviceSoftwareUpdateAvailable),
			"serviceSoftwareCancellable":                 llx.BoolData(serviceSoftwareCancellable),
			"serviceSoftwareUpdateStatus":                llx.StringData(serviceSoftwareUpdateStatus),
			"serviceSoftwareAutomatedUpdateDate":         serviceSoftwareAutomatedUpdateDate,
			"lastConfigChangeId":                         llx.StringData(lastConfigChangeId),
			"lastConfigChangeInitiatedBy":                llx.StringData(lastConfigChangeInitiatedBy),
			"lastConfigChangeStatus":                     llx.StringData(lastConfigChangeStatus),
			"lastConfigChangeStartedAt":                  lastConfigChangeStartedAt,
			"lastConfigChangeUpdatedAt":                  lastConfigChangeUpdatedAt,
			"autoSoftwareUpdateEnabled":                  llx.BoolData(autoSoftwareUpdateEnabled),
			"offPeakWindowEnabled":                       llx.BoolData(offPeakWindowEnabled),
			"automatedSnapshotPauseEnabled":              llx.BoolData(automatedSnapshotPauseEnabled),
			"automatedSnapshotPauseState":                llx.StringData(automatedSnapshotPauseState),
			"automatedSnapshotPauseStartTime":            automatedSnapshotPauseStartTime,
			"automatedSnapshotPauseEndTime":              automatedSnapshotPauseEndTime,
		})
	if err != nil {
		return nil, err
	}
	resource.(*mqlAwsOpensearchDomain).cacheEncryptionAtRestKmsKeyId = encryptionAtRestKmsKeyId
	resource.(*mqlAwsOpensearchDomain).cacheVpcId = vpcId

	mqlDomain := resource.(*mqlAwsOpensearchDomain)
	mqlDomain.region = region
	mqlDomain.subnetIds = subnetIds
	mqlDomain.cacheCustomEndpointCertificate = customEndpointCertArn
	mqlDomain.cacheAuditLogGroupArn = auditLogArn
	mqlDomain.cacheIndexSlowLogGroupArn = indexSlowLogArn
	mqlDomain.cacheSearchSlowLogGroupArn = searchSlowLogArn
	mqlDomain.cacheApplicationLogGroupArn = applicationLogArn
	mqlDomain.cacheCatalogKmsKeyArn = catalog.kmsKeyArn
	mqlDomain.setSecurityGroupArns(sgArns)
	if domain.CognitoOptions != nil && convert.ToValue(domain.CognitoOptions.Enabled) {
		mqlDomain.cacheCognitoUserPoolId = convert.ToValue(domain.CognitoOptions.UserPoolId)
		mqlDomain.cacheCognitoIdentityPoolId = convert.ToValue(domain.CognitoOptions.IdentityPoolId)
		mqlDomain.cacheCognitoRoleArn = convert.ToValue(domain.CognitoOptions.RoleArn)
	}
	return mqlDomain, nil
}

func (a *mqlAwsOpensearchDomain) policyStatements() ([]any, error) {
	arn := a.GetArn()
	if arn.Error != nil {
		return nil, arn.Error
	}
	return policyStatementsFromString(a.MqlRuntime, arn.Data, a.GetAccessPolicies())
}

// isPublic reports whether the OpenSearch domain is reachable from the
// internet: it has a public endpoint (it is not deployed inside a VPC) and its
// access policy grants a wildcard principal access that is not scoped by a
// source-restricting condition.
func (a *mqlAwsOpensearchDomain) isPublic() (bool, error) {
	if a.cacheVpcId != "" {
		return esDomainIsPublic(true, false), nil
	}
	policyAllowsPublic, err := resourceIsPublicOrUnknown(a.GetPolicyStatements(), &a.IsPublic)
	if err != nil {
		return false, err
	}
	return esDomainIsPublic(false, policyAllowsPublic), nil
}

func (a *mqlAwsOpensearchDomain) customEndpointCertificate() (*mqlAwsAcmCertificate, error) {
	if a.cacheCustomEndpointCertificate == nil || *a.cacheCustomEndpointCertificate == "" {
		a.CustomEndpointCertificate.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	mqlCert, err := NewResource(a.MqlRuntime, "aws.acm.certificate",
		map[string]*llx.RawData{
			"arn": llx.StringDataPtr(a.cacheCustomEndpointCertificate),
		})
	if err != nil {
		return nil, err
	}
	return mqlCert.(*mqlAwsAcmCertificate), nil
}

func (a *mqlAwsOpensearchDomain) encryptionAtRestKmsKey() (*mqlAwsKmsKey, error) {
	if a.cacheEncryptionAtRestKmsKeyId == "" {
		a.EncryptionAtRestKmsKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	mqlKey, err := NewResource(a.MqlRuntime, ResourceAwsKmsKey,
		map[string]*llx.RawData{
			"arn": llx.StringData(a.cacheEncryptionAtRestKmsKeyId),
		})
	if err != nil {
		return nil, err
	}
	return mqlKey.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsOpensearchDomain) catalogKmsKey() (*mqlAwsKmsKey, error) {
	return catalogKmsKey(a.MqlRuntime, a.cacheCatalogKmsKeyArn, &a.CatalogKmsKey.State)
}

func (a *mqlAwsOpensearchDomain) vpc() (*mqlAwsVpc, error) {
	vpcId := a.cacheVpcId
	if vpcId == "" {
		a.Vpc.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	vpcArn := fmt.Sprintf(vpcArnPattern, a.region, conn.AccountId(), vpcId)
	res, err := NewResource(a.MqlRuntime, "aws.vpc", map[string]*llx.RawData{"arn": llx.StringData(vpcArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsVpc), nil
}

func (a *mqlAwsOpensearchDomain) securityGroups() ([]any, error) {
	return a.newSecurityGroupResources(a.MqlRuntime)
}

func (a *mqlAwsOpensearchDomain) subnets() ([]any, error) {
	if len(a.subnetIds) == 0 {
		return []any{}, nil
	}

	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	for _, subnetId := range a.subnetIds {
		subnetArn := fmt.Sprintf(subnetArnPattern, a.region, conn.AccountId(), subnetId)
		sub, err := NewResource(a.MqlRuntime, ResourceAwsVpcSubnet,
			map[string]*llx.RawData{"arn": llx.StringData(subnetArn)})
		if err != nil {
			return nil, err
		}
		res = append(res, sub)
	}
	return res, nil
}

func (a *mqlAwsOpensearchDomain) tags() (map[string]any, error) {
	arnVal := a.Arn.Data
	if arnVal == "" {
		return map[string]any{}, nil
	}

	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.OpenSearch(a.region)
	ctx := context.Background()

	resp, err := svc.ListTags(ctx, &opensearch.ListTagsInput{ARN: &arnVal})
	if err != nil {
		return nil, err
	}

	tags := make(map[string]any)
	for _, t := range resp.TagList {
		if t.Key != nil && t.Value != nil {
			tags[*t.Key] = *t.Value
		}
	}
	return tags, nil
}

// parseAuditLogEnabled extracts whether audit logging is enabled from OpenSearch
// LogPublishingOptions. Returns false if the map is nil, missing the AUDIT_LOGS
// key, or if the Enabled field is nil/false.
func parseAuditLogEnabled(opts map[string]opensearch_types.LogPublishingOption) bool {
	enabled, _ := parseLogPublishingOption(opts, "AUDIT_LOGS")
	return enabled
}

// parseLogPublishingOption reads one log type out of a domain's
// LogPublishingOptions, returning whether publishing is on and the ARN of the
// CloudWatch log group receiving it. A log type the domain never configured is
// absent from the map, which reads as disabled with no log group.
func parseLogPublishingOption(opts map[string]opensearch_types.LogPublishingOption, logType string) (bool, *string) {
	if opts == nil {
		return false, nil
	}
	opt, ok := opts[logType]
	if !ok {
		return false, nil
	}
	return convert.ToValue(opt.Enabled), opt.CloudWatchLogsLogGroupArn
}

func (a *mqlAwsOpensearchDomain) auditLogGroup() (*mqlAwsCloudwatchLoggroup, error) {
	return esResolveLogGroup(a.MqlRuntime, a.cacheAuditLogGroupArn, &a.AuditLogGroup)
}

func (a *mqlAwsOpensearchDomain) indexSlowLogGroup() (*mqlAwsCloudwatchLoggroup, error) {
	return esResolveLogGroup(a.MqlRuntime, a.cacheIndexSlowLogGroupArn, &a.IndexSlowLogGroup)
}

func (a *mqlAwsOpensearchDomain) searchSlowLogGroup() (*mqlAwsCloudwatchLoggroup, error) {
	return esResolveLogGroup(a.MqlRuntime, a.cacheSearchSlowLogGroupArn, &a.SearchSlowLogGroup)
}

func (a *mqlAwsOpensearchDomain) applicationLogGroup() (*mqlAwsCloudwatchLoggroup, error) {
	return esResolveLogGroup(a.MqlRuntime, a.cacheApplicationLogGroupArn, &a.ApplicationLogGroup)
}

func (a *mqlAwsOpensearchDomain) cognitoUserPool() (*mqlAwsCognitoUserPool, error) {
	pool, err := resolveCognitoUserPoolById(a.MqlRuntime, a.cacheCognitoUserPoolId)
	if err != nil {
		return nil, err
	}
	if pool == nil {
		a.CognitoUserPool.State = plugin.StateIsNull | plugin.StateIsSet
	}
	return pool, nil
}

func (a *mqlAwsOpensearchDomain) cognitoIdentityPool() (*mqlAwsCognitoIdentityPool, error) {
	pool, err := resolveCognitoIdentityPool(a.MqlRuntime, a.cacheCognitoIdentityPoolId)
	if err != nil {
		return nil, err
	}
	if pool == nil {
		a.CognitoIdentityPool.State = plugin.StateIsNull | plugin.StateIsSet
	}
	return pool, nil
}

func (a *mqlAwsOpensearchDomain) cognitoRole() (*mqlAwsIamRole, error) {
	if a.cacheCognitoRoleArn == "" {
		a.CognitoRole.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsIamRole,
		map[string]*llx.RawData{"arn": llx.StringData(a.cacheCognitoRoleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

// domainAIML is the AI/ML configuration of an OpenSearch domain. Every member
// is nil when the domain does not report the setting, so the fields read as
// null rather than as a disabled feature.
type domainAIML struct {
	nlqDesiredState           *string
	nlqState                  *string
	s3VectorsEngineEnabled    *bool
	vectorAccelerationEnabled *bool
}

func opensearchDomainAIML(o *opensearch_types.AIMLOptionsOutput) domainAIML {
	res := domainAIML{}
	if o == nil {
		return res
	}
	if nlq := o.NaturalLanguageQueryGenerationOptions; nlq != nil {
		res.nlqDesiredState = nonEmptyEnum(nlq.DesiredState)
		res.nlqState = nonEmptyEnum(nlq.CurrentState)
	}
	if o.S3VectorsEngine != nil {
		res.s3VectorsEngineEnabled = o.S3VectorsEngine.Enabled
	}
	if o.ServerlessVectorAcceleration != nil {
		res.vectorAccelerationEnabled = o.ServerlessVectorAcceleration.Enabled
	}
	return res
}
