// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	acmpcatypes "github.com/aws/aws-sdk-go-v2/service/acmpca/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/utils/stringx"
	"golang.org/x/sync/errgroup"
)

// Discovery Flags
const (
	DiscoveryInstances    = "instances"
	DiscoverySSMInstances = "ssm-instances"
	DiscoveryECR          = "ecr"
	DiscoveryECS          = "ecs"

	DiscoveryAll  = "all"  // all discovery targets
	DiscoveryAuto = "auto" // account + resources

	// API scan
	DiscoveryAccounts                     = "accounts"
	DiscoveryOrg                          = "organization"
	DiscoveryResources                    = "resources"          // all the resources
	DiscoveryECSContainersAPI             = "ecs-containers-api" // need dedup story
	DiscoveryECRImageAPI                  = "ecr-image-api"      // need policy + dedup story
	DiscoveryEC2InstanceAPI               = "ec2-instances-api"  // need policy + dedup story
	DiscoverySSMInstanceAPI               = "ssm-instances-api"  // need policy + dedup story
	DiscoveryS3Buckets                    = "s3-buckets"
	DiscoveryEKSClusters                  = "eks-clusters"
	DiscoveryCloudtrailTrails             = "cloudtrail-trails"
	DiscoveryRdsDbInstances               = "rds-dbinstances"
	DiscoveryRdsDbClusters                = "rds-dbclusters"
	DiscoveryRdsSnapshots                 = "rds-snapshots"
	DiscoveryVPCs                         = "vpcs"
	DiscoverySecurityGroups               = "security-groups"
	DiscoveryIAMUsers                     = "iam-users"
	DiscoveryIAMGroups                    = "iam-groups"
	DiscoveryCloudwatchLoggroups          = "cloudwatch-loggroups"
	DiscoveryLambdaFunctions              = "lambda-functions"
	DiscoveryDynamoDBTables               = "dynamodb-tables"
	DiscoveryDynamoDBGlobalTables         = "dynamodb-global-tables"
	DiscoveryRedshiftClusters             = "redshift-clusters"
	DiscoveryVolumes                      = "ec2-volumes"
	DiscoverySnapshots                    = "ec2-snapshots"
	DiscoveryEFSFilesystems               = "efs-filesystems"
	DiscoveryAPIGatewayRestAPIs           = "gateway-restapis"
	DiscoveryELBLoadBalancers             = "elb-loadbalancers"
	DiscoveryESDomains                    = "es-domains"
	DiscoveryOpenSearchDomains            = "opensearch-domains"
	DiscoveryKMSKeys                      = "kms-keys"
	DiscoverySagemakerNotebookInstances   = "sagemaker-notebookinstances"
	DiscoverySagemakerProcessingJobs      = "sagemaker-processingjobs"
	DiscoverySagemakerTrainingJobs        = "sagemaker-trainingjobs"
	DiscoverySagemakerDomains             = "sagemaker-domains"
	DiscoverySagemakerModels              = "sagemaker-models"
	DiscoverySecretsManagerSecrets        = "secretsmanager-secrets"
	DiscoveryElasticacheClusters          = "elasticache-clusters"
	DiscoveryCloudfrontDistributions      = "cloudfront-distributions"
	DiscoveryNeptuneClusters              = "neptune-clusters"
	DiscoveryAutoscalingGroups            = "autoscaling-groups"
	DiscoveryEMRClusters                  = "emr-clusters"
	DiscoveryDocumentDBClusters           = "documentdb-clusters"
	DiscoveryMskClusters                  = "msk-clusters"
	DiscoveryMqBrokers                    = "mq-brokers"
	DiscoveryEcsTaskDefinitions           = "ecs-taskdefinitions"
	DiscoveryEcsClusters                  = "ecs-clusters"
	DiscoveryRoute53HostedZones           = "route53-hostedzones"
	DiscoveryEcrRepositories              = "ecr-repositories"
	DiscoveryMemorydbClusters             = "memorydb-clusters"
	DiscoveryBackupVaults                 = "backup-vaults"
	DiscoveryCodebuildProjects            = "codebuild-projects"
	DiscoveryCognitoUserPools             = "cognito-userpools"
	DiscoveryFsxFilesystems               = "fsx-filesystems"
	DiscoveryTransferServers              = "transfer-servers"
	DiscoveryAPIGatewayV2APIs             = "apigatewayv2-apis"
	DiscoveryDmsReplicationInstances      = "dms-replicationinstances"
	DiscoveryDmsEndpoints                 = "dms-endpoints"
	DiscoveryAthenaWorkgroups             = "athena-workgroups"
	DiscoveryAppStreamFleets              = "appstream-fleets"
	DiscoveryNetworkFirewallFirewalls     = "networkfirewall-firewalls"
	DiscoveryNetworkFirewallPolicies      = "networkfirewall-policies"
	DiscoveryBatchJobDefinitions          = "batch-jobdefinitions"
	DiscoveryDirectoryServiceDirectories  = "directoryservice-directories"
	DiscoveryPrivateCAAuthorities         = "privateca-certificateauthorities"
	DiscoveryDocumentDBInstances          = "documentdb-instances"
	DiscoverySnsTopics                    = "sns-topics"
	DiscoveryStepFunctionsStateMachines   = "stepfunctions-statemachines"
	DiscoverySqsQueues                    = "sqs-queues"
	DiscoveryBedrockAgents                = "bedrock-agents"
	DiscoveryBedrockAgentCoreGateways     = "bedrock-agentcore-gateways"
	DiscoveryBedrockAgentCoreRuntimes     = "bedrock-agentcore-runtimes"
	DiscoveryBedrockGuardrails            = "bedrock-guardrails"
	DiscoveryBedrockKnowledgeBases        = "bedrock-knowledgebases"
	DiscoveryBedrockCustomModels          = "bedrock-custommodels"
	DiscoveryBedrockImportedModels        = "bedrock-importedmodels"
	DiscoverySagemakerEndpoints           = "sagemaker-endpoints"
	DiscoveryElasticbeanstalkEnvironments = "elasticbeanstalk-environments"
	DiscoveryGlueJobs                     = "glue-jobs"
	DiscoveryKinesisStreams               = "kinesis-streams"
	DiscoveryRoute53Domains               = "route53-domains"
)

var AllAPIResources = []string{
	// DiscoveryECSContainersAPI,
	// DiscoveryECRImageAPI,
	// DiscoveryEC2InstanceAPI,
	// DiscoverySSMInstanceAPI,
	DiscoveryS3Buckets,
	DiscoveryEKSClusters,
	DiscoveryCloudtrailTrails,
	DiscoveryRdsDbInstances,
	DiscoveryRdsDbClusters,
	DiscoveryVPCs,
	DiscoverySecurityGroups,
	DiscoveryIAMUsers,
	DiscoveryIAMGroups,
	DiscoveryCloudwatchLoggroups,
	DiscoveryLambdaFunctions,
	DiscoveryDynamoDBTables,
	DiscoveryDynamoDBGlobalTables,
	DiscoveryRedshiftClusters,
	DiscoveryRdsSnapshots,
	DiscoveryVolumes,
	DiscoverySnapshots,
	DiscoveryEFSFilesystems,
	DiscoveryAPIGatewayRestAPIs,
	DiscoveryELBLoadBalancers,
	DiscoveryESDomains,
	DiscoveryOpenSearchDomains,
	DiscoveryKMSKeys,
	DiscoverySagemakerNotebookInstances,
	DiscoverySagemakerProcessingJobs,
	DiscoverySagemakerTrainingJobs,
	DiscoverySagemakerDomains,
	DiscoverySagemakerModels,
	DiscoverySecretsManagerSecrets,
	DiscoveryElasticacheClusters,
	DiscoveryCloudfrontDistributions,
	DiscoveryNeptuneClusters,
	DiscoveryAutoscalingGroups,
	DiscoveryEMRClusters,
	DiscoveryDocumentDBClusters,
	DiscoveryMskClusters,
	DiscoveryMqBrokers,
	DiscoveryEcsTaskDefinitions,
	DiscoveryEcsClusters,
	DiscoveryRoute53HostedZones,
	DiscoveryEcrRepositories,
	DiscoveryMemorydbClusters,
	DiscoveryBackupVaults,
	DiscoveryCodebuildProjects,
	DiscoveryCognitoUserPools,
	DiscoveryFsxFilesystems,
	DiscoveryTransferServers,
	DiscoveryAPIGatewayV2APIs,
	DiscoveryDmsReplicationInstances,
	DiscoveryDmsEndpoints,
	DiscoveryAthenaWorkgroups,
	DiscoveryAppStreamFleets,
	DiscoveryNetworkFirewallFirewalls,
	DiscoveryNetworkFirewallPolicies,
	DiscoveryBatchJobDefinitions,
	DiscoveryDirectoryServiceDirectories,
	DiscoveryPrivateCAAuthorities,
	DiscoveryDocumentDBInstances,
	DiscoverySnsTopics,
	DiscoveryStepFunctionsStateMachines,
	DiscoverySqsQueues,
	DiscoveryBedrockAgents,
	DiscoveryBedrockAgentCoreGateways,
	DiscoveryBedrockAgentCoreRuntimes,
	DiscoveryBedrockGuardrails,
	DiscoveryBedrockKnowledgeBases,
	DiscoveryBedrockCustomModels,
	DiscoveryBedrockImportedModels,
	DiscoverySagemakerEndpoints,
	DiscoveryElasticbeanstalkEnvironments,
	DiscoveryGlueJobs,
	DiscoveryKinesisStreams,
	DiscoveryRoute53Domains,
}

var Auto = append(
	[]string{DiscoveryAccounts},
	AllAPIResources...,
)

// All includes every discovery target: Auto plus OS-level instance discovery,
// SSM instances, ECR, and ECS.
var All = append(
	slices.Clone(Auto),
	DiscoveryInstances,
	DiscoverySSMInstances,
	DiscoveryECR,
	DiscoveryECS,
)

func Discover(runtime *plugin.Runtime) (*inventory.Inventory, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	in := &inventory.Inventory{Spec: &inventory.InventorySpec{
		Assets: []*inventory.Asset{},
	}}

	res, err := NewResource(runtime, ResourceAwsAccount, map[string]*llx.RawData{"id": llx.StringData("aws.account/" + conn.AccountId())})
	if err != nil {
		return nil, err
	}

	awsAccount := res.(*mqlAwsAccount)

	targets := getDiscoveryTargets(conn.Conf)
	if len(targets) > 1 {
		// Nearly every target starts from the region list. Reading it before the
		// targets run in parallel keeps them from each requesting it.
		if _, err := conn.Regions(); err != nil {
			log.Debug().Err(err).Msg("could not list the regions before discovery")
		}
	}

	in.Spec.Assets = runDiscoveryTargets(targets, func(target string) ([]*inventory.Asset, error) {
		return discover(runtime, awsAccount, target, conn.Filters)
	})

	if conn.Filters.PropagateAccountTags {
		accountTags := conn.Filters.AccountTags
		if len(accountTags) == 0 {
			accountTags = fetchPrimaryAccountTags(awsAccount)
		}
		primaryAccountId := trimAwsAccountIdToJustId(awsAccount.Id.Data)
		applyAccountTagsToAssets(in.Spec.Assets, accountTags, primaryAccountId)
	}

	return in, nil
}

// discoveryConcurrency bounds how many groups of discovery targets run at once.
const discoveryConcurrency = 10

// discoveryGroups names the service of every target that shares one with
// another target. Targets of one group run one after the other: they read the
// same service resource, a field of which must not be computed by two goroutines
// at once, and they count against the same API rate limits. A target that is
// not listed is the only one of its service and forms its own group.
var discoveryGroups = map[string]string{
	DiscoveryAccounts:                   "account",
	DiscoveryOrg:                        "account",
	DiscoveryInstances:                  "ec2",
	DiscoveryEC2InstanceAPI:             "ec2",
	DiscoverySecurityGroups:             "ec2",
	DiscoveryVolumes:                    "ec2",
	DiscoverySnapshots:                  "ec2",
	DiscoverySSMInstances:               "ssm",
	DiscoverySSMInstanceAPI:             "ssm",
	DiscoveryECR:                        "ecr",
	DiscoveryECRImageAPI:                "ecr",
	DiscoveryEcrRepositories:            "ecr",
	DiscoveryECS:                        "ecs",
	DiscoveryECSContainersAPI:           "ecs",
	DiscoveryEcsClusters:                "ecs",
	DiscoveryEcsTaskDefinitions:         "ecs",
	DiscoveryRdsDbInstances:             "rds",
	DiscoveryRdsDbClusters:              "rds",
	DiscoveryRdsSnapshots:               "rds",
	DiscoveryIAMUsers:                   "iam",
	DiscoveryIAMGroups:                  "iam",
	DiscoveryDynamoDBTables:             "dynamodb",
	DiscoveryDynamoDBGlobalTables:       "dynamodb",
	DiscoveryDmsReplicationInstances:    "dms",
	DiscoveryDmsEndpoints:               "dms",
	DiscoverySagemakerNotebookInstances: "sagemaker",
	DiscoverySagemakerProcessingJobs:    "sagemaker",
	DiscoverySagemakerTrainingJobs:      "sagemaker",
	DiscoverySagemakerDomains:           "sagemaker",
	DiscoverySagemakerModels:            "sagemaker",
	DiscoverySagemakerEndpoints:         "sagemaker",
	DiscoveryRoute53HostedZones:         "route53",
	DiscoveryRoute53Domains:             "route53",
	DiscoveryDocumentDBClusters:         "documentdb",
	DiscoveryDocumentDBInstances:        "documentdb",
	DiscoveryNetworkFirewallFirewalls:   "networkfirewall",
	DiscoveryNetworkFirewallPolicies:    "networkfirewall",
	DiscoveryBedrockAgents:              "bedrock",
	DiscoveryBedrockGuardrails:          "bedrock",
	DiscoveryBedrockKnowledgeBases:      "bedrock",
	DiscoveryBedrockCustomModels:        "bedrock",
	DiscoveryBedrockImportedModels:      "bedrock",
	DiscoveryBedrockAgentCoreGateways:   "bedrock-agentcore",
	DiscoveryBedrockAgentCoreRuntimes:   "bedrock-agentcore",
}

// runDiscoveryTargets lists the targets, one group per service in parallel, and
// returns the assets in the order of targets. A target that fails is logged and
// skipped.
func runDiscoveryTargets(targets []string, list func(target string) ([]*inventory.Asset, error)) []*inventory.Asset {
	groups := map[string][]int{}
	var order []string
	for i, target := range targets {
		group, ok := discoveryGroups[target]
		if !ok {
			group = target
		}
		if _, ok := groups[group]; !ok {
			order = append(order, group)
		}
		groups[group] = append(groups[group], i)
	}

	results := make([][]*inventory.Asset, len(targets))
	var grp errgroup.Group
	grp.SetLimit(discoveryConcurrency)
	for _, group := range order {
		grp.Go(func() error {
			for _, i := range groups[group] {
				assets, err := listDiscoveryTarget(targets[i], list)
				if err != nil {
					log.Error().Err(err).Str("target", targets[i]).Msg("error during discovery")
					continue
				}
				results[i] = assets
			}
			return nil
		})
	}
	_ = grp.Wait()

	assets := []*inventory.Asset{}
	for _, r := range results {
		assets = append(assets, r...)
	}
	return assets
}

// listDiscoveryTarget turns a panic into the error of its target. The plugin's
// own recovery covers only the goroutine that serves the request.
func listDiscoveryTarget(target string, list func(target string) ([]*inventory.Asset, error)) (assets []*inventory.Asset, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Error().
				Str("target", target).
				Interface("panic", r).
				Str("stack", string(debug.Stack())).
				Msg("recovered panic during discovery")
			assets, err = nil, fmt.Errorf("panic while discovering %s: %v", target, r)
		}
	}()
	return list(target)
}

// fetchPrimaryAccountTags returns the primary AWS account's tags as a plain
// string map. Any error reading tags is logged and an empty map is returned so
// discovery can proceed.
func fetchPrimaryAccountTags(awsAccount *mqlAwsAccount) map[string]string {
	t := awsAccount.GetTags()
	if t == nil {
		return map[string]string{}
	}
	if t.Error != nil {
		log.Warn().Err(t.Error).Msg("failed to read AWS account tags; proceeding without account-level tag propagation")
		return map[string]string{}
	}
	if t.Data == nil {
		return map[string]string{}
	}
	return mapStringInterfaceToStringString(t.Data)
}

// discoveryLabels returns a discovered resource's tags as its asset labels. A
// resource whose tags cannot be read is still discovered, without labels.
func discoveryLabels(tags *plugin.TValue[map[string]any], arn string) map[string]string {
	if tags == nil {
		return map[string]string{}
	}
	if tags.Error != nil {
		log.Debug().Err(tags.Error).Str("arn", arn).Msg("could not read tags for the discovered asset's labels")
		return map[string]string{}
	}
	return mapStringInterfaceToStringString(tags.Data)
}

func getDiscoveryTargets(config *inventory.Config) []string {
	targets := config.GetDiscover().GetTargets()

	if stringx.Contains(targets, DiscoveryAll) {
		// return all discovery targets
		return All
	}

	// the targets we return.
	res := []string{}
	for _, target := range targets {
		switch target {
		case DiscoveryAuto:
			res = append(res, Auto...)
		case DiscoveryResources:
			res = append(res, AllAPIResources...)
		default:
			res = append(res, target)
		}
	}

	return stringx.DedupStringArray(res)
}

// for now we have to post process the filters
// more ideally, we should pass the filters in when discovering
// so that we don't unnecessarily discover assets we will later discard
func discover(runtime *plugin.Runtime, awsAccount *mqlAwsAccount, target string, filters connection.DiscoveryFilters) ([]*inventory.Asset, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	accountId := trimAwsAccountIdToJustId(awsAccount.Id.Data)
	assetList := []*inventory.Asset{}
	switch target {
	case DiscoveryOrg:
		res, err := NewResource(runtime, "aws.organization", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}
		org := res.(*mqlAwsOrganization)

		accounts := org.GetAccounts()
		if accounts == nil {
			return assetList, nil
		}

		for i := range accounts.Data {
			awsAccount := accounts.Data[i].(*mqlAwsAccount)
			assetList = append(assetList, accountAsset(conn, awsAccount))
		}
	case DiscoveryAccounts:
		assetList = append(assetList, accountAsset(conn, awsAccount))
	case DiscoveryInstances:
		res, err := NewResource(runtime, "aws.ec2", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		ec2 := res.(*mqlAwsEc2)

		// get instances already filters out instances not matched by the filters specified in the AwsConnection
		ins := ec2.GetInstances()
		if ins == nil {
			return assetList, nil
		}

		for i := range ins.Data {
			instance := ins.Data[i].(*mqlAwsEc2Instance)
			if !ec2InstanceIsDiscoverable(instance.State.Data) {
				continue
			}
			assetList = append(assetList, addConnectionInfoToEc2Asset(instance, accountId, conn))
		}
	case DiscoverySSMInstances:
		res, err := NewResource(runtime, "aws.ssm", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		ssm := res.(*mqlAwsSsm)

		ins := ssm.GetInstances()
		if ins == nil {
			return assetList, nil
		}

		for i := range ins.Data {
			instance := ins.Data[i].(*mqlAwsSsmInstance)
			assetList = append(assetList, addConnectionInfoToSSMAsset(instance, accountId, conn))
		}
	case DiscoveryECR:
		res, err := NewResource(runtime, "aws.ecr", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		ecr := res.(*mqlAwsEcr)

		images := ecr.GetImages()
		if images == nil {
			return assetList, nil
		}

		ecrImages := make([]*mqlAwsEcrImage, 0, len(images.Data))
		for i := range images.Data {
			ecrImages = append(ecrImages, images.Data[i].(*mqlAwsEcrImage))
		}
		// The platform and attestation manifests of an image index are listed
		// as separate untagged images. Scan the index once instead. Only
		// indexes in ecrImages count, so a child is skipped only when the
		// index that scans it is discovered too.
		indexChildren := ecrIndexChildArns(context.Background(), func(region string) ecrBatchGetImager {
			return conn.Ecr(region)
		}, ecrImages)

		for _, a := range ecrImages {
			if ecrSkipAsIndexChild(a, indexChildren) {
				log.Debug().Str("image", a.Arn.Data).Msg("skipping ecr image that is part of an image index")
				continue
			}
			ecrAsset := addConnectionInfoToEcrAsset(a, conn)
			if len(ecrAsset.Connections) > 0 {
				assetList = append(assetList, ecrAsset)
			} else {
				log.Warn().Str("name", ecrAsset.Name).Msg("cannot scan ecr image with no tag")
			}
		}
	case DiscoveryECS:
		res, err := NewResource(runtime, "aws.ecs", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		ecs := res.(*mqlAwsEcs)

		containers := ecs.GetContainers()
		if containers == nil {
			return assetList, nil
		}

		for i := range containers.Data {
			c := containers.Data[i].(*mqlAwsEcsContainer)
			assetList = append(assetList, addConnectionInfoToECSContainerAsset(c, accountId, conn))
		}
		if filters.Ecs.DiscoverInstances {
			containerInst := ecs.GetContainerInstances()
			if containerInst == nil {
				return assetList, nil
			}

			for i := range containerInst.Data {
				if a, ok := containerInst.Data[i].(*mqlAwsEc2Instance); ok {
					assetList = append(assetList, addConnectionInfoToEc2Asset(a, accountId, conn))
				} else if b, ok := containerInst.Data[i].(*mqlAwsEcsInstance); ok {
					assetList = append(assetList, addConnectionInfoToECSContainerInstanceAsset(b, accountId, conn))
				}
			}
		}
	case DiscoveryECSContainersAPI:
		res, err := NewResource(runtime, "aws.ecs", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		ecs := res.(*mqlAwsEcs)

		containers := ecs.GetContainers()
		if containers == nil {
			return assetList, nil
		}

		for i := range containers.Data {
			c := containers.Data[i].(*mqlAwsEcsContainer)
			assetList = append(assetList, MqlObjectToAsset(accountId,
				mqlObject{
					name: c.ContainerName.Data, labels: map[string]string{},
					awsObject: awsObject{
						account: accountId, region: c.Region.Data, arn: c.Arn.Data,
						id: c.Arn.Data, service: "ecs", objectType: "container",
					},
				}, conn))
		}

	case DiscoveryECRImageAPI:
		res, err := NewResource(runtime, ResourceAwsEcr, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		ecr := res.(*mqlAwsEcr)

		images := ecr.GetImages()
		if images == nil {
			return assetList, nil
		}

		for i := range images.Data {
			a := images.Data[i].(*mqlAwsEcrImage)
			l := make(map[string]string)
			for i := range a.Tags.Data {
				l[a.Tags.Data[i].(string)] = ""
			}

			assetList = append(assetList, MqlObjectToAsset(accountId,
				mqlObject{
					name: l["Name"], labels: l,
					awsObject: awsObject{
						account: accountId, region: a.Region.Data, arn: a.Arn.Data,
						id: a.Uri.Data + "/" + a.Digest.Data, service: "ecr", objectType: "image",
					},
				}, conn))
		}
	case DiscoveryEC2InstanceAPI:
		res, err := NewResource(runtime, ResourceAwsEc2, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		ec2 := res.(*mqlAwsEc2)

		// get instances already filters out instances not matched by the filters specified in the AwsConnection
		ins := ec2.GetInstances()
		if ins == nil {
			return assetList, nil
		}

		for i := range ins.Data {
			instance := ins.Data[i].(*mqlAwsEc2Instance)
			l := mapStringInterfaceToStringString(instance.Tags.Data)
			assetList = append(assetList, MqlObjectToAsset(accountId,
				mqlObject{
					name: getInstanceName(instance.InstanceId.Data, l), labels: l,
					awsObject: awsObject{
						account: accountId, region: instance.Region.Data, arn: instance.Arn.Data,
						id: instance.InstanceId.Data, service: "ec2", objectType: "instance",
					},
				}, conn))
		}
	case DiscoverySSMInstanceAPI:
		res, err := NewResource(runtime, ResourceAwsSsm, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		ssm := res.(*mqlAwsSsm)

		ins := ssm.GetInstances()
		if ins == nil {
			return assetList, nil
		}

		for i := range ins.Data {
			instance := ins.Data[i].(*mqlAwsSsmInstance)
			l := mapStringInterfaceToStringString(instance.Tags.Data)
			assetList = append(assetList, MqlObjectToAsset(accountId,
				mqlObject{
					name: getInstanceName(instance.InstanceId.Data, l), labels: l,
					awsObject: awsObject{
						account: accountId, region: instance.Region.Data, arn: instance.Arn.Data,
						id: instance.InstanceId.Data, service: "ssm", objectType: "instance",
					},
				}, conn))
		}
	case DiscoveryS3Buckets:
		res, err := NewResource(runtime, ResourceAwsS3, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		s := res.(*mqlAwsS3)

		bs := s.GetBuckets()
		if bs == nil {
			return assetList, nil
		}

		for i := range bs.Data {
			f := bs.Data[i].(*mqlAwsS3Bucket)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Location.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "s3", objectType: "bucket",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryEKSClusters:
		res, err := NewResource(runtime, "aws.eks", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		s := res.(*mqlAwsEks)

		bs := s.GetClusters()
		if bs == nil {
			return assetList, nil
		}

		for i := range bs.Data {
			f := bs.Data[i].(*mqlAwsEksCluster)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "eks", objectType: "cluster",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryCloudtrailTrails:
		res, err := NewResource(runtime, "aws.cloudtrail", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		l := res.(*mqlAwsCloudtrail)

		fs := l.GetTrails()
		if fs == nil {
			return assetList, nil
		}

		for i := range fs.Data {
			f := fs.Data[i].(*mqlAwsCloudtrailTrail)

			m := mqlObject{
				name: f.Name.Data, labels: discoveryLabels(f.GetTags(), f.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "cloudtrail", objectType: "trail",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryRdsDbInstances:
		res, err := NewResource(runtime, "aws.rds", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		r := res.(*mqlAwsRds)

		dbs := r.GetInstances()
		if dbs == nil {
			return assetList, nil
		}

		for i := range dbs.Data {
			f := dbs.Data[i].(*mqlAwsRdsDbinstance)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Id.Data, service: "rds", objectType: "dbinstance",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryRdsDbClusters:
		res, err := NewResource(runtime, "aws.rds", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		r := res.(*mqlAwsRds)

		clusters := r.GetClusters()
		if clusters == nil {
			return assetList, nil
		}

		for i := range clusters.Data {
			f := clusters.Data[i].(*mqlAwsRdsDbcluster)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Id.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Id.Data, service: "rds", objectType: "dbcluster",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryVPCs:
		res, err := NewResource(runtime, "aws", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		a := res.(*mqlAws)

		vpcs := a.GetVpcs()
		if vpcs == nil {
			return assetList, nil
		}

		for i := range vpcs.Data {
			f := vpcs.Data[i].(*mqlAwsVpc)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Id.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Id.Data, service: "vpc", objectType: "vpc",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoverySecurityGroups:
		res, err := NewResource(runtime, "aws.ec2", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		e := res.(*mqlAwsEc2)

		sgs := e.GetSecurityGroups()
		if sgs == nil {
			return assetList, nil
		}

		for i := range sgs.Data {
			f := sgs.Data[i].(*mqlAwsEc2Securitygroup)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Id.Data, service: "ec2", objectType: "securitygroup",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryIAMGroups:
		res, err := NewResource(runtime, "aws.iam", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		iam := res.(*mqlAwsIam)

		groups := iam.GetGroups()
		if groups == nil {
			return assetList, nil
		}

		// IAM groups cannot be tagged, so an include tag filter excludes every
		// group. The filter is applied here and not in aws.iam.groups, which
		// the account asset's IAM checks read in full.
		if filters.General.IsFilteredOutByTags(nil) {
			return assetList, nil
		}

		for i := range groups.Data {
			group := groups.Data[i].(*mqlAwsIamGroup)
			labels := map[string]string{}

			m := mqlObject{
				name: group.Name.Data, labels: labels,
				awsObject: awsObject{
					account: accountId, region: "us-east-1", arn: group.Arn.Data,
					id: group.Id.Data, service: "iam", objectType: "group",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryCloudwatchLoggroups:
		res, err := NewResource(runtime, "aws.cloudwatch", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		cw := res.(*mqlAwsCloudwatch)

		lgroups := cw.GetLogGroups()
		if lgroups == nil {
			return assetList, nil
		}

		for i := range lgroups.Data {
			group := lgroups.Data[i].(*mqlAwsCloudwatchLoggroup)
			labels := map[string]string{}

			m := mqlObject{
				name: group.Name.Data, labels: labels,
				awsObject: awsObject{
					account: accountId, region: group.Region.Data, arn: group.Arn.Data,
					id: group.Name.Data, service: "cloudwatch", objectType: "loggroup",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryLambdaFunctions:
		res, err := NewResource(runtime, "aws.lambda", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		l := res.(*mqlAwsLambda)

		fs := l.GetFunctions()
		if fs == nil {
			return assetList, nil
		}

		for i := range fs.Data {
			f := fs.Data[i].(*mqlAwsLambdaFunction)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "lambda", objectType: "function",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryDynamoDBTables:
		res, err := NewResource(runtime, "aws.dynamodb", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		d := res.(*mqlAwsDynamodb)

		ts := d.GetTables()
		if ts == nil {
			return assetList, nil
		}

		for i := range ts.Data {
			f := ts.Data[i].(*mqlAwsDynamodbTable)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "dynamodb", objectType: "table",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryDynamoDBGlobalTables:
		res, err := NewResource(runtime, "aws.dynamodb", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		d := res.(*mqlAwsDynamodb)

		ts := d.GetGlobalTables()
		if ts == nil {
			return assetList, nil
		}

		for i := range ts.Data {
			f := ts.Data[i].(*mqlAwsDynamodbGlobaltable)

			m := mqlObject{
				name: f.Name.Data, labels: map[string]string{},
				awsObject: awsObject{
					account: accountId, region: "us-east-1", arn: f.Arn.Data,
					// Distinct from the regular table objectType: a global table
					// and its us-east-1 replica share a name, so both mapped to
					// the same platform id and merged into one asset.
					id: f.Name.Data, service: "dynamodb", objectType: "globaltable",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryIAMUsers:
		res, err := NewResource(runtime, "aws.iam", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		iam := res.(*mqlAwsIam)

		users := iam.GetUsers()
		if users == nil {
			return assetList, nil
		}

		for i := range users.Data {
			user := users.Data[i].(*mqlAwsIamUser)
			// Applied here and not in aws.iam.users, which the account asset's
			// IAM checks read in full.
			if filters.General.HasTags() {
				// Unreadable tags cannot prove a match: the user is dropped by
				// an include filter and kept by an exclude-only filter.
				tags := user.GetTags()
				if filters.General.IsFilteredOutByTags(mapStringInterfaceToStringString(tags.Data)) {
					continue
				}
			}
			labels := map[string]string{}

			m := mqlObject{
				name: user.Name.Data, labels: labels,
				awsObject: awsObject{
					account: accountId, region: "us-east-1", arn: user.Arn.Data,
					id: user.Id.Data, service: "iam", objectType: "user",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryRedshiftClusters:
		res, err := NewResource(runtime, "aws.redshift", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		r := res.(*mqlAwsRedshift)

		cs := r.GetClusters()
		if cs == nil {
			return assetList, nil
		}

		for i := range cs.Data {
			f := cs.Data[i].(*mqlAwsRedshiftCluster)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "redshift", objectType: "cluster",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryVolumes:
		res, err := NewResource(runtime, "aws.ec2", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		e := res.(*mqlAwsEc2)

		vs := e.GetVolumes()
		if vs == nil {
			return assetList, nil
		}

		for i := range vs.Data {
			f := vs.Data[i].(*mqlAwsEc2Volume)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Id.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Id.Data, service: "ec2", objectType: "volume",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoverySnapshots:
		res, err := NewResource(runtime, "aws.ec2", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		e := res.(*mqlAwsEc2)

		s := e.GetSnapshots()
		if s == nil {
			return assetList, nil
		}

		for i := range s.Data {
			f := s.Data[i].(*mqlAwsEc2Snapshot)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Id.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Id.Data, service: "ec2", objectType: "snapshot",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryEFSFilesystems:
		res, err := NewResource(runtime, "aws.efs", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		e := res.(*mqlAwsEfs)

		fs := e.GetFilesystems()
		if fs == nil {
			return assetList, nil
		}

		for i := range fs.Data {
			f := fs.Data[i].(*mqlAwsEfsFilesystem)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Id.Data, service: "efs", objectType: "filesystem",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryAPIGatewayRestAPIs:
		res, err := NewResource(runtime, "aws.apigateway", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		e := res.(*mqlAwsApigateway)

		ras := e.GetRestApis()
		if ras == nil {
			return assetList, nil
		}

		for i := range ras.Data {
			f := ras.Data[i].(*mqlAwsApigatewayRestapi)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Id.Data, service: "gateway", objectType: "restapi",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryRdsSnapshots:
		res, err := NewResource(runtime, "aws.rds", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		r := res.(*mqlAwsRds)

		ras := r.GetSnapshots()
		if ras == nil {
			return assetList, nil
		}

		for i := range ras.Data {
			f := ras.Data[i].(*mqlAwsRdsSnapshot)

			var tags map[string]string
			tagsResult := f.GetTags()
			if tagsResult != nil && tagsResult.Data != nil {
				tags = mapStringInterfaceToStringString(tagsResult.Data)
			}
			m := mqlObject{
				name: f.Id.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Id.Data, service: "rds", objectType: "snapshot",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryELBLoadBalancers:
		res, err := NewResource(runtime, "aws.elb", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		e := res.(*mqlAwsElb)

		lbs := e.GetLoadBalancers()
		if lbs == nil {
			return assetList, nil
		}

		for i := range lbs.Data {
			f := lbs.Data[i].(*mqlAwsElbLoadbalancer)
			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "elb", objectType: "loadbalancer",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}

		classicLbs := e.GetClassicLoadBalancers()
		if classicLbs == nil {
			return assetList, nil
		}
		for i := range classicLbs.Data {
			f := classicLbs.Data[i].(*mqlAwsElbLoadbalancer)
			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "elb", objectType: "loadbalancer",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryESDomains:
		res, err := NewResource(runtime, "aws.es", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		e := res.(*mqlAwsEs)

		ras := e.GetDomains()
		if ras == nil {
			return assetList, nil
		}

		for i := range ras.Data {
			f := ras.Data[i].(*mqlAwsEsDomain)

			// The legacy ES ListDomainNames API returns domains of BOTH engine
			// types. Domains running the OpenSearch engine belong to
			// DiscoveryOpenSearchDomains (platform aws-opensearch-domain);
			// claiming them here would shadow that platform for every domain.
			if strings.HasPrefix(f.ElasticsearchVersion.Data, "OpenSearch") {
				continue
			}

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "es", objectType: "domain",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryOpenSearchDomains:
		res, err := NewResource(runtime, "aws.opensearch", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		os := res.(*mqlAwsOpensearch)

		ras := os.GetDomains()
		if ras == nil {
			return assetList, nil
		}

		for i := range ras.Data {
			f := ras.Data[i].(*mqlAwsOpensearchDomain)

			// The OpenSearch ListDomainNames API also returns legacy
			// Elasticsearch-engine domains; those are DiscoveryESDomains'
			// assets (platform aws-es-domain).
			if strings.HasPrefix(f.EngineVersion.Data, "Elasticsearch") {
				continue
			}

			var tags map[string]string
			tagsResult := f.GetTags()
			if tagsResult != nil && tagsResult.Data != nil {
				tags = mapStringInterfaceToStringString(tagsResult.Data)
			}
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "opensearch", objectType: "domain",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryKMSKeys:
		res, err := NewResource(runtime, "aws.kms", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		e := res.(*mqlAwsKms)

		ras := e.GetKeys()
		if ras == nil {
			return assetList, nil
		}

		for i := range ras.Data {
			f := ras.Data[i].(*mqlAwsKmsKey)

			m := mqlObject{
				name: f.Id.Data, labels: discoveryLabels(f.GetTags(), f.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Id.Data, service: "kms", objectType: "key",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoverySagemakerNotebookInstances:
		res, err := NewResource(runtime, "aws.sagemaker", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		e := res.(*mqlAwsSagemaker)

		ras := e.GetNotebookInstances()
		if ras == nil {
			return assetList, nil
		}

		for i := range ras.Data {
			f := ras.Data[i].(*mqlAwsSagemakerNotebookinstance)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "sagemaker", objectType: "notebookinstance",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoverySecretsManagerSecrets:
		res, err := NewResource(runtime, "aws.secretsmanager", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		sm := res.(*mqlAwsSecretsmanager)

		secrets := sm.GetSecrets()
		if secrets == nil {
			return assetList, nil
		}

		for i := range secrets.Data {
			f := secrets.Data[i].(*mqlAwsSecretsmanagerSecret)

			var region string
			if arn.IsARN(f.Arn.Data) {
				if p, err := arn.Parse(f.Arn.Data); err == nil {
					region = p.Region
				}
			}
			tags := mapStringInterfaceToStringString(f.Tags.Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: region, arn: f.Arn.Data,
					id: f.Name.Data, service: "secretsmanager", objectType: "secret",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryElasticacheClusters:
		res, err := NewResource(runtime, "aws.elasticache", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		ec := res.(*mqlAwsElasticache)

		clusters := ec.GetCacheClusters()
		if clusters == nil {
			return assetList, nil
		}
		if clusters.Error != nil {
			return nil, clusters.Error
		}

		for i := range clusters.Data {
			f := clusters.Data[i].(*mqlAwsElasticacheCluster)

			m := mqlObject{
				name: f.CacheClusterId.Data, labels: discoveryLabels(f.GetTags(), f.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.CacheClusterId.Data, service: "elasticache", objectType: "cluster",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryCloudfrontDistributions:
		res, err := NewResource(runtime, "aws.cloudfront", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		cf := res.(*mqlAwsCloudfront)

		distributions := cf.GetDistributions()
		if distributions == nil {
			return assetList, nil
		}
		if distributions.Error != nil {
			return nil, distributions.Error
		}

		for i := range distributions.Data {
			f := distributions.Data[i].(*mqlAwsCloudfrontDistribution)

			m := mqlObject{
				name: f.DomainName.Data, labels: discoveryLabels(f.GetTags(), f.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: "global", arn: f.Arn.Data,
					id: f.DomainName.Data, service: "cloudfront", objectType: "distribution",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryNeptuneClusters:
		res, err := NewResource(runtime, "aws.neptune", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		n := res.(*mqlAwsNeptune)

		cs := n.GetClusters()
		if cs == nil {
			return assetList, nil
		}

		for i := range cs.Data {
			f := cs.Data[i].(*mqlAwsNeptuneCluster)

			name := f.ClusterIdentifier.Data
			if name == "" {
				name = f.Name.Data
			}
			m := mqlObject{
				name: name, labels: discoveryLabels(f.GetTags(), f.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.ClusterIdentifier.Data, service: "neptune", objectType: "cluster",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryEMRClusters:
		res, err := NewResource(runtime, "aws.emr", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		e := res.(*mqlAwsEmr)

		cs := e.GetClusters()
		if cs == nil {
			return assetList, nil
		}

		for i := range cs.Data {
			f := cs.Data[i].(*mqlAwsEmrCluster)
			if !emrClusterIsDiscoverable(f.Status.Data) {
				continue
			}

			region, err := GetRegionFromArn(f.Arn.Data)
			if err != nil {
				log.Warn().Err(err).Str("arn", f.Arn.Data).Msg("failed to parse region from EMR cluster ARN")
				continue
			}
			m := mqlObject{
				name: f.Name.Data, labels: discoveryLabels(f.GetTags(), f.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: region, arn: f.Arn.Data,
					id: f.Id.Data, service: "emr", objectType: "cluster",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryDocumentDBClusters:
		res, err := NewResource(runtime, "aws.documentdb", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		d := res.(*mqlAwsDocumentdb)

		cs := d.GetClusters()
		if cs == nil {
			return assetList, nil
		}

		for i := range cs.Data {
			f := cs.Data[i].(*mqlAwsDocumentdbCluster)

			m := mqlObject{
				name: f.Name.Data, labels: discoveryLabels(f.GetTags(), f.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.ClusterIdentifier.Data, service: "documentdb", objectType: "cluster",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoverySagemakerProcessingJobs:
		res, err := NewResource(runtime, "aws.sagemaker", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		sm := res.(*mqlAwsSagemaker)

		jobs := sm.GetProcessingJobs()
		if jobs == nil {
			return assetList, nil
		}

		for i := range jobs.Data {
			f := jobs.Data[i].(*mqlAwsSagemakerProcessingjob)

			tags := mapStringInterfaceToStringString(f.GetTags().Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "sagemaker", objectType: "processingjob",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoverySagemakerTrainingJobs:
		res, err := NewResource(runtime, "aws.sagemaker", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		sm := res.(*mqlAwsSagemaker)

		jobs := sm.GetTrainingJobs()
		if jobs == nil {
			return assetList, nil
		}

		for i := range jobs.Data {
			f := jobs.Data[i].(*mqlAwsSagemakerTrainingjob)

			tags := mapStringInterfaceToStringString(f.GetTags().Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "sagemaker", objectType: "trainingjob",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoverySagemakerDomains:
		res, err := NewResource(runtime, "aws.sagemaker", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		sm := res.(*mqlAwsSagemaker)

		domains := sm.GetDomains()
		if domains == nil {
			return assetList, nil
		}

		for i := range domains.Data {
			f := domains.Data[i].(*mqlAwsSagemakerDomain)

			tags := mapStringInterfaceToStringString(f.GetTags().Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "sagemaker", objectType: "domain",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoverySagemakerModels:
		res, err := NewResource(runtime, "aws.sagemaker", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		sm := res.(*mqlAwsSagemaker)

		models := sm.GetModels()
		if models == nil {
			return assetList, nil
		}

		for i := range models.Data {
			f := models.Data[i].(*mqlAwsSagemakerModel)

			tags := mapStringInterfaceToStringString(f.GetTags().Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "sagemaker", objectType: "model",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryMskClusters:
		res, err := NewResource(runtime, "aws.msk", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		msk := res.(*mqlAwsMsk)

		clusters := msk.GetClusters()
		if clusters == nil {
			return assetList, nil
		}

		for i := range clusters.Data {
			f := clusters.Data[i].(*mqlAwsMskCluster)

			tags := mapStringInterfaceToStringString(f.GetTags().Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "msk", objectType: "cluster",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryMqBrokers:
		res, err := NewResource(runtime, "aws.mq", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		m := res.(*mqlAwsMq)

		brokers := m.GetBrokers()
		if brokers == nil {
			return assetList, nil
		}

		for i := range brokers.Data {
			f := brokers.Data[i].(*mqlAwsMqBroker)

			tags := mapStringInterfaceToStringString(f.GetTags().Data)
			obj := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.BrokerId.Data, service: "mq", objectType: "broker",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryEcsClusters:
		res, err := NewResource(runtime, "aws.ecs", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		clusters := res.(*mqlAwsEcs).GetClusters()
		if clusters == nil {
			return assetList, nil
		}
		if clusters.Error != nil {
			return nil, clusters.Error
		}

		for i := range clusters.Data {
			c := clusters.Data[i].(*mqlAwsEcsCluster)

			tags := mapStringInterfaceToStringString(c.Tags.Data)
			obj := mqlObject{
				name: c.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: c.Region.Data, arn: c.Arn.Data,
					id: c.Arn.Data, service: "ecs", objectType: "cluster",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryEcsTaskDefinitions:
		res, err := NewResource(runtime, "aws.ecs", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		ecs := res.(*mqlAwsEcs)

		tds := ecs.GetTaskDefinitions()
		if tds == nil {
			return assetList, nil
		}

		for i := range tds.Data {
			f := tds.Data[i].(*mqlAwsEcsTaskDefinition)

			tags := mapStringInterfaceToStringString(f.GetTags().Data)
			name := f.Arn.Data
			if family := f.GetFamily(); family != nil && family.Data != "" {
				if rev := f.GetRevision(); rev != nil {
					name = family.Data + ":" + strconv.FormatInt(rev.Data, 10)
				} else {
					name = family.Data
				}
			}
			m := mqlObject{
				name: name, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Arn.Data, service: "ecs", objectType: "taskdefinition",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryRoute53HostedZones:
		res, err := NewResource(runtime, "aws.route53", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		r53 := res.(*mqlAwsRoute53)

		zones := r53.GetHostedZones()
		if zones == nil {
			return assetList, nil
		}

		for i := range zones.Data {
			f := zones.Data[i].(*mqlAwsRoute53HostedZone)

			tags := mapStringInterfaceToStringString(f.GetTags().Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: "global", arn: f.Arn.Data,
					id: f.Id.Data, service: "route53", objectType: "hostedzone",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryEcrRepositories:
		res, err := NewResource(runtime, ResourceAwsEcr, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		ecr := res.(*mqlAwsEcr)

		repos := []any{}
		if priv, err := ecr.privateRepositories(); err == nil {
			repos = append(repos, priv...)
		} else {
			log.Warn().Err(err).Msg("error discovering private ecr repositories")
		}
		if pub, err := ecr.publicRepositories(); err == nil {
			repos = append(repos, pub...)
		} else {
			log.Warn().Err(err).Msg("error discovering public ecr repositories")
		}

		for i := range repos {
			f := repos[i].(*mqlAwsEcrRepository)

			tags := mapStringInterfaceToStringString(f.GetTags().Data)
			m := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: ecrRepositoryDiscoveryID(f), service: "ecr", objectType: "repository",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, m, conn))
		}
	case DiscoveryAutoscalingGroups:
		res, err := NewResource(runtime, ResourceAwsAutoscaling, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		list := res.(*mqlAwsAutoscaling).GetGroups()
		if list == nil {
			return assetList, nil
		}
		if list.Error != nil {
			return nil, list.Error
		}

		for i := range list.Data {
			group := list.Data[i].(*mqlAwsAutoscalingGroup)
			obj := mqlObject{
				name: group.Name.Data, labels: discoveryLabels(group.GetTags(), group.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: group.Region.Data, arn: group.Arn.Data,
					id: group.Arn.Data, service: "autoscaling", objectType: "group",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryMemorydbClusters:
		res, err := NewResource(runtime, "aws.memorydb", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		m := res.(*mqlAwsMemorydb)

		clusters := m.GetClusters()
		if clusters == nil {
			return assetList, nil
		}

		for i := range clusters.Data {
			f := clusters.Data[i].(*mqlAwsMemorydbCluster)

			obj := mqlObject{
				name: f.Name.Data, labels: discoveryLabels(f.GetTags(), f.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "memorydb", objectType: "cluster",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryBackupVaults:
		res, err := NewResource(runtime, ResourceAwsBackup, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		list := res.(*mqlAwsBackup).GetVaults()
		if list == nil {
			return assetList, nil
		}
		if list.Error != nil {
			return nil, list.Error
		}

		for i := range list.Data {
			vault := list.Data[i].(*mqlAwsBackupVault)
			obj := mqlObject{
				name: vault.Name.Data, labels: discoveryLabels(vault.GetTags(), vault.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: vault.Region.Data, arn: vault.Arn.Data,
					id: vault.Arn.Data, service: "backup", objectType: "vault",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryCodebuildProjects:
		res, err := NewResource(runtime, "aws.codebuild", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		cb := res.(*mqlAwsCodebuild)

		projects := cb.GetProjects()
		if projects == nil {
			return assetList, nil
		}

		for i := range projects.Data {
			f := projects.Data[i].(*mqlAwsCodebuildProject)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			obj := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "codebuild", objectType: "project",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryFsxFilesystems:
		res, err := NewResource(runtime, ResourceAwsFsx, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		list := res.(*mqlAwsFsx).GetFileSystems()
		if list == nil {
			return assetList, nil
		}
		if list.Error != nil {
			return nil, list.Error
		}

		for i := range list.Data {
			fs := list.Data[i].(*mqlAwsFsxFilesystem)
			obj := mqlObject{
				name: fs.Id.Data, labels: discoveryLabels(fs.GetTags(), fs.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: fs.Region.Data, arn: fs.Arn.Data,
					id: fs.Arn.Data, service: "fsx", objectType: "filesystem",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryCognitoUserPools:
		res, err := NewResource(runtime, "aws.cognito", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		c := res.(*mqlAwsCognito)

		pools := c.GetUserPools()
		if pools == nil {
			return assetList, nil
		}

		for i := range pools.Data {
			f := pools.Data[i].(*mqlAwsCognitoUserPool)

			obj := mqlObject{
				name: f.Name.Data, labels: discoveryLabels(f.GetTags(), f.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Id.Data, service: "cognito", objectType: "userpool",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryDmsReplicationInstances:
		res, err := NewResource(runtime, ResourceAwsDms, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		list := res.(*mqlAwsDms).GetReplicationInstances()
		if list == nil {
			return assetList, nil
		}
		if list.Error != nil {
			return nil, list.Error
		}

		for i := range list.Data {
			inst := list.Data[i].(*mqlAwsDmsReplicationInstance)
			obj := mqlObject{
				name: inst.ReplicationInstanceIdentifier.Data, labels: discoveryLabels(inst.GetTags(), inst.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: inst.Region.Data, arn: inst.Arn.Data,
					id: inst.Arn.Data, service: "dms", objectType: "replicationinstance",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryDmsEndpoints:
		res, err := NewResource(runtime, ResourceAwsDms, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		list := res.(*mqlAwsDms).GetEndpoints()
		if list == nil {
			return assetList, nil
		}
		if list.Error != nil {
			return nil, list.Error
		}

		for i := range list.Data {
			ep := list.Data[i].(*mqlAwsDmsEndpoint)
			obj := mqlObject{
				name: ep.EndpointIdentifier.Data, labels: discoveryLabels(ep.GetTags(), ep.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: ep.Region.Data, arn: ep.Arn.Data,
					id: ep.Arn.Data, service: "dms", objectType: "endpoint",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryTransferServers:
		res, err := NewResource(runtime, "aws.transfer", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		t := res.(*mqlAwsTransfer)

		servers := t.GetServers()
		if servers == nil {
			return assetList, nil
		}

		for i := range servers.Data {
			f := servers.Data[i].(*mqlAwsTransferServer)

			obj := mqlObject{
				name: f.ServerId.Data, labels: discoveryLabels(f.GetTags(), f.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.ServerId.Data, service: "transfer", objectType: "server",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryAPIGatewayV2APIs:
		res, err := NewResource(runtime, "aws.apigatewayv2", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		a := res.(*mqlAwsApigatewayv2)

		apis := a.GetApis()
		if apis == nil {
			return assetList, nil
		}
		if apis.Error != nil {
			return nil, apis.Error
		}

		for i := range apis.Data {
			f := apis.Data[i].(*mqlAwsApigatewayv2Api)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			obj := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.ApiId.Data, service: "apigatewayv2", objectType: "api",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryNetworkFirewallFirewalls:
		res, err := NewResource(runtime, ResourceAwsNetworkfirewall, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		list := res.(*mqlAwsNetworkfirewall).GetFirewalls()
		if list == nil {
			return assetList, nil
		}
		if list.Error != nil {
			return nil, list.Error
		}

		for i := range list.Data {
			fw := list.Data[i].(*mqlAwsNetworkfirewallFirewall)
			obj := mqlObject{
				name: fw.Name.Data, labels: discoveryLabels(fw.GetTags(), fw.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: fw.Region.Data, arn: fw.Arn.Data,
					id: fw.Arn.Data, service: "networkfirewall", objectType: "firewall",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryNetworkFirewallPolicies:
		res, err := NewResource(runtime, ResourceAwsNetworkfirewall, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		list := res.(*mqlAwsNetworkfirewall).GetPolicies()
		if list == nil {
			return assetList, nil
		}
		if list.Error != nil {
			return nil, list.Error
		}

		for i := range list.Data {
			policy := list.Data[i].(*mqlAwsNetworkfirewallPolicy)
			obj := mqlObject{
				name: policy.Name.Data, labels: discoveryLabels(policy.GetTags(), policy.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: policy.Region.Data, arn: policy.Arn.Data,
					id: policy.Arn.Data, service: "networkfirewall", objectType: "policy",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryAthenaWorkgroups:
		res, err := NewResource(runtime, "aws.athena", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		a := res.(*mqlAwsAthena)

		wgs := a.GetWorkgroups()
		if wgs == nil {
			return assetList, nil
		}
		if wgs.Error != nil {
			return nil, wgs.Error
		}

		for i := range wgs.Data {
			f := wgs.Data[i].(*mqlAwsAthenaWorkgroup)

			tags := mapStringInterfaceToStringString(f.GetTags().Data)
			obj := mqlObject{
				name: regionalAssetName(f.Name.Data, f.Region.Data), labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "athena", objectType: "workgroup",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryAppStreamFleets:
		res, err := NewResource(runtime, "aws.appstream", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		a := res.(*mqlAwsAppstream)

		fleets := a.GetFleets()
		if fleets == nil {
			return assetList, nil
		}
		if fleets.Error != nil {
			return nil, fleets.Error
		}

		for i := range fleets.Data {
			f := fleets.Data[i].(*mqlAwsAppstreamFleet)

			tags := mapStringInterfaceToStringString(f.GetTags().Data)
			obj := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Name.Data, service: "appstream", objectType: "fleet",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryPrivateCAAuthorities:
		res, err := NewResource(runtime, ResourceAwsPrivateca, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		list := res.(*mqlAwsPrivateca).GetCertificateAuthorities()
		if list == nil {
			return assetList, nil
		}
		if list.Error != nil {
			return nil, list.Error
		}

		for i := range list.Data {
			ca := list.Data[i].(*mqlAwsPrivatecaCertificateAuthority)
			// A deleted CA stays listed until its restoration period ends.
			if ca.Status.Data == string(acmpcatypes.CertificateAuthorityStatusDeleted) {
				continue
			}
			obj := mqlObject{
				name: privatecaDisplayName(ca), labels: discoveryLabels(ca.GetTags(), ca.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: ca.Region.Data, arn: ca.Arn.Data,
					id: ca.Arn.Data, service: "privateca", objectType: "certificateauthority",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryBatchJobDefinitions:
		res, err := NewResource(runtime, "aws.batch", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		b := res.(*mqlAwsBatch)

		jds := b.GetJobDefinitions()
		if jds == nil {
			return assetList, nil
		}
		if jds.Error != nil {
			return nil, jds.Error
		}

		for i := range jds.Data {
			f := jds.Data[i].(*mqlAwsBatchJobDefinition)

			tags := mapStringInterfaceToStringString(f.Tags.Data)
			obj := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Arn.Data, service: "batch", objectType: "jobdefinition",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryDirectoryServiceDirectories:
		res, err := NewResource(runtime, "aws.directoryservice", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		d := res.(*mqlAwsDirectoryservice)

		dirs := d.GetDirectories()
		if dirs == nil {
			return assetList, nil
		}
		if dirs.Error != nil {
			return nil, dirs.Error
		}

		for i := range dirs.Data {
			f := dirs.Data[i].(*mqlAwsDirectoryserviceDirectory)

			// Directory Service directories have no ARN in the API response;
			// synthesize the canonical directory ARN for the platform id.
			dirArn := directoryServiceDirectoryArn(f.Region.Data, accountId, f.DirectoryId.Data)
			name := f.Name.Data
			if name == "" {
				name = f.DirectoryId.Data
			}
			tags := mapStringInterfaceToStringString(f.GetTags().Data)
			obj := mqlObject{
				name: name, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: dirArn,
					id: f.DirectoryId.Data, service: "ds", objectType: "directory",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryDocumentDBInstances:
		res, err := NewResource(runtime, "aws.documentdb", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		d := res.(*mqlAwsDocumentdb)

		instances := d.GetInstances()
		if instances == nil {
			return assetList, nil
		}
		if instances.Error != nil {
			return nil, instances.Error
		}

		for i := range instances.Data {
			f := instances.Data[i].(*mqlAwsDocumentdbInstance)

			tags := mapStringInterfaceToStringString(f.GetTags().Data)
			obj := mqlObject{
				name: f.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Arn.Data, service: "documentdb", objectType: "instance",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoverySnsTopics:
		res, err := NewResource(runtime, "aws.sns", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		s := res.(*mqlAwsSns)

		topics := s.GetTopics()
		if topics == nil {
			return assetList, nil
		}
		if topics.Error != nil {
			return nil, topics.Error
		}

		for i := range topics.Data {
			f := topics.Data[i].(*mqlAwsSnsTopic)

			// The resource segment of an SNS topic ARN is the bare topic name.
			topicArn, err := arn.Parse(f.Arn.Data)
			if err != nil {
				log.Error().Err(err).Str("arn", f.Arn.Data).Msg("unable to parse sns topic arn")
				continue
			}

			tags := mapStringInterfaceToStringString(f.GetTags().Data)
			obj := mqlObject{
				name: topicArn.Resource, labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: f.Arn.Data,
					id: f.Arn.Data, service: "sns", objectType: "topic",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryStepFunctionsStateMachines:
		res, err := NewResource(runtime, ResourceAwsSfn, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		list := res.(*mqlAwsSfn).GetStateMachines()
		if list == nil {
			return assetList, nil
		}
		if list.Error != nil {
			return nil, list.Error
		}

		for i := range list.Data {
			sm := list.Data[i].(*mqlAwsSfnStateMachine)
			obj := mqlObject{
				name: sm.Name.Data, labels: discoveryLabels(sm.GetTags(), sm.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: sm.Region.Data, arn: sm.Arn.Data,
					id: sm.Arn.Data, service: "stepfunctions", objectType: "statemachine",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoverySqsQueues:
		res, err := NewResource(runtime, "aws.sqs", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		s := res.(*mqlAwsSqs)

		queues := s.GetQueues()
		if queues == nil {
			return assetList, nil
		}
		if queues.Error != nil {
			return nil, queues.Error
		}

		for i := range queues.Data {
			f := queues.Data[i].(*mqlAwsSqsQueue)

			// Queues are listed by URL only; the ARN comes from the queue
			// attributes, so skip any queue whose attributes are unreadable
			// rather than emitting an asset with no platform id.
			queueArn := f.GetArn()
			if queueArn.Error != nil {
				log.Error().Err(queueArn.Error).Str("url", f.Url.Data).Msg("unable to fetch sqs queue arn")
				continue
			}

			tags := mapStringInterfaceToStringString(f.GetTags().Data)
			obj := mqlObject{
				name: sqsQueueName(f.Url.Data), labels: tags,
				awsObject: awsObject{
					account: accountId, region: f.Region.Data, arn: queueArn.Data,
					id: queueArn.Data, service: "sqs", objectType: "queue",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryBedrockAgents:
		res, err := NewResource(runtime, ResourceAwsBedrock, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		agents := res.(*mqlAwsBedrock).GetAgents()
		if agents == nil {
			return assetList, nil
		}
		if agents.Error != nil {
			return nil, agents.Error
		}

		for i := range agents.Data {
			ag := agents.Data[i].(*mqlAwsBedrockAgent)

			// Agents are listed without their ARN; it comes from the agent
			// detail, so skip an agent whose detail is unreadable rather than
			// emitting an asset with no platform id.
			agentArn := ag.GetArn()
			if agentArn.Error != nil || agentArn.Data == "" {
				log.Error().Err(agentArn.Error).Str("agent", ag.Id.Data).Str("region", ag.Region.Data).Msg("unable to fetch bedrock agent arn")
				continue
			}

			tags := mapStringInterfaceToStringString(ag.GetTags().Data)
			obj := mqlObject{
				name: ag.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: ag.Region.Data, arn: agentArn.Data,
					id: agentArn.Data, service: "bedrock", objectType: "agent",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryBedrockAgentCoreGateways:
		agentCore, err := harnessAgentCoreRoot(runtime)
		if err != nil {
			return nil, err
		}

		gateways := agentCore.GetGateways()
		if gateways == nil {
			return assetList, nil
		}
		if gateways.Error != nil {
			return nil, gateways.Error
		}

		for i := range gateways.Data {
			gw := gateways.Data[i].(*mqlAwsBedrockAgentCoreGateway)

			// Gateways are listed without their ARN; it comes from the
			// gateway detail, so skip a gateway whose detail is unreadable
			// rather than emitting an asset with no platform id.
			gatewayArn := gw.GetArn()
			if gatewayArn.Error != nil || gatewayArn.Data == "" {
				log.Error().Err(gatewayArn.Error).Str("gateway", gw.cacheGatewayId).Str("region", gw.Region.Data).Msg("unable to fetch bedrock agentcore gateway arn")
				continue
			}

			tags := mapStringInterfaceToStringString(gw.GetTags().Data)
			obj := mqlObject{
				name: gw.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: gw.Region.Data, arn: gatewayArn.Data,
					id: gatewayArn.Data, service: "bedrock-agentcore", objectType: "gateway",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryBedrockAgentCoreRuntimes:
		agentCore, err := harnessAgentCoreRoot(runtime)
		if err != nil {
			return nil, err
		}

		runtimes := agentCore.GetRuntimes()
		if runtimes == nil {
			return assetList, nil
		}
		if runtimes.Error != nil {
			return nil, runtimes.Error
		}

		for i := range runtimes.Data {
			rt := runtimes.Data[i].(*mqlAwsBedrockAgentCoreRuntime)

			// Skip a runtime listed without an ARN rather than emitting an
			// asset with no platform id.
			if rt.Arn.Data == "" {
				log.Error().Str("runtime", rt.Id.Data).Str("region", rt.Region.Data).Msg("bedrock agentcore runtime listed without an arn")
				continue
			}

			tags := mapStringInterfaceToStringString(rt.GetTags().Data)
			obj := mqlObject{
				name: rt.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: rt.Region.Data, arn: rt.Arn.Data,
					id: rt.Arn.Data, service: "bedrock-agentcore", objectType: "runtime",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryBedrockGuardrails:
		res, err := NewResource(runtime, ResourceAwsBedrock, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		guardrails := res.(*mqlAwsBedrock).GetGuardrails()
		if guardrails == nil {
			return assetList, nil
		}
		if guardrails.Error != nil {
			return nil, guardrails.Error
		}

		for i := range guardrails.Data {
			g := guardrails.Data[i].(*mqlAwsBedrockGuardrail)
			tags := mapStringInterfaceToStringString(g.GetTags().Data)
			obj := mqlObject{
				name: g.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: g.Region.Data, arn: g.Arn.Data,
					id: g.Arn.Data, service: "bedrock", objectType: "guardrail",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryBedrockKnowledgeBases:
		res, err := NewResource(runtime, ResourceAwsBedrock, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		kbs := res.(*mqlAwsBedrock).GetKnowledgeBases()
		if kbs == nil {
			return assetList, nil
		}
		if kbs.Error != nil {
			return nil, kbs.Error
		}

		for i := range kbs.Data {
			kb := kbs.Data[i].(*mqlAwsBedrockKnowledgeBase)

			// Knowledge bases are listed without their ARN; it comes from the
			// knowledge base detail, so skip one whose detail is unreadable
			// rather than emitting an asset with no platform id.
			kbArn := kb.GetArn()
			if kbArn.Error != nil || kbArn.Data == "" {
				log.Error().Err(kbArn.Error).Str("knowledgeBase", kb.Id.Data).Str("region", kb.Region.Data).Msg("unable to fetch bedrock knowledge base arn")
				continue
			}

			tags := mapStringInterfaceToStringString(kb.GetTags().Data)
			obj := mqlObject{
				name: kb.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: kb.Region.Data, arn: kbArn.Data,
					id: kbArn.Data, service: "bedrock", objectType: "knowledgebase",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryBedrockCustomModels:
		res, err := NewResource(runtime, ResourceAwsBedrock, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		models := res.(*mqlAwsBedrock).GetCustomModels()
		if models == nil {
			return assetList, nil
		}
		if models.Error != nil {
			return nil, models.Error
		}

		for i := range models.Data {
			m := models.Data[i].(*mqlAwsBedrockCustomModel)
			tags := mapStringInterfaceToStringString(m.GetTags().Data)
			obj := mqlObject{
				name: m.ModelName.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: m.Region.Data, arn: m.ModelArn.Data,
					id: m.ModelArn.Data, service: "bedrock", objectType: "custommodel",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryBedrockImportedModels:
		res, err := NewResource(runtime, ResourceAwsBedrock, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		models := res.(*mqlAwsBedrock).GetImportedModels()
		if models == nil {
			return assetList, nil
		}
		if models.Error != nil {
			return nil, models.Error
		}

		for i := range models.Data {
			m := models.Data[i].(*mqlAwsBedrockImportedModel)
			tags := mapStringInterfaceToStringString(m.GetTags().Data)
			obj := mqlObject{
				name: m.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: m.Region.Data, arn: m.Arn.Data,
					id: m.Arn.Data, service: "bedrock", objectType: "importedmodel",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoverySagemakerEndpoints:
		res, err := NewResource(runtime, ResourceAwsSagemaker, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		endpoints := res.(*mqlAwsSagemaker).GetEndpoints()
		if endpoints == nil {
			return assetList, nil
		}
		if endpoints.Error != nil {
			return nil, endpoints.Error
		}

		for i := range endpoints.Data {
			ep := endpoints.Data[i].(*mqlAwsSagemakerEndpoint)
			tags := mapStringInterfaceToStringString(ep.GetTags().Data)
			obj := mqlObject{
				name: ep.Name.Data, labels: tags,
				awsObject: awsObject{
					account: accountId, region: ep.Region.Data, arn: ep.Arn.Data,
					id: ep.Arn.Data, service: "sagemaker", objectType: "endpoint",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryElasticbeanstalkEnvironments:
		res, err := NewResource(runtime, ResourceAwsElasticbeanstalk, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		list := res.(*mqlAwsElasticbeanstalk).GetEnvironments()
		if list == nil {
			return assetList, nil
		}
		if list.Error != nil {
			return nil, list.Error
		}

		for i := range list.Data {
			env := list.Data[i].(*mqlAwsElasticbeanstalkEnvironment)
			if !elasticbeanstalkEnvironmentIsDiscoverable(env.Status.Data) {
				continue
			}
			obj := mqlObject{
				name: env.Name.Data, labels: discoveryLabels(env.GetTags(), env.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: env.Region.Data, arn: env.Arn.Data,
					id: env.Arn.Data, service: "elasticbeanstalk", objectType: "environment",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryGlueJobs:
		res, err := NewResource(runtime, ResourceAwsGlue, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		list := res.(*mqlAwsGlue).GetJobs()
		if list == nil {
			return assetList, nil
		}
		if list.Error != nil {
			return nil, list.Error
		}

		for i := range list.Data {
			job := list.Data[i].(*mqlAwsGlueJob)
			obj := mqlObject{
				name: job.Name.Data, labels: discoveryLabels(job.GetTags(), job.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: job.Region.Data, arn: job.Arn.Data,
					id: job.Arn.Data, service: "glue", objectType: "job",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryKinesisStreams:
		res, err := NewResource(runtime, ResourceAwsKinesis, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		list := res.(*mqlAwsKinesis).GetStreams()
		if list == nil {
			return assetList, nil
		}
		if list.Error != nil {
			return nil, list.Error
		}

		for i := range list.Data {
			stream := list.Data[i].(*mqlAwsKinesisStream)
			obj := mqlObject{
				name: stream.Name.Data, labels: discoveryLabels(stream.GetTags(), stream.Arn.Data),
				awsObject: awsObject{
					account: accountId, region: stream.Region.Data, arn: stream.Arn.Data,
					id: stream.Arn.Data, service: "kinesis", objectType: "stream",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	case DiscoveryRoute53Domains:
		res, err := NewResource(runtime, ResourceAwsRoute53, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}

		list := res.(*mqlAwsRoute53).GetDomains()
		if list == nil {
			return assetList, nil
		}
		if list.Error != nil {
			return nil, list.Error
		}

		for i := range list.Data {
			domain := list.Data[i].(*mqlAwsRoute53Domain)
			domainArn := route53DomainArn(accountId, domain.DomainName.Data)
			obj := mqlObject{
				name: domain.DomainName.Data, labels: discoveryLabels(domain.GetTags(), domainArn),
				awsObject: awsObject{
					account: accountId, region: "global", arn: domainArn,
					id: domain.DomainName.Data, service: "route53", objectType: "domain",
				},
			}
			assetList = append(assetList, MqlObjectToAsset(accountId, obj, conn))
		}
	}
	return assetList, nil
}
