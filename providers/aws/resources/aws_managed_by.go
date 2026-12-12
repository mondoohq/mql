// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// managedByFromResourceTags returns the infrastructure-management system that
// owns a resource, inferred from the provenance tags AWS injects on managed
// resources. It propagates any error from resolving computed tags.
func managedByFromResourceTags(tags *plugin.TValue[map[string]any]) (string, error) {
	if tags.Error != nil {
		return "", tags.Error
	}
	return managedByFromTags(tags.Data), nil
}

// managedByWithStackLookup is managedByFromResourceTags for services that do
// not tag stack-created resources with aws:cloudformation:*. When the tags
// name no manager, it reports cloudformation if a stack in the region lists
// the resource's physical id.
func managedByWithStackLookup(runtime *plugin.Runtime, region string, tags *plugin.TValue[map[string]any], resourceType, physicalId string) (string, error) {
	owner, err := managedByFromResourceTags(tags)
	if err != nil || owner != "" {
		return owner, err
	}
	stack, err := cloudformationStackForPhysicalId(runtime, region, resourceType, physicalId)
	if err != nil {
		return "", err
	}
	if stack != nil {
		return "cloudformation", nil
	}
	return "", nil
}

// cloudformationStackWithStackLookup is cloudformationStackFromResourceTags
// for services that do not tag stack-created resources with
// aws:cloudformation:*. When the tags name no stack, it finds the stack that
// lists the resource's physical id.
func cloudformationStackWithStackLookup(runtime *plugin.Runtime, region string, tags *plugin.TValue[map[string]any], field *plugin.TValue[*mqlAwsCloudformationStack], resourceType, physicalId string) (*mqlAwsCloudformationStack, error) {
	if tags.Error != nil {
		return nil, tags.Error
	}
	if _, ok := tags.Data["aws:cloudformation:stack-name"]; ok {
		return cloudformationStackFromResourceTags(runtime, region, tags, field)
	}
	stack, err := cloudformationStackForPhysicalId(runtime, region, resourceType, physicalId)
	if err != nil {
		return nil, err
	}
	if stack == nil {
		field.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return buildCloudformationStackResource(runtime, region, *stack)
}

// cloudformationStackFromResourceTags resolves the CloudFormation stack that
// provisioned a resource from its AWS-injected stack-name tag, setting the
// field to null when the resource carries no such tag.
func cloudformationStackFromResourceTags(runtime *plugin.Runtime, region string, tags *plugin.TValue[map[string]any], field *plugin.TValue[*mqlAwsCloudformationStack]) (*mqlAwsCloudformationStack, error) {
	if tags.Error != nil {
		return nil, tags.Error
	}
	stack, err := cloudformationStackForTags(runtime, region, tags.Data)
	if err != nil {
		return nil, err
	}
	if stack == nil {
		field.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return stack, nil
}

func (a *mqlAwsRdsDbinstance) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsRdsDbinstance) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsRdsDbcluster) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsRdsDbcluster) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsEc2Volume) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsEc2Volume) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsEc2Snapshot) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsEc2Snapshot) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

// managedByWithCreationToken augments the tag-based owner with a Terraform
// fallback. Terraform injects no provenance tag, but for idempotency tokens it
// leaves unset (the EFS creation token, the Route 53 hosted zone caller
// reference) the Terraform AWS provider auto-generates a "terraform-" prefixed
// value, which is the only managed-by signal it leaves. The tag-based owner
// always wins when present.
func managedByWithCreationToken(tagOwner, creationToken string) string {
	if tagOwner != "" {
		return tagOwner
	}
	if strings.HasPrefix(creationToken, "terraform-") {
		return "terraform"
	}
	return ""
}

func (a *mqlAwsRoute53HostedZone) managedBy() (string, error) {
	owner, err := managedByFromResourceTags(a.GetTags())
	if err != nil {
		return "", err
	}
	if owner != "" {
		return owner, nil
	}
	// Route 53 injects no provenance tag, but Terraform sets the hosted zone
	// caller reference to a "terraform-" prefixed value; fall back to that.
	cr := a.GetCallerReference()
	if cr.Error != nil {
		return "", cr.Error
	}
	return managedByWithCreationToken("", cr.Data), nil
}

func (a *mqlAwsNeptuneCluster) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsNeptuneCluster) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsEfsFilesystem) managedBy() (string, error) {
	owner, err := managedByFromResourceTags(a.GetTags())
	if err != nil {
		return "", err
	}
	// A definitive tag-based owner short-circuits before touching the creation
	// token, so a token resolution error never masks a known owner.
	if owner != "" {
		return owner, nil
	}
	ct := a.GetCreationToken()
	if ct.Error != nil {
		return "", ct.Error
	}
	// owner is "" here (the early return above handled the non-empty case); pass
	// it explicitly so the call doesn't read as depending on a live value.
	return managedByWithCreationToken("", ct.Data), nil
}

func (a *mqlAwsEfsFilesystem) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsEcsInstance) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsEcsInstance) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsOpensearchDomain) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsOpensearchDomain) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsApigatewayRestapi) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsApigatewayRestapi) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsEsDomain) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsEsDomain) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsMskCluster) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsMskCluster) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsCloudtrailTrail) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsCloudtrailTrail) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsDynamodbTable) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsDynamodbTable) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsCloudwatchLoggroup) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsCloudwatchLoggroup) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsLambdaFunction) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsLambdaFunction) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsElbLoadbalancer) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsElbLoadbalancer) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsKmsKey) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsKmsKey) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsSagemakerNotebookinstance) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsSagemakerNotebookinstance) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsSagemakerProcessingjob) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsSagemakerProcessingjob) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsSagemakerTrainingjob) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsSagemakerTrainingjob) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsSsmInstance) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsSsmInstance) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsEcrRepository) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsEcrRepository) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsMqBroker) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsMqBroker) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsEksCluster) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsEksCluster) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsElasticacheCluster) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsElasticacheCluster) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsDocumentdbCluster) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsDocumentdbCluster) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsIamUser) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsSecretsmanagerSecret) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsSecretsmanagerSecret) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	// region, not primaryRegion: AWS returns primaryRegion only for a secret
	// replicated to other regions, so for every other secret it is empty and
	// the stack was looked for in the connection's default region.
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsEmrCluster) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsEmrCluster) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	region := ""
	if parsed, err := arn.Parse(a.Arn.Data); err == nil {
		region = parsed.Region
	}
	return cloudformationStackFromResourceTags(a.MqlRuntime, region, a.GetTags(), &a.CloudformationStack)
}

func (a *mqlAwsEcsCluster) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsEcsCluster) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsDocumentdbInstance) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsDocumentdbInstance) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsSagemakerDomain) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsSagemakerDomain) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsSagemakerModel) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsSagemakerModel) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsSagemakerEndpoint) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsSagemakerEndpoint) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsApigatewayv2Api) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsApigatewayv2Api) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsAthenaWorkgroup) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsAthenaWorkgroup) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsAppstreamFleet) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsAppstreamFleet) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsBatchJobDefinition) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsBatchJobDefinition) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsDirectoryserviceDirectory) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsDirectoryserviceDirectory) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsSnsTopic) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsSnsTopic) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

// Amazon SQS does not tag stack-created queues with aws:cloudformation:*, so
// the queue URL (the physical id CloudFormation records) is looked up instead.
func (a *mqlAwsSqsQueue) managedBy() (string, error) {
	return managedByWithStackLookup(a.MqlRuntime, a.Region.Data, a.GetTags(), "AWS::SQS::Queue", a.Url.Data)
}

func (a *mqlAwsSqsQueue) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackWithStackLookup(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack, "AWS::SQS::Queue", a.Url.Data)
}
func (a *mqlAwsCognitoUserPool) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsCognitoUserPool) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsTransferServer) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsTransferServer) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsMemorydbCluster) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsMemorydbCluster) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsCodebuildProject) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsCodebuildProject) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsBedrockAgent) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsBedrockAgent) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsBedrockKnowledgeBase) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsBedrockKnowledgeBase) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsBedrockGuardrail) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsBedrockGuardrail) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsBedrockCustomModel) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsBedrockCustomModel) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsBedrockImportedModel) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsBedrockImportedModel) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsBedrockAgentCoreGateway) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsBedrockAgentCoreGateway) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}
func (a *mqlAwsBedrockAgentCoreRuntime) managedBy() (string, error) {
	return managedByFromResourceTags(a.GetTags())
}

func (a *mqlAwsBedrockAgentCoreRuntime) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackFromResourceTags(a.MqlRuntime, a.Region.Data, a.GetTags(), &a.CloudformationStack)
}

// Amazon ECS does not tag stack-created task definitions with
// aws:cloudformation:*, so the task definition ARN (the physical id
// CloudFormation records) is looked up instead.
func (a *mqlAwsEcsTaskDefinition) managedBy() (string, error) {
	return managedByWithStackLookup(a.MqlRuntime, a.taskDefinitionRegion(), a.GetTags(), "AWS::ECS::TaskDefinition", a.Arn.Data)
}

func (a *mqlAwsEcsTaskDefinition) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	return cloudformationStackWithStackLookup(a.MqlRuntime, a.taskDefinitionRegion(), a.GetTags(), &a.CloudformationStack, "AWS::ECS::TaskDefinition", a.Arn.Data)
}

// taskDefinitionRegion returns the task definition's region. One reached
// through a reference carries only its ARN until its detail is read, so take
// the region from the ARN when the field is empty.
func (a *mqlAwsEcsTaskDefinition) taskDefinitionRegion() string {
	if a.Region.Data != "" {
		return a.Region.Data
	}
	if parsed, err := arn.Parse(a.Arn.Data); err == nil {
		return parsed.Region
	}
	return ""
}
