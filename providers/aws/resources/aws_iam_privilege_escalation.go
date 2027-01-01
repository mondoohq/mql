// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// privilegeEscalationPath is one set of IAM actions that together let a
// principal raise its own permissions. prerequisite names a resource that must
// already exist in the account for the path to work, and is empty for a path
// that needs nothing but the actions.
type privilegeEscalationPath struct {
	actions      []string
	prerequisite string
}

// name is the path's actions joined with "+", in the order of the table.
func (p privilegeEscalationPath) name() string {
	return strings.Join(p.actions, "+")
}

// privilegeEscalationPaths lists the known paths. The action sets come from
// public research: Rhino Security Labs' "AWS IAM Privilege Escalation: Methods
// and Mitigation", Bishop Fox's "Privilege Escalation in AWS", and the path
// library at pathfinding.cloud.
//
// The table is minimal: no path's action set contains another path's set. A
// policy that grants the larger set grants the smaller one too, and the smaller
// one is the finding.
var privilegeEscalationPaths = []privilegeEscalationPath{
	{actions: []string{"iam:CreatePolicyVersion"}},
	{actions: []string{"iam:SetDefaultPolicyVersion"}},
	{actions: []string{"iam:CreateAccessKey"}},
	{actions: []string{"iam:CreateLoginProfile"}},
	{actions: []string{"iam:UpdateLoginProfile"}},
	{actions: []string{"iam:AttachUserPolicy"}},
	{actions: []string{"iam:AttachGroupPolicy"}},
	{actions: []string{"iam:AttachRolePolicy"}},
	{actions: []string{"iam:PutGroupPolicy"}},
	{actions: []string{"iam:PutRolePolicy"}},
	{actions: []string{"iam:PutUserPolicy"}},
	{actions: []string{"iam:AddUserToGroup"}},
	{actions: []string{"iam:UpdateAssumeRolePolicy"}},
	{actions: []string{"iam:PassRole", "ec2:RunInstances"}},
	{actions: []string{"iam:PassRole", "ec2:RequestSpotInstances"}},
	{actions: []string{"ec2:ModifyInstanceAttribute", "ec2:StopInstances", "ec2:StartInstances"}, prerequisite: "An existing EC2 instance with a privileged role attached"},
	{actions: []string{"ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate"}, prerequisite: "An existing launch template used by instances that have a privileged role"},
	{actions: []string{"ec2-instance-connect:SendSSHPublicKey", "ec2:DescribeInstances"}, prerequisite: "A running EC2 instance with Instance Connect enabled and a privileged role"},
	{actions: []string{"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"}},
	{actions: []string{"iam:PassRole", "lambda:CreateFunction", "lambda:CreateEventSourceMapping"}},
	{actions: []string{"iam:PassRole", "lambda:CreateFunction", "lambda:AddPermission"}},
	{actions: []string{"lambda:UpdateFunctionCode"}, prerequisite: "An existing Lambda function with a privileged execution role"},
	{actions: []string{"lambda:UpdateFunctionConfiguration"}, prerequisite: "An existing Lambda function with a privileged execution role"},
	{actions: []string{"iam:PassRole", "glue:CreateDevEndpoint"}},
	{actions: []string{"glue:UpdateDevEndpoint"}, prerequisite: "An existing Glue dev endpoint with a privileged role"},
	{actions: []string{"iam:PassRole", "glue:CreateJob", "glue:StartJobRun"}},
	{actions: []string{"iam:PassRole", "glue:CreateJob", "glue:CreateTrigger"}},
	{actions: []string{"iam:PassRole", "glue:UpdateJob", "glue:StartJobRun"}, prerequisite: "An existing Glue job"},
	{actions: []string{"iam:PassRole", "glue:UpdateJob", "glue:CreateTrigger"}, prerequisite: "An existing Glue job"},
	{actions: []string{"iam:PassRole", "cloudformation:CreateStack"}},
	{actions: []string{"cloudformation:UpdateStack"}, prerequisite: "An existing CloudFormation stack with a privileged service role"},
	{actions: []string{"iam:PassRole", "cloudformation:CreateStackSet", "cloudformation:CreateStackInstances"}},
	{actions: []string{"iam:PassRole", "cloudformation:UpdateStackSet"}, prerequisite: "An existing CloudFormation StackSet"},
	{actions: []string{"cloudformation:CreateChangeSet", "cloudformation:ExecuteChangeSet"}, prerequisite: "An existing CloudFormation stack with a privileged service role"},
	{actions: []string{"iam:PassRole", "datapipeline:CreatePipeline", "datapipeline:PutPipelineDefinition", "datapipeline:ActivatePipeline"}},
	{actions: []string{"codebuild:StartBuild"}, prerequisite: "An existing CodeBuild project with a privileged service role"},
	{actions: []string{"codebuild:StartBuildBatch"}, prerequisite: "An existing CodeBuild project with a privileged service role"},
	{actions: []string{"iam:PassRole", "autoscaling:CreateAutoScalingGroup", "autoscaling:CreateLaunchConfiguration"}},
	{actions: []string{"iam:PassRole", "autoscaling:UpdateAutoScalingGroup", "autoscaling:CreateLaunchConfiguration"}, prerequisite: "An existing Auto Scaling group"},
	{actions: []string{"iam:PassRole", "ecs:RegisterTaskDefinition", "ecs:CreateService"}},
	{actions: []string{"iam:PassRole", "ecs:RunTask"}, prerequisite: "An existing ECS cluster and task definition with a privileged role"},
	{actions: []string{"ecs:ExecuteCommand", "ecs:DescribeTasks"}, prerequisite: "A running ECS task with ECS Exec enabled and a privileged task role"},
	{actions: []string{"iam:PassRole", "sagemaker:CreateNotebookInstance"}},
	{actions: []string{"iam:PassRole", "sagemaker:CreateTrainingJob"}},
	{actions: []string{"iam:PassRole", "sagemaker:CreateProcessingJob"}},
	{actions: []string{"sagemaker:CreatePresignedNotebookInstanceUrl"}, prerequisite: "An existing SageMaker notebook instance with a privileged role"},
	{actions: []string{"sagemaker:CreateNotebookInstanceLifecycleConfig", "sagemaker:StopNotebookInstance", "sagemaker:UpdateNotebookInstance", "sagemaker:StartNotebookInstance"}, prerequisite: "An existing SageMaker notebook instance with a privileged role"},
	{actions: []string{"ssm:StartSession"}, prerequisite: "A running EC2 instance with the SSM agent and a privileged instance profile"},
	{actions: []string{"ssm:SendCommand"}, prerequisite: "A running EC2 instance with the SSM agent and a privileged instance profile"},
	{actions: []string{"iam:PassRole", "apprunner:CreateService"}},
	{actions: []string{"apprunner:UpdateService"}, prerequisite: "An existing App Runner service with a privileged role"},
	{actions: []string{"bedrock-agentcore:StartCodeInterpreterSession", "bedrock-agentcore:InvokeCodeInterpreter"}, prerequisite: "An existing Bedrock code interpreter with a privileged role"},
	{actions: []string{"bedrock-agentcore:InvokeAgentRuntimeCommand"}, prerequisite: "An existing AgentCore Runtime or Harness with a privileged execution role"},
	{actions: []string{"bedrock-agentcore:StartBrowserSession", "bedrock-agentcore:ConnectBrowserAutomationStream"}, prerequisite: "An existing AgentCore Custom Browser with a privileged execution role"},
	{actions: []string{"batch:SubmitJob"}, prerequisite: "An existing Batch job definition with a privileged role"},
	{actions: []string{"iam:PassRole", "braket:CreateJob"}},
	{actions: []string{"codedeploy:CreateDeployment", "codedeploy:RegisterApplicationRevision", "codedeploy:GetDeploymentConfig"}, prerequisite: "An existing CodeDeploy application and deployment group with a privileged role"},
	{actions: []string{"iam:PassRole", "cognito-identity:SetIdentityPoolRoles"}},
	{actions: []string{"iam:PassRole", "ecs:StartTask"}},
	{actions: []string{"iam:PassRole", "elasticmapreduce:RunJobFlow"}},
	{actions: []string{"iam:PassRole", "emr-serverless:CreateApplication", "emr-serverless:StartJobRun"}},
	{actions: []string{"iam:PassRole", "gamelift:CreateBuild", "gamelift:CreateFleet", "gamelift:RequestUploadCredentials"}},
	{actions: []string{"iam:PassRole", "glue:CreateSession", "glue:RunStatement"}},
	{actions: []string{"iam:PassRole", "imagebuilder:CreateComponent", "imagebuilder:CreateImageRecipe", "imagebuilder:CreateInfrastructureConfiguration", "imagebuilder:CreateImage"}},
	{actions: []string{"iam:PassRole", "kinesisanalytics:CreateApplication", "kinesisanalytics:StartApplication"}},
	{actions: []string{"iam:PassRole", "omics:CreateWorkflow", "omics:StartRun", "s3:GetObject"}},
	{actions: []string{"iam:PassRole", "scheduler:CreateSchedule"}},
	{actions: []string{"iam:PassRole", "ssm:CreateDocument", "ssm:StartAutomationExecution"}},
	{actions: []string{"iam:PassRole", "states:CreateStateMachine", "states:StartExecution"}},
	{actions: []string{"states:UpdateStateMachine", "states:StartExecution"}, prerequisite: "An existing Step Functions state machine with a privileged role"},
	{actions: []string{"iam:DeleteUserPermissionsBoundary"}},
	{actions: []string{"sts:AssumeRole", "iam:DeleteRolePermissionsBoundary"}},
	{actions: []string{"sso:AttachManagedPolicyToPermissionSet"}, prerequisite: "An existing permission set assigned to the caller"},
	{actions: []string{"sso:PutInlinePolicyToPermissionSet"}, prerequisite: "An existing permission set assigned to the caller"},
}

// privilegeEscalationStatement is the part of a policy statement that decides
// which actions a policy grants.
type privilegeEscalationStatement struct {
	effect       string
	actions      []string
	notActions   []string
	resources    []string
	notResources []string
	hasCondition bool
}

// matchIamPattern reports whether an action matches an IAM action pattern.
// IAM compares actions without regard to case; `*` stands for any run of
// characters and `?` for exactly one.
func matchIamPattern(pattern, action string) bool {
	p, s := strings.ToLower(pattern), strings.ToLower(action)
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == s[si]):
			pi++
			si++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// covers reports whether the statement's Action or NotAction element applies
// to the action. NotAction applies to every action it does not list.
func (s privilegeEscalationStatement) covers(action string) bool {
	for _, p := range s.actions {
		if matchIamPattern(p, action) {
			return true
		}
	}
	if len(s.notActions) == 0 {
		return false
	}
	for _, p := range s.notActions {
		if matchIamPattern(p, action) {
			return false
		}
	}
	return true
}

// deniesEverywhere reports whether a Deny statement applies to every resource
// and has no condition. Only such a statement removes an action for certain: a
// Deny on named resources or under a condition leaves the action usable on the
// other resources or in the other requests.
func (s privilegeEscalationStatement) deniesEverywhere() bool {
	if s.hasCondition || len(s.notResources) > 0 {
		return false
	}
	for _, r := range s.resources {
		if r == "*" {
			return true
		}
	}
	return false
}

// policyGrants reports whether the statements of one policy grant the action:
// an Allow statement covers it and no Deny statement removes it everywhere.
// The resources and conditions of an Allow statement are not read, so a grant
// limited to named resources still counts.
func policyGrants(statements []privilegeEscalationStatement, action string) bool {
	allowed := false
	for _, s := range statements {
		if !s.covers(action) {
			continue
		}
		switch {
		case strings.EqualFold(s.effect, "Allow"):
			allowed = true
		case strings.EqualFold(s.effect, "Deny") && s.deniesEverywhere():
			return false
		}
	}
	return allowed
}

// grantedPrivilegeEscalationPaths returns the paths whose actions the
// statements of one policy all grant, in the order of the table.
func grantedPrivilegeEscalationPaths(statements []privilegeEscalationStatement) []privilegeEscalationPath {
	granted := map[string]bool{}
	res := []privilegeEscalationPath{}
	for _, path := range privilegeEscalationPaths {
		all := true
		for _, action := range path.actions {
			ok, seen := granted[action]
			if !seen {
				ok = policyGrants(statements, action)
				granted[action] = ok
			}
			if !ok {
				all = false
				break
			}
		}
		if all {
			res = append(res, path)
		}
	}
	return res
}

// anyToStrings keeps the string elements of a list field.
func anyToStrings(list []any) []string {
	res := make([]string, 0, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok {
			res = append(res, s)
		}
	}
	return res
}

// statementPrivilegeEscalationPaths evaluates the parsed statements of one
// policy and returns the matched paths as dicts.
func statementPrivilegeEscalationPaths(statements *plugin.TValue[[]any]) ([]any, error) {
	if statements.Error != nil {
		return nil, statements.Error
	}
	parsed := make([]privilegeEscalationStatement, 0, len(statements.Data))
	for _, raw := range statements.Data {
		stmt, ok := raw.(*mqlAwsIamPolicyStatement)
		if !ok {
			continue
		}
		effect := stmt.GetEffect()
		actions := stmt.GetActions()
		notActions := stmt.GetNotActions()
		resources := stmt.GetResources()
		notResources := stmt.GetNotResources()
		conditions := stmt.GetConditions()
		for _, err := range []error{effect.Error, actions.Error, notActions.Error, resources.Error, notResources.Error, conditions.Error} {
			if err != nil {
				return nil, err
			}
		}
		hasCondition := false
		if m, ok := conditions.Data.(map[string]any); ok {
			hasCondition = len(m) > 0
		} else {
			hasCondition = conditions.Data != nil
		}
		parsed = append(parsed, privilegeEscalationStatement{
			effect:       effect.Data,
			actions:      anyToStrings(actions.Data),
			notActions:   anyToStrings(notActions.Data),
			resources:    anyToStrings(resources.Data),
			notResources: anyToStrings(notResources.Data),
			hasCondition: hasCondition,
		})
	}

	paths := grantedPrivilegeEscalationPaths(parsed)
	res := make([]any, 0, len(paths))
	for _, p := range paths {
		actions := make([]any, 0, len(p.actions))
		for _, a := range p.actions {
			actions = append(actions, a)
		}
		res = append(res, map[string]any{
			"name":         p.name(),
			"actions":      actions,
			"prerequisite": p.prerequisite,
		})
	}
	return res, nil
}

func (a *mqlAwsIamPolicy) privilegeEscalationPaths() ([]any, error) {
	return statementPrivilegeEscalationPaths(a.GetStatements())
}

func (a *mqlAwsIamInlinePolicy) privilegeEscalationPaths() ([]any, error) {
	return statementPrivilegeEscalationPaths(a.GetStatements())
}
