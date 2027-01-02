// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func pathNames(paths []privilegeEscalationPath) []string {
	names := make([]string, 0, len(paths))
	for _, p := range paths {
		names = append(names, p.name())
	}
	return names
}

func allowAll(actions ...string) privilegeEscalationStatement {
	return privilegeEscalationStatement{effect: "Allow", actions: actions, resources: []string{"*"}}
}

func TestMatchIamPattern(t *testing.T) {
	// Synthetic: the IAM pattern grammar; no target showed these one by one.
	cases := []struct {
		pattern, action string
		want            bool
	}{
		{"*", "iam:PassRole", true},
		{"iam:*", "iam:PassRole", true},
		{"iam:*", "ec2:RunInstances", false},
		{"iam:Put*", "iam:PutRolePolicy", true},
		{"iam:Put*", "iam:PassRole", false},
		{"IAM:passrole", "iam:PassRole", true},
		{"iam:PassRol?", "iam:PassRole", true},
		{"iam:PassRole?", "iam:PassRole", false},
		{"iam:*Policy", "iam:AttachRolePolicy", true},
		{"iam:*Policy", "iam:CreatePolicyVersion", false},
		{"*:*", "sts:AssumeRole", true},
		{"iam:PassRole", "iam:PassRoleX", false},
		{"", "iam:PassRole", false},
		{"ec2:*Instances*", "ec2:RunInstances", true},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, matchIamPattern(c.pattern, c.action), "%q against %q", c.pattern, c.action)
	}
}

// No path may contain another: a policy that grants the larger set grants the
// smaller one, and the result would list both.
func TestPrivilegeEscalationPathsAreMinimal(t *testing.T) {
	seen := map[string]bool{}
	for i, p := range privilegeEscalationPaths {
		require.NotEmpty(t, p.actions, "path %d", i)
		require.False(t, seen[strings.ToLower(p.name())], "duplicate path %s", p.name())
		seen[strings.ToLower(p.name())] = true
		for _, a := range p.actions {
			// A wildcard here would never match: the table is compared against
			// patterns, it does not hold any.
			require.NotContains(t, a, "*", "path %s", p.name())
			require.Contains(t, a, ":", "path %s", p.name())
		}
		for j, q := range privilegeEscalationPaths {
			if i == j {
				continue
			}
			inQ := map[string]bool{}
			for _, a := range q.actions {
				inQ[strings.ToLower(a)] = true
			}
			contained := true
			for _, a := range p.actions {
				if !inQ[strings.ToLower(a)] {
					contained = false
					break
				}
			}
			assert.False(t, contained, "path %s is contained in %s", p.name(), q.name())
		}
	}
}

func TestGrantedPrivilegeEscalationPaths(t *testing.T) {
	iamOnly := []string{
		"iam:CreatePolicyVersion",
		"iam:SetDefaultPolicyVersion",
		"iam:CreateAccessKey",
		"iam:CreateLoginProfile",
		"iam:UpdateLoginProfile",
		"iam:AttachUserPolicy",
		"iam:AttachGroupPolicy",
		"iam:AttachRolePolicy",
		"iam:PutGroupPolicy",
		"iam:PutRolePolicy",
		"iam:PutUserPolicy",
		"iam:AddUserToGroup",
		"iam:UpdateAssumeRolePolicy",
		"iam:DeleteUserPermissionsBoundary",
	}

	t.Run("IAMFullAccess", func(t *testing.T) {
		// Measured: arn:aws:iam::aws:policy/IAMFullAccess v2, read with
		// `aws iam get-policy-version` on 2026-12-27. The organizations:
		// read actions of the same statement are left out. The live scan
		// returned these 14 paths.
		got := grantedPrivilegeEscalationPaths([]privilegeEscalationStatement{
			allowAll("iam:*", "organizations:DescribeAccount", "organizations:ListPolicies"),
		})
		assert.Equal(t, iamOnly, pathNames(got))
	})

	t.Run("PowerUserAccess", func(t *testing.T) {
		// Measured: arn:aws:iam::aws:policy/PowerUserAccess v12, read with
		// `aws iam get-policy-version` on 2026-12-27, statements complete.
		// The live scan returned 24 paths, none with an iam: action.
		got := grantedPrivilegeEscalationPaths([]privilegeEscalationStatement{
			{effect: "Allow", notActions: []string{"iam:*", "organizations:*", "account:*"}, resources: []string{"*"}},
			allowAll(
				"account:GetAccountInformation", "account:GetGovCloudAccountInformation", "account:GetPrimaryEmail",
				"account:ListRegions", "iam:CreateServiceLinkedRole", "iam:DeleteServiceLinkedRole", "iam:ListRoles",
				"organizations:DescribeEffectivePolicy", "organizations:DescribeOrganization"),
		})
		names := pathNames(got)
		assert.Len(t, names, 24)
		assert.Contains(t, names, "lambda:UpdateFunctionCode")
		assert.Contains(t, names, "ssm:StartSession")
		assert.Contains(t, names, "cloudformation:CreateChangeSet+cloudformation:ExecuteChangeSet")
		for _, n := range names {
			assert.NotContains(t, n, "iam:", "NotAction iam:* must keep every iam: path out")
		}
	})

	t.Run("AWSLambda_FullAccess", func(t *testing.T) {
		// Measured: arn:aws:iam::aws:policy/AWSLambda_FullAccess v7, read
		// with `aws iam get-policy-version` on 2026-12-27. Read-only actions
		// of the first statement and the two statements on named resources
		// are left out. iam:PassRole carries the condition
		// iam:PassedToService = lambda.amazonaws.com. The live scan returned
		// these five paths.
		got := grantedPrivilegeEscalationPaths([]privilegeEscalationStatement{
			allowAll("cloudformation:DescribeStacks", "iam:GetRole", "iam:ListRoles", "lambda:*", "logs:DescribeLogGroups"),
			{effect: "Allow", actions: []string{"iam:PassRole"}, resources: []string{"*"}, hasCondition: true},
		})
		assert.Equal(t, []string{
			"iam:PassRole+lambda:CreateFunction+lambda:InvokeFunction",
			"iam:PassRole+lambda:CreateFunction+lambda:CreateEventSourceMapping",
			"iam:PassRole+lambda:CreateFunction+lambda:AddPermission",
			"lambda:UpdateFunctionCode",
			"lambda:UpdateFunctionConfiguration",
		}, pathNames(got))
	})

	t.Run("AmazonEC2FullAccess", func(t *testing.T) {
		// Measured: arn:aws:iam::aws:policy/AmazonEC2FullAccess v5, read
		// with `aws iam get-policy-version` on 2026-12-27, statements
		// complete. The live scan returned these two paths, both with a
		// prerequisite.
		got := grantedPrivilegeEscalationPaths([]privilegeEscalationStatement{
			allowAll("ec2:*"),
			allowAll("elasticloadbalancing:*"),
			allowAll("cloudwatch:*"),
			allowAll("autoscaling:*"),
			{effect: "Allow", actions: []string{"iam:CreateServiceLinkedRole"}, resources: []string{"*"}, hasCondition: true},
		})
		assert.Equal(t, []string{
			"ec2:ModifyInstanceAttribute+ec2:StopInstances+ec2:StartInstances",
			"ec2:CreateLaunchTemplateVersion+ec2:ModifyLaunchTemplate",
		}, pathNames(got))
		for _, p := range got {
			assert.NotEmpty(t, p.prerequisite, "path %s", p.name())
		}
	})

	t.Run("deny only policy grants nothing", func(t *testing.T) {
		// Measured: arn:aws:iam::aws:policy/AWSCompromisedKeyQuarantineV3
		// v5, read with `aws iam get-policy-version` on 2026-12-27. It has
		// two Deny statements and no Allow; 6 of the 129 actions of the
		// first statement are kept here. The live scan returned no path.
		got := grantedPrivilegeEscalationPaths([]privilegeEscalationStatement{
			{effect: "Deny", actions: []string{
				"iam:AttachRolePolicy", "iam:CreateAccessKey", "iam:CreatePolicyVersion",
				"iam:PassRole", "iam:PutUserPolicy", "lambda:CreateFunction",
			}, resources: []string{"*"}},
		})
		assert.Empty(t, got)
		assert.NotNil(t, got, "no path is an empty list, not null")
	})

	t.Run("no statements", func(t *testing.T) {
		// Synthetic: a policy without statements; no target showed this.
		got := grantedPrivilegeEscalationPaths(nil)
		assert.Empty(t, got)
		assert.NotNil(t, got)
	})

	t.Run("administrator grants every path", func(t *testing.T) {
		// Measured: arn:aws:iam::aws:policy/AdministratorAccess, one Allow
		// statement with Action * on Resource *. The live scan on
		// 2026-12-27 returned every path of the table.
		got := grantedPrivilegeEscalationPaths([]privilegeEscalationStatement{allowAll("*")})
		assert.Len(t, got, len(privilegeEscalationPaths))
	})

	t.Run("unconditional deny on every resource removes the action", func(t *testing.T) {
		// Synthetic: Allow * with a Deny of iam:*; no target showed this.
		got := grantedPrivilegeEscalationPaths([]privilegeEscalationStatement{
			allowAll("*"),
			{effect: "Deny", actions: []string{"iam:*"}, resources: []string{"*"}},
		})
		names := pathNames(got)
		assert.NotEmpty(t, names)
		assert.Contains(t, names, "ssm:StartSession")
		for _, n := range names {
			assert.NotContains(t, n, "iam:")
		}
	})

	t.Run("deny with a condition or on named resources removes nothing", func(t *testing.T) {
		// Synthetic: the two Deny shapes that leave the action usable; no
		// target showed these.
		for name, deny := range map[string]privilegeEscalationStatement{
			"condition":      {effect: "Deny", actions: []string{"iam:CreateAccessKey"}, resources: []string{"*"}, hasCondition: true},
			"named resource": {effect: "Deny", actions: []string{"iam:CreateAccessKey"}, resources: []string{"arn:aws:iam::111122223333:user/break-glass"}},
			"not resource":   {effect: "Deny", actions: []string{"iam:CreateAccessKey"}, notResources: []string{"arn:aws:iam::111122223333:user/self"}},
			"no resource":    {effect: "Deny", actions: []string{"iam:CreateAccessKey"}},
		} {
			got := grantedPrivilegeEscalationPaths([]privilegeEscalationStatement{allowAll("iam:CreateAccessKey"), deny})
			assert.Equal(t, []string{"iam:CreateAccessKey"}, pathNames(got), name)
		}
	})

	t.Run("deny with NotAction removes every action it does not list", func(t *testing.T) {
		// Synthetic: Deny NotAction; no target showed this.
		got := grantedPrivilegeEscalationPaths([]privilegeEscalationStatement{
			allowAll("iam:CreateAccessKey", "ssm:StartSession"),
			{effect: "Deny", notActions: []string{"ssm:*"}, resources: []string{"*"}},
		})
		assert.Equal(t, []string{"ssm:StartSession"}, pathNames(got))
	})

	t.Run("a path needs every action", func(t *testing.T) {
		// Synthetic: iam:PassRole alone and with its partner; no target
		// showed these.
		assert.Empty(t, grantedPrivilegeEscalationPaths([]privilegeEscalationStatement{allowAll("iam:PassRole")}))
		assert.Empty(t, grantedPrivilegeEscalationPaths([]privilegeEscalationStatement{allowAll("ec2:RunInstances")}))
		// The two actions may sit in different statements, and on named
		// resources.
		got := grantedPrivilegeEscalationPaths([]privilegeEscalationStatement{
			{effect: "Allow", actions: []string{"iam:passrole"}, resources: []string{"arn:aws:iam::111122223333:role/app"}},
			allowAll("EC2:Run*"),
		})
		assert.Equal(t, []string{"iam:PassRole+ec2:RunInstances"}, pathNames(got))
	})

	t.Run("effect other than Allow grants nothing", func(t *testing.T) {
		// Synthetic: a malformed effect; no target showed this.
		got := grantedPrivilegeEscalationPaths([]privilegeEscalationStatement{
			{effect: "Permit", actions: []string{"*"}, resources: []string{"*"}},
		})
		assert.Empty(t, got)
	})
}
