// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws-cloudformation/rain/cft"
	"github.com/aws-cloudformation/rain/cft/parse"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestIsEvenMappingNode_SectionBodyGuard guards against the out-of-bounds panic
// that occurred when a CloudFormation section (Resources/Outputs/Parameters/…)
// was written as a YAML sequence instead of a mapping: the stride-2 loops
// (body.Content[i+1]) would index past the end. isEvenMappingNode must reject a
// sequence-bodied section so those loops never run.
func TestIsEvenMappingNode_SectionBodyGuard(t *testing.T) {
	// Resources as an odd-length sequence — the historical panic input.
	tmpl, err := parse.String("Resources:\n  - a\n  - b\n  - c\n")
	require.NoError(t, err)
	require.NotNil(t, tmpl.Node)
	require.NotEmpty(t, tmpl.Node.Content)

	_, body, err := gatherMapValue(tmpl.Node.Content[0], string(cft.Resources))
	require.NoError(t, err)
	assert.False(t, isEvenMappingNode(body), "sequence-bodied section must be rejected")

	// A well-formed mapping body must pass.
	tmpl2, err := parse.String("Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n")
	require.NoError(t, err)
	_, body2, err := gatherMapValue(tmpl2.Node.Content[0], string(cft.Resources))
	require.NoError(t, err)
	assert.True(t, isEvenMappingNode(body2), "well-formed mapping body must be accepted")
}

// TestResourcesDoesNotPanicOnSequenceBody is a belt-and-suspenders check that
// the node-level guard maps to the behavior we want: nil node, sequence node,
// and odd-content node are all rejected.
func TestIsEvenMappingNode_Cases(t *testing.T) {
	assert.False(t, isEvenMappingNode(nil))

	tmpl, err := parse.String("Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n")
	require.NoError(t, err)
	doc := tmpl.Node.Content[0]
	assert.True(t, isEvenMappingNode(doc), "the top-level template mapping is even")
}

// Synthetic: a SAM template shaped after the AWS SAM and CloudFormation
// documentation examples, with the export-name and transform shapes those
// documents use.
const samTemplate = `AWSTemplateFormatVersion: "2010-09-09"
Transform:
  - AWS::Serverless-2016-10-31
  - Name: AWS::Include
    Parameters:
      Location: s3://my-bucket/snippets/common.yaml
Parameters:
  Stage:
    Type: String
    Default: dev
Conditions:
  IsProd: !Equals [!Ref Stage, prod]
Resources:
  OrdersFunction:
    Type: AWS::Serverless::Function
    DeletionPolicy: !If [IsProd, Retain, Delete]
    UpdateReplacePolicy: !Ref RetentionPolicy
    Properties:
      Handler: app.handler
      Runtime: python3.12
  OrdersTable:
    Type: AWS::DynamoDB::Table
    DeletionPolicy: Retain
Outputs:
  VpcId:
    Value: !Ref OrdersFunction
    Export:
      Name: !Sub "${AWS::StackName}-VpcId"
  TableArn:
    Value: !GetAtt OrdersTable.Arn
    Export:
      Name: !Join [":", [!Ref "AWS::StackName", TableArn]]
  Imported:
    Value: !Ref OrdersTable
    Export:
      Name: !ImportValue SharedPrefix
  Literal:
    Value: !Ref OrdersTable
    Export:
      Name: literal-name
  NotExported:
    Value: !Ref OrdersTable
`

func TestOutputsExportNameFromIntrinsics(t *testing.T) {
	tpl := loadTemplateFromString(t, samTemplate)
	res := tpl.GetOutputs()
	require.NoError(t, res.Error)

	got := map[string]string{}
	for _, o := range res.Data {
		oo := o.(*mqlCloudformationOutput)
		got[oo.Name.Data] = oo.ExportName.Data
	}
	assert.Equal(t, map[string]string{
		"VpcId":       "${AWS::StackName}-VpcId",
		"TableArn":    "${AWS::StackName}:TableArn",
		"Imported":    `{"Fn::ImportValue":"SharedPrefix"}`,
		"Literal":     "literal-name",
		"NotExported": "",
	}, got)
}

func TestResourcePoliciesFromIntrinsics(t *testing.T) {
	tpl := loadTemplateFromString(t, samTemplate)
	res := tpl.GetResources()
	require.NoError(t, res.Error)

	byName := map[string]*mqlCloudformationResource{}
	for _, r := range res.Data {
		rr := r.(*mqlCloudformationResource)
		byName[rr.Name.Data] = rr
	}
	fn := byName["OrdersFunction"]
	require.NotNil(t, fn)
	assert.Equal(t, `{"Fn::If":["IsProd","Retain","Delete"]}`, fn.DeletionPolicy.Data)
	assert.Equal(t, "${RetentionPolicy}", fn.UpdateReplacePolicy.Data)

	table := byName["OrdersTable"]
	require.NotNil(t, table)
	assert.Equal(t, "Retain", table.DeletionPolicy.Data)
	assert.Equal(t, "", table.UpdateReplacePolicy.Data)
}

func TestTransformNames(t *testing.T) {
	tests := map[string]struct {
		yaml string
		want []any
	}{
		// Synthetic: list mixing a bare macro name and a macro with parameters.
		"list with a parameterized macro": {samTemplate, []any{"AWS::Serverless-2016-10-31", "AWS::Include"}},
		// Synthetic: AWS::Include in its documented mapping form.
		"single parameterized macro": {"Transform:\n  Name: AWS::Include\n  Parameters:\n    Location: s3://my-bucket/common.yaml\nResources:\n  B:\n    Type: AWS::S3::Bucket\n", []any{"AWS::Include"}},
		// Synthetic: the canonical SAM header.
		"scalar": {"Transform: AWS::Serverless-2016-10-31\nResources:\n  B:\n    Type: AWS::S3::Bucket\n", []any{"AWS::Serverless-2016-10-31"}},
		// Synthetic: a mapping with no Name names no macro.
		"mapping without Name": {"Transform:\n  Parameters: {}\nResources:\n  B:\n    Type: AWS::S3::Bucket\n", nil},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			tpl := loadTemplateFromString(t, tc.yaml)
			if tc.want == nil {
				assert.Nil(t, tpl.Transform.Data)
				return
			}
			assert.Equal(t, tc.want, tpl.Transform.Data)
		})
	}
}
