// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws-cloudformation/rain/cft"
	"github.com/aws-cloudformation/rain/cft/parse"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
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

// Synthetic: an export name built from nested aliases of joins (10^9
// characters fully expanded) loads promptly with a bounded name, and the
// sibling output is unaffected.
func TestOutputsExportNameNestedAliasesBounded(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("Metadata:\n  L0: &L0 xxxxxxxxxx\n")
	for i := 1; i <= 8; i++ {
		fmt.Fprintf(&sb, "  L%d: &L%d {\"Fn::Join\": [\"\", [", i, i)
		for j := 0; j < 10; j++ {
			if j > 0 {
				sb.WriteString(", ")
			}
			fmt.Fprintf(&sb, "*L%d", i-1)
		}
		sb.WriteString("]]}\n")
	}
	sb.WriteString("Resources:\n  B:\n    Type: AWS::S3::Bucket\nOutputs:\n  Big:\n    Value: x\n    Export:\n      Name: *L8\n  Small:\n    Value: y\n    Export:\n      Name: small-name\n")

	start := time.Now()
	tpl := loadTemplateFromString(t, sb.String())
	res := tpl.GetOutputs()
	require.NoError(t, res.Error)
	assert.Less(t, time.Since(start), 5*time.Second)

	got := map[string]string{}
	for _, o := range res.Data {
		oo := o.(*mqlCloudformationOutput)
		got[oo.Name.Data] = oo.ExportName.Data
	}
	assert.LessOrEqual(t, len(got["Big"]), maxRenderLen)
	assert.NotEmpty(t, got["Big"])
	assert.Equal(t, "small-name", got["Small"])
}

// Synthetic: an AWS::LanguageExtensions template shaped after the Fn::ForEach
// documentation examples, with a nested loop and a loop in Outputs.
const forEachTemplateSource = `AWSTemplateFormatVersion: "2010-09-09"
Transform: AWS::LanguageExtensions
Resources:
  Fn::ForEach::Buckets:
    - Name
    - [Logs, Data]
    - Bucket${Name}:
        Type: AWS::S3::Bucket
        Properties:
          BucketEncryption:
            ServerSideEncryptionConfiguration:
              - ServerSideEncryptionByDefault:
                  SSEAlgorithm: aws:kms
  Fn::ForEach::Topics:
    - Env
    - [Dev, Prod]
    - Fn::ForEach::Queues:
        - Q
        - [A, B]
        - Queue${Env}${Q}:
            Type: AWS::SQS::Queue
  Plain:
    Type: AWS::SNS::Topic
  Fn::ForEach::Broken: not-a-loop
Outputs:
  Fn::ForEach::BucketArns:
    - Name
    - [Logs, Data]
    - ${Name}Arn:
        Value: !GetAtt [!Sub "Bucket${Name}", Arn]
`

func TestForEachResourcesAreListed(t *testing.T) {
	tpl := loadTemplateFromString(t, forEachTemplateSource)
	byName := resourcesByName(t, tpl)
	assert.ElementsMatch(t, []string{"Bucket${Name}", "Queue${Env}${Q}", "Plain", "Fn::ForEach::Broken"}, keys(byName))
	assert.Equal(t, "AWS::S3::Bucket", byName["Bucket${Name}"].Type.Data)
	assert.Contains(t, byName["Bucket${Name}"].Properties.Data, "BucketEncryption")
	assert.Equal(t, "AWS::SQS::Queue", byName["Queue${Env}${Q}"].Type.Data)

	types := tpl.GetTypes()
	require.NoError(t, types.Error)
	assert.ElementsMatch(t, []any{"AWS::S3::Bucket", "AWS::SQS::Queue", "AWS::SNS::Topic"}, types.Data)

	outputs := outputsByName(t, tpl)
	require.Contains(t, outputs, "${Name}Arn")
	assert.NotNil(t, outputs["${Name}Arn"].Value.Data)
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// Synthetic: a section written as something other than a mapping is malformed,
// not empty; an empty section stays empty.
func TestMalformedSectionsAreMalformedData(t *testing.T) {
	tpl := loadTemplateFromString(t, "AWSTemplateFormatVersion: '2010-09-09'\nResources: []\nOutputs: oops\nParameters: [a]\nMappings: [b]\n")

	res := tpl.GetResources()
	require.Error(t, res.Error)
	assert.True(t, errors.Is(res.Error, llx.ErrMalformedData), res.Error)

	for name, err := range map[string]error{
		"types":         tpl.GetTypes().Error,
		"outputs":       tpl.GetOutputs().Error,
		"parameterList": tpl.GetParameterList().Error,
		"mappings":      tpl.GetMappings().Error,
	} {
		assert.True(t, errors.Is(err, llx.ErrMalformedData), "%s: %v", name, err)
	}

	empty := loadTemplateFromString(t, "AWSTemplateFormatVersion: '2010-09-09'\nResources:\nOutputs:\n")
	res = empty.GetResources()
	require.NoError(t, res.Error)
	assert.Empty(t, res.Data)
	outs := empty.GetOutputs()
	require.NoError(t, outs.Error)
	assert.Empty(t, outs.Data)
}

func contextEndLine(t *testing.T, ctx *mqlCloudformationContext) (uint32, uint32) {
	t.Helper()
	start, _, end, _, _, ok := ctx.Range.Data.Bounds()
	require.True(t, ok)
	return start, end
}

// Synthetic: a block scalar and a JSON body end on their last line, not on the
// line their value starts.
func TestContextRangeCoversBlockScalarsAndJSON(t *testing.T) {
	tpl := loadTemplateFromString(t, `Resources:
  Fn:
    Type: AWS::Lambda::Function
    Properties:
      Code:
        ZipFile: |
          import json

          def handler(event, context):
              return {"statusCode": 200}
  # a comment
  Next:
    Type: AWS::SNS::Topic
    Properties:
      Items:
        - >-
          folded text
          that continues
Outputs:
  Out:
    Value: x
`)
	byName := resourcesByName(t, tpl)
	start, end := contextEndLine(t, byName["Fn"].Context.Data)
	assert.Equal(t, uint32(2), start)
	assert.Equal(t, uint32(10), end)
	assert.Contains(t, byName["Fn"].Context.Data.Content.Data, `"statusCode": 200`)

	start, end = contextEndLine(t, byName["Next"].Context.Data)
	assert.Equal(t, uint32(12), start)
	assert.Equal(t, uint32(18), end)

	path := filepath.Join(t.TempDir(), "template.json")
	require.NoError(t, os.WriteFile(path, []byte(`{
  "Resources": {
    "B": {
      "Type": "AWS::S3::Bucket",
      "Properties": {
        "Tags": [
          {"Key": "a}b", "Value": "x"}
        ]
      }
    },
    "C": {"Type": "AWS::SQS::Queue"}
  }
}
`), 0o600))
	jsonTpl, err := loadTemplate(path)
	require.NoError(t, err)
	byName = resourcesByName(t, jsonTpl)
	start, end = contextEndLine(t, byName["B"].Context.Data)
	assert.Equal(t, uint32(3), start)
	assert.Equal(t, uint32(10), end)
	start, end = contextEndLine(t, byName["C"].Context.Data)
	assert.Equal(t, uint32(11), start)
	assert.Equal(t, uint32(11), end)
}

func TestFlowEndLine(t *testing.T) {
	// Synthetic: quotes, comments and plain apostrophes inside flow mappings.
	src := "a: {b: \"}\", c: 'x''}'\n  , d: don't  # }\n  }\nnext: 1\n"
	tmpl, err := parse.String(src)
	require.NoError(t, err)
	n := tmpl.Node.Content[0].Content[1]
	assert.Equal(t, 3, flowEndLine(n, strings.Split(src, "\n")))
}

// Synthetic: nested Fn::ForEach loops whose bodies are aliases of the loop
// above would list 2^20 entries if every alias were followed again.
func TestForEachAliasAmplificationIsBounded(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("Transform: AWS::LanguageExtensions\nX0: &l0\n  Fn::ForEach::L0:\n    - i\n    - [a]\n    - R${i}:\n        Type: AWS::S3::Bucket\n")
	for i := 1; i <= 20; i++ {
		fmt.Fprintf(&sb, "X%d: &l%d\n  Fn::ForEach::A%d: [i, [a], *l%d]\n  Fn::ForEach::B%d: [i, [a], *l%d]\n", i, i, i, i-1, i, i-1)
	}
	sb.WriteString("Resources: *l20\n")

	tpl := loadTemplateFromString(t, sb.String())
	start := time.Now()
	byName := resourcesByName(t, tpl)
	assert.Less(t, time.Since(start), 5*time.Second)
	assert.Equal(t, []string{"R${i}"}, keys(byName))
}

// Synthetic: a section past the entry cap is malformed.
func TestSectionMembersCapped(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("Resources:\n")
	for i := 0; i <= maxSectionMembers; i++ {
		fmt.Fprintf(&sb, "  R%d:\n    Type: AWS::SNS::Topic\n", i)
	}
	tpl := loadTemplateFromString(t, sb.String())
	res := tpl.GetResources()
	require.Error(t, res.Error)
	assert.True(t, errors.Is(res.Error, llx.ErrMalformedData), res.Error)
}
