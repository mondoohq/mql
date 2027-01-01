// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	bedrockagenttypes "github.com/aws/aws-sdk-go-v2/service/bedrockagent/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBedrockFlowNodes(t *testing.T) {
	guardrail := func(id string) *bedrockagenttypes.GuardrailConfiguration {
		return &bedrockagenttypes.GuardrailConfiguration{GuardrailIdentifier: aws.String(id), GuardrailVersion: aws.String("1")}
	}
	prompt := func(name string, g *bedrockagenttypes.GuardrailConfiguration) bedrockagenttypes.FlowNode {
		return bedrockagenttypes.FlowNode{Name: aws.String(name), Type: bedrockagenttypes.FlowNodeTypePrompt,
			Configuration: &bedrockagenttypes.FlowNodeConfigurationMemberPrompt{Value: bedrockagenttypes.PromptFlowNodeConfiguration{GuardrailConfiguration: g}}}
	}
	// Measured: a flow in eu-west-3, 2026-12-29, with a guarded prompt and a loop
	// that holds a prompt without a guardrail.
	// Synthetic: the knowledge base after the loop.
	nodes := bedrockFlowNodes(&bedrockagenttypes.FlowDefinition{Nodes: []bedrockagenttypes.FlowNode{
		prompt("Ask", guardrail("outer")),
		{
			Name: aws.String("Repeat"), Type: bedrockagenttypes.FlowNodeTypeLoop,
			Configuration: &bedrockagenttypes.FlowNodeConfigurationMemberLoop{Value: bedrockagenttypes.LoopFlowNodeConfiguration{
				Definition: &bedrockagenttypes.FlowDefinition{Nodes: []bedrockagenttypes.FlowNode{prompt("Inner", nil)}},
			}},
		},
		{
			Name: aws.String("Search"), Type: bedrockagenttypes.FlowNodeTypeKnowledgeBase,
			Configuration: &bedrockagenttypes.FlowNodeConfigurationMemberKnowledgeBase{
				Value: bedrockagenttypes.KnowledgeBaseFlowNodeConfiguration{GuardrailConfiguration: guardrail("kb")},
			},
		},
	}}, "")

	require.Len(t, nodes, 4)
	names := []string{}
	for _, n := range nodes {
		names = append(names, aws.ToString(n.node.Name))
	}
	assert.Equal(t, []string{"Ask", "Repeat", "Inner", "Search"}, names)
	assert.Equal(t, "outer", aws.ToString(nodes[0].guardrail.GuardrailIdentifier))
	assert.Nil(t, nodes[1].guardrail)
	assert.Nil(t, nodes[2].guardrail)
	assert.Equal(t, "Repeat", nodes[2].loopName)
	assert.Equal(t, "kb", aws.ToString(nodes[3].guardrail.GuardrailIdentifier))
	assert.Empty(t, nodes[3].loopName)
	assert.Nil(t, nodes[3].modelId, "a knowledge base without a model only retrieves")

	assert.Empty(t, bedrockFlowNodes(nil, ""))
}

func TestBedrockFlowNodeModels(t *testing.T) {
	// Synthetic: a knowledge base that generates a response, an inline prompt,
	// and a prompt from Prompt management; no target showed this.
	nodes := bedrockFlowNodes(&bedrockagenttypes.FlowDefinition{Nodes: []bedrockagenttypes.FlowNode{
		{Configuration: &bedrockagenttypes.FlowNodeConfigurationMemberKnowledgeBase{
			Value: bedrockagenttypes.KnowledgeBaseFlowNodeConfiguration{ModelId: aws.String("kb-model")},
		}},
		{Configuration: &bedrockagenttypes.FlowNodeConfigurationMemberPrompt{Value: bedrockagenttypes.PromptFlowNodeConfiguration{
			SourceConfiguration: &bedrockagenttypes.PromptFlowNodeSourceConfigurationMemberInline{
				Value: bedrockagenttypes.PromptFlowNodeInlineConfiguration{ModelId: aws.String("prompt-model")},
			},
		}}},
		{Configuration: &bedrockagenttypes.FlowNodeConfigurationMemberPrompt{Value: bedrockagenttypes.PromptFlowNodeConfiguration{
			SourceConfiguration: &bedrockagenttypes.PromptFlowNodeSourceConfigurationMemberResource{},
		}}},
	}}, "")
	require.Len(t, nodes, 3)
	assert.Equal(t, "kb-model", aws.ToString(nodes[0].modelId))
	assert.Equal(t, "prompt-model", aws.ToString(nodes[1].modelId))
	assert.Nil(t, nodes[2].modelId)
}
