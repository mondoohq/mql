// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"github.com/aws/aws-sdk-go-v2/aws"
	bedrockagenttypes "github.com/aws/aws-sdk-go-v2/service/bedrockagent/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// bedrockFlowNode is a node of a flow definition with the loop that contains it.
type bedrockFlowNode struct {
	loopName  string
	node      bedrockagenttypes.FlowNode
	guardrail *bedrockagenttypes.GuardrailConfiguration
	modelId   *string
}

// bedrockFlowNodes lists the nodes of a flow definition. A loop node holds a
// definition of its own, whose nodes follow the loop. AWS refuses a name that
// occurs twice in a flow, inside a loop or outside of it.
func bedrockFlowNodes(def *bedrockagenttypes.FlowDefinition, loopName string) []bedrockFlowNode {
	if def == nil {
		return nil
	}
	res := []bedrockFlowNode{}
	for _, node := range def.Nodes {
		entry := bedrockFlowNode{loopName: loopName, node: node}
		var nested []bedrockFlowNode
		switch cfg := node.Configuration.(type) {
		case *bedrockagenttypes.FlowNodeConfigurationMemberPrompt:
			entry.guardrail = cfg.Value.GuardrailConfiguration
			if inline, ok := cfg.Value.SourceConfiguration.(*bedrockagenttypes.PromptFlowNodeSourceConfigurationMemberInline); ok {
				entry.modelId = inline.Value.ModelId
			}
		case *bedrockagenttypes.FlowNodeConfigurationMemberKnowledgeBase:
			entry.guardrail = cfg.Value.GuardrailConfiguration
			// Without a model the node returns the retrieved results as they are.
			entry.modelId = cfg.Value.ModelId
		case *bedrockagenttypes.FlowNodeConfigurationMemberLoop:
			nested = bedrockFlowNodes(cfg.Value.Definition, aws.ToString(node.Name))
		}
		res = append(res, entry)
		res = append(res, nested...)
	}
	return res
}

type mqlAwsBedrockFlowNodeInternal struct {
	cacheRegion    string
	cacheGuardrail string
}

func (a *mqlAwsBedrockFlow) nodes() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return readError(err, "bedrock:GetFlow", &a.Nodes)
	}
	res := []any{}
	if detail == nil {
		return res, nil
	}
	for _, n := range bedrockFlowNodes(detail.Definition, "") {
		guardrail := bedrockagenttypes.GuardrailConfiguration{}
		if n.guardrail != nil {
			guardrail = *n.guardrail
		}
		obj, err := CreateResource(a.MqlRuntime, ResourceAwsBedrockFlowNode, map[string]*llx.RawData{
			"__id":             llx.StringData(a.Arn.Data + "/nodes/" + aws.ToString(n.node.Name)),
			"name":             llx.StringDataPtr(n.node.Name),
			"type":             llx.StringData(string(n.node.Type)),
			"loopName":         llx.StringData(n.loopName),
			"guardrailVersion": llx.StringData(aws.ToString(guardrail.GuardrailVersion)),
			"modelId":          llx.StringDataPtr(nonEmptyEnum(aws.ToString(n.modelId))),
		})
		if err != nil {
			return nil, err
		}
		mqlNode := obj.(*mqlAwsBedrockFlowNode)
		mqlNode.cacheRegion = a.cacheRegion
		mqlNode.cacheGuardrail = aws.ToString(guardrail.GuardrailIdentifier)
		res = append(res, mqlNode)
	}
	return res, nil
}

func (a *mqlAwsBedrockFlowNode) guardrail() (*mqlAwsBedrockGuardrail, error) {
	if a.cacheGuardrail == "" {
		a.Guardrail.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return bedrockGuardrailByIdentifier(a.MqlRuntime, a.cacheGuardrail, a.cacheRegion)
}
