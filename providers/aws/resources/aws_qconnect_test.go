// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	qctypes "github.com/aws/aws-sdk-go-v2/service/qconnect/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseQConnectRef(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want qconnectRef
	}{
		// Synthetic: a bare ID names the draft.
		{"bare id", "a1b2c3", qconnectRef{id: "a1b2c3"}},
		// Synthetic: "<id>:<version>" names a published version.
		{"qualified id", "a1b2c3:4", qconnectRef{id: "a1b2c3", version: 4, hasVersion: true}},
		// Synthetic: an ARN whose resource path ends in the ID.
		{"arn", "arn:aws:wisdom:us-east-1:123456789012:ai-agent/asst-1/a1b2c3", qconnectRef{id: "a1b2c3"}},
		// Synthetic: a version-qualified ARN.
		{"qualified arn", "arn:aws:wisdom:us-east-1:123456789012:ai-agent/asst-1/a1b2c3:2", qconnectRef{id: "a1b2c3", version: 2, hasVersion: true}},
		// Synthetic: a qualifier that is not a number names the draft.
		{"latest qualifier", "a1b2c3:$LATEST", qconnectRef{id: "a1b2c3"}},
		// Synthetic: empty input.
		{"empty", "", qconnectRef{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, parseQConnectRef(c.in))
		})
	}
}

func TestQConnectAgentConfiguration(t *testing.T) {
	// Synthetic: one agent turned off, one with Enabled omitted, one explicitly on.
	running, disabled := qconnectAgentConfiguration(map[string]qctypes.AIAgentConfigurationData{
		"SELF_SERVICE":          {AiAgentId: aws.String("ss-1:3")},
		"ANSWER_RECOMMENDATION": {AiAgentId: aws.String("ar-1"), Enabled: aws.Bool(false)},
		"MANUAL_SEARCH":         {AiAgentId: aws.String("ms-1"), Enabled: aws.Bool(true)},
	})
	assert.Equal(t, []string{"ms-1", "ss-1:3"}, running)
	assert.Equal(t, []string{"ANSWER_RECOMMENDATION"}, disabled)

	// Synthetic: no configuration.
	running, disabled = qconnectAgentConfiguration(nil)
	assert.Empty(t, running)
	assert.Empty(t, disabled)
}

func TestQConnectOrchestratorUseCases(t *testing.T) {
	// Synthetic: an entry without a use case is skipped.
	got := qconnectOrchestratorUseCases([]qctypes.OrchestratorConfigurationEntry{
		{OrchestratorUseCase: aws.String("Connect.SelfService"), AiAgentId: aws.String("o-1")},
		{AiAgentId: aws.String("o-2")},
	})
	assert.Equal(t, []string{"Connect.SelfService"}, got)
}

func TestQConnectAgentConfigurationSettings(t *testing.T) {
	t.Run("answer recommendation", func(t *testing.T) {
		// Synthetic: guardrail, three prompts, and one knowledge base association.
		s := qconnectAgentConfigurationSettings(&qctypes.AIAgentConfigurationMemberAnswerRecommendationAIAgentConfiguration{
			Value: qctypes.AnswerRecommendationAIAgentConfiguration{
				Locale:                             aws.String("en_US"),
				AnswerGenerationAIGuardrailId:      aws.String("g-1"),
				AnswerGenerationAIPromptId:         aws.String("p-answer"),
				IntentLabelingGenerationAIPromptId: aws.String("p-intent"),
				QueryReformulationAIPromptId:       aws.String("p-query"),
				AssociationConfigurations: []qctypes.AssociationConfiguration{
					{AssociationType: qctypes.AIAgentAssociationConfigurationTypeKnowledgeBase, AssociationId: aws.String("kb-1")},
					{AssociationId: aws.String("other")},
				},
			},
		})
		assert.Equal(t, "en_US", s.locale)
		assert.Equal(t, "g-1", s.guardrailId)
		assert.Equal(t, []string{"p-answer", "p-intent", "p-query"}, s.promptIds)
		assert.Equal(t, []string{"kb-1"}, s.knowledgeBaseAssociationIds)
	})

	t.Run("self service", func(t *testing.T) {
		// Synthetic: self-service carries no locale; an unset prompt is skipped.
		s := qconnectAgentConfigurationSettings(&qctypes.AIAgentConfigurationMemberSelfServiceAIAgentConfiguration{
			Value: qctypes.SelfServiceAIAgentConfiguration{
				SelfServiceAIGuardrailId:           aws.String("g-ss"),
				SelfServicePreProcessingAIPromptId: aws.String("p-pre"),
			},
		})
		assert.Equal(t, "", s.locale)
		assert.Equal(t, "g-ss", s.guardrailId)
		assert.Equal(t, []string{"p-pre"}, s.promptIds)
	})

	t.Run("orchestration", func(t *testing.T) {
		// Synthetic: orchestration agents name a Connect instance and tools.
		s := qconnectAgentConfigurationSettings(&qctypes.AIAgentConfigurationMemberOrchestrationAIAgentConfiguration{
			Value: qctypes.OrchestrationAIAgentConfiguration{
				ConnectInstanceArn:         aws.String("arn:aws:connect:us-east-1:123456789012:instance/abc"),
				OrchestrationAIGuardrailId: aws.String("g-o"),
				OrchestrationAIPromptId:    aws.String("p-o"),
				ToolConfigurations: []qctypes.ToolConfiguration{
					{ToolName: aws.String("lookup"), ToolType: qctypes.ToolTypeModelContextProtocol},
				},
			},
		})
		assert.Equal(t, "arn:aws:connect:us-east-1:123456789012:instance/abc", s.connectInstanceArn)
		assert.Equal(t, "g-o", s.guardrailId)
		assert.Equal(t, []string{"p-o"}, s.promptIds)
		require.Len(t, s.tools, 1)
		assert.Equal(t, "lookup", *s.tools[0].ToolName)
	})

	t.Run("email response has no guardrail", func(t *testing.T) {
		// Synthetic
		s := qconnectAgentConfigurationSettings(&qctypes.AIAgentConfigurationMemberEmailResponseAIAgentConfiguration{
			Value: qctypes.EmailResponseAIAgentConfiguration{
				EmailResponseAIPromptId:           aws.String("p-resp"),
				EmailQueryReformulationAIPromptId: aws.String("p-q"),
			},
		})
		assert.Equal(t, "", s.guardrailId)
		assert.Equal(t, []string{"p-resp", "p-q"}, s.promptIds)
	})

	t.Run("nil", func(t *testing.T) {
		// Synthetic
		s := qconnectAgentConfigurationSettings(nil)
		assert.Equal(t, qconnectAgentSettings{}, s)
	})
}

func TestQConnectKnowledgeBaseSource(t *testing.T) {
	t.Run("app integrations", func(t *testing.T) {
		// Synthetic
		s := qconnectKnowledgeBaseSource(&qctypes.SourceConfigurationMemberAppIntegrations{
			Value: qctypes.AppIntegrationsConfiguration{
				AppIntegrationArn: aws.String("arn:aws:app-integrations:us-east-1:123456789012:data-integration/x"),
				ObjectFields:      []string{"Id", "Title"},
			},
		})
		assert.Equal(t, "APP_INTEGRATIONS", s.sourceType)
		assert.Equal(t, "arn:aws:app-integrations:us-east-1:123456789012:data-integration/x", s.appIntegrationArn)
		assert.Equal(t, []string{"Id", "Title"}, s.objectFields)
		assert.Empty(t, s.seedUrls)
		assert.Nil(t, s.rateLimit)
	})

	t.Run("web crawler", func(t *testing.T) {
		// Synthetic
		s := qconnectKnowledgeBaseSource(&qctypes.SourceConfigurationMemberManagedSourceConfiguration{
			Value: &qctypes.ManagedSourceConfigurationMemberWebCrawlerConfiguration{
				Value: qctypes.WebCrawlerConfiguration{
					UrlConfiguration: &qctypes.UrlConfiguration{SeedUrls: []qctypes.SeedUrl{
						{Url: aws.String("https://docs.example.com")}, {Url: nil},
					}},
					Scope:            qctypes.WebScopeTypeHostOnly,
					InclusionFilters: []string{".*/help/.*"},
					ExclusionFilters: []string{".*/admin/.*"},
					CrawlerLimits:    &qctypes.WebCrawlerLimits{RateLimit: aws.Int32(50)},
				},
			},
		})
		assert.Equal(t, "WEB_CRAWLER", s.sourceType)
		assert.Equal(t, []string{"https://docs.example.com"}, s.seedUrls)
		assert.Equal(t, "HOST_ONLY", s.scope)
		assert.Equal(t, []string{".*/help/.*"}, s.inclusionFilters)
		assert.Equal(t, []string{".*/admin/.*"}, s.exclusionFilters)
		require.NotNil(t, s.rateLimit)
		assert.Equal(t, int32(50), *s.rateLimit)
		assert.Equal(t, "", s.appIntegrationArn)
	})

	t.Run("uploaded content", func(t *testing.T) {
		// Synthetic: a CUSTOM knowledge base has no source configuration.
		s := qconnectKnowledgeBaseSource(nil)
		assert.Equal(t, "", s.sourceType)
		assert.NotNil(t, s.seedUrls)
		assert.Empty(t, s.seedUrls)
	})
}

func TestQConnectVectorIngestion(t *testing.T) {
	// Synthetic
	got := qconnectVectorIngestion(&qctypes.VectorIngestionConfiguration{
		ChunkingConfiguration: &qctypes.ChunkingConfiguration{ChunkingStrategy: qctypes.ChunkingStrategySemantic},
		ParsingConfiguration: &qctypes.ParsingConfiguration{
			ParsingStrategy: qctypes.ParsingStrategyBedrockFoundationModel,
			BedrockFoundationModelConfiguration: &qctypes.BedrockFoundationModelConfigurationForParsing{
				ModelArn: aws.String("arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-haiku-20240307-v1:0"),
			},
		},
	})
	assert.Equal(t, "SEMANTIC", got.chunkingStrategy)
	assert.Equal(t, "BEDROCK_FOUNDATION_MODEL", got.parsingStrategy)
	assert.Equal(t, "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-haiku-20240307-v1:0", got.parsingModelArn)

	// Synthetic: no vector ingestion configured.
	assert.Equal(t, qconnectIngestion{}, qconnectVectorIngestion(nil))
}

func TestQConnectWhatsAppSource(t *testing.T) {
	// Synthetic
	got := qconnectWhatsAppSource(&qctypes.MessageTemplateSourceConfigurationMemberWhatsApp{
		Value: qctypes.WhatsAppMessageTemplateSourceConfiguration{
			BusinessAccountId: aws.String("waba-1"),
			TemplateId:        aws.String("tmpl-1"),
		},
	})
	assert.Equal(t, qconnectWhatsApp{businessAccountId: "waba-1", templateId: "tmpl-1"}, got)
	// Synthetic: an email template has no source configuration.
	assert.Equal(t, qconnectWhatsApp{}, qconnectWhatsAppSource(nil))
}

func TestQConnectIsFoundationModel(t *testing.T) {
	cases := map[string]bool{
		// Synthetic: foundation model IDs and ARNs.
		"anthropic.claude-3-haiku-20240307-v1:0":                                             true,
		"arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-haiku-20240307-v1:0": true,
		// Synthetic: cross-region inference profiles are not foundation models.
		"us.anthropic.claude-3-7-sonnet-20250219-v1:0":                                              false,
		"global.anthropic.claude-sonnet-4-20250514-v1:0":                                            false,
		"arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-haiku-v1:0": false,
		"arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/abc":                  false,
		"":            false,
		"not-a-model": false,
	}
	for in, want := range cases {
		assert.Equal(t, want, qconnectIsFoundationModel(in), in)
	}
}

func TestQConnectGuardrailDecoders(t *testing.T) {
	// Synthetic: a guardrail with every policy configured.
	in, out := qconnectContentFilterStrengths(&qctypes.AIGuardrailContentPolicyConfig{
		FiltersConfig: []qctypes.GuardrailContentFilterConfig{
			{Type: qctypes.GuardrailContentFilterTypePromptAttack, InputStrength: qctypes.GuardrailFilterStrengthHigh, OutputStrength: qctypes.GuardrailFilterStrengthNone},
			{Type: qctypes.GuardrailContentFilterTypeHate, InputStrength: qctypes.GuardrailFilterStrengthLow, OutputStrength: qctypes.GuardrailFilterStrengthMedium},
		},
	})
	assert.Equal(t, map[string]any{"PROMPT_ATTACK": "HIGH", "HATE": "LOW"}, in)
	assert.Equal(t, map[string]any{"PROMPT_ATTACK": "NONE", "HATE": "MEDIUM"}, out)

	assert.Equal(t, []string{"Investment advice"}, qconnectDeniedTopics(&qctypes.AIGuardrailTopicPolicyConfig{
		TopicsConfig: []qctypes.GuardrailTopicConfig{{Name: aws.String("Investment advice")}, {Name: nil}},
	}))

	words, managed := qconnectWordPolicy(&qctypes.AIGuardrailWordPolicyConfig{
		WordsConfig:            []qctypes.GuardrailWordConfig{{Text: aws.String("competitor")}},
		ManagedWordListsConfig: []qctypes.GuardrailManagedWordsConfig{{Type: qctypes.GuardrailManagedWordsTypeProfanity}},
	})
	assert.Equal(t, []string{"competitor"}, words)
	assert.Equal(t, []string{"PROFANITY"}, managed)

	pii, regexes := qconnectSensitiveInformationActions(&qctypes.AIGuardrailSensitiveInformationPolicyConfig{
		PiiEntitiesConfig: []qctypes.GuardrailPiiEntityConfig{
			{Type: qctypes.GuardrailPiiEntityTypeEmail, Action: qctypes.GuardrailSensitiveInformationActionAnonymize},
		},
		RegexesConfig: []qctypes.GuardrailRegexConfig{
			{Name: aws.String("account-number"), Action: qctypes.GuardrailSensitiveInformationActionBlock, Pattern: aws.String(`\d{10}`)},
		},
	})
	assert.Equal(t, map[string]any{"EMAIL": "ANONYMIZE"}, pii)
	assert.Equal(t, map[string]any{"account-number": "BLOCK"}, regexes)

	assert.Equal(t, map[string]any{"GROUNDING": 0.75}, qconnectGroundingThresholds(&qctypes.AIGuardrailContextualGroundingPolicyConfig{
		FiltersConfig: []qctypes.GuardrailContextualGroundingFilterConfig{
			{Type: qctypes.GuardrailContextualGroundingFilterTypeGrounding, Threshold: 0.75},
		},
	}))
}

func TestQConnectGuardrailDecodersAbsent(t *testing.T) {
	// Synthetic: a guardrail with no policies reads as empty, not null.
	in, out := qconnectContentFilterStrengths(nil)
	assert.NotNil(t, in)
	assert.Empty(t, in)
	assert.Empty(t, out)
	assert.Empty(t, qconnectDeniedTopics(nil))
	words, managed := qconnectWordPolicy(nil)
	assert.Empty(t, words)
	assert.Empty(t, managed)
	pii, regexes := qconnectSensitiveInformationActions(nil)
	assert.Empty(t, pii)
	assert.Empty(t, regexes)
	assert.Empty(t, qconnectGroundingThresholds(nil))
}

func TestQConnectAssociationTargets(t *testing.T) {
	// Synthetic
	got := qconnectAssociationTargets(&qctypes.AssistantAssociationOutputDataMemberKnowledgeBaseAssociation{
		Value: qctypes.KnowledgeBaseAssociationData{KnowledgeBaseId: aws.String("kb-1"), KnowledgeBaseArn: aws.String("arn:kb-1")},
	})
	assert.Equal(t, qconnectAssociationData{knowledgeBaseId: "kb-1", knowledgeBaseArn: "arn:kb-1"}, got)

	// Synthetic
	got = qconnectAssociationTargets(&qctypes.AssistantAssociationOutputDataMemberExternalBedrockKnowledgeBaseConfig{
		Value: qctypes.ExternalBedrockKnowledgeBaseConfig{
			BedrockKnowledgeBaseArn: aws.String("arn:aws:bedrock:us-east-1:123456789012:knowledge-base/ABC"),
			AccessRoleArn:           aws.String("arn:aws:iam::123456789012:role/qconnect"),
		},
	})
	assert.Equal(t, qconnectAssociationData{
		bedrockKnowledgeBase: "arn:aws:bedrock:us-east-1:123456789012:knowledge-base/ABC",
		accessRoleArn:        "arn:aws:iam::123456789012:role/qconnect",
	}, got)

	assert.Equal(t, qconnectAssociationData{}, qconnectAssociationTargets(nil))
}

func TestQConnectKmsKeys(t *testing.T) {
	// Synthetic
	sse := &qctypes.ServerSideEncryptionConfiguration{
		KmsKeyId:       aws.String("arn:aws:kms:us-east-1:123456789012:key/k1"),
		ReplicaKmsKeys: []qctypes.ReplicaKmsKey{{Arn: aws.String("arn:aws:kms:us-west-2:123456789012:key/k2")}, {Arn: aws.String("")}},
	}
	assert.Equal(t, "arn:aws:kms:us-east-1:123456789012:key/k1", qconnectKmsKeyId(sse))
	assert.Equal(t, []string{"arn:aws:kms:us-west-2:123456789012:key/k2"}, qconnectReplicaKeyArns(sse))
	// Synthetic: AWS owned key.
	assert.Equal(t, "", qconnectKmsKeyId(nil))
	assert.Empty(t, qconnectReplicaKeyArns(&qctypes.ServerSideEncryptionConfiguration{}))
}

func TestQConnectIds(t *testing.T) {
	v := int64(3)
	// Synthetic: drafts and versions share an ARN, so the cache ID must differ.
	assert.Equal(t, "arn:a", qconnectVersionedId("arn:a", nil))
	assert.Equal(t, "arn:a/version/3", qconnectVersionedId("arn:a", &v))
	assert.Equal(t, "g-1", qconnectQualifiedId("g-1", 0, false))
	assert.Equal(t, "g-1:3", qconnectQualifiedId("g-1", 3, true))
}

type fakeQConnectVersioned struct {
	id        string
	version   int64
	isVersion bool
	versions  []any
	err       error
}

func (f *fakeQConnectVersioned) qconnectKey() (string, int64, bool) {
	return f.id, f.version, f.isVersion
}

func (f *fakeQConnectVersioned) qconnectVersions() ([]any, error) {
	return f.versions, f.err
}

func TestQConnectResolve(t *testing.T) {
	// Synthetic: one draft with two published versions, and an unrelated draft.
	v1 := &fakeQConnectVersioned{id: "a", version: 1, isVersion: true}
	v2 := &fakeQConnectVersioned{id: "a", version: 2, isVersion: true}
	draft := &fakeQConnectVersioned{id: "a", versions: []any{v1, v2}}
	other := &fakeQConnectVersioned{id: "b"}
	list := []any{other, draft}

	got, err := qconnectResolve(list, qconnectRef{id: "a"})
	require.NoError(t, err)
	assert.Same(t, draft, got)

	got, err = qconnectResolve(list, qconnectRef{id: "a", version: 2, hasVersion: true})
	require.NoError(t, err)
	assert.Same(t, v2, got)

	got, err = qconnectResolve(list, qconnectRef{id: "a", version: 9, hasVersion: true})
	require.NoError(t, err)
	assert.Nil(t, got)

	got, err = qconnectResolve(list, qconnectRef{id: "missing"})
	require.NoError(t, err)
	assert.Nil(t, got)

	failing := &fakeQConnectVersioned{id: "c", err: errors.New("denied")}
	_, err = qconnectResolve([]any{failing}, qconnectRef{id: "c", version: 1, hasVersion: true})
	assert.Error(t, err)
}
