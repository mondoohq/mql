// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	bdatypes "github.com/aws/aws-sdk-go-v2/service/bedrockdataautomation/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestBdaEnabled(t *testing.T) {
	// Synthetic: the API's two states and the unset case.
	assert.Nil(t, bdaEnabled(""), "unset state must read null, not false")
	require.NotNil(t, bdaEnabled(bdatypes.StateEnabled))
	assert.True(t, *bdaEnabled(bdatypes.StateEnabled))
	require.NotNil(t, bdaEnabled(bdatypes.StateDisabled))
	assert.False(t, *bdaEnabled(bdatypes.StateDisabled))
}

func TestRefusedAsForbidden(t *testing.T) {
	// Synthetic: an IAM refusal and a transport failure.
	denied := macieHTTPError(403, "AccessDeniedException: not authorized")
	err := refusedAsForbidden(denied, "bedrock:GetBlueprint")
	assert.True(t, errors.Is(err, llx.ErrForbidden))

	transport := errors.New("dial tcp: connection refused")
	assert.Same(t, transport, refusedAsForbidden(transport, "bedrock:GetBlueprint"))
}

func TestBdaKeysSeparateRevisions(t *testing.T) {
	// Synthetic: one blueprint ARN in two stages, and one project in two stages.
	arn := "arn:aws:bedrock:us-east-1:123456789012:blueprint/abc"
	assert.NotEqual(t, bdaBlueprintKey(arn, "DEVELOPMENT", ""), bdaBlueprintKey(arn, "LIVE", ""))
	assert.NotEqual(t, bdaBlueprintKey(arn, "LIVE", "1"), bdaBlueprintKey(arn, "LIVE", "2"))
	p := "arn:aws:bedrock:us-east-1:123456789012:data-automation-project/p"
	assert.NotEqual(t, bdaProjectKey(p, "DEVELOPMENT"), bdaProjectKey(p, "LIVE"))
}

func TestBdaModalityRouting(t *testing.T) {
	// Synthetic: no routing, and a partial routing.
	assert.Empty(t, bdaModalityRouting(nil))
	got := bdaModalityRouting(&bdatypes.ModalityRoutingConfiguration{
		Png: bdatypes.DesiredModalityDocument,
		Mov: bdatypes.DesiredModalityAudio,
	})
	assert.Equal(t, map[string]any{"png": "DOCUMENT", "mov": "AUDIO"}, got)
}

func TestBdaModalityConfigurations(t *testing.T) {
	t.Run("nothing configured", func(t *testing.T) {
		// Synthetic: a project with neither standard output nor overrides.
		assert.Empty(t, bdaModalityConfigurations(nil, nil))
	})

	t.Run("audio standard output and overrides", func(t *testing.T) {
		// Synthetic: every audio setting the API carries.
		std := &bdatypes.StandardOutputConfiguration{
			Audio: &bdatypes.AudioStandardOutputConfiguration{
				Extraction: &bdatypes.AudioStandardExtraction{
					Category: &bdatypes.AudioExtractionCategory{
						State: bdatypes.StateEnabled,
						Types: []bdatypes.AudioExtractionCategoryType{"TRANSCRIPT", "AUDIO_CONTENT_MODERATION"},
						TypeConfiguration: &bdatypes.AudioExtractionCategoryTypeConfiguration{
							Transcript: &bdatypes.TranscriptConfiguration{
								SpeakerLabeling: &bdatypes.SpeakerLabelingConfiguration{State: bdatypes.StateEnabled},
								ChannelLabeling: &bdatypes.ChannelLabelingConfiguration{State: bdatypes.StateDisabled},
							},
						},
					},
				},
				GenerativeField: &bdatypes.AudioStandardGenerativeField{
					State: bdatypes.StateDisabled,
					Types: []bdatypes.AudioStandardGenerativeFieldType{"AUDIO_SUMMARY"},
				},
			},
		}
		ov := &bdatypes.OverrideConfiguration{
			Audio: &bdatypes.AudioOverrideConfiguration{
				ModalityProcessing: &bdatypes.ModalityProcessingConfiguration{State: bdatypes.StateEnabled},
				SensitiveDataConfiguration: &bdatypes.SensitiveDataConfiguration{
					DetectionMode:  "DETECTION_AND_REDACTION",
					DetectionScope: []bdatypes.SensitiveDataDetectionScopeType{"STANDARD"},
					PiiEntitiesConfiguration: &bdatypes.PIIEntitiesConfiguration{
						PiiEntityTypes:    []bdatypes.PIIEntityType{"EMAIL", "PHONE"},
						RedactionMaskMode: "ENTITY_TYPE",
					},
				},
				LanguageConfiguration: &bdatypes.AudioLanguageConfiguration{
					InputLanguages:            []bdatypes.Language{"EN", "DE"},
					IdentifyMultipleLanguages: aws.Bool(true),
					GenerativeOutputLanguage:  "EN",
				},
			},
		}
		got := bdaModalityConfigurations(std, ov)
		require.Len(t, got, 1)
		m := got[0]
		assert.Equal(t, "AUDIO", m.modality)
		assert.True(t, *m.processingEnabled)
		assert.True(t, *m.extractionCategoryEnabled)
		assert.Equal(t, []string{"TRANSCRIPT", "AUDIO_CONTENT_MODERATION"}, m.extractionCategoryTypes)
		assert.True(t, *m.speakerLabelingEnabled)
		assert.False(t, *m.channelLabelingEnabled)
		assert.False(t, *m.generativeFieldEnabled)
		assert.Equal(t, []string{"AUDIO_SUMMARY"}, m.generativeFieldTypes)
		assert.Equal(t, "DETECTION_AND_REDACTION", *m.sensitiveDataDetectionMode)
		assert.Equal(t, []string{"STANDARD"}, m.sensitiveDataDetectionScope)
		assert.Equal(t, []string{"EMAIL", "PHONE"}, m.piiEntityTypes)
		assert.Equal(t, "ENTITY_TYPE", *m.piiRedactionMaskMode)
		assert.Equal(t, []string{"EN", "DE"}, m.inputLanguages)
		assert.True(t, *m.identifyMultipleLanguages)
		assert.Equal(t, "EN", *m.generativeOutputLanguage)
		// Document-only settings do not apply to audio.
		assert.Nil(t, m.splitterEnabled)
		assert.Nil(t, m.outputTextFormatTypes)
		assert.Nil(t, m.boundingBoxEnabled)
	})

	t.Run("document standard output, override only for video", func(t *testing.T) {
		// Synthetic: document standard output without overrides, and a video
		// override without standard output.
		std := &bdatypes.StandardOutputConfiguration{
			Document: &bdatypes.DocumentStandardOutputConfiguration{
				Extraction: &bdatypes.DocumentStandardExtraction{
					BoundingBox: &bdatypes.DocumentBoundingBox{State: bdatypes.StateEnabled},
					Granularity: &bdatypes.DocumentExtractionGranularity{Types: []bdatypes.DocumentExtractionGranularityType{"PAGE", "WORD"}},
				},
				GenerativeField: &bdatypes.DocumentStandardGenerativeField{State: bdatypes.StateEnabled},
				OutputFormat: &bdatypes.DocumentOutputFormat{
					TextFormat:           &bdatypes.DocumentOutputTextFormat{Types: []bdatypes.DocumentOutputTextFormatType{"MARKDOWN"}},
					AdditionalFileFormat: &bdatypes.DocumentOutputAdditionalFileFormat{State: bdatypes.StateDisabled},
				},
			},
		}
		ov := &bdatypes.OverrideConfiguration{
			Video: &bdatypes.VideoOverrideConfiguration{
				ModalityProcessing: &bdatypes.ModalityProcessingConfiguration{State: bdatypes.StateDisabled},
			},
		}
		got := bdaModalityConfigurations(std, ov)
		require.Len(t, got, 2)
		doc, video := got[0], got[1]
		assert.Equal(t, "DOCUMENT", doc.modality)
		assert.True(t, *doc.boundingBoxEnabled)
		assert.Equal(t, []string{"PAGE", "WORD"}, doc.extractionGranularityTypes)
		assert.True(t, *doc.generativeFieldEnabled)
		assert.Equal(t, []string{"MARKDOWN"}, doc.outputTextFormatTypes)
		assert.False(t, *doc.additionalFileFormatEnabled)
		assert.Nil(t, doc.processingEnabled, "no override means processing is not stated")
		assert.Nil(t, doc.sensitiveDataDetectionMode, "no sensitive data configuration reads null")

		assert.Equal(t, "VIDEO", video.modality)
		assert.False(t, *video.processingEnabled)
		assert.Nil(t, video.boundingBoxEnabled)
	})

	t.Run("document splitter and image category", func(t *testing.T) {
		// Synthetic: document override with splitter, image standard output.
		std := &bdatypes.StandardOutputConfiguration{
			Image: &bdatypes.ImageStandardOutputConfiguration{
				Extraction: &bdatypes.ImageStandardExtraction{
					Category: &bdatypes.ImageExtractionCategory{
						State: bdatypes.StateEnabled,
						Types: []bdatypes.ImageExtractionCategoryType{"TEXT_DETECTION"},
					},
				},
			},
		}
		ov := &bdatypes.OverrideConfiguration{
			Document: &bdatypes.DocumentOverrideConfiguration{
				Splitter: &bdatypes.SplitterConfiguration{State: bdatypes.StateEnabled},
			},
		}
		got := bdaModalityConfigurations(std, ov)
		require.Len(t, got, 2)
		assert.Equal(t, "DOCUMENT", got[0].modality)
		assert.True(t, *got[0].splitterEnabled)
		assert.Equal(t, "IMAGE", got[1].modality)
		assert.True(t, *got[1].extractionCategoryEnabled)
		assert.Equal(t, []string{"TEXT_DETECTION"}, got[1].extractionCategoryTypes)
	})
}

func TestBdaProjectUsesBlueprint(t *testing.T) {
	// Synthetic: a project with one custom output blueprint pinned to LIVE
	// version 2, and a document fallback without stage or version.
	bp := "arn:aws:bedrock:us-east-1:123456789012:blueprint/main"
	fb := "arn:aws:bedrock:us-east-1:123456789012:blueprint/fallback"
	d := &bdatypes.DataAutomationProject{
		CustomOutputConfiguration: &bdatypes.CustomOutputConfiguration{
			Blueprints: []bdatypes.BlueprintItem{{BlueprintArn: aws.String(bp), BlueprintStage: "LIVE", BlueprintVersion: aws.String("2")}},
			Document: &bdatypes.DocumentCustomOutputConfiguration{
				FallbackBlueprints: []bdatypes.BlueprintItem{{BlueprintArn: aws.String(fb)}},
			},
		},
	}
	assert.True(t, bdaProjectUsesBlueprint(d, bp, "LIVE", "2"))
	assert.False(t, bdaProjectUsesBlueprint(d, bp, "DEVELOPMENT", "2"))
	assert.False(t, bdaProjectUsesBlueprint(d, bp, "LIVE", "1"))
	assert.True(t, bdaProjectUsesBlueprint(d, fb, "DEVELOPMENT", ""))
	assert.True(t, bdaProjectUsesBlueprint(d, fb, "LIVE", "7"))
	assert.False(t, bdaProjectUsesBlueprint(d, "arn:aws:bedrock:us-east-1:123456789012:blueprint/other", "LIVE", ""))
	assert.False(t, bdaProjectUsesBlueprint(&bdatypes.DataAutomationProject{}, bp, "LIVE", "2"))

	assert.Len(t, bdaBlueprintRefs(d, false), 1)
	assert.Len(t, bdaBlueprintRefs(d, true), 1)
	assert.Nil(t, bdaBlueprintRefs(nil, false))
}

func TestBdaLibraryArns(t *testing.T) {
	// Synthetic: a project with two libraries, one reference empty.
	d := &bdatypes.DataAutomationProject{
		DataAutomationLibraryConfiguration: &bdatypes.DataAutomationLibraryConfiguration{
			Libraries: []bdatypes.DataAutomationLibraryItem{
				{LibraryArn: aws.String("arn:aws:bedrock:us-east-1:123456789012:data-automation-library/a")},
				{},
			},
		},
	}
	assert.Equal(t, []string{"arn:aws:bedrock:us-east-1:123456789012:data-automation-library/a"}, bdaLibraryArns(d))
	assert.Empty(t, bdaLibraryArns(&bdatypes.DataAutomationProject{}))
}

func TestBdaBlueprintArnInScope(t *testing.T) {
	regions := []string{"us-east-1", "us-west-2"}
	parse := func(s string) arn.ARN {
		p, err := arn.Parse(s)
		require.NoError(t, err)
		return p
	}
	// Synthetic: a blueprint of the scanned account and an AWS-managed one.
	assert.NoError(t, bdaBlueprintArnInScope(parse("arn:aws:bedrock:us-east-1:123456789012:blueprint/abc"), "123456789012", regions))
	assert.NoError(t, bdaBlueprintArnInScope(parse("arn:aws:bedrock:us-west-2:aws:blueprint/bedrock-data-automation-public-invoice"), "123456789012", regions))
	// Synthetic: another account, a region outside the scan, another service.
	assert.Error(t, bdaBlueprintArnInScope(parse("arn:aws:bedrock:us-east-1:999999999999:blueprint/abc"), "123456789012", regions))
	assert.Error(t, bdaBlueprintArnInScope(parse("arn:aws:bedrock:eu-west-1:123456789012:blueprint/abc"), "123456789012", regions))
	assert.Error(t, bdaBlueprintArnInScope(parse("arn:aws:s3:us-east-1:123456789012:blueprint/abc"), "123456789012", regions))
}

func TestBdaBlueprintInput(t *testing.T) {
	// Synthetic: the draft revision has no version, which must not be sent as "".
	in := bdaBlueprintInput("arn:x", "LIVE", "")
	assert.Nil(t, in.BlueprintVersion)
	assert.Equal(t, bdatypes.BlueprintStage("LIVE"), in.BlueprintStage)
	in = bdaBlueprintInput("arn:x", "", "3")
	assert.Equal(t, "3", *in.BlueprintVersion)
	assert.Equal(t, bdatypes.BlueprintStage(""), in.BlueprintStage)
}

func TestBdaOptimizationSampleBuckets(t *testing.T) {
	// Synthetic: two samples sharing a bucket, one without ground truth.
	got := bdaOptimizationSampleBuckets([]bdatypes.BlueprintOptimizationSample{
		{
			AssetS3Object:       &bdatypes.S3Object{S3Uri: aws.String("s3://assets/a.pdf")},
			GroundTruthS3Object: &bdatypes.S3Object{S3Uri: aws.String("s3://truth/a.json")},
		},
		{AssetS3Object: &bdatypes.S3Object{S3Uri: aws.String("s3://assets/b.pdf")}},
	})
	assert.Equal(t, []string{"assets", "truth"}, got)
	assert.Empty(t, bdaOptimizationSampleBuckets(nil))
}

func TestBdaLibraryEntityTypes(t *testing.T) {
	// Synthetic: a declared entity type and an empty one.
	d := &bdatypes.DataAutomationLibrary{EntityTypes: []bdatypes.EntityTypeInfo{{EntityType: bdatypes.EntityTypeVocabulary}, {}}}
	assert.Equal(t, []string{"VOCABULARY"}, bdaLibraryEntityTypes(d))
	assert.Empty(t, bdaLibraryEntityTypes(nil))
}

func TestBdaEntityFromSummary(t *testing.T) {
	// Synthetic: a vocabulary summary and a union member this SDK does not know.
	ts := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	e, ok := bdaEntityFromSummary(&bdatypes.DataAutomationLibraryEntitySummaryMemberVocabulary{
		Value: bdatypes.VocabularyEntitySummary{
			EntityId:         aws.String("vocab-1"),
			Description:      aws.String("product names"),
			Language:         "EN",
			NumOfPhrases:     aws.Int32(12),
			LastModifiedTime: &ts,
		},
	})
	require.True(t, ok)
	assert.Equal(t, "vocab-1", e.entityID)
	assert.Equal(t, "product names", *e.description)
	assert.Equal(t, "EN", e.language)
	assert.Equal(t, int32(12), *e.phraseCount)
	assert.Equal(t, ts, *e.lastModifiedAt)

	_, ok = bdaEntityFromSummary(&bdatypes.UnknownUnionMember{Tag: "future"})
	assert.False(t, ok)
}
