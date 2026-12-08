// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/textract"
	textracttypes "github.com/aws/aws-sdk-go-v2/service/textract/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTextractS3Uri(t *testing.T) {
	// Synthetic: manifest location with and without an object name.
	assert.Equal(t, "s3://labels/manifest.jsonl", textractS3Uri(&textracttypes.S3Object{Bucket: aws.String("labels"), Name: aws.String("manifest.jsonl")}))
	assert.Equal(t, "s3://labels/", textractS3Uri(&textracttypes.S3Object{Bucket: aws.String("labels")}))
	assert.Equal(t, "", textractS3Uri(&textracttypes.S3Object{Name: aws.String("x")}))
	assert.Equal(t, "", textractS3Uri(nil))
}

func TestTextractKeys(t *testing.T) {
	// Synthetic: the same adapter ID in two regions must not share a cache id.
	assert.NotEqual(t,
		textractAdapterKey("123456789012", "us-east-1", "2e9bf1c4aa31"),
		textractAdapterKey("123456789012", "us-west-2", "2e9bf1c4aa31"))
	// Synthetic: two versions of one blueprint must not share a cache id.
	arn := "arn:aws:textract:us-east-1:123456789012:blueprint/invoice"
	assert.NotEqual(t, textractBlueprintKey(arn, "1"), textractBlueprintKey(arn, "2"))
	assert.Equal(t, arn, textractBlueprintKey(arn, ""))
}

func TestTextractFeatureTypes(t *testing.T) {
	// Synthetic: enum values become plain strings.
	assert.Equal(t, []any{"QUERIES", "TABLES"},
		textractFeatureTypes([]textracttypes.FeatureType{textracttypes.FeatureTypeQueries, textracttypes.FeatureTypeTables}))
	assert.Equal(t, []any{}, textractFeatureTypes(nil))
}

func TestTextractEvaluationMetrics(t *testing.T) {
	// Synthetic: one metric with a baseline whose unreported scores are the
	// SDK's plain 0 (kept as 0, there is no way to tell them apart), one
	// with no metrics structs at all.
	got := textractEvaluationMetrics([]textracttypes.AdapterVersionEvaluationMetric{
		{
			FeatureType:    textracttypes.FeatureTypeQueries,
			AdapterVersion: &textracttypes.EvaluationMetric{F1Score: 0.5, Precision: 0.75, Recall: 0.25},
			Baseline:       &textracttypes.EvaluationMetric{F1Score: 0.25},
		},
		{FeatureType: textracttypes.FeatureTypeTables},
	})
	f := func(v float64) *float64 { return &v }
	assert.Equal(t, []textractMetric{
		{
			featureType: "QUERIES", f1Score: f(0.5), precision: f(0.75), recall: f(0.25),
			baselineF1Score: f(0.25), baselinePrecision: f(0), baselineRecall: f(0),
		},
		// Without a metrics struct the scores read null, not 0.
		{featureType: "TABLES"},
	}, got)
	assert.Equal(t, []textractMetric{}, textractEvaluationMetrics(nil))
}

func TestTextractBlueprintArnInScope(t *testing.T) {
	regions := []string{"us-east-1"}
	parse := func(s string) arn.ARN {
		p, err := arn.Parse(s)
		require.NoError(t, err)
		return p
	}
	// Synthetic: an account blueprint and one AWS provides.
	assert.NoError(t, textractBlueprintArnInScope(parse("arn:aws:textract:us-east-1:123456789012:blueprint/invoice"), "123456789012", regions))
	assert.NoError(t, textractBlueprintArnInScope(parse("arn:aws:textract:us-east-1:aws:blueprint/w2"), "123456789012", regions))
	// Synthetic: another account, a region outside the scan, another service.
	assert.Error(t, textractBlueprintArnInScope(parse("arn:aws:textract:us-east-1:999999999999:blueprint/invoice"), "123456789012", regions))
	assert.Error(t, textractBlueprintArnInScope(parse("arn:aws:textract:eu-west-1:123456789012:blueprint/invoice"), "123456789012", regions))
	assert.Error(t, textractBlueprintArnInScope(parse("arn:aws:s3:us-east-1:123456789012:blueprint/invoice"), "123456789012", regions))
}

func TestFlattenTextractProject(t *testing.T) {
	// Synthetic: a project that redacts personal data and splits packets.
	s := flattenTextractProject(&textract.GetProjectOutput{
		SensitiveDataConfiguration: &textracttypes.SensitiveDataConfiguration{
			DetectionMode: textracttypes.SensitiveDataDetectionModeDetectionAndRedaction,
			PiiEntitiesConfiguration: &textracttypes.PIIEntitiesConfiguration{
				PiiEntityTypes:    []textracttypes.PIIEntityType{"SSN", "EMAIL"},
				RedactionMaskMode: textracttypes.PIIRedactionMaskModeEntityType,
			},
		},
		SplitterConfiguration: &textracttypes.SplitterConfiguration{State: textracttypes.StateEnabled},
		GenerativeConfiguration: &textracttypes.GenerativeConfiguration{
			Summarization: &textracttypes.SummarizationConfiguration{State: textracttypes.StateDisabled},
		},
		ExtractionConfiguration: &textracttypes.ExtractionConfiguration{
			BoundingBox: &textracttypes.BoundingBoxConfiguration{State: textracttypes.StateEnabled},
			Granularity: &textracttypes.ExtractionGranularity{Types: []textracttypes.ExtractionGranularityType{"PAGE"}},
			OutputFormat: &textracttypes.OutputFormat{
				TextFormat:           &textracttypes.OutputTextFormat{Types: []textracttypes.OutputTextFormatType{"MARKDOWN"}},
				AdditionalFileFormat: &textracttypes.OutputAdditionalFileFormat{State: textracttypes.StateDisabled},
			},
		},
	})
	assert.Equal(t, "DETECTION_AND_REDACTION", *s.sensitiveDataMode)
	assert.Equal(t, []any{"SSN", "EMAIL"}, s.piiEntityTypes)
	assert.Equal(t, "ENTITY_TYPE", *s.piiRedactionMaskMode)
	assert.True(t, *s.splitterEnabled)
	assert.False(t, *s.summarizationEnabled)
	assert.Nil(t, s.figureCaptionEnabled)
	assert.True(t, *s.boundingBoxEnabled)
	assert.Equal(t, []any{"PAGE"}, s.granularityTypes)
	assert.Equal(t, []any{"MARKDOWN"}, s.textFormatTypes)
	assert.False(t, *s.additionalFileFormatEnabled)

	// Synthetic: a project that reports no settings leaves every one null.
	empty := flattenTextractProject(&textract.GetProjectOutput{})
	assert.Nil(t, empty.sensitiveDataMode)
	assert.Nil(t, empty.splitterEnabled)
	assert.Nil(t, empty.boundingBoxEnabled)
	assert.Nil(t, empty.granularityTypes)
	assert.Nil(t, empty.textFormatTypes)
	assert.Nil(t, empty.additionalFileFormatEnabled)
	assert.Equal(t, []any{}, empty.piiEntityTypes)
}
