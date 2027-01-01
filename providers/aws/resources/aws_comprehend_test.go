// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	comprehendtypes "github.com/aws/aws-sdk-go-v2/service/comprehend/types"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
)

func TestComprehendModelKind(t *testing.T) {
	// Synthetic: ARNs in the documented Comprehend forms.
	assert.Equal(t, "document-classifier", comprehendModelKind("arn:aws:comprehend:us-east-1:123456789012:document-classifier/tickets/version/v2"))
	assert.Equal(t, "entity-recognizer", comprehendModelKind("arn:aws:comprehend:us-east-1:123456789012:entity-recognizer/parts"))
	assert.Equal(t, "", comprehendModelKind("arn:aws:comprehend:us-east-1:123456789012:flywheel/fw"))
	assert.Equal(t, "", comprehendModelKind("arn:aws:sagemaker:us-east-1:123456789012:document-classifier/x"))
	assert.Equal(t, "", comprehendModelKind(""))
}

func TestParseComprehendModelArn(t *testing.T) {
	// Synthetic: versioned and unversioned model ARNs, and an endpoint ARN.
	name, version := parseComprehendModelArn("arn:aws:comprehend:us-east-1:123456789012:document-classifier/tickets/version/v2")
	assert.Equal(t, "tickets", name)
	assert.Equal(t, "v2", version)

	name, version = parseComprehendModelArn("arn:aws:comprehend:us-east-1:123456789012:entity-recognizer/parts")
	assert.Equal(t, "parts", name)
	assert.Equal(t, "", version)

	assert.Equal(t, "tickets-ep", comprehendResourceName("arn:aws:comprehend:us-east-1:123456789012:document-classifier-endpoint/tickets-ep"))
	assert.Equal(t, "", comprehendResourceName("not-an-arn"))
}

func TestComprehendKmsKeyArn(t *testing.T) {
	// Synthetic: Comprehend echoes the key reference as it was set.
	assert.Equal(t, "", comprehendKmsKeyArn("", "us-east-1", "123456789012"))
	assert.Equal(t, "arn:aws:kms:us-east-1:123456789012:key/abcd", comprehendKmsKeyArn("abcd", "us-east-1", "123456789012"))
	assert.Equal(t, "arn:aws:kms:eu-west-1:999999999999:key/abcd", comprehendKmsKeyArn("arn:aws:kms:eu-west-1:999999999999:key/abcd", "us-east-1", "123456789012"))
	assert.Equal(t, "", comprehendKmsKeyArn("alias/comprehend", "us-east-1", "123456789012"))
	assert.Equal(t, "", comprehendKmsKeyArn("arn:aws:kms:us-east-1:123456789012:alias/comprehend", "us-east-1", "123456789012"))
}

func TestIsComprehendUnsupportedInRegion(t *testing.T) {
	// Measured: answers from a live run across all enabled regions, 2026-12-08.
	assert.True(t, isComprehendUnsupportedInRegion(fmt.Errorf("operation error Comprehend: ListEntityRecognizers: %w",
		&smithy.GenericAPIError{Code: "NotAuthorizedException", Message: "UnknownError"})))
	assert.True(t, isComprehendUnsupportedInRegion(fmt.Errorf("operation error Comprehend: ListFlywheels: %w",
		&comprehendtypes.InvalidRequestException{Message: aws.String("UNSUPPORTED_OPERATION: This operation is not supported in this region")})))
	// Synthetic: the reason field alone is enough.
	assert.True(t, isComprehendUnsupportedInRegion(&comprehendtypes.InvalidRequestException{Reason: "UNSUPPORTED_OPERATION"}))
	// Synthetic: other invalid requests, denials and transport errors are not this answer.
	assert.False(t, isComprehendUnsupportedInRegion(&comprehendtypes.InvalidRequestException{Reason: comprehendtypes.InvalidRequestReasonInvalidDocument, Message: aws.String("bad document")}))
	assert.False(t, isComprehendUnsupportedInRegion(&smithy.GenericAPIError{Code: "AccessDeniedException"}))
	assert.False(t, isComprehendUnsupportedInRegion(errors.New("connection refused")))
	assert.False(t, isComprehendUnsupportedInRegion(nil))
}

func TestIsComprehendPolicyAbsent(t *testing.T) {
	// Synthetic: a model without a policy answers ResourceNotFoundException.
	assert.True(t, isComprehendPolicyAbsent(fmt.Errorf("op: %w", &comprehendtypes.ResourceNotFoundException{Message: aws.String("no policy")})))
	assert.False(t, isComprehendPolicyAbsent(&comprehendtypes.InvalidRequestException{Message: aws.String("bad")}))
	assert.False(t, isComprehendPolicyAbsent(errors.New("dial tcp: i/o timeout")))
}

func TestDecodeComprehendDataSecurity(t *testing.T) {
	// Synthetic: no data security configuration.
	assert.Equal(t, comprehendDataSecurity{}, decodeComprehendDataSecurity(nil))

	assert.Equal(t, comprehendDataSecurity{
		dataLakeKmsKeyId: "lake",
		modelKmsKeyId:    "model",
		volumeKmsKeyId:   "volume",
		subnetIds:        []string{"subnet-1"},
		securityGroupIds: []string{"sg-1"},
	}, decodeComprehendDataSecurity(&comprehendtypes.DataSecurityConfig{
		DataLakeKmsKeyId: aws.String("lake"),
		ModelKmsKeyId:    aws.String("model"),
		VolumeKmsKeyId:   aws.String("volume"),
		VpcConfig:        &comprehendtypes.VpcConfig{Subnets: []string{"subnet-1"}, SecurityGroupIds: []string{"sg-1"}},
	}))
}

func TestDecodeComprehendTask(t *testing.T) {
	// Synthetic: absent task config yields empty lists, not null.
	empty := decodeComprehendTask(nil)
	assert.Equal(t, "", empty.languageCode)
	assert.Equal(t, []any{}, empty.labels)
	assert.Equal(t, []any{}, empty.entityTypes)

	c := decodeComprehendTask(&comprehendtypes.TaskConfig{
		LanguageCode:                 comprehendtypes.LanguageCodeEn,
		DocumentClassificationConfig: &comprehendtypes.DocumentClassificationConfig{Labels: []string{"billing", "support"}},
	})
	assert.Equal(t, "en", c.languageCode)
	assert.Equal(t, []any{"billing", "support"}, c.labels)

	r := decodeComprehendTask(&comprehendtypes.TaskConfig{
		EntityRecognitionConfig: &comprehendtypes.EntityRecognitionConfig{EntityTypes: []comprehendtypes.EntityTypesListItem{{Type: aws.String("PART")}, {}}},
	})
	assert.Equal(t, []any{"PART"}, r.entityTypes)
}

func TestComprehendMetrics(t *testing.T) {
	// Synthetic: metrics are null until training finishes.
	m := comprehendClassifierMetrics(nil)
	assert.Equal(t, llx.NilData, m.accuracy)
	assert.Equal(t, llx.NilData, m.numberOfLabels)

	m = comprehendClassifierMetrics(&comprehendtypes.ClassifierMetadata{
		NumberOfLabels:           aws.Int32(3),
		NumberOfTrainedDocuments: aws.Int32(900),
		EvaluationMetrics:        &comprehendtypes.ClassifierEvaluationMetrics{Accuracy: aws.Float64(0.91), Recall: aws.Float64(0.8)},
	})
	assert.Equal(t, llx.IntData(3), m.numberOfLabels)
	assert.Equal(t, llx.IntData(900), m.numberOfTrainedDocuments)
	assert.Equal(t, llx.NilData, m.numberOfTestDocuments)
	assert.Equal(t, llx.FloatData(0.91), m.accuracy)
	assert.Equal(t, llx.FloatData(0.8), m.recall)
	assert.Equal(t, llx.NilData, m.f1Score)

	r := comprehendRecognizerMetrics(&comprehendtypes.EntityRecognizerMetadata{
		NumberOfTestDocuments: aws.Int32(10),
		EvaluationMetrics:     &comprehendtypes.EntityRecognizerEvaluationMetrics{F1Score: aws.Float64(0.5)},
	})
	assert.Equal(t, llx.IntData(10), r.numberOfTestDocuments)
	assert.Equal(t, llx.FloatData(0.5), r.f1Score)
	assert.Equal(t, llx.NilData, r.accuracy)

	assert.Equal(t, llx.NilData, comprehendFlywheelF1(nil))
	assert.Equal(t, llx.FloatData(0.7), comprehendFlywheelF1(&comprehendtypes.FlywheelModelEvaluationMetrics{AverageF1Score: aws.Float64(0.7)}))
}

func TestComprehendRecognizerEntityTypes(t *testing.T) {
	// Synthetic: trained metadata wins over the training input.
	assert.Equal(t, []any{"A"}, comprehendRecognizerEntityTypes(comprehendtypes.EntityRecognizerProperties{
		RecognizerMetadata: &comprehendtypes.EntityRecognizerMetadata{EntityTypes: []comprehendtypes.EntityRecognizerMetadataEntityTypesListItem{{Type: aws.String("A")}}},
		InputDataConfig:    &comprehendtypes.EntityRecognizerInputDataConfig{EntityTypes: []comprehendtypes.EntityTypesListItem{{Type: aws.String("B")}}},
	}))
	// Synthetic: before training ends only the input lists the types.
	assert.Equal(t, []any{"B"}, comprehendRecognizerEntityTypes(comprehendtypes.EntityRecognizerProperties{
		InputDataConfig: &comprehendtypes.EntityRecognizerInputDataConfig{EntityTypes: []comprehendtypes.EntityTypesListItem{{Type: aws.String("B")}}},
	}))
	assert.Equal(t, []any{}, comprehendRecognizerEntityTypes(comprehendtypes.EntityRecognizerProperties{}))
}

func TestComprehendJobIO(t *testing.T) {
	// Synthetic: input and output locations are copied, absent configs leave them empty.
	j := comprehendJob{}
	comprehendJobIO(&comprehendtypes.InputDataConfig{S3Uri: aws.String("s3://in/docs/"), InputFormat: comprehendtypes.InputFormatOneDocPerLine},
		&comprehendtypes.OutputDataConfig{S3Uri: aws.String("s3://out/"), KmsKeyId: aws.String("key-1")}, &j)
	assert.Equal(t, "s3://in/docs/", j.inputS3Uri)
	assert.Equal(t, "ONE_DOC_PER_LINE", j.inputFormat)
	assert.Equal(t, "s3://out/", j.outputS3Uri)
	assert.Equal(t, "key-1", j.outputKmsKeyId)

	j = comprehendJob{}
	comprehendJobIO(nil, nil, &j)
	assert.Equal(t, comprehendJob{}, j)

	subnets, sgs := comprehendVpc(nil)
	assert.Nil(t, subnets)
	assert.Nil(t, sgs)
}

func TestComprehendDocumentClassifierExternalAccountPrincipals(t *testing.T) {
	// Synthetic: no target showed these policies; the cases are in
	// checkExternalAccountPrincipals.
	checkExternalAccountPrincipals(t, func(doc, account string) externalAccountsSubject {
		r := &mqlAwsComprehendDocumentClassifier{
			MqlRuntime: testRuntime(),
			Arn:        setString("arn:aws:comprehend:us-east-1:" + account + ":document-classifier/tickets"),
		}
		// DescribeResourcePolicy already answered with doc.
		r.policy.fetched.Store(true)
		r.policy.text = doc
		r.policy.absent = doc == ""
		return externalAccountsSubject{r.externalAccountPrincipals, &r.ExternalAccountPrincipals, &r.PolicyStatements}
	})
}

func TestComprehendEntityRecognizerExternalAccountPrincipals(t *testing.T) {
	// Synthetic: no target showed these policies; the cases are in
	// checkExternalAccountPrincipals.
	checkExternalAccountPrincipals(t, func(doc, account string) externalAccountsSubject {
		r := &mqlAwsComprehendEntityRecognizer{
			MqlRuntime: testRuntime(),
			Arn:        setString("arn:aws:comprehend:us-east-1:" + account + ":entity-recognizer/parts"),
		}
		// DescribeResourcePolicy already answered with doc.
		r.policy.fetched.Store(true)
		r.policy.text = doc
		r.policy.absent = doc == ""
		return externalAccountsSubject{r.externalAccountPrincipals, &r.ExternalAccountPrincipals, &r.PolicyStatements}
	})
}
