// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	rektypes "github.com/aws/aws-sdk-go-v2/service/rekognition/types"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
)

func TestRekognitionCollectionArn(t *testing.T) {
	// Synthetic: ARN layout from the Rekognition API reference.
	assert.Equal(t, "arn:aws:rekognition:us-east-1:123456789012:collection/employees",
		rekognitionCollectionArn("aws", "us-east-1", "123456789012", "employees"))
	// Synthetic: GovCloud partition carried over from a sibling ARN.
	assert.Equal(t, "arn:aws-us-gov:rekognition:us-gov-west-1:123456789012:collection/c1",
		rekognitionCollectionArn("aws-us-gov", "us-gov-west-1", "123456789012", "c1"))
	// Synthetic: no partition known falls back to aws.
	assert.Equal(t, "arn:aws:rekognition:eu-west-1:123456789012:collection/c1",
		rekognitionCollectionArn("", "eu-west-1", "123456789012", "c1"))
}

func TestRekognitionCollectionIDFromArn(t *testing.T) {
	// Synthetic: a collection ARN round-trips to its id and region.
	id, region := rekognitionCollectionIDFromArn("arn:aws:rekognition:us-east-1:123456789012:collection/employees")
	assert.Equal(t, "employees", id)
	assert.Equal(t, "us-east-1", region)

	// Synthetic: values that are not collection ARNs.
	for _, v := range []string{
		"",
		"employees",
		"arn:aws:rekognition:us-east-1:123456789012:streamprocessor/sp1",
		"arn:aws:s3:::bucket",
		"arn:aws:rekognition:us-east-1:123456789012:collection/",
	} {
		id, region := rekognitionCollectionIDFromArn(v)
		assert.Empty(t, id, v)
		assert.Empty(t, region, v)
	}
}

func TestRekognitionProjectName(t *testing.T) {
	// Synthetic: ARN layout from the DescribeProjects API reference.
	assert.Equal(t, "my-project",
		rekognitionProjectName("arn:aws:rekognition:us-east-1:123456789012:project/my-project/1690000000000"))
	assert.Equal(t, "", rekognitionProjectName("not-an-arn"))
	assert.Equal(t, "", rekognitionProjectName("arn:aws:rekognition:us-east-1:123456789012:collection/c1"))
}

func TestRekognitionVersionParts(t *testing.T) {
	// Synthetic: ARN layout from the DescribeProjectVersions API reference.
	region, project, version, ok := rekognitionVersionParts(
		"arn:aws:rekognition:us-west-2:123456789012:project/my-project/version/my-model.2024-01-01T00.00.00/1690000000000")
	assert.True(t, ok)
	assert.Equal(t, "us-west-2", region)
	assert.Equal(t, "my-project", project)
	assert.Equal(t, "my-model.2024-01-01T00.00.00", version)

	// Synthetic: a project ARN is not a version ARN.
	_, _, _, ok = rekognitionVersionParts("arn:aws:rekognition:us-west-2:123456789012:project/my-project/1690000000000")
	assert.False(t, ok)
	_, _, _, ok = rekognitionVersionParts("garbage")
	assert.False(t, ok)
	_, _, _, ok = rekognitionVersionParts("arn:aws:s3:us-west-2:123456789012:project/p/version/v/1")
	assert.False(t, ok)
}

func TestRekognitionManifestUris(t *testing.T) {
	// Synthetic: one manifest, one asset without a manifest, one without a bucket.
	assets := []rektypes.Asset{
		{GroundTruthManifest: &rektypes.GroundTruthManifest{S3Object: &rektypes.S3Object{
			Bucket: aws.String("training-bucket"), Name: aws.String("manifests/train.manifest"),
		}}},
		{},
		{GroundTruthManifest: &rektypes.GroundTruthManifest{S3Object: &rektypes.S3Object{Name: aws.String("x")}}},
	}
	assert.Equal(t, []string{"s3://training-bucket/manifests/train.manifest"}, rekognitionManifestUris(assets))
	assert.Equal(t, []string{}, rekognitionManifestUris(nil))
}

func TestRekognitionS3ObjectUri(t *testing.T) {
	// Synthetic: bucket with and without an object name.
	assert.Equal(t, "s3://b/k", rekognitionS3ObjectUri(&rektypes.S3Object{Bucket: aws.String("b"), Name: aws.String("k")}))
	assert.Equal(t, "s3://b/", rekognitionS3ObjectUri(&rektypes.S3Object{Bucket: aws.String("b")}))
	assert.Equal(t, "", rekognitionS3ObjectUri(&rektypes.S3Object{Bucket: aws.String("")}))
	assert.Equal(t, "", rekognitionS3ObjectUri(nil))
	// The bucket must survive the round trip through the shared URI parser.
	assert.Equal(t, "b", s3BucketNameFromUri(rekognitionS3ObjectUri(&rektypes.S3Object{Bucket: aws.String("b")})))
}

func TestRekognitionRegionsOfInterest(t *testing.T) {
	// Synthetic: one bounding box and one polygon region.
	rois := rekognitionRegionsOfInterest([]rektypes.RegionOfInterest{
		{BoundingBox: &rektypes.BoundingBox{Left: aws.Float32(0.5), Top: aws.Float32(0.25), Width: aws.Float32(0.5), Height: aws.Float32(0.75)}},
		{Polygon: []rektypes.Point{{X: aws.Float32(0), Y: aws.Float32(1)}, {X: aws.Float32(1)}}},
	})
	assert.Equal(t, []any{
		map[string]any{"boundingBox": map[string]any{"left": 0.5, "top": 0.25, "width": 0.5, "height": 0.75}},
		map[string]any{"polygon": []any{
			map[string]any{"x": 0.0, "y": 1.0},
			map[string]any{"x": 1.0, "y": nil},
		}},
	}, rois)
	assert.Empty(t, rekognitionRegionsOfInterest(nil))
}

func TestFlattenRekognitionStreamProcessorSettings(t *testing.T) {
	// Synthetic: a face search processor.
	fs := flattenRekognitionStreamProcessorSettings(&rektypes.StreamProcessorSettings{
		FaceSearch: &rektypes.FaceSearchSettings{CollectionId: aws.String("employees"), FaceMatchThreshold: aws.Float32(85)},
	})
	assert.Equal(t, "employees", fs.collectionID)
	assert.Equal(t, float32(85), *fs.faceMatchThreshold)
	assert.Equal(t, []string{}, fs.connectedHomeLabels)
	assert.Nil(t, fs.connectedHomeMinConfidence)

	// Synthetic: a connected home processor has no collection.
	ch := flattenRekognitionStreamProcessorSettings(&rektypes.StreamProcessorSettings{
		ConnectedHome: &rektypes.ConnectedHomeSettings{Labels: []string{"PERSON", "PACKAGE"}, MinConfidence: aws.Float32(60)},
	})
	assert.Equal(t, "", ch.collectionID)
	assert.Nil(t, ch.faceMatchThreshold)
	assert.Equal(t, []string{"PERSON", "PACKAGE"}, ch.connectedHomeLabels)
	assert.Equal(t, float32(60), *ch.connectedHomeMinConfidence)

	// Synthetic: no settings at all.
	none := flattenRekognitionStreamProcessorSettings(nil)
	assert.Equal(t, "", none.collectionID)
	assert.Equal(t, []string{}, none.connectedHomeLabels)
}

func TestFloat32Data(t *testing.T) {
	// Synthetic: absent stays null, present widens to float64.
	assert.Equal(t, llx.NilData, float32Data(nil))
	assert.Equal(t, 0.5, float32Data(aws.Float32(0.5)).Value)
}
