// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	catypes "github.com/aws/aws-sdk-go-v2/service/codeartifact/types"
	"github.com/stretchr/testify/assert"
)

func TestCodeArtifactPackageID(t *testing.T) {
	const repo = "arn:aws:codeartifact:eu-west-1:111122223333:repository/d/r"
	id := func(format catypes.PackageFormat, namespace *string, name string) string {
		return codeArtifactPackageID(repo, catypes.PackageSummary{Format: format, Namespace: namespace, Package: aws.String(name)})
	}
	// Synthetic: one name in two formats and in two scopes is four packages.
	ids := map[string]struct{}{
		id(catypes.PackageFormatNpm, nil, "utils"):                   {},
		id(catypes.PackageFormatPypi, nil, "utils"):                  {},
		id(catypes.PackageFormatNpm, aws.String("scope"), "utils"):   {},
		id(catypes.PackageFormatMaven, aws.String("scope"), "utils"): {},
	}
	assert.Len(t, ids, 4)
}

func TestCodeArtifactOriginRestrictions(t *testing.T) {
	// Measured: an npm package in eu-west-3 that was published directly, 2026-12-29.
	publish, upstream := codeArtifactOriginRestrictions(&catypes.PackageOriginConfiguration{
		Restrictions: &catypes.PackageOriginRestrictions{Publish: "ALLOW", Upstream: "BLOCK"},
	})
	assert.Equal(t, aws.Bool(true), publish)
	assert.Equal(t, aws.Bool(false), upstream)

	// Synthetic: absent values, which must not read as blocked.
	publish, upstream = codeArtifactOriginRestrictions(&catypes.PackageOriginConfiguration{
		Restrictions: &catypes.PackageOriginRestrictions{Upstream: "ALLOW"},
	})
	assert.Nil(t, publish)
	assert.Equal(t, aws.Bool(true), upstream)

	publish, upstream = codeArtifactOriginRestrictions(nil)
	assert.Nil(t, publish)
	assert.Nil(t, upstream)
}
