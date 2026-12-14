// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	rds_types "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRdsCertificateArgs(t *testing.T) {
	validFrom := time.Date(2021, 5, 25, 22, 38, 35, 0, time.UTC)
	validTill := time.Date(2121, 5, 25, 23, 38, 35, 0, time.UTC)

	t.Run("RDS CA, not the region default", func(t *testing.T) {
		// Measured: `aws rds describe-certificates --region us-east-1`, 2026-12-09.
		cert := rds_types.Certificate{
			CertificateArn:        aws.String("arn:aws:rds:us-east-1::cert:rds-ca-rsa4096-g1"),
			CertificateIdentifier: aws.String("rds-ca-rsa4096-g1"),
			CertificateType:       aws.String("CA"),
			Thumbprint:            aws.String("9da6fa7fd2ec09c569a400d876b01b0c12759a96"),
			ValidFrom:             aws.Time(validFrom),
			ValidTill:             aws.Time(validTill),
			CustomerOverride:      aws.Bool(false),
		}
		args := rdsCertificateArgs("us-east-1", cert, "rds-ca-rsa2048-g1")
		assert.Equal(t, "arn:aws:rds:us-east-1::cert:rds-ca-rsa4096-g1", args["__id"].Value)
		assert.Equal(t, "arn:aws:rds:us-east-1::cert:rds-ca-rsa4096-g1", args["arn"].Value)
		assert.Equal(t, "rds-ca-rsa4096-g1", args["identifier"].Value)
		assert.Equal(t, "us-east-1", args["region"].Value)
		assert.Equal(t, "CA", args["certificateType"].Value)
		assert.Equal(t, "9da6fa7fd2ec09c569a400d876b01b0c12759a96", args["thumbprint"].Value)
		assert.Equal(t, &validFrom, args["validFrom"].Value)
		assert.Equal(t, &validTill, args["validTill"].Value)
		assert.Equal(t, false, args["defaultForNewLaunches"].Value)
		assert.Equal(t, false, args["customerOverride"].Value)
		// No override: the expiry is null, not year 1.
		assert.Nil(t, args["customerOverrideValidTill"].Value)
	})

	t.Run("region default", func(t *testing.T) {
		// Measured: DefaultCertificateForNewLaunches in us-east-1, 2026-12-09.
		cert := rds_types.Certificate{
			CertificateArn:        aws.String("arn:aws:rds:us-east-1::cert:rds-ca-rsa2048-g1"),
			CertificateIdentifier: aws.String("rds-ca-rsa2048-g1"),
		}
		args := rdsCertificateArgs("us-east-1", cert, "rds-ca-rsa2048-g1")
		assert.Equal(t, true, args["defaultForNewLaunches"].Value)
	})

	t.Run("customer override", func(t *testing.T) {
		// Synthetic: an account that overrode the region default; no override
		// was set on the test account.
		overrideTill := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
		cert := rds_types.Certificate{
			CertificateArn:            aws.String("arn:aws:rds:eu-west-1::cert:rds-ca-ecc384-g1"),
			CertificateIdentifier:     aws.String("rds-ca-ecc384-g1"),
			CustomerOverride:          aws.Bool(true),
			CustomerOverrideValidTill: aws.Time(overrideTill),
		}
		args := rdsCertificateArgs("eu-west-1", cert, "rds-ca-ecc384-g1")
		assert.Equal(t, true, args["customerOverride"].Value)
		assert.Equal(t, &overrideTill, args["customerOverrideValidTill"].Value)
		assert.Equal(t, true, args["defaultForNewLaunches"].Value)
	})

	t.Run("missing arn and identifier", func(t *testing.T) {
		// Synthetic: an answer without ARN or identifier keeps a region-scoped
		// id, is never the region default, and reports absent values as null.
		args := rdsCertificateArgs("us-west-2", rds_types.Certificate{}, "")
		require.NotNil(t, args["__id"])
		assert.Equal(t, "us-west-2/", args["__id"].Value)
		assert.Equal(t, false, args["defaultForNewLaunches"].Value)
		assert.Nil(t, args["arn"].Value)
		assert.Nil(t, args["validTill"].Value)
		assert.Nil(t, args["customerOverride"].Value)
	})
}
