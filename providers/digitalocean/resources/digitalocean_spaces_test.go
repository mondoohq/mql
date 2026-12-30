// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
)

func TestSpacesBucketHost(t *testing.T) {
	assert.Equal(t, "static-assets.nyc3.digitaloceanspaces.com", spacesBucketHost("static-assets", "nyc3"))
	assert.Equal(t, "", spacesBucketHost("", "nyc3"))
	assert.Equal(t, "", spacesBucketHost("static-assets", ""))
}

// Synthetic: CDN origins in the shape the CDN API documents and variants of
// it; no live account showed this.
func TestCdnOriginIsBucket(t *testing.T) {
	cases := []struct {
		name   string
		origin string
		want   bool
	}{
		{"bare host", "static-assets.nyc3.digitaloceanspaces.com", true},
		{"upper case", "Static-Assets.NYC3.digitaloceanspaces.com", true},
		{"with scheme and slash", "https://static-assets.nyc3.digitaloceanspaces.com/", true},
		{"trailing dot", "static-assets.nyc3.digitaloceanspaces.com.", true},
		{"other region", "static-assets.sfo3.digitaloceanspaces.com", false},
		{"other bucket", "static.nyc3.digitaloceanspaces.com", false},
		{"bucket name as prefix", "static-assets-old.nyc3.digitaloceanspaces.com", false},
		{"empty", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, cdnOriginIsBucket(c.origin, "static-assets", "nyc3"))
		})
	}
	assert.False(t, cdnOriginIsBucket("", "", ""))
}

func TestSpacesBucketsWithoutCredentialsIsNull(t *testing.T) {
	do := &mqlDigitalocean{MqlRuntime: &plugin.Runtime{Connection: &connection.DigitaloceanConnection{}}}
	buckets := do.GetSpacesBuckets()
	require.NoError(t, buckets.Error)
	assert.True(t, buckets.IsNull(), "an account whose buckets were not listed must not report that it has none")
}

func TestSpacesLoggingValue(t *testing.T) {
	t.Run("logging configured", func(t *testing.T) {
		// Synthetic: a GetBucketLogging answer in the S3 shape; no bucket was
		// read, there are no Spaces credentials in the test environment.
		got, err := spacesLoggingValue(&s3.GetBucketLoggingOutput{
			LoggingEnabled: &s3types.LoggingEnabled{
				TargetBucket: aws.String("audit-logs"),
				TargetPrefix: aws.String("assets/"),
			},
		}, nil)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.True(t, got.enabled)
		assert.Equal(t, "audit-logs", got.targetBucket)
		assert.Equal(t, "assets/", got.targetPrefix)
	})

	t.Run("no logging configuration is a real answer", func(t *testing.T) {
		// Synthetic: S3 answers 200 with no LoggingEnabled element for a
		// bucket that does not log; no target showed this.
		got, err := spacesLoggingValue(&s3.GetBucketLoggingOutput{}, nil)
		require.NoError(t, err)
		require.NotNil(t, got, "a bucket that does not log was read, so it must not be unknown")
		assert.False(t, got.enabled)
	})

	t.Run("service without the call is unknown", func(t *testing.T) {
		// Synthetic: the 501 Spaces gives for S3 calls it lacks; whether it
		// gives it for this call was not observed.
		got, err := spacesLoggingValue(nil, apiErr{code: "NotImplemented"})
		require.NoError(t, err)
		assert.Nil(t, got, "an unimplemented call must not read as logging switched off")
	})

	t.Run("refusal is a forbidden error", func(t *testing.T) {
		// Synthetic: a key that may not read the bucket; no target showed this.
		got, err := spacesLoggingValue(nil, apiErr{code: "AccessDenied"})
		require.Error(t, err)
		assert.Nil(t, got)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})

	t.Run("other failure stays an unclassified error", func(t *testing.T) {
		// Synthetic: a transport failure; no target showed this.
		got, err := spacesLoggingValue(nil, errors.New("connection reset by peer"))
		require.Error(t, err)
		assert.Nil(t, got)
		assert.False(t, errors.Is(err, llx.ErrForbidden))
	})
}

// loggingBucket is a bucket whose logging configuration was already read, so
// the logging fields answer without a Spaces client.
func loggingBucket(name string, state *spacesBucketLogging) *mqlDigitaloceanSpacesBucket {
	b := &mqlDigitaloceanSpacesBucket{MqlRuntime: &plugin.Runtime{}}
	b.Name = plugin.TValue[string]{Data: name, State: plugin.StateIsSet}
	b.logging, b.loggingRead = state, true
	return b
}

func TestSpacesBucketLoggingFields(t *testing.T) {
	isNull := func(s plugin.State) bool { return s&plugin.StateIsNull != 0 }

	t.Run("unimplemented call reads null, not off", func(t *testing.T) {
		// Synthetic: state after a NotImplemented answer; no target showed this.
		b := loggingBucket("assets", nil)
		enabled := b.GetLoggingEnabled()
		require.NoError(t, enabled.Error)
		assert.True(t, isNull(enabled.State), "unknown logging must not read false")
		assert.True(t, isNull(b.GetLoggingTargetPrefix().State))
		assert.True(t, isNull(b.GetLoggingTargetBucket().State))
	})

	t.Run("logging off", func(t *testing.T) {
		// Synthetic: state after an answer with no logging configuration.
		b := loggingBucket("assets", &spacesBucketLogging{})
		enabled := b.GetLoggingEnabled()
		require.NoError(t, enabled.Error)
		assert.False(t, isNull(enabled.State), "a bucket that was read answers false, not null")
		assert.False(t, enabled.Data)
		assert.True(t, isNull(b.GetLoggingTargetPrefix().State), "no logging means no prefix")
		assert.True(t, isNull(b.GetLoggingTargetBucket().State), "no logging means no target")
	})

	t.Run("logging on, into the root of the bucket itself", func(t *testing.T) {
		// Synthetic: a bucket that names itself as target with an empty
		// prefix; no target showed this.
		b := loggingBucket("assets", &spacesBucketLogging{enabled: true, targetBucket: "assets"})
		assert.True(t, b.GetLoggingEnabled().Data)
		prefix := b.GetLoggingTargetPrefix()
		assert.False(t, isNull(prefix.State), "an empty prefix is the bucket root, not an absent value")
		assert.Equal(t, "", prefix.Data)
		target := b.GetLoggingTargetBucket()
		require.NoError(t, target.Error)
		assert.Same(t, b, target.Data)
	})

	t.Run("logging on with a prefix", func(t *testing.T) {
		// Synthetic: no target showed this.
		b := loggingBucket("assets", &spacesBucketLogging{enabled: true, targetBucket: "assets", targetPrefix: "logs/"})
		assert.Equal(t, "logs/", b.GetLoggingTargetPrefix().Data)
	})
}

func TestSpacesBucketByName(t *testing.T) {
	// Synthetic: a bucket listing of two; no target showed this.
	assets := loggingBucket("assets", nil)
	audit := loggingBucket("audit-logs", nil)
	list := []any{assets, audit}

	assert.Same(t, audit, spacesBucketByName(list, "audit-logs"))
	assert.Nil(t, spacesBucketByName(list, "audit"), "a name prefix is not a match")
	assert.Nil(t, spacesBucketByName(list, ""), "an unnamed target matches nothing")
	assert.Nil(t, spacesBucketByName(nil, "audit-logs"))
}
