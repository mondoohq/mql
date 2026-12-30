// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rds_types "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func majorVersion(major string, standard, extended *time.Time) rds_types.DBMajorEngineVersion {
	v := rds_types.DBMajorEngineVersion{MajorEngineVersion: aws.String(major)}
	if extended != nil {
		v.SupportedEngineLifecycles = append(v.SupportedEngineLifecycles, rds_types.SupportedEngineLifecycle{
			LifecycleSupportName: rds_types.LifecycleSupportNameOpenSourceRdsExtendedSupport, LifecycleSupportEndDate: extended,
		})
	}
	if standard != nil {
		v.SupportedEngineLifecycles = append(v.SupportedEngineLifecycles, rds_types.SupportedEngineLifecycle{
			LifecycleSupportName: rds_types.LifecycleSupportNameOpenSourceRdsStandardSupport, LifecycleSupportEndDate: standard,
		})
	}
	return v
}

// Synthetic: the dates are invented; the version strings follow the formats
// RDS and Aurora use.
func TestRdsStandardSupportEnd(t *testing.T) {
	day := func(d int) *time.Time {
		v := time.Date(2030, 1, d, 0, 0, 0, 0, time.UTC)
		return &v
	}
	versions := []rds_types.DBMajorEngineVersion{
		majorVersion("1", day(1), nil),
		majorVersion("8.0", day(2), day(3)),
		majorVersion("8.4", day(4), nil),
		majorVersion("16", day(5), nil),
		majorVersion("17", nil, day(6)),
	}
	for version, want := range map[string]*time.Time{
		"8.0.35":                  day(2),
		"8.0.mysql_aurora.3.05.2": day(2),
		"8.4":                     day(4),
		"16.4":                    day(5), // not major version 1
		"17.2":                    nil,    // extended support only
		"15.4":                    nil,    // not listed
	} {
		assert.Equal(t, want, rdsStandardSupportEnd(versions, version), version)
	}
}

func TestRdsEngineStandardSupportEndsAt(t *testing.T) {
	end := time.Date(2030, 2, 28, 0, 0, 0, 0, time.UTC)
	instance := func(rt *plugin.Runtime, region, engine, version string) *mqlAwsRdsDbinstance {
		return &mqlAwsRdsDbinstance{MqlRuntime: rt, Region: setString(region), Engine: setString(engine), EngineVersion: setString(version)}
	}

	// Synthetic: instances and a cluster over two engines and two regions.
	t.Run("one call per engine and region", func(t *testing.T) {
		calls := map[string]int{}
		rt := testRuntime()
		rt.Connection = stubRegionalAwsConn(t, func(region string, params any) (any, error) {
			in, ok := params.(*rds.DescribeDBMajorEngineVersionsInput)
			if !ok {
				return nil, fmt.Errorf("unexpected operation %T", params)
			}
			calls[region+"/"+aws.ToString(in.Engine)]++
			return &rds.DescribeDBMajorEngineVersionsOutput{DBMajorEngineVersions: []rds_types.DBMajorEngineVersion{majorVersion("16", &end, nil)}}, nil
		})
		for _, db := range []*mqlAwsRdsDbinstance{
			instance(rt, "us-east-1", "postgres", "16.4"),
			instance(rt, "us-east-1", "postgres", "16.6"),
			instance(rt, "eu-west-1", "postgres", "16.4"),
		} {
			got := db.GetEngineStandardSupportEndsAt()
			require.NoError(t, got.Error)
			require.NotNil(t, got.Data)
			assert.Equal(t, end, *got.Data)
		}
		cluster := &mqlAwsRdsDbcluster{MqlRuntime: rt, Region: setString("us-east-1"), Engine: setString("aurora-postgresql"), EngineVersion: setString("16.4")}
		got := cluster.GetEngineStandardSupportEndsAt()
		require.NoError(t, got.Error)
		assert.Equal(t, end, *got.Data)
		assert.Equal(t, map[string]int{"us-east-1/postgres": 1, "eu-west-1/postgres": 1, "us-east-1/aurora-postgresql": 1}, calls)

		unlisted := instance(rt, "us-east-1", "postgres", "9.6.24").GetEngineStandardSupportEndsAt()
		require.NoError(t, unlisted.Error)
		assert.True(t, unlisted.IsNull())
	})

	// Synthetic: AWS documents no dates for commercial engines, so none is asked for.
	t.Run("engine without dates", func(t *testing.T) {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			return nil, fmt.Errorf("unexpected operation %T", params)
		})
		got := instance(rt, "us-east-1", "sqlserver-ee", "15.00.4335.1.v1").GetEngineStandardSupportEndsAt()
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull())
	})

	t.Run("refused", func(t *testing.T) {
		testRefusedRead(t, "rds:DescribeDBMajorEngineVersions", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[*time.Time] {
			return instance(rt, "us-east-1", "postgres", "16.4").GetEngineStandardSupportEndsAt()
		})
	})
}

func TestRdsVersionStatus(t *testing.T) {
	version := func(v, status string) rds_types.DBEngineVersion {
		return rds_types.DBEngineVersion{EngineVersion: aws.String(v), Status: aws.String(status)}
	}
	// Measured: aws rds describe-db-engine-versions --engine mysql --include-all,
	// eu-west-3, 2026-12-28.
	versions := []rds_types.DBEngineVersion{
		version("8.0.45", "deprecated"),
		version("8.0.46-rds.20260624", "available"),
		version("8.0.46", "available"),
		version("8.4.4", "deprecated"),
	}
	assert.Equal(t, "deprecated", aws.ToString(rdsVersionStatus(versions, "8.0.45")))
	assert.Equal(t, "available", aws.ToString(rdsVersionStatus(versions, "8.0.46")))
	// Synthetic: a version that the catalog does not list has no status, and a
	// prefix of a listed version is not that version.
	assert.Nil(t, rdsVersionStatus(versions, "8.0.4"))
	assert.Nil(t, rdsVersionStatus(nil, "8.0.46"))
}
