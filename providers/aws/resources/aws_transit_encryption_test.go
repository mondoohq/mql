// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/docdb"
	docdb_types "github.com/aws/aws-sdk-go-v2/service/docdb/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rds_types "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestParamIndicatesTLS(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		want        bool
	}{
		{"require_secure_transport", "ON", true},
		{"require_secure_transport", "1", true},
		{"require_secure_transport", "OFF", false},
		{"rds.force_ssl", "1", true},
		{"rds.force_ssl", "0", false},
		// DocumentDB: every allowed value except disabled requires TLS.
		{"tls", "enabled", true},
		{"tls", "tls1.2+", true},
		{"tls", "tls1.3+", true},
		{"tls", "fips-140-3", true},
		{"tls", "disabled", false},
		{"tls", "", false},
		{"audit_logs", "enabled", false},
	} {
		assert.Equal(t, tc.want, paramIndicatesTLS(tc.name, tc.value), "%s=%s", tc.name, tc.value)
	}
}

func TestRdsInstanceTLSParameter(t *testing.T) {
	// Synthetic: RDS engine identifiers as DescribeDBInstances reports them.
	cases := map[string]string{
		"postgres":            "rds.force_ssl",
		"mysql":               "require_secure_transport",
		"mariadb":             "require_secure_transport",
		"sqlserver-ee":        "rds.force_ssl",
		"sqlserver-se":        "rds.force_ssl",
		"sqlserver-ex":        "rds.force_ssl",
		"sqlserver-web":       "rds.force_ssl",
		"aurora-postgresql":   "",
		"aurora-mysql":        "",
		"oracle-ee":           "",
		"db2-se":              "",
		"custom-oracle-ee":    "",
		"custom-sqlserver-ee": "",
		"":                    "",
	}
	for engine, want := range cases {
		assert.Equal(t, want, rdsInstanceTLSParameter(engine), engine)
	}
}

func TestTransitEncryptionEnabledRead(t *testing.T) {
	const arn = "arn:aws:rds:us-east-1:123456789012:"
	// answer serves the parameter groups with the given TLS parameter value.
	// The call named refuse is refused, for the group named "locked" only when
	// the resource has several.
	answer := func(value, refuse string) func(any) (any, error) {
		return func(params any) (any, error) {
			call, group := "", ""
			var out any
			switch in := params.(type) {
			case *rds.DescribeDBClusterParameterGroupsInput:
				call, group = "groups", *in.DBClusterParameterGroupName
				out = &rds.DescribeDBClusterParameterGroupsOutput{DBClusterParameterGroups: []rds_types.DBClusterParameterGroup{
					{DBClusterParameterGroupName: &group, DBClusterParameterGroupArn: new(arn + "cluster-pg:" + group)},
				}}
			case *rds.DescribeDBClusterParametersInput:
				call, group = "parameters", *in.DBClusterParameterGroupName
				out = &rds.DescribeDBClusterParametersOutput{Parameters: []rds_types.Parameter{{ParameterName: new("rds.force_ssl"), ParameterValue: &value}}}
			case *rds.DescribeDBParameterGroupsInput:
				call, group = "groups", *in.DBParameterGroupName
				out = &rds.DescribeDBParameterGroupsOutput{DBParameterGroups: []rds_types.DBParameterGroup{
					{DBParameterGroupName: &group, DBParameterGroupArn: new(arn + "pg:" + group)},
				}}
			case *rds.DescribeDBParametersInput:
				call, group = "parameters", *in.DBParameterGroupName
				out = &rds.DescribeDBParametersOutput{Parameters: []rds_types.Parameter{{ParameterName: new("rds.force_ssl"), ParameterValue: &value}}}
			case *docdb.DescribeDBClusterParameterGroupsInput:
				call, group = "groups", *in.DBClusterParameterGroupName
				out = &docdb.DescribeDBClusterParameterGroupsOutput{DBClusterParameterGroups: []docdb_types.DBClusterParameterGroup{
					{DBClusterParameterGroupName: &group, DBClusterParameterGroupArn: new(arn + "cluster-pg:" + group)},
				}}
			case *docdb.DescribeDBClusterParametersInput:
				call, group = "parameters", *in.DBClusterParameterGroupName
				tls := "disabled"
				if value == "1" {
					tls = "enabled"
				}
				out = &docdb.DescribeDBClusterParametersOutput{Parameters: []docdb_types.Parameter{{ParameterName: new("tls"), ParameterValue: &tls}}}
			default:
				return nil, fmt.Errorf("unexpected operation %T", params)
			}
			if call == refuse && group == "locked" {
				return refuseAll(params)
			}
			return out, nil
		}
	}
	instance := func(rt *plugin.Runtime, groups ...string) *plugin.TValue[bool] {
		// The list of every group, as it is after its region refused the read.
		parent, err := CreateResource(rt, ResourceAwsRds, map[string]*llx.RawData{})
		require.NoError(t, err)
		parent.(*mqlAwsRds).ParameterGroups = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
		db := &mqlAwsRdsDbinstance{MqlRuntime: rt, Arn: setString(arn + "db:orders"), Engine: setString("postgres"), Region: setString("us-east-1")}
		db.region, db.cacheParameterGroupNames = "us-east-1", groups
		return db.GetTransitEncryptionEnabled()
	}
	type reader struct {
		read             func(rt *plugin.Runtime, group string) *plugin.TValue[bool]
		groups, contents string
	}
	readers := map[string]reader{
		"rds cluster": {func(rt *plugin.Runtime, group string) *plugin.TValue[bool] {
			c := &mqlAwsRdsDbcluster{MqlRuntime: rt, Arn: setString(arn + "cluster:orders"), Region: setString("us-east-1")}
			c.cacheParameterGroupName = group
			return c.GetTransitEncryptionEnabled()
		}, "rds:DescribeDBClusterParameterGroups", "rds:DescribeDBClusterParameters"},
		"documentdb cluster": {func(rt *plugin.Runtime, group string) *plugin.TValue[bool] {
			c := &mqlAwsDocumentdbCluster{MqlRuntime: rt, Arn: setString(arn + "cluster:docs")}
			c.region, c.cacheParamGroupName = "us-east-1", &group
			return c.GetTransitEncryptionEnabled()
		}, "rds:DescribeDBClusterParameterGroups", "rds:DescribeDBClusterParameters"},
		"rds instance": {func(rt *plugin.Runtime, group string) *plugin.TValue[bool] {
			if group == "" {
				return instance(rt)
			}
			return instance(rt, group)
		}, "rds:DescribeDBParameterGroups", "rds:DescribeDBParameters"},
	}

	// Synthetic: parameter groups that were read, and ones that were refused.
	for name, r := range readers {
		t.Run(name, func(t *testing.T) {
			for value, want := range map[string]bool{"1": true, "0": false} {
				rt := testRuntime()
				rt.Connection = stubAwsConn(t, answer(value, ""))
				got := r.read(rt, "locked")
				require.NoError(t, got.Error)
				assert.False(t, got.IsNull())
				assert.Equal(t, want, got.Data)
			}
			t.Run("no parameter group", func(t *testing.T) {
				rt := testRuntime()
				rt.Connection = stubAwsConn(t, answer("0", ""))
				got := r.read(rt, "")
				require.NoError(t, got.Error)
				assert.True(t, got.IsNull())
			})
			for call, permission := range map[string]string{"groups": r.groups, "parameters": r.contents} {
				t.Run("refused "+call, func(t *testing.T) {
					testRefusedRead(t, permission, answer("0", call), func(rt *plugin.Runtime) *plugin.TValue[bool] {
						return r.read(rt, "locked")
					})
				})
			}
		})
	}

	// Synthetic: an instance with one readable and one refused group.
	t.Run("rds instance, one of two groups refused", func(t *testing.T) {
		requireStructuredErrorsOff(t)
		for value, open := range map[string]bool{"1": false, "0": true} {
			rt := testRuntime()
			rt.Connection = stubAwsConn(t, answer(value, "parameters"))
			got := instance(rt, "locked", "readable")
			require.NoError(t, got.Error)
			assert.Equal(t, open, got.IsNull())
			assert.Equal(t, !open, got.Data)
		}
	})
}
