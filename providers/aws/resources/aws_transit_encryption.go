// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/rds"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
)

// paramIndicatesTLS reports whether a parameter-group entry enforces TLS/SSL for
// client connections. Different engines expose this through different parameter
// names and truthy values, so all known variants are recognized:
//   - require_secure_transport: Aurora MySQL / MySQL (ON or 1)
//   - rds.force_ssl:            Aurora PostgreSQL / PostgreSQL (1 or ON)
//   - tls:                      DocumentDB (enabled, tls1.2+, tls1.3+ or fips-140-3;
//     every allowed value except disabled requires TLS)
func paramIndicatesTLS(name, value string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "require_secure_transport", "rds.force_ssl":
		return v == "on" || v == "1"
	case "tls":
		switch v {
		case "enabled", "tls1.2+", "tls1.3+", "fips-140-3":
			return true
		}
	}
	return false
}

// parameterGroupEnforcesTLS scans a resolved parameter group's parameters for an
// enabled TLS/SSL enforcement setting. Each parameter is expected to expose a
// name and value accessor.
func parameterGroupEnforcesTLS(params *plugin.TValue[[]any]) (bool, error) {
	if params == nil {
		return false, nil
	}
	if params.Error != nil {
		return false, params.Error
	}
	for _, p := range params.Data {
		param, ok := p.(interface {
			GetName() *plugin.TValue[string]
			GetValue() *plugin.TValue[string]
		})
		if !ok {
			continue
		}
		name := param.GetName()
		if name.Error != nil {
			return false, name.Error
		}
		value := param.GetValue()
		if value.Error != nil {
			return false, value.Error
		}
		if paramIndicatesTLS(name.Data, value.Data) {
			return true, nil
		}
	}
	return false, nil
}

func (a *mqlAwsRdsDbcluster) transitEncryptionEnabled() (bool, error) {
	pg := a.GetDbClusterParameterGroup()
	if pg.Error != nil {
		return false, pg.Error
	}
	if pg.Data == nil {
		a.TransitEncryptionEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	enforced, err := parameterGroupEnforcesTLS(pg.Data.GetParameters())
	if Is400AccessDeniedError(err) {
		return refusedRead(err, "rds:DescribeDBClusterParameters", &a.TransitEncryptionEnabled)
	}
	return enforced, err
}

func (a *mqlAwsDocumentdbCluster) transitEncryptionEnabled() (bool, error) {
	pg := a.GetParameterGroup()
	if pg.Error != nil {
		return false, pg.Error
	}
	if pg.Data == nil {
		a.TransitEncryptionEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	enforced, err := parameterGroupEnforcesTLS(pg.Data.GetParameters())
	if Is400AccessDeniedError(err) {
		return refusedRead(err, "rds:DescribeDBClusterParameters", &a.TransitEncryptionEnabled)
	}
	return enforced, err
}

// rdsInstanceTLSParameter returns the instance parameter that makes an RDS
// engine refuse unencrypted client connections, or "" for engines that have
// none at the instance level. Aurora sets it in the cluster parameter group,
// Oracle enables TLS through an option group, and Db2 and RDS Custom have no
// such parameter.
func rdsInstanceTLSParameter(engine string) string {
	e := strings.ToLower(strings.TrimSpace(engine))
	switch {
	case e == "postgres":
		return "rds.force_ssl"
	case e == "mysql", e == "mariadb":
		return "require_secure_transport"
	case strings.HasPrefix(e, "sqlserver-"):
		return "rds.force_ssl"
	}
	return ""
}

func (a *mqlAwsRdsDbinstance) transitEncryptionEnabled() (bool, error) {
	paramName := rdsInstanceTLSParameter(a.Engine.Data)
	if paramName == "" {
		a.TransitEncryptionEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	if len(a.cacheParameterGroupNames) == 0 {
		a.TransitEncryptionEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	groups := a.GetParameterGroups()
	if groups.Error != nil {
		return false, groups.Error
	}
	byName := map[string]*mqlAwsRdsParameterGroup{}
	for _, raw := range groups.Data {
		if pg, ok := raw.(*mqlAwsRdsParameterGroup); ok {
			byName[pg.Name.Data] = pg
		}
	}

	// One group that requires TLS settles it. Without one, a group that was
	// not read leaves the answer open.
	var refused error
	var permission string
	for _, name := range a.cacheParameterGroupNames {
		pg := byName[name]
		if pg == nil {
			var err error
			pg, err = a.describeParameterGroup(name)
			if err != nil {
				if !Is400AccessDeniedError(err) {
					return false, err
				}
				refused, permission = err, "rds:DescribeDBParameterGroups"
				continue
			}
		}
		params := pg.GetParameters()
		if params.Error != nil {
			if !Is400AccessDeniedError(params.Error) {
				return false, params.Error
			}
			refused, permission = params.Error, "rds:DescribeDBParameters"
			continue
		}
		for _, p := range params.Data {
			param, ok := p.(*mqlAwsRdsParameterGroupParameter)
			if !ok || param.Name.Data != paramName {
				continue
			}
			if paramIndicatesTLS(param.Name.Data, param.Value.Data) {
				return true, nil
			}
		}
	}
	if refused != nil {
		return refusedRead(refused, permission, &a.TransitEncryptionEnabled)
	}
	return false, nil
}

// describeParameterGroup reads one parameter group of the instance by name.
// The list behind parameterGroups leaves out a region that could not be read
// without saying so; asking for the group itself returns the reason.
func (a *mqlAwsRdsDbinstance) describeParameterGroup(name string) (*mqlAwsRdsParameterGroup, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	resp, err := conn.Rds(a.region).DescribeDBParameterGroups(context.Background(), &rds.DescribeDBParameterGroupsInput{
		DBParameterGroupName: &name,
	})
	if err != nil {
		return nil, err
	}
	if len(resp.DBParameterGroups) == 0 {
		return nil, fmt.Errorf("parameter group %s of instance %s not found", name, a.Arn.Data)
	}
	return newMqlAwsParameterGroup(a.MqlRuntime, a.region, resp.DBParameterGroups[0])
}
