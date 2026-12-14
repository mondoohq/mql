// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/emr"
	emrtypes "github.com/aws/aws-sdk-go-v2/service/emr/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

// systemTablesConfigurations reads every platform's system tables
// configuration in each region. GetSystemTablesConfiguration answers for every
// platform, including ones never configured (Mode NONE), so a region yields one
// entry per platform.
func (a *mqlAwsEmr) systemTablesConfigurations() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "emr/systemTables", func(ctx context.Context, region string) ([]any, error) {
		out, err := conn.Emr(region).GetSystemTablesConfiguration(ctx, &emr.GetSystemTablesConfigurationInput{})
		if err != nil {
			return nil, err
		}
		res := make([]any, 0, len(out.Configurations))
		for _, c := range out.Configurations {
			mqlCfg, err := CreateResource(a.MqlRuntime, ResourceAwsEmrSystemTablesConfiguration, emrSystemTablesConfigurationArgs(region, c))
			if err != nil {
				return nil, err
			}
			cfg := mqlCfg.(*mqlAwsEmrSystemTablesConfiguration)
			if c.EncryptionConfiguration != nil {
				cfg.cacheKmsKeyArn = c.EncryptionConfiguration.KmsKeyArn
			}
			res = append(res, cfg)
		}
		return res, nil
	})
}

// emrSystemTablesConfigurationArgs maps one platform's configuration. The
// table statuses are keyed by table type.
func emrSystemTablesConfigurationArgs(region string, c emrtypes.SystemTablesConfigurationSummary) map[string]*llx.RawData {
	platform := string(c.Platform)
	var mode *string
	if c.SystemTables != nil {
		mode = nonEmptyEnum(c.SystemTables.Mode)
	}
	statuses := make(map[string]any, len(c.Tables))
	for _, t := range c.Tables {
		if t.TableType == "" {
			continue
		}
		statuses[string(t.TableType)] = string(t.Status)
	}
	return map[string]*llx.RawData{
		"__id":          llx.StringData("aws.emr.systemTablesConfiguration/" + region + "/" + platform),
		"platform":      llx.StringData(platform),
		"region":        llx.StringData(region),
		"mode":          llx.StringDataPtr(mode),
		"tableStatuses": llx.MapData(statuses, types.String),
	}
}

type mqlAwsEmrSystemTablesConfigurationInternal struct {
	cacheKmsKeyArn *string
}

func (a *mqlAwsEmrSystemTablesConfiguration) kmsKey() (*mqlAwsKmsKey, error) {
	return resolveKmsKeyRef(a.MqlRuntime, a.cacheKmsKeyArn, a.Region.Data, &a.KmsKey.State)
}
