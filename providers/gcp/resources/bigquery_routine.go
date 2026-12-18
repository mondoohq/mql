// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
	bqv2 "google.golang.org/api/bigquery/v2"
)

type mqlGcpProjectBigqueryServiceRoutineInternal struct {
	cacheConnectionName string
}

func (g *mqlGcpProjectBigqueryServiceDataset) routines() ([]any, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId, datasetId := g.ProjectId.Data, g.Id.Data

	svc, err := g.getRESTService()
	if err != nil {
		return nil, err
	}
	ctx := context.Background()

	var routineIds []string
	err = svc.Routines.List(projectId, datasetId).Pages(ctx, func(page *bqv2.ListRoutinesResponse) error {
		for _, r := range page.Routines {
			if r == nil || r.RoutineReference == nil || r.RoutineReference.RoutineId == "" {
				continue
			}
			routineIds = append(routineIds, r.RoutineReference.RoutineId)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	res := []any{}
	for _, routineId := range routineIds {
		// routines.list omits the definition body and the remote function,
		// Spark, and security settings; routines.get returns them.
		r, err := svc.Routines.Get(projectId, datasetId, routineId).Context(ctx).Do()
		if err != nil {
			return nil, err
		}
		mqlRoutine, err := newMqlBigqueryRoutine(g.MqlRuntime, projectId, datasetId, routineId, r)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlRoutine)
	}
	return res, nil
}

func newMqlBigqueryRoutine(runtime *plugin.Runtime, projectId, datasetId, routineId string, r *bqv2.Routine) (*mqlGcpProjectBigqueryServiceRoutine, error) {
	remote := r.RemoteFunctionOptions
	if remote == nil {
		remote = &bqv2.RemoteFunctionOptions{}
	}
	spark := r.SparkOptions
	if spark == nil {
		spark = &bqv2.SparkOptions{}
	}

	res, err := CreateResource(runtime, "gcp.project.bigqueryService.routine", map[string]*llx.RawData{
		"id":                            llx.StringData(routineId),
		"datasetId":                     llx.StringData(datasetId),
		"projectId":                     llx.StringData(projectId),
		"language":                      llx.StringData(r.Language),
		"description":                   llx.StringData(r.Description),
		"created":                       bigqueryMillisTime(r.CreationTime),
		"modified":                      bigqueryMillisTime(r.LastModifiedTime),
		"type":                          llx.StringData(r.RoutineType),
		"body":                          llx.StringData(r.DefinitionBody),
		"securityMode":                  llx.StringData(bigqueryEnumValue(r.SecurityMode)),
		"strictMode":                    llx.BoolData(r.StrictMode),
		"determinismLevel":              llx.StringData(bigqueryEnumValue(r.DeterminismLevel)),
		"dataGovernanceType":            llx.StringData(bigqueryEnumValue(r.DataGovernanceType)),
		"importedLibraries":             llx.ArrayData(convert.SliceAnyToInterface(r.ImportedLibraries), types.String),
		"remoteFunctionEndpoint":        llx.StringData(remote.Endpoint),
		"remoteFunctionMaxBatchingRows": llx.IntData(remote.MaxBatchingRows),
		"sparkRuntimeVersion":           llx.StringData(spark.RuntimeVersion),
		"sparkContainerImage":           llx.StringData(spark.ContainerImage),
		"sparkMainFileUri":              llx.StringData(spark.MainFileUri),
	})
	if err != nil {
		return nil, err
	}
	routine := res.(*mqlGcpProjectBigqueryServiceRoutine)
	routine.cacheConnectionName = bigqueryRoutineConnection(r)
	return routine, nil
}

// bigqueryRoutineConnection returns the connection a routine runs through: the
// remote function's connection, or the Spark procedure's.
func bigqueryRoutineConnection(r *bqv2.Routine) string {
	if r == nil {
		return ""
	}
	if r.RemoteFunctionOptions != nil && r.RemoteFunctionOptions.Connection != "" {
		return r.RemoteFunctionOptions.Connection
	}
	if r.SparkOptions != nil && r.SparkOptions.Connection != "" {
		return r.SparkOptions.Connection
	}
	return ""
}

// bigqueryEnumValue drops the *_UNSPECIFIED placeholder the REST API reports for
// an enum the resource does not set, so an unset value reads as empty.
func bigqueryEnumValue(v string) string {
	if len(v) >= len("_UNSPECIFIED") && v[len(v)-len("_UNSPECIFIED"):] == "_UNSPECIFIED" {
		return ""
	}
	return v
}

func (g *mqlGcpProjectBigqueryServiceRoutine) connection() (*mqlGcpProjectBigqueryServiceConnection, error) {
	if g.cacheConnectionName == "" {
		g.Connection.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return bigqueryConnectionByName(g.MqlRuntime, &g.Connection, g.ProjectId.Data, g.cacheConnectionName)
}
