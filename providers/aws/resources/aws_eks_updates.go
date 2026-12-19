// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
	"golang.org/x/sync/errgroup"
)

func (a *mqlAwsEksCluster) updates() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Eks(a.Region.Data)
	ctx := context.Background()
	name := a.Name.Data

	ids := []string{}
	paginator := eks.NewListUpdatesPaginator(svc, &eks.ListUpdatesInput{Name: &name})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("eks:ListUpdates"))
			}
			return nil, err
		}
		ids = append(ids, page.UpdateIds...)
	}

	updates := make([]*ekstypes.Update, len(ids))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(5)
	for i, id := range ids {
		g.Go(func() error {
			out, err := svc.DescribeUpdate(gctx, &eks.DescribeUpdateInput{Name: &name, UpdateId: &id})
			if err != nil {
				if _, ok := errors.AsType[*ekstypes.ResourceNotFoundException](err); ok {
					return nil
				}
				if Is400AccessDeniedError(err) {
					return llx.Forbidden(err, llx.WithPermissions("eks:DescribeUpdate"))
				}
				return err
			}
			updates[i] = out.Update
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}

	res := []any{}
	for _, u := range updates {
		if u == nil {
			continue
		}
		mqlUpdate, err := newMqlAwsEksUpdate(a.MqlRuntime, a.Arn.Data, u)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlUpdate)
	}
	return res, nil
}

func newMqlAwsEksUpdate(runtime *plugin.Runtime, clusterArn string, u *ekstypes.Update) (*mqlAwsEksUpdate, error) {
	var cancelStatus, cancelReason *string
	if u.Cancellation != nil {
		cancelStatus = nonEmptyEnum(u.Cancellation.Status)
		cancelReason = u.Cancellation.Reason
	}
	res, err := CreateResource(runtime, "aws.eks.update",
		map[string]*llx.RawData{
			"__id":               llx.StringData(clusterArn + "/update/" + convert.ToValue(u.Id)),
			"id":                 llx.StringDataPtr(u.Id),
			"type":               llx.StringDataPtr(nonEmptyEnum(u.Type)),
			"status":             llx.StringDataPtr(nonEmptyEnum(u.Status)),
			"createdAt":          llx.TimeDataPtr(u.CreatedAt),
			"params":             llx.MapData(eksUpdateParams(u.Params), types.String),
			"errors":             llx.ArrayData(eksUpdateErrors(u.Errors), types.Dict),
			"cancellationStatus": llx.StringDataPtr(cancelStatus),
			"cancellationReason": llx.StringDataPtr(cancelReason),
		})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsEksUpdate), nil
}

// eksUpdateParams maps each parameter type to its value. A parameter without
// a type is left out.
func eksUpdateParams(params []ekstypes.UpdateParam) map[string]any {
	res := make(map[string]any, len(params))
	for _, p := range params {
		if p.Type == "" {
			continue
		}
		res[string(p.Type)] = convert.ToValue(p.Value)
	}
	return res
}

func eksUpdateErrors(errs []ekstypes.ErrorDetail) []any {
	res := make([]any, 0, len(errs))
	for _, e := range errs {
		ids := make([]any, 0, len(e.ResourceIds))
		for _, id := range e.ResourceIds {
			ids = append(ids, id)
		}
		res = append(res, map[string]any{
			"errorCode":    string(e.ErrorCode),
			"errorMessage": convert.ToValue(e.ErrorMessage),
			"resourceIds":  ids,
		})
	}
	return res
}

func (a *mqlAwsEksUpdate) id() (string, error) {
	return a.__id, nil
}
