// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strings"

	bqreservation "cloud.google.com/go/bigquery/reservation/apiv1"
	"cloud.google.com/go/bigquery/reservation/apiv1/reservationpb"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (g *mqlGcpProjectBigqueryService) reservations() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(bqreservation.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := bqreservation.NewClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	return listBigqueryLocations(func(location string) ([]any, error) {
		var res []any
		it := client.ListReservations(ctx, &reservationpb.ListReservationsRequest{
			Parent: fmt.Sprintf("projects/%s/locations/%s", projectId, location),
		})
		for {
			r, err := it.Next()
			if err == iterator.Done {
				break
			}
			if err != nil {
				return nil, err
			}

			autoscale, err := protoToDict(r.Autoscale)
			if err != nil {
				return nil, err
			}

			var created, updated *llx.RawData
			if r.CreationTime != nil {
				created = llx.TimeData(r.CreationTime.AsTime())
			} else {
				created = llx.NilData
			}
			if r.UpdateTime != nil {
				updated = llx.TimeData(r.UpdateTime.AsTime())
			} else {
				updated = llx.NilData
			}

			mqlRes, err := CreateResource(g.MqlRuntime, "gcp.project.bigqueryService.reservation", map[string]*llx.RawData{
				"name":                    llx.StringData(r.Name),
				"projectId":               llx.StringData(projectId),
				"location":                llx.StringData(location),
				"slotCapacity":            llx.IntData(r.SlotCapacity),
				"ignoreIdleSlots":         llx.BoolData(r.IgnoreIdleSlots),
				"autoscale":               llx.DictData(autoscale),
				"concurrency":             llx.IntData(r.Concurrency),
				"edition":                 llx.StringData(r.Edition.String()),
				"primaryLocation":         llx.StringData(r.PrimaryLocation),
				"secondaryLocation":       llx.StringData(r.SecondaryLocation),
				"originalPrimaryLocation": llx.StringData(r.OriginalPrimaryLocation),
				"labels":                  llx.MapData(convert.MapToInterfaceMap(r.GetLabels()), types.String),
				"created":                 created,
				"updated":                 updated,
				"maxSlots":                llx.IntData(r.GetMaxSlots()),
				"scalingMode":             llx.StringData(r.GetScalingMode().String()),
				"replicationStatus":       llx.DictData(reservationReplicationStatus(r.GetReplicationStatus())),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlRes)
		}
		return res, nil
	})
}

func (g *mqlGcpProjectBigqueryServiceReservation) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// reservationReplicationStatus flattens a managed disaster-recovery
// reservation's replication status. A nil status (no secondary location) is
// null.
func reservationReplicationStatus(rs *reservationpb.Reservation_ReplicationStatus) map[string]any {
	if rs == nil {
		return nil
	}
	ts := func(t *timestamppb.Timestamp) any {
		if t == nil {
			return nil
		}
		return t.AsTime()
	}
	var errDict any
	if e := rs.GetError(); e != nil && (e.GetCode() != 0 || e.GetMessage() != "") {
		errDict = map[string]any{"code": int64(e.GetCode()), "message": e.GetMessage()}
	}
	return map[string]any{
		"lastReplicationTime":   ts(rs.GetLastReplicationTime()),
		"lastErrorTime":         ts(rs.GetLastErrorTime()),
		"softFailoverStartTime": ts(rs.GetSoftFailoverStartTime()),
		"error":                 errDict,
	}
}

func (g *mqlGcpProjectBigqueryServiceReservation) assignments() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(bqreservation.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}
	client, err := bqreservation.NewClient(context.Background(), option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	ctx := context.Background()
	res := []any{}
	it := client.ListAssignments(ctx, &reservationpb.ListAssignmentsRequest{Parent: g.Name.Data})
	for {
		a, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			if rerr := classifyRefusal(err, "bigquery.reservationAssignments.list"); rerr != nil {
				return nil, rerr
			}
			return nil, err
		}
		mqlA, err := CreateResource(g.MqlRuntime, "gcp.project.bigqueryService.reservation.assignment", map[string]*llx.RawData{
			"name":     llx.StringData(a.GetName()),
			"assignee": llx.StringData(a.GetAssignee()),
			"jobType":  llx.StringData(a.GetJobType().String()),
			"state":    llx.StringData(a.GetState().String()),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlA)
	}
	return res, nil
}

func (g *mqlGcpProjectBigqueryServiceReservationAssignment) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// reservationAssigneeId returns the ID of an assignee of the given kind
// ("projects", "folders", "organizations"), or "" when the assignee is of
// another kind.
func reservationAssigneeId(assignee, kind string) string {
	id, ok := strings.CutPrefix(assignee, kind+"/")
	if !ok || id == "" || strings.Contains(id, "/") {
		return ""
	}
	return id
}

func (g *mqlGcpProjectBigqueryServiceReservationAssignment) project() (*mqlGcpProject, error) {
	if g.Assignee.Error != nil {
		return nil, g.Assignee.Error
	}
	p, err := projectRefById(g.MqlRuntime, reservationAssigneeId(g.Assignee.Data, "projects"))
	if err != nil {
		return nil, err
	}
	if p == nil {
		g.Project.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}

func (g *mqlGcpProjectBigqueryServiceReservationAssignment) folder() (*mqlGcpFolder, error) {
	if g.Assignee.Error != nil {
		return nil, g.Assignee.Error
	}
	f, err := parentFolderFromId(g.Assignee.Data, g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if f == nil {
		g.Folder.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return f, nil
}

func (g *mqlGcpProjectBigqueryService) capacityCommitments() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(bqreservation.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}
	client, err := bqreservation.NewClient(context.Background(), option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()
	ctx := context.Background()

	return listBigqueryLocations(func(location string) ([]any, error) {
		var res []any
		it := client.ListCapacityCommitments(ctx, &reservationpb.ListCapacityCommitmentsRequest{
			Parent: fmt.Sprintf("projects/%s/locations/%s", projectId, location),
		})
		for {
			c, err := it.Next()
			if err == iterator.Done {
				break
			}
			if err != nil {
				return nil, err
			}
			mqlC, err := CreateResource(g.MqlRuntime, "gcp.project.bigqueryService.capacityCommitment", map[string]*llx.RawData{
				"name":                llx.StringData(c.GetName()),
				"projectId":           llx.StringData(projectId),
				"location":            llx.StringData(location),
				"slotCount":           llx.IntData(c.GetSlotCount()),
				"plan":                llx.StringData(c.GetPlan().String()),
				"renewalPlan":         llx.StringData(c.GetRenewalPlan().String()),
				"state":               llx.StringData(c.GetState().String()),
				"edition":             llx.StringData(c.GetEdition().String()),
				"isFlatRate":          llx.BoolData(c.GetIsFlatRate()),
				"commitmentStartTime": llx.TimeDataPtr(timestampAsTimePtr(c.GetCommitmentStartTime())),
				"commitmentEndTime":   llx.TimeDataPtr(timestampAsTimePtr(c.GetCommitmentEndTime())),
				"failureStatus":       llx.DictData(rpcStatusDict(c.GetFailureStatus())),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlC)
		}
		return res, nil
	})
}

func (g *mqlGcpProjectBigqueryServiceCapacityCommitment) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// rpcStatusDict returns a google.rpc.Status as a dict with code and message,
// or nil when the status is unset or OK.
func rpcStatusDict(st *statuspb.Status) map[string]any {
	if st == nil || (st.GetCode() == 0 && st.GetMessage() == "") {
		return nil
	}
	return map[string]any{"code": int64(st.GetCode()), "message": st.GetMessage()}
}

type mqlGcpProjectBigqueryServiceBiReservationInternal struct {
	cachePreferredTables []*reservationpb.TableReference
}

func (g *mqlGcpProjectBigqueryService) biReservations() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(bqreservation.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}
	client, err := bqreservation.NewClient(context.Background(), option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()
	ctx := context.Background()

	return listBigqueryLocations(func(location string) ([]any, error) {
		bi, err := client.GetBiReservation(ctx, &reservationpb.GetBiReservationRequest{
			Name: fmt.Sprintf("projects/%s/locations/%s/biReservation", projectId, location),
		})
		if err != nil {
			return nil, err
		}
		// Every location answers with a BI Engine reservation; one with no
		// memory and no preferred tables is the placeholder for "none".
		if !biReservationConfigured(bi) {
			return nil, nil
		}
		mqlBi, err := CreateResource(g.MqlRuntime, "gcp.project.bigqueryService.biReservation", map[string]*llx.RawData{
			"name":      llx.StringData(bi.GetName()),
			"projectId": llx.StringData(projectId),
			"location":  llx.StringData(location),
			"size":      llx.IntData(bi.GetSize()),
			"updated":   llx.TimeDataPtr(timestampAsTimePtr(bi.GetUpdateTime())),
		})
		if err != nil {
			return nil, err
		}
		mqlBi.(*mqlGcpProjectBigqueryServiceBiReservation).cachePreferredTables = bi.GetPreferredTables()
		return []any{mqlBi}, nil
	})
}

// biReservationConfigured reports whether a BI Engine reservation reserves
// any memory or names any preferred table.
func biReservationConfigured(bi *reservationpb.BiReservation) bool {
	return bi != nil && (bi.GetSize() > 0 || len(bi.GetPreferredTables()) > 0)
}

func (g *mqlGcpProjectBigqueryServiceBiReservation) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectBigqueryServiceBiReservation) preferredTables() ([]any, error) {
	res := []any{}
	for _, t := range g.cachePreferredTables {
		// Only tables of the reservation's own project are resolved.
		if t == nil || t.GetProjectId() != g.ProjectId.Data || t.GetDatasetId() == "" || t.GetTableId() == "" {
			continue
		}
		table, err := bigqueryTableByRef(g.MqlRuntime, t.GetProjectId(), t.GetDatasetId(), t.GetTableId())
		if err != nil {
			return nil, err
		}
		if table != nil {
			res = append(res, table)
		}
	}
	return res, nil
}
