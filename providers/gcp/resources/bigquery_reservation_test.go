// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"cloud.google.com/go/bigquery/reservation/apiv1/reservationpb"
	"github.com/stretchr/testify/assert"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestReservationReplicationStatus(t *testing.T) {
	// Synthetic: no secondary location, a healthy replica, and a failed one.
	assert.Nil(t, reservationReplicationStatus(nil))

	ts := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ok := reservationReplicationStatus(&reservationpb.Reservation_ReplicationStatus{
		LastReplicationTime: timestamppb.New(ts),
		Error:               &statuspb.Status{},
	})
	assert.Equal(t, ts, ok["lastReplicationTime"])
	assert.Nil(t, ok["lastErrorTime"])
	assert.Nil(t, ok["error"])

	failed := reservationReplicationStatus(&reservationpb.Reservation_ReplicationStatus{
		Error: &statuspb.Status{Code: 14, Message: "unavailable"},
	})
	assert.Equal(t, map[string]any{"code": int64(14), "message": "unavailable"}, failed["error"])
}

func TestReservationAssigneeId(t *testing.T) {
	// Synthetic: each assignee kind.
	assert.Equal(t, "my-project", reservationAssigneeId("projects/my-project", "projects"))
	assert.Equal(t, "", reservationAssigneeId("folders/123", "projects"))
	assert.Equal(t, "123", reservationAssigneeId("folders/123", "folders"))
	assert.Equal(t, "", reservationAssigneeId("projects/", "projects"))
	assert.Equal(t, "", reservationAssigneeId("projects/a/b", "projects"))
}

func TestRpcStatusDict(t *testing.T) {
	assert.Nil(t, rpcStatusDict(nil))
	assert.Nil(t, rpcStatusDict(&statuspb.Status{}))
	assert.Equal(t, map[string]any{"code": int64(8), "message": "quota"}, rpcStatusDict(&statuspb.Status{Code: 8, Message: "quota"}))
}

func TestBiReservationConfigured(t *testing.T) {
	// Synthetic: the placeholder every location answers with, and real ones.
	assert.False(t, biReservationConfigured(nil))
	assert.False(t, biReservationConfigured(&reservationpb.BiReservation{Name: "projects/p/locations/US/biReservation"}))
	assert.True(t, biReservationConfigured(&reservationpb.BiReservation{Size: 1 << 30}))
	assert.True(t, biReservationConfigured(&reservationpb.BiReservation{PreferredTables: []*reservationpb.TableReference{{ProjectId: "p", DatasetId: "d", TableId: "t"}}}))
}
