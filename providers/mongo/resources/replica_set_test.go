// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func TestReplicaSetMemberArgs(t *testing.T) {
	// Measured: replSetGetStatus of a mongo:8 container, 2026-12-22, whose set
	// has a second member no server answers for, reduced to the keys read.
	status := bson.M{"set": "rs0", "members": bson.A{
		bson.D{{Key: "_id", Value: int32(0)}, {Key: "name", Value: "localhost:27017"}, {Key: "health", Value: float64(1)}, {Key: "state", Value: int32(1)}, {Key: "stateStr", Value: "PRIMARY"}, {Key: "self", Value: true}},
		bson.D{{Key: "_id", Value: int32(1)}, {Key: "name", Value: "localhost:27018"}, {Key: "health", Value: float64(0)}, {Key: "state", Value: int32(8)}, {Key: "stateStr", Value: "(not reachable/healthy)"}},
	}}
	got := replicaSetMemberArgs("srv", status)
	if len(got) != 2 {
		t.Fatalf("got %d members, want 2", len(got))
	}
	for i, want := range []map[string]any{
		{"__id": "srv/replicaSetMember/0", "host": "localhost:27017", "state": "PRIMARY", "healthy": true, "isSelf": true},
		{"__id": "srv/replicaSetMember/1", "host": "localhost:27018", "state": "(not reachable/healthy)", "healthy": false, "isSelf": false},
	} {
		for field, v := range want {
			equal(t, v, got[i][field].Value)
		}
	}
}

// A server without a replica set has no members to ask for: a request would
// panic here, since the instance has no connection.
func TestReplicaSetFieldsStandalone(t *testing.T) {
	r := &mqlMongoInstance{}
	r.replicaSetFetched = true
	name, err := r.replicaSetName()
	mustNoError(t, err)
	equal(t, "", name)
	equal(t, true, r.ReplicaSetName.IsNull())
	members, err := r.replicaSetMembers()
	mustNoError(t, err)
	equal(t, []any{}, members)
}
