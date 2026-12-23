// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// setName reads the name of the replica set from hello, which needs no
// privilege. It is "" for a server that is not an initiated member of one.
func (r *mqlMongoInstance) setName() (string, error) {
	r.replicaSetLock.Lock()
	defer r.replicaSetLock.Unlock()
	if r.replicaSetFetched {
		return r.replicaSet, r.replicaSetErr
	}
	var hello bson.M
	if err := mongoConnection(r.MqlRuntime).RunAdminCommand(bson.D{{Key: "hello", Value: 1}}, &hello); err != nil {
		r.replicaSetErr = classifyRefusal(err, "hello")
	} else {
		r.replicaSet = toStr(hello["setName"])
	}
	r.replicaSetFetched = true
	return r.replicaSet, r.replicaSetErr
}

func (r *mqlMongoInstance) replicaSetName() (string, error) {
	name, err := r.setName()
	if err != nil {
		return "", err
	}
	if name == "" {
		r.ReplicaSetName.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return name, nil
}

func (r *mqlMongoInstance) replicaSetMembers() ([]any, error) {
	name, err := r.setName()
	if err != nil {
		return nil, err
	}
	if name == "" {
		// replSetGetStatus is an error on a server without a replica set.
		return []any{}, nil
	}
	var status bson.M
	if err := mongoConnection(r.MqlRuntime).RunAdminCommand(bson.D{{Key: "replSetGetStatus", Value: 1}}, &status); err != nil {
		return nil, classifyRefusal(err, "replSetGetStatus")
	}

	list := []any{}
	for _, args := range replicaSetMemberArgs(r.__id, status) {
		res, err := CreateResource(r.MqlRuntime, "mongo.replicaSetMember", args)
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

// replicaSetMemberArgs maps the members of a replSetGetStatus answer to their
// MQL field values.
func replicaSetMemberArgs(serverID string, status bson.M) []map[string]*llx.RawData {
	var list []map[string]*llx.RawData
	for _, m := range asArray(status["members"]) {
		member := asMap(m)
		list = append(list, map[string]*llx.RawData{
			"__id":    llx.StringData(serverID + "/replicaSetMember/" + intToStr(toInt(member["_id"]))),
			"host":    llx.StringData(toStr(member["name"])),
			"state":   llx.StringData(toStr(member["stateStr"])),
			"healthy": llx.BoolData(toInt(member["health"]) == 1),
			"isSelf":  llx.BoolData(toBool(member["self"])),
		})
	}
	return list
}
