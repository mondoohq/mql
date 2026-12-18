// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// Managed database users carry engine-specific authorization alongside the
// cluster-wide role: Kafka and OpenSearch scope a user to individual topics and
// indices, MongoDB scopes a role to named databases, and MySQL records which
// authentication plugin the user logs in with. The helpers below read each of
// those out of the engine-specific settings blocks, which are nil on every
// other engine.

// databaseUserAuthPlugin returns the MySQL authentication plugin the user
// authenticates with, or "" on other engines.
func databaseUserAuthPlugin(u *godo.DatabaseUser) string {
	if u.MySQLSettings == nil {
		return ""
	}
	return u.MySQLSettings.AuthPlugin
}

// databaseUserKafkaAcls returns the user's Kafka topic grants.
//
// This is a list rather than a topic-keyed map because a user may hold more
// than one grant on the same topic; DigitalOcean gives each grant its own id.
func databaseUserKafkaAcls(u *godo.DatabaseUser) []any {
	if u.Settings == nil {
		return []any{}
	}
	acls := make([]any, 0, len(u.Settings.ACL))
	for _, acl := range u.Settings.ACL {
		if acl == nil {
			continue
		}
		acls = append(acls, map[string]any{
			"id":         acl.ID,
			"topic":      acl.Topic,
			"permission": acl.Permission,
		})
	}
	return acls
}

// databaseUserOpenSearchAcls returns the user's OpenSearch index grants.
func databaseUserOpenSearchAcls(u *godo.DatabaseUser) []any {
	if u.Settings == nil {
		return []any{}
	}
	acls := make([]any, 0, len(u.Settings.OpenSearchACL))
	for _, acl := range u.Settings.OpenSearchACL {
		if acl == nil {
			continue
		}
		acls = append(acls, map[string]any{
			"index":      acl.Index,
			"permission": acl.Permission,
		})
	}
	return acls
}

// databaseUserMongoDatabases returns the MongoDB databases the user's role
// applies to.
func databaseUserMongoDatabases(u *godo.DatabaseUser) []any {
	if u.Settings == nil || u.Settings.MongoUserSettings == nil {
		return []any{}
	}
	dbs := make([]any, 0, len(u.Settings.MongoUserSettings.Databases))
	for _, db := range u.Settings.MongoUserSettings.Databases {
		dbs = append(dbs, db)
	}
	return dbs
}

// databaseUserMongoRole returns the role the user holds on its MongoDB
// databases, or "" on other engines.
func databaseUserMongoRole(u *godo.DatabaseUser) string {
	if u.Settings == nil || u.Settings.MongoUserSettings == nil {
		return ""
	}
	return u.Settings.MongoUserSettings.Role
}

// databaseUserKafkaGrantArgs maps one Kafka topic grant. DigitalOcean gives
// each grant its own id; a grant without one falls back to its position, so
// two grants on the same topic never share a cache key.
func databaseUserKafkaGrantArgs(databaseID, userName string, pos int, acl *godo.KafkaACL) (map[string]*llx.RawData, error) {
	key := acl.ID
	if key == "" {
		key = "#" + strconv.Itoa(pos)
	}
	id, err := resourceID("digitalocean.database.user.kafkaAcl", databaseID, userName, key)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":       llx.StringData(id),
		"id":         stringOrNull(acl.ID),
		"topic":      llx.StringData(acl.Topic),
		"permission": llx.StringData(acl.Permission),
	}, nil
}

// databaseUserOpenSearchGrantArgs maps one OpenSearch index grant. Grants
// carry no id, so the position keys them.
func databaseUserOpenSearchGrantArgs(databaseID, userName string, pos int, acl *godo.OpenSearchACL) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.database.user.opensearchAcl", databaseID, userName, strconv.Itoa(pos))
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":       llx.StringData(id),
		"index":      llx.StringData(acl.Index),
		"permission": llx.StringData(acl.Permission),
	}, nil
}

// databaseUserGrants builds the typed Kafka and OpenSearch grant resources of
// a user. Both lists are empty on every other engine.
func databaseUserGrants(runtime *plugin.Runtime, databaseID string, u *godo.DatabaseUser) (kafka, opensearch *llx.RawData, err error) {
	kafkaList := []any{}
	osList := []any{}
	if u.Settings != nil {
		for i, acl := range u.Settings.ACL {
			if acl == nil {
				continue
			}
			args, err := databaseUserKafkaGrantArgs(databaseID, u.Name, i, acl)
			if err != nil {
				return nil, nil, err
			}
			res, err := CreateResource(runtime, "digitalocean.database.user.kafkaAcl", args)
			if err != nil {
				return nil, nil, err
			}
			kafkaList = append(kafkaList, res)
		}
		for i, acl := range u.Settings.OpenSearchACL {
			if acl == nil {
				continue
			}
			args, err := databaseUserOpenSearchGrantArgs(databaseID, u.Name, i, acl)
			if err != nil {
				return nil, nil, err
			}
			res, err := CreateResource(runtime, "digitalocean.database.user.opensearchAcl", args)
			if err != nil {
				return nil, nil, err
			}
			osList = append(osList, res)
		}
	}
	return llx.ArrayData(kafkaList, types.Resource("digitalocean.database.user.kafkaAcl")),
		llx.ArrayData(osList, types.Resource("digitalocean.database.user.opensearchAcl")), nil
}
