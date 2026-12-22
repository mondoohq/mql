// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"sort"
	"strings"

	"github.com/gocql/gocql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/cassandra/connection"
	"go.mondoo.com/mql/types"
	"golang.org/x/crypto/bcrypt"
)

// factoryDefault is what Cassandra sets as the default "cassandra" role's
// password on a new cluster with PasswordAuthenticator; it is public.
const factoryDefault = "cassandra"

type mqlCassandraRoleInternal struct {
	// authKeyspace is the keyspace the role was read from, which also holds its
	// permissions.
	authKeyspace string
	// saltedHash is the role's bcrypt hash from system_auth.roles, kept only
	// for hasDefaultPassword and never exposed.
	saltedHash string
}

const (
	// legacyAuthKeyspace holds the roles of Cassandra, and of ScyllaDB before
	// 6.0.
	legacyAuthKeyspace = "system_auth"
	// scyllaAuthKeyspace holds the roles of ScyllaDB 6.0 and later.
	scyllaAuthKeyspace = "system"
)

// roleRow is one row of the roles table.
type roleRow struct {
	name        string
	canLogin    bool
	isSuperuser bool
	memberOf    []string
	hasPassword bool
	saltedHash  string
}

// refusedRead is a roles read the server denied, naming the grant it needed.
type refusedRead struct {
	error
	permission string
}

func (e *refusedRead) Unwrap() error { return e.error }

// readRoles reads the roles table of a keyspace.
func readRoles(session *gocql.Session, keyspace string) ([]roleRow, error) {
	var rows []roleRow
	// system_auth is replicated with SimpleStrategy by default, so in a
	// multi-DC cluster the connected DC may hold no replica of a role row and
	// LOCAL_ONE cannot be met. ONE reads from any replica.
	iter := session.Query(`SELECT role, can_login, is_superuser, member_of, salted_hash FROM ` + keyspace + `.roles`).Consistency(gocql.One).Iter()
	var name string
	var canLogin, isSuperuser bool
	var memberOf []string
	var saltedHash string
	for iter.Scan(&name, &canLogin, &isSuperuser, &memberOf, &saltedHash) {
		mo := make([]string, len(memberOf))
		copy(mo, memberOf)
		rows = append(rows, roleRow{
			name:        name,
			canLogin:    canLogin,
			isSuperuser: isSuperuser,
			memberOf:    mo,
			// salted_hash is the bcrypt hash; expose only its presence, never the value.
			hasPassword: saltedHash != "",
			saltedHash:  saltedHash,
		})
	}
	if err := iter.Close(); err != nil {
		if connection.IsUnauthorized(err) {
			return nil, &refusedRead{error: err, permission: "SELECT ON " + keyspace + ".roles"}
		}
		return nil, err
	}
	return rows, nil
}

// readScyllaRoles reads ScyllaDB's roles and returns the keyspace that holds
// them. ScyllaDB 6.0 moved them from system_auth to system. A cluster upgraded
// from an earlier release has both tables: the new one stays empty until the
// roles are migrated, and the old one is no longer updated after that. So the
// old table counts only while the new one is missing or empty.
func readScyllaRoles(read func(keyspace string) ([]roleRow, error)) (string, []roleRow, error) {
	rows, err := read(scyllaAuthKeyspace)
	missing := connection.IsMissingTable(err)
	if err != nil && !missing {
		return scyllaAuthKeyspace, nil, err
	}
	if len(rows) > 0 {
		return scyllaAuthKeyspace, rows, nil
	}
	rows, err = read(legacyAuthKeyspace)
	if !missing && connection.IsMissingTable(err) {
		// Only the new table exists, and it has no roles.
		return scyllaAuthKeyspace, nil, nil
	}
	return legacyAuthKeyspace, rows, err
}

func (r *mqlCassandraCluster) roles() ([]any, error) {
	conn := cassandraConnection(r.MqlRuntime)
	session, err := conn.Session()
	if err != nil {
		return nil, err
	}
	isScylla, err := conn.IsScyllaDB()
	if err != nil {
		return nil, err
	}

	read := func(keyspace string) ([]roleRow, error) { return readRoles(session, keyspace) }
	keyspace := legacyAuthKeyspace
	var rows []roleRow
	if isScylla {
		keyspace, rows, err = readScyllaRoles(read)
	} else {
		rows, err = read(keyspace)
	}
	if err != nil {
		// Reading all roles needs SELECT on the roles table (or superuser). A
		// denial is an error: an empty list would pass every check on roles.
		// On an AllowAll cluster the roles table is simply empty.
		if denied, ok := errors.AsType[*refusedRead](err); ok {
			if !plugin.StructuredErrors() {
				return []any{}, nil
			}
			return nil, refused(denied.error, denied.permission)
		}
		return nil, err
	}

	sort.Slice(rows, func(i, j int) bool { return rows[i].name < rows[j].name })

	direct := make(map[string]bool, len(rows))
	grantedTo := make(map[string][]string, len(rows))
	for _, row := range rows {
		direct[row.name] = row.isSuperuser
		grantedTo[row.name] = row.memberOf
	}
	effective := effectiveSuperusers(direct, grantedTo)

	serverID := r.__id
	list := []any{}
	for _, row := range rows {
		res, err := CreateResource(r.MqlRuntime, "cassandra.role", map[string]*llx.RawData{
			"__id":                 llx.StringData(serverID + "/role/" + row.name),
			"name":                 llx.StringData(row.name),
			"canLogin":             llx.BoolData(row.canLogin),
			"isSuperuser":          llx.BoolData(row.isSuperuser),
			"isEffectiveSuperuser": llx.BoolData(effective[row.name]),
			"hasPassword":          llx.BoolData(row.hasPassword),
			"memberOf":             llx.ArrayData(toAnySlice(row.memberOf), types.String),
		})
		if err != nil {
			return nil, err
		}
		role := res.(*mqlCassandraRole)
		role.saltedHash = row.saltedHash
		role.authKeyspace = keyspace
		list = append(list, res)
	}
	return list, nil
}

func (r *mqlCassandraRole) hasDefaultPassword() (bool, error) {
	isDefault, known := isDefaultPassword(r.saltedHash)
	if !known {
		r.HasDefaultPassword.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return isDefault, nil
}

// isDefaultPassword reports whether a salted_hash from the roles table is the
// hash of the default password. Cassandra writes jBCrypt's $2a$ hashes, which
// bcrypt compares like its own. ScyllaDB writes the first of bcrypt,
// SHA-512-crypt, SHA-256-crypt, and MD5-crypt that its host supports; known is
// false for the last two, which are not compared. A role without a password
// has an empty hash.
func isDefaultPassword(saltedHash string) (isDefault bool, known bool) {
	switch {
	case saltedHash == "":
		return false, true
	case strings.HasPrefix(saltedHash, sha512CryptPrefix):
		return verifySHA512Crypt(factoryDefault, saltedHash)
	case strings.HasPrefix(saltedHash, "$5$"), strings.HasPrefix(saltedHash, "$1$"):
		return false, false
	}
	return bcrypt.CompareHashAndPassword([]byte(saltedHash), []byte(factoryDefault)) == nil, true
}

func (r *mqlCassandraRole) permissions() ([]any, error) {
	conn := cassandraConnection(r.MqlRuntime)
	session, err := conn.Session()
	if err != nil {
		return nil, err
	}

	type permRow struct {
		resource    string
		permissions []string
	}
	var rows []permRow
	table := r.authKeyspace + ".role_permissions"
	iter := session.Query(`SELECT resource, permissions FROM `+table+` WHERE role = ?`, r.Name.Data).Consistency(gocql.One).Iter()
	var resource string
	var perms []string
	for iter.Scan(&resource, &perms) {
		p := make([]string, len(perms))
		copy(p, perms)
		sort.Strings(p)
		rows = append(rows, permRow{resource: resource, permissions: p})
	}
	if err := iter.Close(); err != nil {
		if connection.IsUnauthorized(err) {
			if !plugin.StructuredErrors() {
				return []any{}, nil
			}
			return nil, refused(err, "SELECT ON "+table)
		}
		if connection.IsMissingTable(err) {
			// ScyllaDB before 6.0 creates the table when CassandraAuthorizer is
			// first configured, so without it no permission was ever granted.
			if isScylla, _ := conn.IsScyllaDB(); isScylla {
				return []any{}, nil
			}
		}
		return nil, err
	}

	sort.Slice(rows, func(i, j int) bool { return rows[i].resource < rows[j].resource })

	list := []any{}
	for _, row := range rows {
		// resource is unique per role (role_permissions PK is (role, resource)),
		// so it makes a stable id regardless of the order rows are returned in.
		res, err := CreateResource(r.MqlRuntime, "cassandra.role.permission", map[string]*llx.RawData{
			"__id":        llx.StringData(r.__id + "/perm/" + row.resource),
			"resource":    llx.StringData(row.resource),
			"permissions": llx.ArrayData(toAnySlice(row.permissions), types.String),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

// effectiveSuperusers resolves superuser status the way Cassandra does: a role
// is a superuser when it has the flag itself or when any role granted to it,
// transitively, has it. grantedTo maps each role to the roles granted to it.
// Grants can form a cycle, so each role walks its own grant closure with a
// visited set; role counts are small enough that a walk per role is cheap.
func effectiveSuperusers(direct map[string]bool, grantedTo map[string][]string) map[string]bool {
	out := make(map[string]bool, len(direct))
	for name := range direct {
		visited := map[string]bool{name: true}
		queue := []string{name}
		for len(queue) > 0 && !out[name] {
			cur := queue[0]
			queue = queue[1:]
			if direct[cur] {
				out[name] = true
				break
			}
			for _, parent := range grantedTo[cur] {
				if !visited[parent] {
					visited[parent] = true
					queue = append(queue, parent)
				}
			}
		}
	}
	return out
}
