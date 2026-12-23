// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/url"
	"sort"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/elasticsearch/connection"
	"go.mondoo.com/mql/types"
)

// esServiceAccount is one account from GET /_security/service. Built-in
// accounts carry a role descriptor; user-managed accounts carry roles, an
// enabled flag, and who created and last updated them. Clusters that predate
// user-managed accounts omit type.
type esServiceAccount struct {
	Type           string              `json:"type"`
	RoleDescriptor *esRole             `json:"role_descriptor"`
	Enabled        *bool               `json:"enabled"`
	Roles          []string            `json:"roles"`
	Description    *string             `json:"description"`
	CreatedAt      *int64              `json:"created_at"`
	CreatedBy      *esServiceAccAuthor `json:"created_by"`
	UpdatedAt      *int64              `json:"updated_at"`
	UpdatedBy      *esServiceAccAuthor `json:"updated_by"`
}

type esServiceAccAuthor struct {
	Username string `json:"username"`
}

// esServiceCredentials is the answer of
// GET /_security/service/{namespace}/{service}/credential.
type esServiceCredentials struct {
	Count            int64                     `json:"count"`
	Tokens           map[string]map[string]any `json:"tokens"`
	NodesCredentials struct {
		FileTokens map[string]struct {
			Nodes []string `json:"nodes"`
		} `json:"file_tokens"`
	} `json:"nodes_credentials"`
}

// mqlElasticsearchServiceAccountInternal caches the built-in role descriptor
// and the account's credentials, read once for the token fields.
type mqlElasticsearchServiceAccountInternal struct {
	cacheDescriptor *esRole
	credLock        sync.Mutex
	credFetched     bool
	credentials     *esServiceCredentials
	credErr         error
}

// pathServiceAccounts lists the service accounts of the cluster. Without the
// type parameter, a cluster that has user-managed accounts lists only the
// built-in ones.
const (
	pathServiceAccounts         = "/_security/service"
	pathServiceAccountsAllTypes = pathServiceAccounts + "?type=built_in,user_managed"
)

// fetchServiceAccounts reads every service account, built-in and user-managed.
// A release without user-managed accounts rejects the type parameter; its
// listing without the parameter is complete.
func fetchServiceAccounts(conn *connection.ElasticsearchConnection) (map[string]esServiceAccount, error) {
	var resp map[string]esServiceAccount
	err := conn.Get(pathServiceAccountsAllTypes, &resp)
	if connection.IsUnrecognizedParameter(err) {
		err = conn.Get(pathServiceAccounts, &resp)
	}
	return resp, err
}

func (r *mqlElasticsearchCluster) serviceAccounts() ([]any, error) {
	resp, err := fetchServiceAccounts(esConnection(r.MqlRuntime))
	if err != nil {
		return refusedList(err, "read_security")
	}

	principals := make([]string, 0, len(resp))
	for p := range resp {
		principals = append(principals, p)
	}
	sort.Strings(principals)

	list := []any{}
	for _, principal := range principals {
		acct := resp[principal]
		res, err := CreateResource(r.MqlRuntime, "elasticsearch.serviceAccount", serviceAccountArgs(r.__id, principal, acct))
		if err != nil {
			return nil, err
		}
		sa := res.(*mqlElasticsearchServiceAccount)
		sa.cacheDescriptor = acct.RoleDescriptor
		list = append(list, sa)
	}
	return list, nil
}

// serviceAccountArgs maps one service account to its MQL field values.
func serviceAccountArgs(clusterID, principal string, acct esServiceAccount) map[string]*llx.RawData {
	namespace, service, _ := strings.Cut(principal, "/")

	acctType := acct.Type
	if acctType == "" && acct.RoleDescriptor != nil {
		// Clusters without user-managed accounts omit type; every account
		// they list is built in.
		acctType = "built_in"
	}

	var clusterPrivs []string
	if acct.RoleDescriptor != nil {
		clusterPrivs = acct.RoleDescriptor.Cluster
	}

	return map[string]*llx.RawData{
		"__id":              llx.StringData(clusterID + "/serviceaccount/" + principal),
		"principal":         llx.StringData(principal),
		"namespace":         llx.StringData(namespace),
		"service":           llx.StringData(service),
		"type":              nonEmptyString(acctType),
		"enabled":           llx.BoolDataPtr(acct.Enabled),
		"roles":             llx.ArrayData(toStringSlice(acct.Roles), types.String),
		"description":       llx.StringDataPtr(acct.Description),
		"createdAt":         optionalMillis(acct.CreatedAt),
		"createdBy":         authorName(acct.CreatedBy),
		"updatedAt":         optionalMillis(acct.UpdatedAt),
		"updatedBy":         authorName(acct.UpdatedBy),
		"clusterPrivileges": llx.ArrayData(toStringSlice(clusterPrivs), types.String),
	}
}

// optionalMillis converts an optional epoch-millisecond timestamp, keeping an
// absent or zero value null.
func optionalMillis(ms *int64) *llx.RawData {
	if ms == nil || *ms <= 0 {
		return llx.NilData
	}
	t := epochMillisToTime(*ms)
	return llx.TimeDataPtr(&t)
}

// nonEmptyString maps an empty string, which the cluster sends for an unset
// value, to null.
func nonEmptyString(s string) *llx.RawData {
	if s == "" {
		return llx.NilData
	}
	return llx.StringData(s)
}

func authorName(a *esServiceAccAuthor) *llx.RawData {
	if a == nil {
		return llx.NilData
	}
	return nonEmptyString(a.Username)
}

func (s *mqlElasticsearchServiceAccount) indexPrivileges() ([]any, error) {
	if s.cacheDescriptor == nil {
		return []any{}, nil
	}
	return newIndexPrivileges(s.MqlRuntime, s.__id, s.cacheDescriptor.Indices)
}

// fetchCredentials reads the account's service tokens once for all token
// fields.
func (s *mqlElasticsearchServiceAccount) fetchCredentials() (*esServiceCredentials, error) {
	s.credLock.Lock()
	defer s.credLock.Unlock()
	if s.credFetched {
		return s.credentials, s.credErr
	}
	var resp esServiceCredentials
	path := "/_security/service/" + url.PathEscape(s.Namespace.Data) + "/" + url.PathEscape(s.Service.Data) + "/credential"
	if err := esConnection(s.MqlRuntime).Get(path, &resp); err != nil {
		s.credErr = refusal(err, "read_security")
	} else {
		s.credentials = &resp
	}
	s.credFetched = true
	return s.credentials, s.credErr
}

func (s *mqlElasticsearchServiceAccount) tokenCount() (int64, error) {
	c, err := s.fetchCredentials()
	if err != nil {
		return 0, err
	}
	return c.Count, nil
}

func (s *mqlElasticsearchServiceAccount) indexTokenNames() ([]any, error) {
	c, err := s.fetchCredentials()
	if err != nil {
		return nil, err
	}
	return indexTokenNames(c), nil
}

func (s *mqlElasticsearchServiceAccount) fileTokenNames() ([]any, error) {
	c, err := s.fetchCredentials()
	if err != nil {
		return nil, err
	}
	return fileTokenNames(c), nil
}

// indexTokenNames lists the names of the tokens kept in the security index,
// sorted.
func indexTokenNames(c *esServiceCredentials) []any {
	names := make([]string, 0, len(c.Tokens))
	for name := range c.Tokens {
		names = append(names, name)
	}
	sort.Strings(names)
	return toStringSlice(names)
}

// fileTokenNames lists the names of the tokens defined in the service_tokens
// file of any node, sorted.
func fileTokenNames(c *esServiceCredentials) []any {
	names := make([]string, 0, len(c.NodesCredentials.FileTokens))
	for name := range c.NodesCredentials.FileTokens {
		names = append(names, name)
	}
	sort.Strings(names)
	return toStringSlice(names)
}
