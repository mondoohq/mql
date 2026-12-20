// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/jenkins/connection"
)

// credentialsViewPermission is the Jenkins permission that reading a
// credentials store needs.
const credentialsViewPermission = "Credentials/View"

// globalDomainName is the reserved name Jenkins gives the default (global)
// domain, which is present in every credentials store: the controller's
// system store and each folder store.
const globalDomainName = "_"

// systemStoreName is the store field of a credential in the controller's
// system store. A folder store is named by the folder's full name.
const systemStoreName = "system"

// jenkinsCredentialData is the identifying metadata fetched for a stored
// credential. Secret material (passwords, private keys, tokens) is never part
// of this response and is never fetched by this provider.
type jenkinsCredentialData struct {
	Id          string `json:"id"`
	TypeName    string `json:"typeName"`
	Description string `json:"description"`
}

// mqlJenkinsCredentialInternal keeps the full name of the folder whose store
// holds the credential, empty for the system store, for the folder accessor.
type mqlJenkinsCredentialInternal struct {
	cacheFolder string
}

// credentials lists stored credential metadata across the controller's system
// store (all of its domains) and the store of every folder, multibranch
// project and organization folder. Only identifying fields (id, typeName,
// description) are requested; secret material is never fetched by this
// provider.
//
// A store that cannot be read fails the list: a shorter list would tell an
// audit that the unread stores hold no credentials.
func (r *mqlJenkins) credentials() ([]any, error) {
	conn := r.conn()
	all := []any{}

	const systemStore = "/credentials/store/system"
	systemIDBase := conn.BaseUrl() + "/credentials/system"

	// Default global domain of the controller's system store.
	sysDefault, err := r.credentialsFromStoreDomain(conn, systemStore, "", globalDomainName, systemIDBase)
	if connection.IsNotFound(err) {
		if err := explainMissingSystemStore(conn); err != nil {
			return nil, err
		}
		return all, nil
	}
	if err != nil {
		return nil, err
	}
	all = append(all, sysDefault...)

	// Additional, non-default domains configured in the system store.
	sysDomains, err := fetchCredentialDomains(conn, systemStore)
	if err != nil {
		return nil, err
	}
	for _, domain := range sysDomains {
		if domain == globalDomainName {
			continue
		}
		creds, err := r.credentialsFromStoreDomain(conn, systemStore, "", domain, systemIDBase)
		if err != nil {
			return nil, err
		}
		all = append(all, creds...)
	}

	// Folder stores, one per folder (all their domains).
	folders, err := fetchFolders(conn)
	if err != nil {
		return nil, err
	}
	for _, f := range folders {
		folderPath := folderJobPath(f.FullName)
		storeBase := folderPath + "/credentials/store/folder"
		idBase := conn.BaseUrl() + folderPath + "/credentials/folder"
		domains, err := fetchCredentialDomains(conn, storeBase)
		if connection.IsNotFound(err) {
			// Measured on 2.580.3: every folder, multibranch project and
			// organization folder has a store, an empty one included, and
			// Jenkins answers 404 for it to a user who can read the folder
			// but lacks Credentials/View there (a folder that does not
			// inherit the global permissions).
			return nil, llx.Forbidden(
				fmt.Errorf("the Jenkins user cannot see the credentials store of %q (404): it needs the %s permission on it", f.FullName, credentialsViewPermission),
				llx.WithPermissions(credentialsViewPermission))
		}
		if err != nil {
			return nil, err
		}
		for _, domain := range domains {
			creds, err := r.credentialsFromStoreDomain(conn, storeBase, f.FullName, domain, idBase)
			if err != nil {
				return nil, err
			}
			all = append(all, creds...)
		}
	}
	return all, nil
}

// explainMissingSystemStore tells apart the two reasons the system store can
// answer 404. Without the credentials plugin, /credentials is missing as well
// and the controller cannot hold credentials, so the list is empty (nil error).
// With the plugin, Jenkins hides the store from a user without
// Credentials/View, measured on Jenkins 2.580.3.
func explainMissingSystemStore(conn *connection.JenkinsConnection) error {
	var probe struct{}
	err := conn.GetJSON(context.Background(), "/credentials", &probe, map[string]string{"tree": "_class"})
	if connection.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return llx.Forbidden(
		fmt.Errorf("the Jenkins user cannot see the system credentials store (404): it needs the %s permission", credentialsViewPermission),
		llx.WithPermissions(credentialsViewPermission))
}

// fetchCredentialDomains lists the domain names configured in a credentials
// store. A store Jenkins answers 404 for is returned as that error: the
// caller knows whether the store is missing or hidden.
func fetchCredentialDomains(conn *connection.JenkinsConnection, storeBase string) ([]string, error) {
	var resp struct {
		Domains map[string]json.RawMessage `json:"domains"`
	}
	err := conn.GetJSON(context.Background(), storeBase, &resp, map[string]string{
		"tree": "domains[urlName]",
	})
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(resp.Domains))
	for name := range resp.Domains {
		names = append(names, name)
	}
	return credentialDomainNames(names), nil
}

// credentialDomainNames drops the names that are not a domain Jenkins can have
// and would leave the store as a path segment ("", "." and ".."), and sorts the
// rest, since the store lists them in map order.
func credentialDomainNames(names []string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		if name == "" || name == "." || name == ".." {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// credentialDomainPath is the API path of a domain in a credentials store, with
// the domain name escaped as one path segment.
func credentialDomainPath(storeBase string, domain string) string {
	return storeBase + "/domain/" + url.PathEscape(domain)
}

// credentialsFromStoreDomain fetches credential metadata for a single store and
// domain and maps each entry to a jenkins.credential resource. folder is the
// full name of the folder that owns the store, empty for the system store.
// idBase seeds the cache key; with the domain it is unique across stores.
func (r *mqlJenkins) credentialsFromStoreDomain(conn *connection.JenkinsConnection, storeBase, folder, domain, idBase string) ([]any, error) {
	var resp struct {
		Credentials []jenkinsCredentialData `json:"credentials"`
	}
	err := conn.GetJSON(context.Background(), credentialDomainPath(storeBase, domain), &resp, map[string]string{
		"tree": "credentials[id,typeName,description]",
	})
	if err != nil {
		return nil, err
	}

	store := folder
	if store == "" {
		store = systemStoreName
	}

	out := make([]any, 0, len(resp.Credentials))
	for _, c := range resp.Credentials {
		res, err := CreateResource(r.MqlRuntime, "jenkins.credential", map[string]*llx.RawData{
			"__id":        llx.StringData(idBase + "/" + domain + "/" + c.Id),
			"id":          llx.StringData(c.Id),
			"typeName":    llx.StringData(c.TypeName),
			"description": llx.StringData(c.Description),
			"domain":      llx.StringData(domain),
			"store":       llx.StringData(store),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlJenkinsCredential).cacheFolder = folder
		out = append(out, res)
	}
	return out, nil
}

// folder resolves the folder whose store holds the credential, from the job
// tree the credential list already read. Null for the system store.
func (c *mqlJenkinsCredential) folder() (*mqlJenkinsJob, error) {
	if c.cacheFolder == "" {
		c.Folder.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	conn := c.MqlRuntime.Connection.(*connection.JenkinsConnection)
	jobs, err := fetchJobTree(conn)
	if err != nil {
		return nil, err
	}
	job := findJob(jobs, c.cacheFolder)
	if job == nil {
		return nil, fmt.Errorf("jenkins.job with fullName %q not found", c.cacheFolder)
	}
	res, err := newMqlJenkinsJob(c.MqlRuntime, *job)
	if err != nil {
		return nil, err
	}
	return res.(*mqlJenkinsJob), nil
}

// folderJobPath builds the URL path of a folder from its Jenkins fullName
// ("team-a/sub"). Each segment is escaped on its own: job names may carry
// spaces, '#' or '%', which would otherwise truncate or corrupt the path.
// A job name cannot contain "/", so splitting on it is safe.
func folderJobPath(fullName string) string {
	var b strings.Builder
	for _, seg := range strings.Split(fullName, "/") {
		b.WriteString("/job/")
		b.WriteString(url.PathEscape(seg))
	}
	return b.String()
}
