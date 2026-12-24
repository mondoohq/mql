// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"regexp"
	"sort"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ejbca/connection"
)

func ejbcaConn(runtime *plugin.Runtime) *connection.EjbcaConnection {
	return runtime.Connection.(*connection.EjbcaConnection)
}

// rootOf returns the instance resource, which holds the lists that the other
// resources resolve their references through.
func rootOf(runtime *plugin.Runtime) (*mqlEjbca, error) {
	r, err := CreateResource(runtime, "ejbca", nil)
	if err != nil {
		return nil, err
	}
	return r.(*mqlEjbca), nil
}

// millis turns EJBCA's milliseconds since 1970 into a time. EJBCA writes -1
// for a time that does not apply; ok is then false.
func millis(ms int64) (time.Time, bool) {
	if ms < 0 {
		return time.Time{}, false
	}
	return time.UnixMilli(ms).UTC(), true
}

func millisData(ms int64) *llx.RawData {
	t, ok := millis(ms)
	if !ok {
		return llx.NilData
	}
	return llx.TimeData(t)
}

func stringOrNil(s *string) *llx.RawData {
	if s == nil || *s == "" {
		return llx.NilData
	}
	return llx.StringData(*s)
}

func stringsAsAny(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

type mqlEjbcaInternal struct {
	lock sync.Mutex

	statusDone bool
	statusErr  error
	relVersion string
	relEdition string

	casDone bool
	casErr  error
	cas     []any

	certsDone bool
	certsErr  error
	certs     []any
}

func (r *mqlEjbca) id() (string, error) {
	return "ejbca", nil
}

// revisionRe reads the release line EJBCA reports, for example
// "EJBCA 9.6.3 Community (74b7e52)".
var revisionRe = regexp.MustCompile(`^EJBCA\s+(\S+)(?:\s+([A-Za-z]+))?`)

// parseRevision splits the release line into version and edition. Both are
// empty for a line of another shape.
func parseRevision(revision string) (version string, edition string) {
	m := revisionRe.FindStringSubmatch(revision)
	if m == nil {
		return "", ""
	}
	return m[1], m[2]
}

func (r *mqlEjbca) fetchStatus() error {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.statusDone {
		return r.statusErr
	}
	r.statusDone = true
	var status struct {
		Revision string `json:"revision"`
	}
	if err := ejbcaConn(r.MqlRuntime).Get(context.Background(), "/v1/ca/status", &status); err != nil {
		r.statusErr = connection.Classify(err)
		return r.statusErr
	}
	r.relVersion, r.relEdition = parseRevision(status.Revision)
	return nil
}

func (r *mqlEjbca) version() (string, error) {
	if err := r.fetchStatus(); err != nil {
		return "", err
	}
	if r.relVersion == "" {
		r.Version.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return r.relVersion, nil
}

func (r *mqlEjbca) edition() (string, error) {
	if err := r.fetchStatus(); err != nil {
		return "", err
	}
	if r.relEdition == "" {
		r.Edition.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return r.relEdition, nil
}

type caRecord struct {
	ID             int64      `json:"id"`
	Name           string     `json:"name"`
	SubjectDN      string     `json:"subject_dn"`
	IssuerDN       string     `json:"issuer_dn"`
	ExpirationDate *time.Time `json:"expiration_date"`
	External       bool       `json:"external"`
}

func (r *mqlEjbca) certificateAuthorities() ([]any, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.casDone {
		return r.cas, r.casErr
	}
	r.casDone = true

	var res struct {
		CAs []caRecord `json:"certificate_authorities"`
	}
	if err := ejbcaConn(r.MqlRuntime).Get(context.Background(), "/v1/ca", &res); err != nil {
		r.casErr = connection.Classify(err)
		return nil, r.casErr
	}
	out := make([]any, 0, len(res.CAs))
	for _, ca := range res.CAs {
		item, err := CreateResource(r.MqlRuntime, "ejbca.certificateAuthority", map[string]*llx.RawData{
			// Two CAs can have one subject, after a renewal with a new
			// name, so the ID tells them apart.
			"__id":      llx.StringData("ejbca.certificateAuthority/" + int64String(ca.ID)),
			"id":        llx.IntData(ca.ID),
			"name":      llx.StringData(ca.Name),
			"subjectDn": llx.StringData(ca.SubjectDN),
			"issuerDn":  llx.StringData(ca.IssuerDN),
			"expiresAt": llx.TimeDataPtr(ca.ExpirationDate),
			"external":  llx.BoolData(ca.External),
		})
		if err != nil {
			r.casErr = err
			return nil, err
		}
		out = append(out, item)
	}
	r.cas = out
	return out, nil
}

// certificateCriteria asks for every certificate a search can return: the
// search needs a criterion, and the two statuses cover the certificates that
// are in use or were revoked.
var certificateCriteria = []map[string]string{
	{"property": "STATUS", "value": "CERT_ACTIVE", "operation": "EQUAL"},
	{"property": "STATUS", "value": "CERT_REVOKED", "operation": "EQUAL"},
}

func (r *mqlEjbca) certificates() ([]any, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.certsDone {
		return r.certs, r.certsErr
	}
	r.certsDone = true

	out := []any{}
	seen := map[string]bool{}
	var createErr error
	err := connection.SearchPaged(context.Background(), ejbcaConn(r.MqlRuntime), "/v2/certificate/search", certificateCriteria, "certificates",
		func(page []certificateRecord) {
			for i := range page {
				rec := page[i]
				// A certificate issued while the pages are read moves
				// the others, so one can come twice.
				if createErr != nil || rec.Fingerprint == "" || seen[rec.Fingerprint] {
					continue
				}
				seen[rec.Fingerprint] = true
				item, err := newCertificate(r.MqlRuntime, &rec)
				if err != nil {
					createErr = err
					continue
				}
				out = append(out, item)
			}
		})
	if err == nil {
		err = createErr
	}
	if err != nil {
		r.certsErr = connection.Classify(err)
		return nil, r.certsErr
	}
	r.certs = out
	return out, nil
}

func (r *mqlEjbca) certificateProfiles() ([]any, error) {
	certs, err := r.certificates()
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, c := range certs {
		if name := c.(*mqlEjbcaCertificate).profileName; name != "" {
			names[name] = true
		}
	}
	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)

	out := make([]any, 0, len(sorted))
	for _, name := range sorted {
		p, err := newCertificateProfile(r.MqlRuntime, name)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
