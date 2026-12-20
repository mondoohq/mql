// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/resources/rdap"
	"go.mondoo.com/mql/types"
)

// rdapTimeout bounds one registration lookup, bootstrap included.
const rdapTimeout = 60 * time.Second

// rdapClient returns the client used for registration lookups. Tests replace
// it to point at an httptest server.
var rdapClient = rdap.DefaultClient

type mqlDomainNameRegistrationRecordInternal struct {
	lock       sync.Mutex
	relatedURL string
	// registrantSeen is true when the registry answer carried a registrant
	// entity, redacted or not; the registrar record is then not consulted.
	registrantSeen bool
	registrantOrg  string
}

func (d *mqlDomainName) registration() (*mqlDomainNameRegistrationRecord, error) {
	host := d.Fqdn.Data
	if parsed := net.ParseIP(host); parsed != nil || host == "" {
		d.Registration.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	registrable, err := rdap.RegistrableDomain(host)
	if err != nil {
		return nil, llx.NotApplicable(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), rdapTimeout)
	defer cancel()
	reg, err := rdapClient().Lookup(ctx, registrable)
	if errors.Is(err, rdap.ErrNotFound) {
		d.Registration.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if err != nil {
		return nil, classifyRDAPError(registrable, err)
	}
	return newRegistrationRecord(d.MqlRuntime, registrable, reg)
}

func newRegistrationRecord(runtime *plugin.Runtime, registrable string, reg *rdap.Registration) (*mqlDomainNameRegistrationRecord, error) {
	ldh := reg.LDHName
	if ldh == "" {
		ldh = registrable
	}

	nameservers := make([]any, 0, len(reg.Nameservers))
	for _, ns := range reg.Nameservers {
		r, err := NewResource(runtime, "dns", map[string]*llx.RawData{"fqdn": llx.StringData(ns)})
		if err != nil {
			return nil, err
		}
		nameservers = append(nameservers, r)
	}

	res, err := CreateResource(runtime, "domainName.registrationRecord", map[string]*llx.RawData{
		"__id":             llx.StringData("domainName.registrationRecord/" + ldh),
		"ldhName":          llx.StringData(ldh),
		"handle":           llx.StringData(reg.Handle),
		"registrarName":    llx.StringData(reg.RegistrarName),
		"registrarIanaId":  llx.IntDataPtr(reg.RegistrarIANAID),
		"registeredAt":     llx.TimeDataPtr(reg.RegisteredAt),
		"expiresAt":        llx.TimeDataPtr(reg.ExpiresAt),
		"lastChangedAt":    llx.TimeDataPtr(reg.LastChangedAt),
		"status":           llx.ArrayData(llx.TArr2Raw(nonNil(reg.Status)), types.String),
		"eppStatus":        llx.ArrayData(llx.TArr2Raw(rdap.EPPStatus(reg.Status)), types.String),
		"transferLocked":   llx.BoolData(reg.TransferLocked()),
		"nameservers":      llx.ArrayData(nameservers, types.Resource("dns")),
		"delegationSigned": llx.BoolDataPtr(reg.DelegationSigned),
	})
	if err != nil {
		return nil, err
	}
	rec := res.(*mqlDomainNameRegistrationRecord)
	rec.relatedURL = reg.RelatedURL
	rec.registrantSeen = reg.HasRegistrant
	rec.registrantOrg = reg.RegistrantOrganization
	return rec, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (r *mqlDomainNameRegistrationRecord) registrantOrganization() (string, error) {
	r.lock.Lock()
	defer r.lock.Unlock()

	org := r.registrantOrg
	if !r.registrantSeen && r.relatedURL != "" {
		ctx, cancel := context.WithTimeout(context.Background(), rdapTimeout)
		defer cancel()
		related, err := rdapClient().LookupURL(ctx, r.relatedURL)
		switch {
		case errors.Is(err, rdap.ErrNotFound):
			// the registrar holds no record of its own; nothing published
		case err != nil:
			return "", classifyRDAPError(r.LdhName.Data, err)
		default:
			org = related.RegistrantOrganization
		}
	}
	if org == "" {
		r.RegistrantOrganization.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return org, nil
}

// classifyRDAPError maps a lookup failure to an error kind (ADR 046). A TLD
// without an RDAP service is not applicable; an outage is unavailable, so a
// check on the registration fails loudly rather than passing on a null.
func classifyRDAPError(domain string, err error) error {
	if errors.Is(err, rdap.ErrNoService) {
		return llx.NotApplicable(errors.New("cannot read the registration of " + domain + ": " + err.Error()))
	}
	var httpErr *rdap.HTTPError
	if errors.As(err, &httpErr) {
		var opts []llx.ErrorOption
		if httpErr.RetryAfter > 0 {
			opts = append(opts, llx.WithRetryAfter(httpErr.RetryAfter))
		}
		switch {
		case httpErr.StatusCode == http.StatusTooManyRequests:
			return llx.TooManyRequests(err, opts...)
		case httpErr.StatusCode == http.StatusUnauthorized:
			return llx.Unauthenticated(err)
		case httpErr.StatusCode == http.StatusForbidden:
			return llx.Forbidden(err)
		case httpErr.StatusCode >= 500:
			return llx.Unavailable(err, opts...)
		}
		return err
	}
	var malformed *rdap.MalformedError
	if errors.As(err, &malformed) {
		return llx.MalformedData(err)
	}
	if isTransportError(err) {
		log.Debug().Err(err).Str("domain", domain).Msg("rdap lookup failed")
		return llx.Unavailable(err)
	}
	return err
}

// isTransportError reports a failure to reach the server at all: a timeout,
// a refused or reset connection, or a name that did not resolve.
func isTransportError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr)
}
