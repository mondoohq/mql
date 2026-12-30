// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/shadowscatcher/shodan"
	"github.com/shadowscatcher/shodan/models"
	"github.com/shadowscatcher/shodan/search"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/shodan/connection"
)

func initShodanDomain(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if _, ok := args["name"]; !ok {
		// try to get the ip from the connection
		conn := runtime.Connection.(*connection.ShodanConnection)
		if conn.Conf.Options != nil && conn.Conf.Options["search"] == "domain" {
			args["name"] = llx.StringData(conn.Conf.Host)
		}
	}

	if _, ok := args["name"]; !ok {
		return nil, nil, errors.New("missing required argument 'name'")
	}

	return args, nil, nil
}

func (r *mqlShodanDomain) id() (string, error) {
	return "shodan.domain/" + r.Name.Data, nil
}

// mqlShodanDomainInternal keeps the outcome of the one lookup that fills every
// field, so a refused lookup is an error on each of them and is not repeated.
type mqlShodanDomainInternal struct {
	lock     sync.Mutex
	fetched  bool
	fetchErr error
}

func (r *mqlShodanDomain) fetchBaseInformation() error {
	r.lock.Lock()
	defer r.lock.Unlock()
	if !r.fetched {
		r.fetchErr = r.lookup()
		r.fetched = true
	}
	return r.fetchErr
}

// readDomain reads every page of a domain. Shodan can refuse the pages after
// the first, depending on the plan. The pages read before that are kept, and
// truncated is true. Any other failure fails the whole read.
func readDomain(client *shodan.Client, domain string) (res models.Domain, truncated bool, err error) {
	query := search.DomainQuery{Domain: domain, Page: 1}
	for {
		ctx, status := connection.WithStatus(context.Background())
		page, err := client.DnsDomain(ctx, query)
		if err != nil {
			if query.Page > 1 && connection.IsRefused(*status) {
				log.Warn().Err(err).Str("domain", domain).Int("page", query.Page).
					Msg("Shodan refused a further page of DNS records, keeping the pages already read")
				return res, true, nil
			}
			return models.Domain{}, false, connection.APIError(*status, err)
		}

		res.Tags = page.Tags
		res.Subdomains = append(res.Subdomains, page.Subdomains...)
		res.Data = append(res.Data, page.Data...)

		if !page.More {
			return res, false, nil
		}
		query.Page++
	}
}

func (r *mqlShodanDomain) lookup() error {
	conn := r.MqlRuntime.Connection.(*connection.ShodanConnection)
	client := conn.Client()
	if client == nil {
		return errors.New("cannot retrieve new data while using a mock connection")
	}

	domain := r.Name.Data
	result, truncated, err := readDomain(client, domain)
	if err != nil {
		return err
	}

	var mqlNsRecords []any
	for _, nsrecord := range result.Data {
		// Shodan emits DNS last_seen without a timezone (e.g.
		// "2021-03-15T00:00:00.000000"), so use the shared parser rather than a
		// strict RFC3339 parse that would silently null the field.
		recordResource, err := CreateResource(r.MqlRuntime, "shodan.nsrecord", map[string]*llx.RawData{
			"domain":    llx.StringData(domain),
			"subdomain": llx.StringData(nsrecord.Subdomain),
			"type":      llx.StringData(nsrecord.Type),
			"value":     llx.StringData(nsrecord.Value),
			"lastSeen":  optionalShodanTime(nsrecord.LastSeen),
		})
		if err != nil {
			return err
		}
		mqlNsRecords = append(mqlNsRecords, recordResource)
	}
	r.Nsrecords = plugin.TValue[[]any]{Data: mqlNsRecords, Error: nil, State: plugin.StateIsSet}
	r.Tags = plugin.TValue[[]any]{Data: convert.SliceAnyToInterface(result.Tags), Error: nil, State: plugin.StateIsSet}
	r.Subdomains = plugin.TValue[[]any]{Data: convert.SliceAnyToInterface(result.Subdomains), Error: nil, State: plugin.StateIsSet}
	r.Truncated = plugin.TValue[bool]{Data: truncated, Error: nil, State: plugin.StateIsSet}

	return nil
}

func (r *mqlShodanDomain) tags() ([]any, error) {
	return nil, r.fetchBaseInformation()
}

func (r *mqlShodanDomain) subdomains() ([]any, error) {
	return nil, r.fetchBaseInformation()
}

func (r *mqlShodanDomain) nsrecords() ([]any, error) {
	return nil, r.fetchBaseInformation()
}

func (r *mqlShodanDomain) truncated() (bool, error) {
	return false, r.fetchBaseInformation()
}

func (r *mqlShodanDomain) hosts() ([]any, error) {
	nsrecords := r.GetNsrecords()
	if nsrecords.Error != nil {
		return nil, nsrecords.Error
	}
	// "No host has a vulnerability" must not hold for a list that stops early.
	if r.GetTruncated().Data {
		return nil, llx.Forbidden(errors.New("Shodan refused further pages of DNS records, so the list of hosts is incomplete"))
	}

	// A and AAAA records carry the IP addresses the domain and its subdomains
	// resolve to. Map each unique address to a Shodan host so callers can
	// traverse from a domain to host-level data (ports, vulnerabilities, ...).
	hosts := []any{}
	seen := map[string]struct{}{}
	for _, raw := range nsrecords.Data {
		record, ok := raw.(*mqlShodanNsrecord)
		if !ok {
			continue
		}

		switch record.Type.Data {
		case "A", "AAAA":
		default:
			continue
		}

		ip := record.Value.Data
		if ip == "" {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}

		host, err := NewResource(r.MqlRuntime, "shodan.host", map[string]*llx.RawData{
			"ip": llx.StringData(ip),
		})
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, host)
	}

	return hosts, nil
}

func (r *mqlShodanNsrecord) id() (string, error) {
	id := "shodan.nsrecord/" + r.Domain.Data
	if r.Subdomain.Data != "" {
		id += "/" + r.Subdomain.Data
	}
	if r.Type.Data != "" {
		id += "/" + r.Type.Data
	}
	if r.Value.Data != "" {
		id += "/" + r.Value.Data
	}
	return id, nil
}
