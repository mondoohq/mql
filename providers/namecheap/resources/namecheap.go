// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/namecheap/connection"
)

// pageSize is the page size requested from the paged list commands (the API
// accepts 10 to 100).
const pageSize = 100

// maxPages guards every pagination walk against a server that never stops.
const maxPages = 10000

func (r *mqlNamecheap) id() (string, error) {
	conn := r.MqlRuntime.Connection.(*connection.NamecheapConnection)
	return "namecheap/" + conn.AccountID(), nil
}

func (r *mqlNamecheap) username() (string, error) {
	conn := r.MqlRuntime.Connection.(*connection.NamecheapConnection)
	return conn.Username(), nil
}

// paging is the <Paging> element of the paged list commands.
type paging struct {
	TotalItems  int `xml:"TotalItems"`
	CurrentPage int `xml:"CurrentPage"`
	PageSize    int `xml:"PageSize"`
}

// walkPages reads page 1, 2, ... of a paged list command until it has
// TotalItems entries, a page comes back empty, or, without a total, a page
// comes back short. A page whose CurrentPage is
// not the page asked for means the server ignores the Page parameter, which
// would otherwise repeat entries forever.
func walkPages[T any](what string, fetch func(page int) ([]T, paging, error)) ([]T, error) {
	var all []T
	for page := 1; page <= maxPages; page++ {
		items, p, err := fetch(page)
		if err != nil {
			return nil, err
		}
		if p.CurrentPage != 0 && p.CurrentPage != page {
			return nil, fmt.Errorf("namecheap: %s listing returned page %d when page %d was requested", what, p.CurrentPage, page)
		}
		all = append(all, items...)
		switch {
		case len(items) == 0:
			return all, nil
		case p.TotalItems > 0:
			// The total is the stop signal: a server that caps the page size
			// below pageSize still returns every entry.
			if len(all) >= p.TotalItems {
				return all, nil
			}
		case len(items) < pageSize:
			return all, nil
		}
	}
	return nil, fmt.Errorf("namecheap: %s listing exceeded %d pages", what, maxPages)
}

// parseDate reads a Namecheap date. Commands use MM/DD/YYYY (zero-padded or
// not) and, for PremiumDNS, an ISO timestamp without zone where year 1 means
// "never". Neither carries a zone, so the value is read as UTC. An empty,
// unparseable, or year-1 value is nil, which the schema reports as null.
func parseDate(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, layout := range []string{"1/2/2006", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			if t.Year() <= 1 {
				return nil
			}
			return &t
		}
	}
	return nil
}

// parseBool reads a Namecheap boolean ("true", "True", "false", ...). An
// absent or unknown value is nil, so the schema reports null instead of a
// false that was never read.
func parseBool(s string) *bool {
	b, err := strconv.ParseBool(strings.TrimSpace(s))
	if err != nil {
		return nil
	}
	return &b
}

// intData reads a numeric attribute, null when absent or not a number.
func intData(s string) *llx.RawData {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return llx.NilData
	}
	return llx.IntData(n)
}

// cached runs a fetch once and keeps its result and error.
type cached[T any] struct {
	once sync.Once
	val  *T
	err  error
}

func (c *cached[T]) get(fetch func() (*T, error)) (*T, error) {
	c.once.Do(func() {
		c.val, c.err = fetch()
	})
	return c.val, c.err
}
