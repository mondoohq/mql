// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package ctlog searches public Certificate Transparency logs for the
// certificates issued to a domain. The search service sits behind Source, so
// another log search can replace the crt.sh implementation.
package ctlog

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

// MaxEntries caps how many certificates one search returns. The newest
// certificates, by notBefore, are kept.
const MaxEntries = 1000

// Entry is one certificate a CT log search returned.
type Entry struct {
	// ID identifies the certificate at the search service.
	ID int64
	// IssuerCAID identifies the issuing CA at the search service; nil when
	// the service does not report one.
	IssuerCAID *int64
	IssuerName string
	CommonName string
	// NameValue holds the names the certificate covers (common name and
	// subject alternative names), lower case, deduplicated, in order.
	NameValue    []string
	SerialNumber string
	NotBefore    *time.Time
	NotAfter     *time.Time
	// EntryTimestamp is when the certificate was logged; nil when the
	// service does not report it.
	EntryTimestamp *time.Time
}

// Source is a CT log search service.
type Source interface {
	// Name identifies the source, for example "crt.sh".
	Name() string
	// Search returns the unexpired certificates logged for domain and its
	// subdomains. An empty result is an empty slice and a nil error; a
	// service that cannot answer is an error.
	Search(ctx context.Context, domain string) ([]Entry, error)
	// CertificatePEM downloads one certificate, PEM encoded, by its ID.
	CertificatePEM(ctx context.Context, id int64) ([]byte, error)
}

// HTTPError is a non-success HTTP answer from a search service.
type HTTPError struct {
	URL        string
	StatusCode int
	// RetryAfter is the server's Retry-After hint, zero when it sent none.
	RetryAfter time.Duration
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("CT log search %s failed with HTTP status %d", e.URL, e.StatusCode)
}

// MalformedError means a service's answer did not decode.
type MalformedError struct {
	URL string
	Err error
}

func (e *MalformedError) Error() string {
	return "cannot decode the CT log search response from " + e.URL + ": " + e.Err.Error()
}

func (e *MalformedError) Unwrap() error { return e.Err }

// NormalizeDomain lower-cases a domain name and strips a trailing dot. It
// rejects IP addresses and names with characters a search could treat as a
// wildcard or an operator.
func NormalizeDomain(domain string) (string, error) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return "", errors.New("empty domain name")
	}
	if net.ParseIP(d) != nil {
		return "", errors.New(d + " is an IP address, not a domain name")
	}
	for _, r := range d {
		if !isDomainRune(r) {
			return "", fmt.Errorf("%q is not a valid domain name", domain)
		}
	}
	return d, nil
}

// isDomainRune reports whether r may appear in a lower-cased domain name.
func isDomainRune(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_'
}

// limitEntries orders entries newest first (by notBefore, then ID) and
// keeps at most max of them. It reports whether any were dropped.
func limitEntries(entries []Entry, max int) ([]Entry, bool) {
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i].NotBefore, entries[j].NotBefore
		switch {
		case a != nil && b != nil && !a.Equal(*b):
			return a.After(*b)
		case a != nil && b == nil:
			return true
		case a == nil && b != nil:
			return false
		}
		return entries[i].ID > entries[j].ID
	})
	if len(entries) > max {
		return entries[:max], true
	}
	return entries, false
}
