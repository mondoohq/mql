// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// regionSweep decides what a failed call means for a list that is collected
// region by region:
//
//   - A region that refuses the first call, or does not offer the service, is
//     skipped with a log line, and the other regions are kept.
//   - Throttling, a server fault, a lost connection and a rejected credential are
//     returned, and so is any failure after a region's first page. The list would
//     otherwise come out shorter than it is with nothing to show for it.
//   - When no region answered, there is no list to report. See result.
type regionSweep struct {
	service    string
	permission string

	anyAnswered bool
	current     string // the region that answered last

	// the first error per reason a region was skipped
	refused, rejected, noEndpoint, notOffered error
}

func newRegionSweep(service, permission string) *regionSweep {
	return &regionSweep{service: service, permission: permission}
}

// answered records that a page of the region was read.
func (s *regionSweep) answered(region string) {
	s.anyAnswered = true
	s.current = region
}

// failed takes the error of a region's call. It returns nil when the region is
// to be skipped, and otherwise the error the list has to return.
func (s *regionSweep) failed(region string, err error) error {
	classified := fmt.Errorf("listing %s in region %s: %w", s.service, region, classifyAlicloudError(err, s.permission))
	var later *laterPageError
	if s.current == region || errors.As(err, &later) {
		return classified
	}

	var reason *error
	switch {
	case alicloudNoEndpoint(err):
		reason = &s.noEndpoint
		classified = llx.NotApplicable(classified)
	case alicloudNotOffered(err):
		reason = &s.notOffered
		if !alicloudIsRefusal(classified) {
			classified = llx.NotApplicable(classified)
		}
	case alicloudRegionSkippable(err):
		reason = &s.refused
	case alicloudRequestRejected(err):
		reason = &s.rejected
	default:
		return classified
	}
	logSkippedRegion(err, s.service, region)
	if *reason == nil {
		*reason = classified
	}
	return nil
}

// result returns the collected list. When every region was skipped there is
// none: a refusal, or a service host that no region has, leaves the field null
// or returns the classified error, as unreadField describes, and a request that
// the service rejected is returned. A service that is merely not in use is an
// empty list, unless structured errors ask for the reason.
func (s *regionSweep) result(res []any, field *plugin.TValue[[]any]) ([]any, error) {
	switch {
	case s.anyAnswered:
		return res, nil
	case s.refused != nil:
		return unreadField(s.refused, field, s.permission)
	case s.rejected != nil:
		return nil, s.rejected
	case s.noEndpoint != nil:
		return unreadField(s.noEndpoint, field, s.permission)
	case s.notOffered != nil && plugin.StructuredErrors():
		return nil, s.notOffered
	}
	return res, nil
}

// alicloudRequestRejected reports whether the service answered with a client
// error that is not worth a retry. Services use many codes for a region they do
// not serve, so one region with such an answer does not fail the list.
func alicloudRequestRejected(err error) bool {
	status, code, ok := alicloudErrorStatus(err)
	if !ok || alicloudThrottled(status, code) || alicloudCredentialRejected(status, code) {
		return false
	}
	return status >= 400 && status < 500 &&
		status != http.StatusRequestTimeout &&
		code != "TimeoutRetryLater" // RDS sends it with a 400
}

// laterPageError marks the failure of a page after the first.
type laterPageError struct{ err error }

func (e *laterPageError) Error() string { return e.err.Error() }
func (e *laterPageError) Unwrap() error { return e.err }

// pageError is for listers that read all pages of a region themselves. It marks
// an error that did not come from the first page, so that regionSweep returns it.
func pageError(firstPage bool, err error) error {
	if firstPage {
		return err
	}
	return &laterPageError{err: err}
}
