// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mvd

import (
	"errors"
	"time"
)

// ErrNoEolInformation is returned when the platform has no lifecycle data for
// the platform or release that was looked up.
var ErrNoEolInformation = errors.New("no platform eol information available")

// EolTime returns the end-of-life date in an IsEol answer.
//
// For a release it has lifecycle data for, the platform answers with
// EolTracked set and the EOL date, once one is announced. It leaves the release
// date empty while no EOL date is announced, so EolTracked is what marks that
// release as known. Servers built before EolTracked answer with the release
// date instead. For a release it has no data for, including names that are not
// a platform at all, it echoes the requested platform and nothing else. That
// answer is ErrNoEolInformation, not a release without an end of life.
//
// A known release without an EOL date returns nil and no error.
func (x *PlatformEolInfo) EolTime() (*time.Time, error) {
	if x == nil {
		return nil, ErrNoEolInformation
	}
	if x.EolDate == "" {
		if !x.EolTracked && x.ReleaseDate == "" && x.DocsUrl == "" && x.ProductUrl == "" {
			return nil, ErrNoEolInformation
		}
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, x.EolDate)
	if err != nil {
		return nil, errors.New("could not parse eol date: " + x.EolDate)
	}
	return &t, nil
}
