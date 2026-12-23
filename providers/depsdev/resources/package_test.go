// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"
)

func TestLatestRelease(t *testing.T) {
	version := func(v, published string, isDefault bool) depsDevVersionSummary {
		at, err := time.Parse(time.RFC3339, published)
		if err != nil {
			t.Fatal(err)
		}
		s := depsDevVersionSummary{IsDefault: isDefault, PublishedAt: at}
		s.VersionKey.Version = v
		return s
	}

	// Measured: github.com/pkg/errors on api.deps.dev, 2026-12-23.
	released := []depsDevVersionSummary{
		version("v0.9.1", "2020-01-14T19:47:44Z", true),
		version("v0.0.0-20260327151000-87f8819acf6d", "2026-03-27T15:10:00Z", false),
	}
	if got := latestRelease(released); got == nil || got.VersionKey.Version != "v0.9.1" {
		t.Errorf("latestRelease = %+v, want the release v0.9.1", got)
	}

	// Synthetic: a package without a default version; no package showed this.
	noDefault := []depsDevVersionSummary{
		version("v1.0.0", "2020-01-01T00:00:00Z", false),
		version("v1.1.0", "2021-01-01T00:00:00Z", false),
		version("v1.0.1", "2020-06-01T00:00:00Z", false),
	}
	if got := latestRelease(noDefault); got == nil || got.VersionKey.Version != "v1.1.0" {
		t.Errorf("latestRelease without a default = %+v, want v1.1.0", got)
	}
	if got := latestRelease(nil); got != nil {
		t.Errorf("latestRelease(nil) = %+v, want nil", got)
	}
}
