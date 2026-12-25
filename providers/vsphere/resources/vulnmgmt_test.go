// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream/gql"
	"go.mondoo.com/mql/utils/syncx"
)

func TestVulnmgmtSoftFailsWhenReportUnavailable(t *testing.T) {
	v := &mqlVulnmgmt{MqlRuntime: &plugin.Runtime{}}

	cves := v.GetCves()
	require.NoError(t, cves.Error)
	assert.True(t, cves.IsSet())
	assert.False(t, cves.IsNull())
	assert.Len(t, cves.Data, 0)

	advisories := v.GetAdvisories()
	require.NoError(t, advisories.Error)
	assert.Len(t, advisories.Data, 0)

	packages := v.GetPackages()
	require.NoError(t, packages.Error)
	assert.Len(t, packages.Data, 0)

	stats := v.GetStats()
	require.NoError(t, stats.Error)
	assert.True(t, stats.IsSet())
	assert.True(t, stats.IsNull())

	lastAssessment := v.GetLastAssessment()
	require.NoError(t, lastAssessment.Error)
	assert.True(t, lastAssessment.IsSet())
	assert.True(t, lastAssessment.IsNull())

	assert.True(t, v.warnedUnavailable)
}

func TestVulnPackageID(t *testing.T) {
	// Every vuln.package must produce a distinct, stable __id from its name and
	// version. Without this id() method they would all share the empty cache
	// key and collapse onto the first package (see the id() doc comment).
	pkg := func(name, version string) *mqlVulnPackage {
		return &mqlVulnPackage{
			Name:    plugin.TValue[string]{Data: name, State: plugin.StateIsSet},
			Version: plugin.TValue[string]{Data: version, State: plugin.StateIsSet},
		}
	}

	id, err := pkg("openssl", "1.1.1k").id()
	require.NoError(t, err)
	assert.Equal(t, "openssl-1.1.1k", id)

	// distinct packages must not collide
	other, err := pkg("glibc", "2.34").id()
	require.NoError(t, err)
	assert.NotEqual(t, id, other)

	// same name, different version stays distinct
	v1, _ := pkg("kernel", "5.10.1").id()
	v2, _ := pkg("kernel", "5.10.2").id()
	assert.NotEqual(t, v1, v2)
}

// Synthetic entries. The report of a VMware vSphere 6.5.0 asset, measured
// 2026-12-21, had entries without a date, and one of them failed every field of
// the report.
func TestVulnReportWithoutDates(t *testing.T) {
	v := &mqlVulnmgmt{MqlRuntime: &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}}
	scored := &gql.Cve{Id: "CVE-2021-21972", State: "PUBLISHED", Summary: "vSphere Client RCE", PublishedAt: "2021-02-24T17:15:00Z"}
	scored.CvssScore.Value = 98
	require.NoError(t, v.populateFromReport(&gql.VulnReport{
		Advisories: []*gql.Advisory{{Id: "VMSA-2021-0002"}},
		Cves:       []*gql.Cve{scored, {Id: "CVE-2099-0001"}},
		Stats:      &gql.ReportStats{},
	}))

	require.Len(t, v.Advisories.Data, 1)
	advisory := v.Advisories.Data[0].(*mqlVulnAdvisory)
	assert.Equal(t, "VMSA-2021-0002", advisory.Id.Data)
	assert.True(t, advisory.Published.IsNull())

	require.Len(t, v.Cves.Data, 2)
	dated, undated := v.Cves.Data[0].(*mqlVulnCve), v.Cves.Data[1].(*mqlVulnCve)
	require.NotNil(t, dated.Published.Data)
	assert.Equal(t, 2021, dated.Published.Data.Year())
	assert.Equal(t, "PUBLISHED", dated.State.Data)
	assert.Equal(t, "vSphere Client RCE", dated.Summary.Data)
	assert.False(t, dated.Unscored.Data)
	assert.True(t, undated.Published.IsNull())
	assert.True(t, undated.Unscored.Data)
}
