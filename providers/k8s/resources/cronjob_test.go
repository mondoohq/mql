// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
)

// Synthetic: a CronJob lists the Jobs it controls. A CronJob without a UID
// (a manifest) used to claim every Job whose CronJob reference also lacked
// one, whatever CronJob it named.
func TestCronJobJobs(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/job_cronjob.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	cases := map[string][]string{
		"nightly": {"nightly-1", "nightly-2"},
		"no-uid":  {"no-uid-1"},
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			obj, err := NewResource(runtime, "k8s.cronjob", map[string]*llx.RawData{
				"name":      llx.StringData(name),
				"namespace": llx.StringData("team-a"),
			})
			require.NoError(t, err)
			jobs := obj.(*mqlK8sCronjob).GetJobs()
			require.NoError(t, jobs.Error)
			got := []string{}
			for _, j := range jobs.Data {
				got = append(got, j.(*mqlK8sJob).Name.Data)
			}
			assert.ElementsMatch(t, want, got)
		})
	}
}
